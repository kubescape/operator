package trustwebhook

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
)

// Policy resources the webhook lists and watches to select pods.
var (
	SandboxPolicyResource        = schema.GroupVersionResource{Group: "kubescape.io", Version: "v1alpha1", Resource: "sandboxpolicies"}
	ClusterSandboxPolicyResource = schema.GroupVersionResource{Group: "kubescape.io", Version: "v1alpha1", Resource: "clustersandboxpolicies"}
)

// policyObject is the part of SandboxPolicy and ClusterSandboxPolicy the webhook reads.
type policyObject struct {
	Metadata metav1.ObjectMeta `json:"metadata"`
	Spec     struct {
		Selector struct {
			PodSelector       *metav1.LabelSelector `json:"podSelector"`
			NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector"`
		} `json:"selector"`
		Containers []string         `json:"containers"`
		Mode       string           `json:"mode"`
		HTTP       *json.RawMessage `json:"http"`
	} `json:"spec"`
}

// compiledPolicy is an active policy with an http section, ready to match pods.
type compiledPolicy struct {
	namespace  string // "" for a cluster policy
	pods       labels.Selector
	namespaces labels.Selector // nil for a namespaced policy
	containers []string
}

// compile returns nil for a policy that prepares no pod: no http section, mode off, or a bad selector.
func compile(u *unstructured.Unstructured, cluster bool) *compiledPolicy {
	raw, err := json.Marshal(u.Object)
	if err != nil {
		return nil
	}
	var obj policyObject
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil
	}
	if obj.Spec.HTTP == nil || obj.Spec.Mode == "off" || obj.Spec.Selector.PodSelector == nil {
		return nil
	}
	pods, err := metav1.LabelSelectorAsSelector(obj.Spec.Selector.PodSelector)
	if err != nil {
		return nil
	}
	p := &compiledPolicy{pods: pods, containers: obj.Spec.Containers}
	if !cluster {
		p.namespace = obj.Metadata.Namespace
		return p
	}
	if obj.Spec.Selector.NamespaceSelector == nil {
		return nil
	}
	if p.namespaces, err = metav1.LabelSelectorAsSelector(obj.Spec.Selector.NamespaceSelector); err != nil {
		return nil
	}
	return p
}

func (p *compiledPolicy) matches(namespace string, podLabels, nsLabels map[string]string) bool {
	if p.namespaces == nil {
		return p.namespace == namespace && p.pods.Matches(labels.Set(podLabels))
	}
	return p.pods.Matches(labels.Set(podLabels)) && p.namespaces.Matches(labels.Set(nsLabels))
}

// ClusterSource keeps the policies, namespaces and bundle ConfigMaps in informers.
type ClusterSource struct {
	client     kubernetes.Interface
	bundleName string
	bundleKey  string

	mu       sync.RWMutex
	policies map[string]*compiledPolicy

	namespaces corelisters.NamespaceLister
	configMaps corelisters.ConfigMapLister
	synced     []cache.InformerSynced
	start      func(context.Context)
}

// NewClusterSource builds the informers; Start runs them.
func NewClusterSource(client kubernetes.Interface, dyn dynamic.Interface, bundleName, bundleKey string, resync time.Duration) *ClusterSource {
	s := &ClusterSource{client: client, bundleName: bundleName, bundleKey: bundleKey, policies: map[string]*compiledPolicy{}}

	nsFactory := informers.NewSharedInformerFactory(client, resync)
	s.namespaces = nsFactory.Core().V1().Namespaces().Lister()
	nsInformer := nsFactory.Core().V1().Namespaces().Informer()

	// RBAC grants ConfigMap reads by name only, which a list authorizes through this field selector.
	cmFactory := informers.NewSharedInformerFactoryWithOptions(client, resync, informers.WithTweakListOptions(func(o *metav1.ListOptions) {
		o.FieldSelector = fields.OneTermEqualSelector("metadata.name", bundleName).String()
	}))
	s.configMaps = cmFactory.Core().V1().ConfigMaps().Lister()
	cmInformer := cmFactory.Core().V1().ConfigMaps().Informer()

	dynFactory := dynamicinformer.NewDynamicSharedInformerFactory(dyn, resync)
	s.synced = []cache.InformerSynced{nsInformer.HasSynced, cmInformer.HasSynced}
	for _, r := range []struct {
		gvr     schema.GroupVersionResource
		cluster bool
	}{{SandboxPolicyResource, false}, {ClusterSandboxPolicyResource, true}} {
		inf := dynFactory.ForResource(r.gvr).Informer()
		// The handler's own sync, not the informer's: Select reads what the handler stored.
		reg, err := inf.AddEventHandler(s.policyHandler(r.gvr.Resource, r.cluster))
		if err != nil {
			logger.L().Error("sandbox trust webhook: policy handler not registered", helpers.String("resource", r.gvr.Resource), helpers.Error(err))
			s.synced = append(s.synced, func() bool { return false })
			continue
		}
		s.synced = append(s.synced, reg.HasSynced)
	}
	s.start = func(ctx context.Context) {
		nsFactory.Start(ctx.Done())
		cmFactory.Start(ctx.Done())
		dynFactory.Start(ctx.Done())
	}
	return s
}

// Start runs the informers until ctx ends.
func (s *ClusterSource) Start(ctx context.Context) { s.start(ctx) }

func (s *ClusterSource) policyHandler(resource string, cluster bool) cache.ResourceEventHandler {
	set := func(obj any) {
		u, ok := obj.(*unstructured.Unstructured)
		if !ok {
			return
		}
		key := resource + "/" + u.GetNamespace() + "/" + u.GetName()
		p := compile(u, cluster)
		s.mu.Lock()
		defer s.mu.Unlock()
		if p == nil {
			delete(s.policies, key)
			return
		}
		s.policies[key] = p
	}
	return cache.ResourceEventHandlerFuncs{
		AddFunc:    set,
		UpdateFunc: func(_, obj any) { set(obj) },
		DeleteFunc: func(obj any) {
			if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = d.Obj
			}
			u, ok := obj.(*unstructured.Unstructured)
			if !ok {
				return
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			delete(s.policies, resource+"/"+u.GetNamespace()+"/"+u.GetName())
		},
	}
}

// Synced implements Source.
func (s *ClusterSource) Synced() bool {
	for _, f := range s.synced {
		if !f() {
			return false
		}
	}
	return true
}

// Select implements Source.
func (s *ClusterSource) Select(ctx context.Context, namespace string, podLabels map[string]string) (Selection, map[string]string, error) {
	ns, err := s.namespace(ctx, namespace)
	if err != nil {
		return Selection{}, nil, err
	}
	sel := Selection{Names: map[string]bool{}}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.policies {
		if !p.matches(namespace, podLabels, ns.Labels) {
			continue
		}
		for _, name := range p.containers {
			if name == "*" {
				sel.AllRegular = true
			} else {
				sel.Names[name] = true
			}
		}
	}
	return sel, ns.Annotations, nil
}

// namespace reads the cache, then the API server for a namespace the cache has not seen yet.
func (s *ClusterSource) namespace(ctx context.Context, name string) (*corev1.Namespace, error) {
	if ns, err := s.namespaces.Get(name); err == nil {
		return ns, nil
	}
	ns, err := s.client.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("reading namespace %s: %w", name, err)
	}
	return ns, nil
}

// ensureAttempts bounds the retries after a create or update conflict with another writer.
const ensureAttempts = 3

// EnsureBundle implements Source. It reads and writes through the API server, never the cache.
func (s *ClusterSource) EnsureBundle(ctx context.Context, namespace string, data []byte) ([]byte, bool, error) {
	cms := s.client.CoreV1().ConfigMaps(namespace)
	var err error
	for range ensureAttempts {
		var cm *corev1.ConfigMap
		cm, err = cms.Get(ctx, s.bundleName, metav1.GetOptions{})
		switch {
		case k8serrors.IsNotFound(err):
			cm, err = cms.Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: s.bundleName, Namespace: namespace, Labels: map[string]string{ManagedLabel: "true"}},
				Data:       map[string]string{s.bundleKey: string(data)},
			}, metav1.CreateOptions{})
		case err != nil:
		case cm.Labels[ManagedLabel] != "true":
			// A pod's creation must not change a ConfigMap someone else owns.
			return nil, false, fmt.Errorf("ConfigMap %s/%s has no %s label; the operator does not change it", namespace, s.bundleName, ManagedLabel)
		case cm.Data[s.bundleKey] != string(data):
			cm = cm.DeepCopy()
			if cm.Data == nil {
				cm.Data = map[string]string{}
			}
			cm.Data[s.bundleKey] = string(data)
			cm, err = cms.Update(ctx, cm, metav1.UpdateOptions{})
		}
		if k8serrors.IsAlreadyExists(err) || k8serrors.IsConflict(err) {
			continue // another writer was first: read its object and check it again
		}
		if err != nil {
			break
		}
		stored, found := cm.Data[s.bundleKey]
		return []byte(stored), found, nil
	}
	return nil, false, fmt.Errorf("writing ConfigMap %s/%s: %w", namespace, s.bundleName, err)
}

// Bundle implements Source.
func (s *ClusterSource) Bundle(ctx context.Context, namespace string) ([]byte, bool, error) {
	cm, err := s.configMaps.ConfigMaps(namespace).Get(s.bundleName)
	if k8serrors.IsNotFound(err) {
		cm, err = s.client.CoreV1().ConfigMaps(namespace).Get(ctx, s.bundleName, metav1.GetOptions{})
	}
	if k8serrors.IsNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("reading ConfigMap %s/%s: %w", namespace, s.bundleName, err)
	}
	data, ok := cm.Data[s.bundleKey]
	if !ok {
		return nil, false, nil
	}
	return []byte(data), true, nil
}
