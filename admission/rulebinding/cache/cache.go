package cache

import (
	"context"
	"sync"
	"time"

	"github.com/goradd/maps"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/k8sclient"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	typesv1 "github.com/kubescape/node-agent/pkg/rulebindingmanager/types/v1"
	"github.com/kubescape/node-agent/pkg/watcher"
	"github.com/kubescape/operator/admission/rulebinding"
	"github.com/kubescape/operator/admission/rules"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	coreinformers "k8s.io/client-go/informers/core/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	k8scache "k8s.io/client-go/tools/cache"
)

const (
	// IncludeClusterObjects is a label on a RuntimeRuleAlertBinding. A binding
	// labelled includeClusterObjects: "false" applies to namespaced objects
	// only; without the label it also applies to cluster-scoped objects. It is
	// read from the binding, never from the admitted object, so whoever
	// creates a cluster-scoped object cannot turn off its evaluation.
	IncludeClusterObjects = "includeClusterObjects"

	// defaultNamespaceSyncTimeout is how long the initial namespace informer
	// sync may take before Start logs a warning (for example when RBAC blocks
	// namespace LIST).
	defaultNamespaceSyncTimeout = 5 * time.Second
)

var _ rulebinding.RuleBindingCache = (*RBCache)(nil)
var _ watcher.Adaptor = (*RBCache)(nil)

type RBCache struct {
	k8sClient      k8sclient.K8sClientInterface
	rbNameToRB     maps.SafeMap[string, typesv1.RuntimeAlertRuleBinding] // rule binding name -> rule binding
	rbNameToRules  maps.SafeMap[string, []rules.RuleEvaluator]           // rule binding name -> []created rules
	ruleCreator    rules.RuleCreator
	watchResources []watcher.WatchResource
	notifiers      []*chan rulebindingmanager.RuleBindingNotify
	// when true, skip rule binding filtering and return all rules
	ignoreRuleBindings bool
	// when true and rule bindings are ignored, return no rules for
	// cluster-scoped objects. Set from the operator config.
	excludeClusterObjects bool

	namespaceInformer k8scache.SharedIndexInformer
	namespaceLister   corelisters.NamespaceLister
	startOnce         sync.Once
	syncTimeout       time.Duration
}

func NewCache(k8sClient k8sclient.K8sClientInterface, ruleCreator rules.RuleCreator, ignoreRuleBindings, excludeClusterObjects bool) *RBCache {
	var nsInformer k8scache.SharedIndexInformer
	var nsLister corelisters.NamespaceLister
	if !ignoreRuleBindings && k8sClient != nil && k8sClient.GetKubernetesClient() != nil {
		nsInformer = coreinformers.NewNamespaceInformer(k8sClient.GetKubernetesClient(), 0, k8scache.Indexers{})
		nsLister = corelisters.NewNamespaceLister(nsInformer.GetIndexer())
	}
	return &RBCache{
		k8sClient:             k8sClient,
		ruleCreator:           ruleCreator,
		rbNameToRB:            maps.SafeMap[string, typesv1.RuntimeAlertRuleBinding]{},
		watchResources:        resourcesToWatch(),
		ignoreRuleBindings:    ignoreRuleBindings,
		excludeClusterObjects: excludeClusterObjects,
		namespaceInformer:     nsInformer,
		namespaceLister:       nsLister,
		syncTimeout:           defaultNamespaceSyncTimeout,
	}
}

// Start runs the namespace informer until ctx is canceled. It does not wait for
// the initial sync: the admission listener also serves the sandbox trust route,
// and getNamespace reads from the API until the informer has synced.
func (c *RBCache) Start(ctx context.Context) {
	if c.namespaceInformer == nil {
		return
	}
	c.startOnce.Do(func() {
		go c.namespaceInformer.Run(ctx.Done())

		timeout := c.syncTimeout
		if timeout <= 0 {
			timeout = defaultNamespaceSyncTimeout
		}
		go func() {
			syncCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			if !k8scache.WaitForCacheSync(syncCtx.Done(), c.namespaceInformer.HasSynced) && ctx.Err() == nil {
				logger.L().Ctx(ctx).Warning("RBCache namespace informer did not complete initial sync before timeout; falling back to direct namespace Get")
			}
		}()
	})
}

func (c *RBCache) RefreshRules() {
	for _, rb := range c.rbNameToRB.Values() {
		rbName := uniqueName(&rb)
		c.rbNameToRules.Set(rbName, c.createRules(rb.Spec.Rules))
	}
}

// ----------------- watcher.WatchResources methods -----------------

func (c *RBCache) WatchResources() []watcher.WatchResource {
	return c.watchResources
}

// ------------------ rulebindingmanager.RuleBindingCache methods -----------------------

func (c *RBCache) ListRulesForObject(ctx context.Context, object *unstructured.Unstructured) []rules.RuleEvaluator {
	clusterObject := object.GetNamespace() == ""

	if c.ignoreRuleBindings {
		// rules update is enabled, apply all rules regardless of bindings. The
		// operator config, not the admitted object, decides whether cluster
		// objects are evaluated.
		if clusterObject && c.excludeClusterObjects {
			return []rules.RuleEvaluator{}
		}
		return c.ruleCreator.CreateAllRules()
	}

	var rulesSlice []rules.RuleEvaluator
	var rbNames []string
	var cachedNS *corev1.Namespace
	var nsErr error
	nsFetched := false

	for _, rb := range c.rbNameToRB.Values() {
		rbName := uniqueName(&rb)
		// the binding, not the admitted object, decides whether it applies to
		// cluster objects
		if clusterObject {
			if bindingIncludesClusterObjects(&rb) {
				rbNames = append(rbNames, rbName)
			}
			continue
		}

		// check pod selectors
		podSelector, err := metav1.LabelSelectorAsSelector(&rb.Spec.PodSelector)
		if err != nil {
			logger.L().Error("failed to parse pod selector", helpers.String("ruleBiding", uniqueName(&rb)), helpers.Error(err))
			continue
		}
		if !podSelector.Matches(labels.Set(object.GetLabels())) {
			// pod selectors doesnt match
			continue
		}

		// check namespace selectors
		nsSelector, err := metav1.LabelSelectorAsSelector(&rb.Spec.NamespaceSelector)
		if err != nil {
			logger.L().Error("failed to parse namespace selector", helpers.String("ruleBiding", uniqueName(&rb)), helpers.Error(err))
			continue
		}
		if !nsSelector.Empty() {
			if !nsFetched {
				cachedNS, nsErr = c.getNamespace(ctx, object.GetNamespace())
				nsFetched = true
				if nsErr != nil && !k8serrors.IsNotFound(nsErr) {
					logger.L().Error("failed to get namespace", helpers.String("namespace", object.GetNamespace()), helpers.Error(nsErr))
				}
			}
			if nsErr != nil || cachedNS == nil || !nsSelector.Matches(labels.Set(cachedNS.Labels)) {
				// namespace selectors dont match
				continue
			}
		}

		rbNames = append(rbNames, rbName)
	}

	for _, ruleName := range rbNames {
		if c.rbNameToRules.Has(ruleName) {
			rulesSlice = append(rulesSlice, c.rbNameToRules.Get(ruleName)...)
		}
	}

	return rulesSlice
}

func (c *RBCache) getNamespace(ctx context.Context, name string) (*corev1.Namespace, error) {
	if c.namespaceLister != nil && c.namespaceInformer != nil && c.namespaceInformer.HasSynced() {
		ns, err := c.namespaceLister.Get(name)
		if err == nil || !k8serrors.IsNotFound(err) {
			return ns, err
		}
	}
	if c.k8sClient == nil || c.k8sClient.GetKubernetesClient() == nil {
		return nil, nil
	}
	return c.k8sClient.GetKubernetesClient().CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
}

func (c *RBCache) AddNotifier(n *chan rulebindingmanager.RuleBindingNotify) {
	c.notifiers = append(c.notifiers, n)
}

// ------------------ watcher.Watcher methods -----------------------

func (c *RBCache) AddHandler(_ context.Context, obj runtime.Object) {
	un, ok := obj.(*unstructured.Unstructured)
	if !ok || !isRuleBinding(un) {
		return
	}
	ruleBinding, err := unstructuredToRuleBinding(un)
	if err != nil {
		logger.L().Error("failed to convert unstructured to rule binding", helpers.Error(err))
		return
	}
	rbs := c.addRuleBinding(ruleBinding)
	for n := range c.notifiers {
		for i := range rbs {
			*c.notifiers[n] <- rbs[i]
		}
	}
}

func (c *RBCache) ModifyHandler(_ context.Context, obj runtime.Object) {
	un, ok := obj.(*unstructured.Unstructured)
	if !ok || !isRuleBinding(un) {
		return
	}
	ruleBinding, err := unstructuredToRuleBinding(un)
	if err != nil {
		logger.L().Error("failed to convert unstructured to rule binding", helpers.Error(err))
		return
	}
	rbs := c.modifiedRuleBinding(ruleBinding)
	for n := range c.notifiers {
		for i := range rbs {
			*c.notifiers[n] <- rbs[i]
		}
	}
}

func (c *RBCache) DeleteHandler(_ context.Context, obj runtime.Object) {
	un, ok := obj.(*unstructured.Unstructured)
	if !ok || !isRuleBinding(un) {
		return
	}
	rbs := c.deleteRuleBinding(uniqueName(un))
	for n := range c.notifiers {
		for i := range rbs {
			*c.notifiers[n] <- rbs[i]
		}
	}
}

// ----------------- RuleBinding manager methods -----------------

// AddRuleBinding adds a rule binding to the cache
func (c *RBCache) addRuleBinding(ruleBinding *typesv1.RuntimeAlertRuleBinding) []rulebindingmanager.RuleBindingNotify {
	var rbs []rulebindingmanager.RuleBindingNotify
	rbName := uniqueName(ruleBinding)
	logger.L().Info("RuleBinding added/modified", helpers.String("name", rbName))

	// add the rule binding to the cache
	c.rbNameToRB.Set(rbName, *ruleBinding)
	c.rbNameToRules.Set(rbName, c.createRules(ruleBinding.Spec.Rules))

	return rbs
}
func (c *RBCache) deleteRuleBinding(uniqueName string) []rulebindingmanager.RuleBindingNotify {
	logger.L().Info("RuleBinding deleted", helpers.String("name", uniqueName))
	var rbs []rulebindingmanager.RuleBindingNotify

	// remove the rule binding from the cache
	c.rbNameToRB.Delete(uniqueName)
	c.rbNameToRules.Delete(uniqueName)

	logger.L().Info("DeleteRuleBinding", helpers.String("name", uniqueName))
	return rbs
}

func (c *RBCache) modifiedRuleBinding(ruleBinding *typesv1.RuntimeAlertRuleBinding) []rulebindingmanager.RuleBindingNotify {
	rbsD := c.deleteRuleBinding(uniqueName(ruleBinding))
	rbsA := c.addRuleBinding(ruleBinding)

	return diff(rbsD, rbsA)
}

func (c *RBCache) createRules(rulesForPod []typesv1.RuntimeAlertRuleBindingRule) []rules.RuleEvaluator {
	var rules []rules.RuleEvaluator
	// Get the rules that are bound to the container
	for _, ruleParams := range rulesForPod {
		rules = append(rules, c.createRule(&ruleParams)...)
	}
	return rules
}

func (c *RBCache) createRule(r *typesv1.RuntimeAlertRuleBindingRule) []rules.RuleEvaluator {
	if r.RuleID != "" {
		if ruleDesc := c.ruleCreator.CreateRuleByID(r.RuleID); ruleDesc != nil {
			if r.Parameters != nil {
				ruleDesc.SetParameters(r.Parameters)
			}
			return []rules.RuleEvaluator{ruleDesc}
		}
	}
	if r.RuleName != "" {
		if ruleDesc := c.ruleCreator.CreateRuleByName(r.RuleName); ruleDesc != nil {
			if r.Parameters != nil {
				ruleDesc.SetParameters(r.Parameters)
			}
			return []rules.RuleEvaluator{ruleDesc}
		}
	}
	if len(r.RuleTags) > 0 {
		if ruleTagsDescs := c.ruleCreator.CreateRulesByTags(r.RuleTags); ruleTagsDescs != nil {
			for _, ruleDesc := range ruleTagsDescs {
				if r.Parameters != nil {
					ruleDesc.SetParameters(r.Parameters)
				}
			}
			return ruleTagsDescs
		}
	}
	return []rules.RuleEvaluator{}
}

func diff(a, b []rulebindingmanager.RuleBindingNotify) []rulebindingmanager.RuleBindingNotify {
	m := make(map[string]rulebindingmanager.RuleBindingNotify)
	diff := make([]rulebindingmanager.RuleBindingNotify, 0)

	for i := range a {
		m[uniqueName(&a[i].Pod)] = a[i]
	}

	for i := range b {
		n := uniqueName(&b[i].Pod)
		if _, found := m[n]; !found {
			diff = append(diff, b[i])
		} else {
			delete(m, n)
		}
	}

	for i := range m {
		diff = append(diff, m[i])
	}

	return diff
}
