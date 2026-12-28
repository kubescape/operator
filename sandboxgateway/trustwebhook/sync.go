package trustwebhook

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// ManagedLabel marks the bundle ConfigMaps the operator writes.
const ManagedLabel = "sandbox.kubescape.io/gateway-trust-bundle"

// CoveredNamespaces are the namespaces an active policy with an http section may select pods in, and those
// with a bundle the operator wrote (the webhook writes one for the first sandboxed pod), sorted.
func (s *ClusterSource) CoveredNamespaces() ([]string, error) {
	all, err := s.namespaces.List(labels.Everything())
	if err != nil {
		return nil, err
	}
	cms, err := s.configMaps.List(labels.SelectorFromSet(labels.Set{ManagedLabel: "true"}))
	if err != nil {
		return nil, err
	}
	written := map[string]bool{}
	for _, cm := range cms {
		written[cm.Namespace] = true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for _, ns := range all {
		if ns.DeletionTimestamp != nil {
			continue
		}
		if written[ns.Name] {
			out = append(out, ns.Name)
			continue
		}
		for _, p := range s.policies {
			if (p.namespaces == nil && p.namespace == ns.Name) || (p.namespaces != nil && p.namespaces.Matches(labels.Set(ns.Labels))) {
				out = append(out, ns.Name)
				break
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

// startupPoll is how often SyncBundles checks for the caches and the bundle until its first sync.
const startupPoll = time.Second

// SyncBundles writes the gateway's trusted roots into the bundle ConfigMap of every covered namespace,
// as soon as the caches and the bundle are ready, then every interval.
func (s *ClusterSource) SyncBundles(ctx context.Context, bundle func() ([]byte, bool), interval time.Duration) {
	go func() {
		wait := min(startupPoll, interval)
		for {
			if s.Synced() {
				if data, ok := bundle(); ok {
					s.syncOnce(ctx, string(data))
					wait = interval
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}()
}

func (s *ClusterSource) syncOnce(ctx context.Context, data string) {
	namespaces, err := s.CoveredNamespaces()
	if err != nil {
		logger.L().Ctx(ctx).Warning("sandbox trust webhook: listing covered namespaces", helpers.Error(err))
		return
	}
	for _, ns := range namespaces {
		if err := s.ensureBundle(ctx, ns, data); err != nil {
			logger.L().Ctx(ctx).Warning("sandbox trust webhook: writing the trust bundle", helpers.String("namespace", ns), helpers.Error(err))
		}
	}
}

// ensureBundle sets the bundle key of the namespace's ConfigMap, creating it when missing; other keys are kept.
func (s *ClusterSource) ensureBundle(ctx context.Context, namespace, data string) error {
	cms := s.client.CoreV1().ConfigMaps(namespace)
	cm, err := s.configMaps.ConfigMaps(namespace).Get(s.bundleName)
	if k8serrors.IsNotFound(err) {
		cm = &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: s.bundleName, Namespace: namespace, Labels: map[string]string{ManagedLabel: "true"}},
			Data:       map[string]string{s.bundleKey: data},
		}
		_, err = cms.Create(ctx, cm, metav1.CreateOptions{})
		if k8serrors.IsAlreadyExists(err) {
			return nil // the informer has not seen it yet; the next pass updates it
		}
		return err
	}
	if err != nil {
		return fmt.Errorf("reading ConfigMap %s/%s: %w", namespace, s.bundleName, err)
	}
	if cm.Data[s.bundleKey] == data {
		return nil
	}
	cm = cm.DeepCopy()
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	cm.Data[s.bundleKey] = data
	_, err = cms.Update(ctx, cm, metav1.UpdateOptions{})
	return err
}
