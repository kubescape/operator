package watcher

import (
	"context"
	"maps"
	"time"

	"github.com/armosec/armoapi-go/apis"
	pkgwlid "github.com/armosec/utils-k8s-go/wlid"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/utils"
	"github.com/panjf2000/ants/v2"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
)

var vexSourceGVR = schema.GroupVersionResource{Group: "kubescape.io", Version: "v1beta1", Resource: "vexsources"}

// WatchVEXSources refreshes existing image results when the set of usable
// vendor documents changes. Only the installation namespace supplies policy.
func WatchVEXSources(ctx context.Context, cfg config.IConfig, client dynamic.Interface, pool *ants.PoolWithFunc) {
	if cfg.Namespace() == "" {
		logger.L().Ctx(ctx).Error("VEXSource watch requires an installation namespace")
		return
	}
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, cfg.Namespace(), nil)
	informer := factory.ForResource(vexSourceGVR).Informer()
	// The operator needs only revision and readiness metadata. Avoid keeping
	// vendor documents or source URLs in the informer cache.
	if err := informer.SetTransform(transformVEXSource); err != nil {
		logger.L().Ctx(ctx).Error("configuring VEXSource watch", helpers.Error(err))
		return
	}
	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		return
	}
	// A selector can shrink and a source can disappear. Rescan the old scope
	// too, using the same namespace filters as a cluster image scan.
	watchVEXRevisions(ctx, informer.GetStore(), cfg.ClusterName(), securityExceptionRescanThrottle, func(ctx context.Context, cmd *apis.Command) error {
		// Queue acceptance does not mean the worker listed the workloads
		// and submitted their scans. Keep at most one refresh in flight.
		result := make(chan error, 1)
		job := utils.Job{OnScopedScanComplete: func(err error) { result <- err }}
		job.SetContext(ctx)
		job.SetObj(*utils.NewSessionObj(ctx, cfg, cmd, "", ""))
		if err := pool.Invoke(job); err != nil {
			return err
		}
		select {
		case err := <-result:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	})
}

func transformVEXSource(obj any) (any, error) {
	if u, ok := obj.(*unstructured.Unstructured); ok {
		delete(u.Object, "spec")
		unstructured.RemoveNestedField(u.Object, "metadata", "annotations", corev1.LastAppliedConfigAnnotation)
		unstructured.RemoveNestedField(u.Object, "status", "document")
	}
	return obj, nil
}

type vexRevision struct {
	uid        string
	generation int64
	digest     string
}

func activeVEXRevisions(objects []any, now time.Time) map[string]vexRevision {
	revisions := make(map[string]vexRevision)
	for _, obj := range objects {
		u, ok := obj.(*unstructured.Unstructured)
		if !ok || u.GetDeletionTimestamp() != nil {
			continue
		}
		ready, _, _ := unstructured.NestedBool(u.Object, "status", "ready")
		generation, _, _ := unstructured.NestedInt64(u.Object, "status", "observedGeneration")
		digest, _, _ := unstructured.NestedString(u.Object, "status", "digest")
		until, _, _ := unstructured.NestedString(u.Object, "status", "validUntil")
		deadline, err := time.Parse(time.RFC3339, until)
		if ready && generation > 0 && generation == u.GetGeneration() && digest != "" && err == nil && now.Before(deadline) {
			revisions[u.GetName()] = vexRevision{string(u.GetUID()), generation, digest}
		}
	}
	return revisions
}

// Sample the local informer cache once per throttle window. This coalesces
// bursts across sources and detects expiry even if kubevuln stops writing.
// A startup scan also clears results for sources deleted during downtime.
func watchVEXRevisions(ctx context.Context, store cache.Store, cluster string, throttle time.Duration, dispatch func(context.Context, *apis.Command) error) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	var attempted, current map[string]vexRevision
	var sampledAt, retryAt time.Time
	var pending <-chan error
	var changed bool
	delay := throttle
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			sampledAt = time.Now()
			current = activeVEXRevisions(store.List(), sampledAt)
			// Kubevuln checks validity per scan. Remember a sampled expiry
			// even if the same revision is renewed before this pass ends.
			changed = changed || attempted == nil || !maps.Equal(current, attempted)
			timer.Reset(throttle)
		case err := <-pending:
			pending = nil
			if err != nil {
				// Count backoff from the latest sample. A changed set of sources
				// always takes precedence over retrying an older revision.
				retryAt = sampledAt.Add(delay)
				delay = min(2*delay, 2*time.Minute)
				logger.L().Ctx(ctx).Error("dispatching VEXSource image rescan, will retry", helpers.Error(err))
			}
		}

		if pending != nil {
			continue
		}
		if changed {
			changed = false
			delay = throttle
		} else if retryAt.IsZero() || sampledAt.Before(retryAt) {
			continue
		}
		retryAt = time.Time{}
		attempted = current
		// Keep sampling while the worker runs. Only this loop can start a
		// scan, and a late result cannot block after watcher cancellation.
		result := make(chan error, 1)
		pending = result
		go func() {
			cmd := &apis.Command{CommandName: apis.TypeScanImages, WildWlid: pkgwlid.GetK8sWLID(cluster, "", "", "")}
			result <- dispatch(ctx, cmd)
		}()
	}
}
