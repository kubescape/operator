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
	if err := informer.SetTransform(func(obj any) (any, error) {
		if u, ok := obj.(*unstructured.Unstructured); ok {
			delete(u.Object, "spec")
			unstructured.RemoveNestedField(u.Object, "status", "document")
		}
		return obj, nil
	}); err != nil {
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
		return utils.AddCommandToChannel(ctx, cfg, cmd, pool)
	})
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
	var previous map[string]vexRevision
	for ctx.Err() == nil {
		current := activeVEXRevisions(store.List(), time.Now())
		if previous == nil || !maps.Equal(current, previous) {
			cmd := &apis.Command{CommandName: apis.TypeScanImages, WildWlid: pkgwlid.GetK8sWLID(cluster, "", "", "")}
			if err := dispatch(ctx, cmd); err != nil {
				logger.L().Ctx(ctx).Error("dispatching VEXSource image rescan, will retry", helpers.Error(err))
			} else {
				previous = current
			}
		}
		if !sleepCtx(ctx, throttle) {
			return
		}
	}
}
