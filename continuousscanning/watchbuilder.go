package continuousscanning

import (
	"context"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/operator/watcher"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
)

// NewDynamicWatch starts a watch for the given GVR.
//
// namespace restricts a namespace-scoped resource to that namespace. An
// empty namespace watches all of them. A cluster-scoped resource ignores
// it, since there is nothing to scope.
func NewDynamicWatch(ctx context.Context, client dynamic.Interface, gvr schema.GroupVersionResource, namespace string, opts metav1.ListOptions) (watch.Interface, error) {
	var w watch.Interface
	var err error
	if k8sinterface.IsNamespaceScope(&gvr) {
		w, err = client.Resource(gvr).Namespace(namespace).Watch(ctx, opts)
	} else {
		w, err = client.Resource(gvr).Watch(ctx, opts)
	}
	return w, err
}

type SelfHealingWatch struct {
	opts          metav1.ListOptions
	client        dynamic.Interface
	currWatch     watch.Interface
	makeWatchFunc func(ctx context.Context, client dynamic.Interface, gvr schema.GroupVersionResource, namespace string, opts metav1.ListOptions) (watch.Interface, error)
	gvr           schema.GroupVersionResource
	namespace     string
}

func defaultWatchBackOff() backoff.BackOff {
	b := backoff.NewExponentialBackOff()
	// Keep retrying until the context is canceled.
	b.MaxElapsedTime = 0
	return b
}

func NewSelfHealingWatch(client dynamic.Interface, gvr schema.GroupVersionResource, namespace string, opts metav1.ListOptions) *SelfHealingWatch {
	return &SelfHealingWatch{
		client:        client,
		gvr:           gvr,
		namespace:     namespace,
		opts:          opts,
		makeWatchFunc: NewDynamicWatch,
	}
}

func (w *SelfHealingWatch) RunUntilWatchCloses(ctx context.Context, out chan<- watch.Event) error {
	return w.runUntilWatchCloses(ctx, out, defaultWatchBackOff())
}

func (w *SelfHealingWatch) runUntilWatchCloses(ctx context.Context, out chan<- watch.Event, bo backoff.BackOff) error {
	delivered := false
	for {
		watchEvents := w.currWatch.ResultChan()
		select {
		case event, ok := <-watchEvents:
			if !ok {
				bo.Reset()
				return nil
			}
			// Without a version the next watch replays every object as ADDED.
			watcher.ResumeFrom(&w.opts, event)
			if event.Type == watch.Error {
				// The event carries a Status, not an object, and the watch is over.
				err := apierrors.FromObject(event.Object)
				w.currWatch.Stop()
				if !delivered && !apierrors.IsGone(err) && !apierrors.IsResourceExpired(err) {
					return w.waitForRetry(ctx, bo, "watch failed", err)
				}
				logger.L().Ctx(ctx).Warning("watch failed", helpers.String("gvr", w.gvr.String()), helpers.Error(err))
				bo.Reset()
				return nil
			}
			select {
			case out <- event:
				delivered = true
			case <-ctx.Done():
				w.currWatch.Stop()
				return ctx.Err()
			}
		case <-ctx.Done():
			w.currWatch.Stop()
			return ctx.Err()
		}
	}
}

func (w *SelfHealingWatch) Run(ctx context.Context, readyWg *sync.WaitGroup, out chan<- watch.Event) error {
	var readyOnce sync.Once
	markReady := func() {
		if readyWg != nil {
			readyOnce.Do(readyWg.Done)
		}
	}
	// Guarantee readyWg is released even if ctx is canceled before the first watch succeeds.
	defer markReady()

	bo := defaultWatchBackOff()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		gvr := helpers.String("gvr", w.gvr.String())
		logger.L().Debug("creating watch for GVR", gvr)
		watchFunc, err := w.makeWatchFunc(ctx, w.client, w.gvr, w.namespace, w.opts)
		if err != nil {
			watcher.DropGoneVersion(&w.opts, err)
			if err := w.waitForRetry(ctx, bo, "got error when creating a watch for gvr", err); err != nil {
				return err
			}
			continue
		}

		logger.L().Debug("watch created\n")
		w.currWatch = watchFunc

		// Watch is considered ready once it is successfully acquired.
		markReady()
		if err := w.runUntilWatchCloses(ctx, out, bo); err != nil {
			return err
		}
	}
}

func (w *SelfHealingWatch) waitForRetry(ctx context.Context, bo backoff.BackOff, message string, cause error) error {
	delay := bo.NextBackOff()
	logger.L().Ctx(ctx).Warning(message, helpers.String("gvr", w.gvr.String()), helpers.Error(cause), helpers.String("retry in", delay.String()))
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type WatchPool struct {
	pool []*SelfHealingWatch
}

func (wp *WatchPool) Run(ctx context.Context, out chan<- watch.Event) {
	logger.L().Info("Watch pool: starting")

	wg := &sync.WaitGroup{}
	for idx := range wp.pool {
		wg.Add(1)
		go wp.pool[idx].Run(ctx, wg, out)
	}
	wg.Wait()

	logger.L().Info("Watch pool: started ok")
}

// NewWatchPool builds one watch per namespaced GVR per namespace.
//
// A cluster-scoped GVR gets exactly one watch whatever the namespace list
// says, because its watch covers the cluster already: fanning it out would
// create identical watches all feeding the same channel.
//
// An empty namespaces slice keeps the previous behaviour of a single watch
// per GVR across the whole cluster.
func NewWatchPool(_ context.Context, client dynamic.Interface, gvrs []schema.GroupVersionResource, namespaces []string, opts metav1.ListOptions) (*WatchPool, error) {
	if len(namespaces) == 0 {
		namespaces = []string{""}
	}

	clusterScoped := []string{""}

	watches := make([]*SelfHealingWatch, 0, len(gvrs)*len(namespaces))

	for idx := range gvrs {
		gvr := gvrs[idx]

		watchNamespaces := namespaces
		if !k8sinterface.IsNamespaceScope(&gvr) {
			watchNamespaces = clusterScoped
		}

		for _, namespace := range watchNamespaces {
			watches = append(watches, NewSelfHealingWatch(client, gvr, namespace, opts))
		}
	}

	pool := &WatchPool{pool: watches}

	return pool, nil
}
