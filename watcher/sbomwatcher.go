package watcher

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/armosec/armoapi-go/apis"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/operator/utils"
	spdxv1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/panjf2000/ants/v2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/pager"
)

// Bounded exponential backoff for SBOM events whose owning pod has not been
// observed yet. Declared as vars (not consts) so tests can shorten them.
var (
	sbomRetryInitialDelay = 2 * time.Second
	sbomRetryMaxDelay     = 60 * time.Second
	sbomRetryMaxAttempts  = 5
)

// SBOMWatch watches and processes changes on SBOMs. A worker that accepts a
// utils.Job must call its non-nil OnFailure callback if it does not submit
// the scan, including when a namespace filter skips it. This releases the
// reservation for a reconnect replay.
func (wh *WatchHandler) SBOMWatch(ctx context.Context, workerPool *ants.PoolWithFunc) {
	eventQueue := NewCooldownQueueWithParams(15*time.Second, 1*time.Second)
	errorCh := make(chan error)
	var sbomEvents <-chan watch.Event

	var wg sync.WaitGroup
	defer wg.Wait()
	defer eventQueue.Stop()

	// The watcher is considered unavailable by default
	sbomWatcherUnavailable := make(chan struct{}, 1)
	sbomWatcherUnavailable <- struct{}{}

	// SBOM watcher needs pods to build a map of <image ID> : set of <wlid>
	watchOpts := metav1.ListOptions{
		Watch:         true,
		FieldSelector: "status.phase=Running", // only when the pod is running
	}

	// list pods and add them to the queue, this is for the pods that were created before the watch started
	if err := wh.listPods(ctx); err != nil {
		logger.L().Error("failed to list existing pods", helpers.Error(err))
	}
	// start watching pods
	go wh.watchRetry(ctx, watchOpts)

	// start watching SBOMs
	wg.Add(1)
	go func() {
		defer wg.Done()
		wh.dispatchSBOMEvents(ctx, eventQueue, errorCh, func(cmd *apis.Command, failed func()) error {
			job := utils.Job{OnFailure: failed}
			job.SetContext(ctx)
			job.SetObj(*utils.NewSessionObj(ctx, wh.cfg, cmd, "", ""))
			return workerPool.Invoke(job)
		})
	}()

	// notifyWatcherDown notifies the appropriate channel that the watcher
	// is down and backs off for the retry interval to not produce
	// unnecessary events
	notifyWatcherDown := func(watcherDownCh chan<- struct{}) {
		select {
		case watcherDownCh <- struct{}{}:
		default:
		}
		timer := time.NewTimer(retryInterval)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
	}

	// get the initial SBOMs
	if err := pager.New(func(ctx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
		return wh.storageClient.SpdxV1beta1().SBOMSyfts("").List(ctx, opts)
	}).EachListItem(ctx, metav1.ListOptions{}, func(obj runtime.Object) error {
		sbom, ok := obj.(*spdxv1beta1.SBOMSyft)
		if !ok {
			return nil
		}
		// simulate "add" event
		eventQueue.Enqueue(watch.Event{
			Type:   watch.Added,
			Object: sbom,
		})
		return nil
	}); err != nil {
		logger.L().Ctx(ctx).Error("failed to list existing SBOMs", helpers.Error(err))
	}

	var watcher watch.Interface
	defer func() {
		if watcher != nil {
			watcher.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		// FIXME select processes the events randomly, so we might see the SBOM event before the pod event
		case event := <-wh.eventQueue.ResultChan: // this is the event queue for pods
			// skip non-pod objects
			pod, ok := event.Object.(*corev1.Pod)
			if !ok {
				continue
			}
			if wh.sbomObserver != nil {
				wh.sbomObserver.ObservePod(event.Type, pod)
			}
			if wh.imageScansDisabled {
				continue
			}
			wlid, err := utils.GetParentIDForPod(wh.k8sAPI, pod, wh.cfg.ClusterName())
			if err != nil {
				logger.L().Ctx(ctx).Error("failed to get wlid for pod", helpers.Error(err), helpers.String("pod", pod.Name), helpers.String("namespace", pod.Namespace))
				continue
			}
			containerStatuses := slices.Concat(pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses, pod.Status.EphemeralContainerStatuses)
			for _, containerStatus := range containerStatuses {
				hash := hashFromImageID(containerStatus.ImageID)
				wh.ImageToContainerData.Set(hash, utils.ContainerData{
					ContainerName: containerStatus.Name,
					Wlid:          wlid,
				})
			}
		case sbomEvent, ok := <-sbomEvents:
			if ok {
				eventQueue.Enqueue(sbomEvent)
			} else {
				notifyWatcherDown(sbomWatcherUnavailable)
			}
		case err, ok := <-errorCh:
			if ok {
				logger.L().Ctx(ctx).Error("error in SBOMWatch", helpers.Error(err))
			} else {
				notifyWatcherDown(sbomWatcherUnavailable)
			}
		case <-sbomWatcherUnavailable:
			if watcher != nil {
				watcher.Stop()
			}

			var err error
			watcher, err = wh.getSBOMWatcher(ctx)
			if err != nil {
				notifyWatcherDown(sbomWatcherUnavailable)
			} else {
				sbomEvents = watcher.ResultChan()
			}
		}
	}

}

// HandleSBOMEvents passes SBOMSyft events to the SBOM observer, if any, and,
// unless image scans are disabled, turns them into vulnerability scan commands.
//
// If the workload ID is already known, the handler can scan from the event
// alone. Callers that need retries while waiting for the workload ID must
// supply the stored SBOM's namespace, name, UID and resource version. Each
// retry reads the SBOM from storage. If the read returns NotFound or the UID
// or resource version differs, the handler silently drops the retry without
// replaying the payload.
//
// The handler sends Forbidden and Unauthorized errors to errorCh immediately.
// For other read errors, it retries with backoff up to sbomRetryMaxAttempts
// times, then sends the last error to errorCh if the read still fails.
func (wh *WatchHandler) HandleSBOMEvents(eventQueue *CooldownQueue, producedCommands chan<- *apis.Command, errorCh chan<- error) {
	wh.handleSBOMEvents(context.Background(), eventQueue, producedCommands, errorCh)
}

func (wh *WatchHandler) handleSBOMEvents(ctx context.Context, eventQueue *CooldownQueue, producedCommands chan<- *apis.Command, errorCh chan<- error) {
	wh.dispatchSBOMEvents(ctx, eventQueue, errorCh, func(cmd *apis.Command, _ func()) error {
		select {
		case producedCommands <- cmd:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
}

// Only a failed submission needs a replay. Coalesce duplicates while the
// worker is pending, without retaining SBOM contents for successful versions.
type sbomDispatch struct {
	uid      types.UID
	version  string
	replayed bool
}

// A delayed event must not replace a newer watch event in the cooldown
// queue. Keep only its identity and, for a failed worker, its original target.
type sbomRetry struct {
	metadata     metav1.ObjectMeta
	target       *utils.ContainerData
	reservation  *sbomDispatch
	readAttempts int
	wlidAttempts int
}

func (r *sbomRetry) schedule(ctx context.Context, ready chan<- *sbomRetry, delay time.Duration) {
	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		select {
		case <-ctx.Done():
		case ready <- r:
		}
	}()
}

type sbomRetryResult struct {
	retry   *sbomRetry
	current *spdxv1beta1.SBOMSyft
	err     error
}

// Revalidate off the watch loop. One worker bounds concurrent storage reads,
// and a slow request cannot hold up new watch events or observer callbacks.
func (wh *WatchHandler) revalidateSBOMs(ctx context.Context, ready <-chan *sbomRetry, results chan<- sbomRetryResult) {
	for {
		select {
		case <-ctx.Done():
			return
		case retry := <-ready:
			meta := retry.metadata
			readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			current, err := wh.storageClient.SpdxV1beta1().SBOMSyfts(meta.Namespace).Get(readCtx, meta.Name, metav1.GetOptions{})
			cancel()
			select {
			case <-ctx.Done():
				return
			case results <- sbomRetryResult{retry, current, err}:
			}
		}
	}
}

func (wh *WatchHandler) dispatchSBOMEvents(ctx context.Context, eventQueue *CooldownQueue, errorCh chan<- error, submit func(*apis.Command, func()) error) {
	defer close(errorCh)

	// This handler outlives watch connections, which can replay unchanged SBOMs.
	var mu sync.Mutex
	// The cooldown queue can coalesce a delete and recreate. Retain at
	// most one reservation per name and compare both UID and version.
	dispatched := make(map[string]*sbomDispatch)
	ctx, cancel := context.WithCancel(ctx)
	ready := make(chan *sbomRetry)
	results := make(chan sbomRetryResult)
	var wg sync.WaitGroup
	wg.Go(func() { wh.revalidateSBOMs(ctx, ready, results) })
	defer wg.Wait()
	defer cancel()

	for {
		var e watch.Event
		var result sbomRetryResult
		select {
		case <-ctx.Done():
			return
		case event, ok := <-eventQueue.ResultChan:
			if !ok {
				return
			}
			e = event
		case result = <-results:
			e = watch.Event{Type: watch.Added, Object: &spdxv1beta1.SBOMSyft{ObjectMeta: result.retry.metadata}}
		}
		if ctx.Err() != nil {
			return
		}
		obj, ok := e.Object.(*spdxv1beta1.SBOMSyft)
		if !ok {
			select {
			case errorCh <- ErrUnsupportedObject:
			case <-ctx.Done():
				return
			}
			continue
		}

		key := obj.Namespace + "/" + obj.Name
		retry := result.retry
		if retry == nil && wh.sbomObserver != nil {
			wh.sbomObserver.ObserveSBOM(e.Type, obj)
		}
		if wh.imageScansDisabled {
			continue
		}

		if retry != nil {
			// Neither a Wlid timer nor a worker retry can supersede a
			// new version or deletion waiting in the watch queue.
			if retry.reservation != nil {
				mu.Lock()
				active := dispatched[key] == retry.reservation
				mu.Unlock()
				if !active {
					continue
				}
			} else if wh.sbomRetryAttempts.Get(key) != retry {
				continue // a newer watch event superseded the timer
			}
			current, err := result.current, result.err
			if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsForbidden(err) &&
				!apierrors.IsUnauthorized(err) && retry.readAttempts < sbomRetryMaxAttempts {
				delay := sbomRetryBackoff(retry.readAttempts)
				retry.readAttempts++
				retry.schedule(ctx, ready, delay)
				continue
			}
			if retry.reservation != nil {
				mu.Lock()
				delete(dispatched, key)
				mu.Unlock()
			}
			if err != nil || current.UID != obj.UID || current.ResourceVersion != obj.ResourceVersion {
				if retry.reservation == nil {
					wh.sbomRetryAttempts.Delete(key)
				}
				if err != nil && !apierrors.IsNotFound(err) {
					select {
					case errorCh <- err:
					case <-ctx.Done():
						return
					}
				}
				continue
			}
			obj = current
		}

		switch e.Type {
		case watch.Deleted:
			if pending := wh.sbomRetryAttempts.Get(key); pending != nil && pending.metadata.UID == obj.UID {
				wh.sbomRetryAttempts.Delete(key)
			}
			mu.Lock()
			if previous := dispatched[key]; previous != nil && previous.uid == obj.UID {
				delete(dispatched, key)
			}
			mu.Unlock()
			continue
		case watch.Added, watch.Modified:
			if pending := wh.sbomRetryAttempts.Get(key); pending != nil &&
				(pending.metadata.UID != obj.UID || pending.metadata.ResourceVersion != obj.ResourceVersion) {
				wh.sbomRetryAttempts.Delete(key)
			}
		default:
			continue
		}

		versioned := obj.UID != "" && obj.ResourceVersion != ""
		if versioned {
			mu.Lock()
			if previous := dispatched[key]; previous != nil && previous.uid == obj.UID && previous.version == obj.ResourceVersion {
				previous.replayed = true
				mu.Unlock()
				continue
			}
			delete(dispatched, key)
			mu.Unlock()
		}

		if skipSBOM(obj.ObjectMeta.Annotations) {
			continue
		}

		imageID := obj.ObjectMeta.Annotations[helpersv1.ImageIDMetadataKey]
		imageContainerData := wh.ImageToContainerData.Get(hashFromImageID(imageID))
		containerData := &utils.ContainerData{
			ContainerName: imageContainerData.ContainerName,
			ImageID:       imageID,
			ImageTag:      obj.ObjectMeta.Annotations[helpersv1.ImageTagMetadataKey],
			Wlid:          imageContainerData.Wlid,
		}

		if retry != nil && retry.target != nil {
			containerData = retry.target
		}
		metadata := metav1.ObjectMeta{
			Name: obj.Name, Namespace: obj.Namespace,
			UID: obj.UID, ResourceVersion: obj.ResourceVersion,
		}

		if err := validateContainerData(containerData); err != nil {
			if errors.Is(err, ErrMissingWlid) {
				// The pod that owns this image hasn't been observed yet
				// (initial-list race, or pod informer not yet warm). Re-enqueue
				// with bounded exponential backoff rather than dispatch a scan
				// command with an empty Wlid — kubevuln silently drops those
				// from the platform submission path.
				attempt := 0
				if pending := wh.sbomRetryAttempts.Get(key); pending != nil {
					if pending != retry {
						continue // a timer is already waiting for this version
					}
					attempt = pending.wlidAttempts
				}
				if attempt >= sbomRetryMaxAttempts {
					wh.sbomRetryAttempts.Delete(key)
					logger.L().Warning("dropping SBOM scan after exhausting retries waiting for Wlid",
						helpers.String("name", obj.ObjectMeta.Name),
						helpers.String("namespace", obj.ObjectMeta.Namespace),
						helpers.String("imageID", containerData.ImageID),
						helpers.Int("attempts", attempt))
					select {
					case errorCh <- err:
					case <-ctx.Done():
						return
					}
					continue
				}
				next := &sbomRetry{metadata: metadata, wlidAttempts: attempt + 1}
				wh.sbomRetryAttempts.Set(key, next)
				delay := sbomRetryBackoff(attempt)
				logger.L().Debug("Wlid not yet known for SBOM, re-enqueueing",
					helpers.String("name", obj.ObjectMeta.Name),
					helpers.String("namespace", obj.ObjectMeta.Namespace),
					helpers.String("imageID", containerData.ImageID),
					helpers.Int("attempt", attempt+1),
					helpers.String("delay", delay.String()))
				next.schedule(ctx, ready, delay)
				continue
			}
			logger.L().Error("failed to get container data from SBOM",
				helpers.String("name", obj.ObjectMeta.Name),
				helpers.String("namespace", obj.ObjectMeta.Namespace),
				helpers.Interface("annotations", obj.ObjectMeta.Annotations),
				helpers.Error(err))
			select {
			case errorCh <- err:
			case <-ctx.Done():
				return
			}
			continue
		}
		// success: clear any retry bookkeeping for this SBOM
		wh.sbomRetryAttempts.Delete(key)

		cmd := &apis.Command{
			Wlid:        containerData.Wlid,
			CommandName: apis.TypeScanImages,
			Args: map[string]interface{}{
				utils.ArgsContainerData: containerData,
			},
		}
		// send
		logger.L().Info("scanning SBOM", helpers.String("wlid", cmd.Wlid), helpers.String("slug", containerData.Slug), helpers.String("containerName", containerData.ContainerName), helpers.String("imageTag", containerData.ImageTag), helpers.String("imageID", containerData.ImageID))
		// Reserve before invoking the pool: the worker can finish before
		// Invoke returns. A late failure must not erase a newer reservation.
		var failed func()
		if versioned {
			target := *containerData
			reservation := &sbomDispatch{uid: obj.UID, version: obj.ResourceVersion}
			mu.Lock()
			dispatched[key] = reservation
			mu.Unlock()
			failed = func() {
				mu.Lock()
				defer mu.Unlock()
				if dispatched[key] != reservation {
					return
				}
				if !reservation.replayed {
					delete(dispatched, key)
					return
				}
				(&sbomRetry{metadata: metadata, target: &target, reservation: reservation}).schedule(ctx, ready, 0)
			}
		}
		if err := submit(cmd, failed); err != nil {
			if failed != nil {
				failed()
			}
			select {
			case errorCh <- err:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (wh *WatchHandler) getSBOMWatcher(ctx context.Context) (watch.Interface, error) {
	// no need to support ExcludeNamespaces and IncludeNamespaces since node-agent will respect them as well
	return wh.storageClient.SpdxV1beta1().SBOMSyfts("").Watch(ctx, metav1.ListOptions{})
}

func hashFromImageID(imageID string) string {
	s := strings.Split(imageID, ":")
	return s[len(s)-1]
}

func skipSBOM(annotations map[string]string) bool {
	ann := []string{
		"", // empty string for backward compatibility
		helpersv1.Learning,
		helpersv1.Completed,
	}

	if len(annotations) == 0 {
		return true // skip
	}

	if status, ok := annotations[helpersv1.StatusMetadataKey]; ok {
		return !slices.Contains(ann, status)
	}
	return false // do not skip
}

func validateContainerData(containerData *utils.ContainerData) error {
	if containerData.ImageID == "" {
		return ErrMissingImageID
	}
	if containerData.ImageTag == "" {
		return ErrMissingImageTag
	}
	if containerData.Wlid == "" {
		return ErrMissingWlid
	}
	return nil
}

// sbomRetryBackoff returns the delay before retry number `attempt` (0-indexed).
// Doubles each time, capped at sbomRetryMaxDelay.
func sbomRetryBackoff(attempt int) time.Duration {
	d := sbomRetryInitialDelay << attempt
	if d <= 0 || d > sbomRetryMaxDelay {
		return sbomRetryMaxDelay
	}
	return d
}
