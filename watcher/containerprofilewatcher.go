package watcher

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/armosec/armoapi-go/apis"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	instanceidhandlerv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1"
	"github.com/kubescape/k8s-interface/instanceidhandler/v1/containerinstance"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/operator/utils"
	spdxv1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/panjf2000/ants/v2"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/pager"
)

var (
	containerProfileCooldownExpiration = 15 * time.Second
	containerProfileCooldownInterval   = 1 * time.Second
)

// ContainerProfileWatch watches and processes changes on ContainerProfile resources
func (wh *WatchHandler) ContainerProfileWatch(ctx context.Context, workerPool *ants.PoolWithFunc) {
	eventQueue := NewCooldownQueueWithParams(containerProfileCooldownExpiration, containerProfileCooldownInterval)
	cmdCh := make(chan *apis.Command)
	errorCh := make(chan error)
	var apEvents <-chan watch.Event

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		wh.handleContainerProfileEvents(ctx, eventQueue, cmdCh, errorCh)
	}()
	defer wg.Wait()
	defer eventQueue.Stop()

	// The watcher is considered unavailable by default
	apWatcherUnavailable := make(chan struct{}, 1)
	apWatcherUnavailable <- struct{}{}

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

	// get the initial profiles
	if err := pager.New(func(ctx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
		return wh.storageClient.SpdxV1beta1().ContainerProfiles("").List(ctx, opts)
	}).EachListItem(ctx, metav1.ListOptions{}, func(obj runtime.Object) error {
		ap, ok := obj.(*spdxv1beta1.ContainerProfile)
		if !ok {
			return nil
		}
		// simulate "add" event
		eventQueue.Enqueue(watch.Event{
			Type:   watch.Added,
			Object: ap,
		})
		return nil
	}); err != nil {
		logger.L().Ctx(ctx).Error("failed to list existing container profiles", helpers.Error(err))
	}

	if ctx.Err() != nil {
		eventQueue.Stop()
		return
	}

	var watcher watch.Interface
	defer func() {
		if watcher != nil {
			watcher.Stop()
		}
	}()

	var err error
	for {
		select {
		case <-ctx.Done():
			return
		case apEvent, ok := <-apEvents:
			if ok {
				eventQueue.Enqueue(apEvent)
			} else {
				apEvents = nil
				notifyWatcherDown(apWatcherUnavailable)
			}
		case cmd, ok := <-cmdCh:
			if ok {
				if err := utils.AddCommandToChannel(ctx, wh.cfg, cmd, workerPool); err != nil && ctx.Err() != nil {
					if watcher != nil {
						watcher.Stop()
					}
					eventQueue.Stop()
					return
				}
			} else {
				notifyWatcherDown(apWatcherUnavailable)
			}
		case err, ok := <-errorCh:
			if ok {
				logger.L().Ctx(ctx).Error("error in ContainerProfileWatch", helpers.Error(err))
			} else {
				notifyWatcherDown(apWatcherUnavailable)
			}
		case <-apWatcherUnavailable:
			if ctx.Err() != nil {
				if watcher != nil {
					watcher.Stop()
				}
				eventQueue.Stop()
				return
			}
			if watcher != nil {
				watcher.Stop()
			}

			watcher, err = wh.getContainerProfileWatcher(ctx)
			if err != nil {
				notifyWatcherDown(apWatcherUnavailable)
			} else {
				apEvents = watcher.ResultChan()
			}
		}
	}

}

// profileScanState is what the handler remembers about the last scan it sent for a profile.
type profileScanState struct {
	version string
	phase   string
	sentAt  time.Time
	// pending is the latest update that arrived inside the rescan interval; timer wakes the
	// handler for it when the interval ends
	pending *spdxv1beta1.ContainerProfile
	timer   *time.Timer
	// retries counts the attempts of a deferred scan whose pod or node lookup failed
	retries int
}

// A deferred scan whose instance lookup fails is retried, doubling the delay each time.
var (
	deferredScanRetryDelay = time.Minute
	deferredScanMaxRetries = 5
)

// profilePhase changes when the profile moves between learning states; such a change is
// scanned at once, whatever the rescan interval.
func profilePhase(obj *spdxv1beta1.ContainerProfile) string {
	return obj.Annotations[helpersv1.StatusMetadataKey] + "/" + obj.Annotations[helpersv1.CompletionMetadataKey]
}

func (wh *WatchHandler) HandleContainerProfileEvents(eventQueue *CooldownQueue, producedCommands chan<- *apis.Command, errorCh chan<- error) {
	wh.handleContainerProfileEvents(context.Background(), eventQueue, producedCommands, errorCh)
}

func (wh *WatchHandler) handleContainerProfileEvents(ctx context.Context, eventQueue *CooldownQueue, producedCommands chan<- *apis.Command, errorCh chan<- error) {
	defer close(errorCh)

	var rescanInterval time.Duration
	if wh.cfg != nil {
		rescanInterval = wh.cfg.ContainerProfileRescanInterval()
	}

	// This handler outlives individual watch connections.
	lastSent := make(map[types.UID]*profileScanState)
	// The cooldown queue merges events by name, so a profile recreated under its old name
	// can arrive without the deletion of its predecessor.
	owner := make(map[types.NamespacedName]types.UID)
	forget := func(uid types.UID) {
		if state := lastSent[uid]; state != nil && state.timer != nil {
			state.timer.Stop()
		}
		delete(lastSent, uid)
	}
	// Deferred scans wake the handler here, not through the cooldown queue, where they
	// would replace a pending watch event of the same profile.
	due := make(chan *profileScanState)
	done := make(chan struct{})
	defer func() {
		close(done)
		for _, state := range lastSent {
			if state.timer != nil {
				state.timer.Stop()
			}
		}
	}()

	retryDelay, maxRetries := deferredScanRetryDelay, deferredScanMaxRetries
	arm := func(state *profileScanState, wait time.Duration) {
		state.timer = time.AfterFunc(wait, func() {
			select {
			case due <- state:
			case <-done:
			}
		})
	}

	for {
		var obj *spdxv1beta1.ContainerProfile
		deferred := false
		select {
		case <-ctx.Done():
			return
		case woken := <-due:
			// a deletion or a newer scan since the timer was set makes the wakeup stale
			if lastSent[woken.pending.UID] != woken {
				continue
			}
			woken.timer = nil
			obj, deferred = woken.pending, true
		case e, open := <-eventQueue.ResultChan:
			if !open {
				return
			}
			if ctx.Err() != nil {
				return
			}
			var ok bool
			obj, ok = e.Object.(*spdxv1beta1.ContainerProfile)
			if !ok {
				select {
				case errorCh <- ErrUnsupportedObject:
				case <-ctx.Done():
					return
				}
				continue
			}

			name := types.NamespacedName{Namespace: obj.Namespace, Name: obj.Name}
			switch e.Type {
			case watch.Deleted:
				forget(obj.UID)
				if owner[name] == obj.UID {
					delete(owner, name)
				}
				continue
			case watch.Added, watch.Modified:
				if previous, known := owner[name]; known && previous != obj.UID {
					forget(previous)
				}
				owner[name] = obj.UID
			default:
				continue
			}
		}

		versioned := obj.UID != "" && obj.ResourceVersion != ""
		state := lastSent[obj.UID]
		if versioned && state != nil && state.version == obj.ResourceVersion {
			continue
		}

		if skip, _ := utils.SkipContainerProfile(obj.ObjectMeta.Annotations); skip {
			continue
		}

		filterNamespace := obj.Namespace
		hostNode, isHost := utils.IsHostContainerProfile(obj)
		if isHost {
			filterNamespace = utils.HostNamespace
		}
		if wh.cfg != nil && wh.cfg.SkipNamespace(filterNamespace) {
			continue
		}

		// node-agent rewrites a live profile every few minutes per pod, and every write is a
		// full scan and report in kubevuln. Scan a profile whose learning state did not change
		// at most once per interval; the last update inside it is scanned when it ends.
		phase := profilePhase(obj)
		if !deferred && versioned && state != nil && state.phase == phase {
			if wait := rescanInterval - time.Since(state.sentAt); wait > 0 {
				state.pending = obj
				if state.timer == nil {
					// spread the deferred scans of profiles that were scanned together
					arm(state, wait+rand.N(rescanInterval/10+1))
				}
				continue
			}
		}

		// Nothing else would scan a deferred update whose instance lookup fails, so it is
		// retried; an update that fails on arrival only replaces the one awaiting a retry.
		missed := func() {
			switch {
			case state == nil:
			case !deferred:
				if state.timer != nil {
					state.pending = obj
				}
			case state.retries < maxRetries:
				arm(state, retryDelay<<state.retries)
				state.retries++
			default:
				logger.L().Debug("dropping deferred container profile scan, its instance was not found after retries", helpers.String("name", obj.Name), helpers.String("namespace", obj.Namespace), helpers.Int("retries", state.retries))
			}
		}

		var pod *corev1.Pod
		// The host profile has no pod: its instance is the Node it was learned on.
		if isHost {
			if wh.cfg.SkipProfilesWithoutInstances() && !wh.nodeExists(ctx, hostNode) {
				missed()
				continue
			}
		} else {
			// load the pod the workload runs as, once: the no-instance filter judges it and
			// kubevuln takes the registry credentials from it
			var err error
			pod, err = wh.podForProfile(ctx, obj)
			if err != nil {
				if wh.cfg.SkipProfilesWithoutInstances() {
					logger.L().Debug("skipping container profile without a pod", helpers.String("name", obj.Name), helpers.String("namespace", obj.Namespace), helpers.Error(err))
					missed()
					continue
				}
				logger.L().Error("failed loading pod spec", helpers.String("wlid", obj.Annotations[helpersv1.WlidMetadataKey]), helpers.String("name", obj.Name), helpers.String("namespace", obj.Namespace), helpers.Error(err))
				missed()
				continue
			}
			// eventually skip processing if there is no matching pod
			if wh.cfg.SkipProfilesWithoutInstances() && !podIsPresent(pod) {
				missed()
				continue
			}
		}

		wh.sendContainerProfileCommand(ctx, obj, pod, producedCommands)
		if ctx.Err() != nil {
			return
		}
		if versioned {
			if state != nil && state.timer != nil {
				state.timer.Stop()
			}
			lastSent[obj.UID] = &profileScanState{version: obj.ResourceVersion, phase: phase, sentAt: time.Now()}
		}
	}
}

// sendContainerProfileCommand asks kubevuln to scan the profile, passing the pod when there is one.
func (wh *WatchHandler) sendContainerProfileCommand(ctx context.Context, obj *spdxv1beta1.ContainerProfile, pod *corev1.Pod, producedCommands chan<- *apis.Command) {
	// assemble command arguments
	args := map[string]interface{}{
		utils.ArgsName:      obj.Name,
		utils.ArgsNamespace: obj.Namespace,
		utils.ArgsKind:      obj.Labels[helpersv1.RelatedKindMetadataKey],
	}
	if pod != nil {
		args[utils.ArgsPod] = pod
	}

	// create command
	cmd := &apis.Command{
		Wlid:        obj.Annotations[helpersv1.WlidMetadataKey],
		CommandName: utils.CommandScanContainerProfile,
		Args:        args,
	}
	// send command
	logger.L().Info("scanning container profile", helpers.String("wlid", cmd.Wlid), helpers.String("name", obj.Name), helpers.String("namespace", obj.Namespace))
	select {
	case producedCommands <- cmd:
	case <-ctx.Done():
	}
}

// nodeExists reports whether the Node a host profile was learned on is still present.
func (wh *WatchHandler) nodeExists(ctx context.Context, node string) bool {
	_, err := wh.k8sAPI.KubernetesClient.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{})
	if err != nil {
		logger.L().Debug("nodeExists - failed to get node of host profile", helpers.String("node", node), helpers.Error(err))
	}
	return err == nil
}

func (wh *WatchHandler) getContainerProfileWatcher(ctx context.Context) (watch.Interface, error) {
	// no need to support ExcludeNamespaces and IncludeNamespaces since node-agent will respect them as well
	return wh.storageClient.SpdxV1beta1().ContainerProfiles("").Watch(ctx, metav1.ListOptions{})
}

// hostProfileNode returns the node of a ContainerProfile written by node-agent's host
// monitoring, which carries a host WLID and the Node workload kind.
func hostProfileNode(obj *spdxv1beta1.ContainerProfile) (string, bool) {
	return utils.IsHostContainerProfile(obj)
}

func getPod(ctx context.Context, client kubernetes.Interface, obj *spdxv1beta1.ContainerProfile) (*corev1.Pod, error) {
	if kind, ok := obj.Labels[helpersv1.RelatedKindMetadataKey]; !ok || kind != "Pod" {
		return nil, nil
	}

	podName, ok := obj.Labels[helpersv1.RelatedNameMetadataKey]
	if !ok || podName == "" {
		return nil, fmt.Errorf("label %s is missing", helpersv1.RelatedNameMetadataKey)
	}

	pod, err := client.CoreV1().Pods(obj.Namespace).Get(ctx, podName, metav1.GetOptions{})
	return pod, err
}

// podForProfile returns the pod a profile's workload runs as: the named pod for a bare
// Pod, otherwise a present pod the workload's selector and revision match, or nil when
// there is none.
func (wh *WatchHandler) podForProfile(ctx context.Context, obj *spdxv1beta1.ContainerProfile) (*corev1.Pod, error) {
	kind, ok := obj.Labels[helpersv1.RelatedKindMetadataKey]
	switch {
	case !ok:
		return nil, nil // no workload to resolve
	case kind == "Pod":
		return getPod(ctx, wh.k8sAPI.KubernetesClient, obj)
	default:
		return wh.matchingPod(ctx, obj), nil
	}
}

// matchingPod resolves the workload named by the profile's labels through the dynamic
// client and returns a present pod matching its selector, revision and ownership.
func (wh *WatchHandler) matchingPod(ctx context.Context, obj *spdxv1beta1.ContainerProfile) *corev1.Pod {
	labels := obj.Labels
	// construct the GroupVersionResource for the workload
	gvr := schema.GroupVersionResource{
		Group:    labels[helpersv1.ApiGroupMetadataKey],
		Version:  labels[helpersv1.ApiVersionMetadataKey],
		Resource: strings.ToLower(labels[helpersv1.RelatedKindMetadataKey]) + "s",
	}
	name := labels[helpersv1.RelatedNameMetadataKey]
	namespace := labels[helpersv1.RelatedNamespaceMetadataKey]
	workloadKind := labels[helpersv1.RelatedKindMetadataKey]
	if workloadKind == "CronJob" && (namespace == "" || namespace != obj.Namespace) {
		logger.L().Debug("matchingPod - cronjob profile namespace mismatch", helpers.String("profileNamespace", obj.Namespace), helpers.String("workloadNamespace", namespace), helpers.String("name", name))
		return nil
	}
	// get the unstructured workload object
	workloadObj, err := wh.k8sAPI.DynamicClient.Resource(gvr).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		logger.L().Debug("matchingPod - failed to get workload matching labels", helpers.String("gvr", gvr.String()), helpers.String("namespace", namespace), helpers.String("name", name), helpers.Error(err))
		return nil
	}
	if workloadKind == "CronJob" {
		return wh.matchingCronJobPod(ctx, obj, workloadObj, name, namespace)
	}
	labelSelector, ok := podSelectorFromWorkload(workloadObj, gvr, namespace, name)
	if !ok {
		return nil
	}
	var revisionLabel, revisionConstraint string
	switch workloadKind {
	case "Deployment":
		// Older profiles without a template hash match at Deployment scope.
		if revisionConstraint = labels[helpersv1.TemplateHashKey]; revisionConstraint != "" {
			revisionLabel = appsv1.DefaultDeploymentUniqueLabelKey
		}
	case "StatefulSet", "DaemonSet":
		revisionLabel = appsv1.StatefulSetRevisionLabel
		instanceID, err := containerinstance.GenerateInstanceIDFromString(obj.Annotations[helpersv1.InstanceIDMetadataKey])
		if err != nil || instanceID.Kind != workloadKind || instanceID.Namespace != namespace {
			return nil
		}
		// StatefulSet: AlternateName is the full controller-revision-hash label value.
		// DaemonSet: AlternateName is <daemonset-name>-<hash>, while the pod label
		// is only the hash — strip the name prefix before comparing.
		revisionConstraint = instanceID.Name
		if workloadKind == "DaemonSet" {
			revisionConstraint = strings.TrimPrefix(instanceID.Name, name+"-")
		}
	}
	return wh.matchingPodForSelector(ctx, labelSelector, workloadKind, name, namespace, workloadObj.GetUID(), revisionLabel, revisionConstraint, nil)
}

var jobsGVR = schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}

// matchingCronJobPod resolves a CronJob profile through the Jobs it owns, because a
// CronJob has no spec.selector of its own. Only a pod whose computed pod-template hash
// matches the profile's hash (from node-agent's TemplateHashKey label or a CronJob
// child-Job instance ID) is accepted. Legacy profiles without a usable template hash
// fail closed so another revision's pod or pull secrets are never attached.
func (wh *WatchHandler) matchingCronJobPod(ctx context.Context, obj *spdxv1beta1.ContainerProfile, cronJob *unstructured.Unstructured, name, namespace string) *corev1.Pod {
	cronJobUID := cronJob.GetUID()
	if cronJobUID == "" {
		return nil
	}
	expectedHash := cronJobTemplateHash(obj, namespace)
	if expectedHash == "" {
		logger.L().Debug("matchingPod - skipping cronjob profile without template hash", helpers.String("namespace", namespace), helpers.String("name", name), helpers.String("profile", obj.Name))
		return nil
	}
	matchPod := func(pod *corev1.Pod) bool {
		return wh.cronJobPodMatchesTemplate(pod, expectedHash)
	}
	jobs, err := wh.k8sAPI.DynamicClient.Resource(jobsGVR).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		logger.L().Debug("matchingPod - failed to list jobs for cronjob", helpers.String("namespace", namespace), helpers.String("name", name), helpers.Error(err))
		return nil
	}
	for i := range jobs.Items {
		job := &jobs.Items[i]
		if !hasOwnerReference(job.GetOwnerReferences(), "CronJob", name, cronJobUID) {
			continue
		}
		labelSelector, ok := podSelectorFromWorkload(job, jobsGVR, namespace, job.GetName())
		if !ok {
			continue
		}
		if pod := wh.matchingPodForSelector(ctx, labelSelector, "CronJob", name, namespace, cronJobUID, "", "", matchPod); pod != nil {
			return pod
		}
	}
	return nil
}

func cronJobTemplateHash(obj *spdxv1beta1.ContainerProfile, namespace string) string {
	if hash := obj.Labels[helpersv1.TemplateHashKey]; hash != "" {
		return hash
	}
	instanceID, err := containerinstance.GenerateInstanceIDFromString(obj.Annotations[helpersv1.InstanceIDMetadataKey])
	if err != nil || instanceID.Kind != "Job" || instanceID.Namespace != namespace {
		return ""
	}
	return instanceID.GetTemplateHash()
}

func (wh *WatchHandler) cronJobPodMatchesTemplate(pod *corev1.Pod, expectedHash string) bool {
	var excludeJsonPaths []string
	if wh.cfg != nil {
		excludeJsonPaths = wh.cfg.ExcludeJsonPaths()
	}
	ids, err := instanceidhandlerv1.GenerateInstanceIDFromRuntimeObj(pod, excludeJsonPaths)
	if err != nil || len(ids) == 0 {
		return false
	}
	return ids[0].GetTemplateHash() == expectedHash
}

func podSelectorFromWorkload(workloadObj *unstructured.Unstructured, gvr schema.GroupVersionResource, namespace, name string) (k8slabels.Selector, bool) {
	selectorMap, found, err := unstructured.NestedMap(workloadObj.Object, "spec", "selector")
	if err != nil || !found {
		logger.L().Debug("matchingPod - failed to get pod selector from workload", helpers.String("gvr", gvr.String()), helpers.String("namespace", namespace), helpers.String("name", name), helpers.Error(err))
		return nil, false
	}
	var selector metav1.LabelSelector
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(selectorMap, &selector); err != nil {
		logger.L().Debug("matchingPod - invalid pod selector from workload", helpers.String("gvr", gvr.String()), helpers.String("namespace", namespace), helpers.String("name", name), helpers.Error(err))
		return nil, false
	}
	labelSelector, err := metav1.LabelSelectorAsSelector(&selector)
	if err != nil || labelSelector.Empty() {
		logger.L().Debug("matchingPod - empty pod selector from workload", helpers.String("gvr", gvr.String()), helpers.String("namespace", namespace), helpers.String("name", name))
		return nil, false
	}
	return labelSelector, true
}

func (wh *WatchHandler) matchingPodForSelector(ctx context.Context, labelSelector k8slabels.Selector, workloadKind, name, namespace string, uid types.UID, revisionLabel, revisionConstraint string, matchPod func(*corev1.Pod) bool) *corev1.Pod {
	// list pods matching the selector
	podList, err := wh.k8sAPI.KubernetesClient.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{
		LabelSelector: labelSelector.String(),
	})
	if err != nil {
		logger.L().Debug("matchingPod - failed to list pods matching selector", helpers.String("selector", labelSelector.String()), helpers.String("namespace", namespace), helpers.Error(err))
		return nil
	}
	for i := range podList.Items {
		pod := &podList.Items[i]
		if !podIsPresent(pod) {
			continue
		}
		if revisionLabel != "" && pod.Labels[revisionLabel] != revisionConstraint {
			continue
		}
		if matchPod != nil && !matchPod(pod) {
			continue
		}
		if !wh.ownsPod(ctx, pod, workloadKind, name, namespace, uid) {
			continue
		}
		return pod
	}
	// no pod of this workload found
	return nil
}

// ownsPod says whether the workload controls the pod: through an owner reference, or
// for a Deployment or a CronJob through the ReplicaSet or Job in between. The selector
// alone is not enough, a Job with a manual selector or a stray pod with the same labels
// would hand another workload's credentials to the scan.
func (wh *WatchHandler) ownsPod(ctx context.Context, pod *corev1.Pod, kind, name, namespace string, uid types.UID) bool {
	if uid == "" {
		return false
	}
	for _, owner := range pod.OwnerReferences {
		if owner.Kind == kind && owner.Name == name && owner.UID == uid {
			return true
		}
		var via schema.GroupVersionResource
		switch {
		case kind == "Deployment" && owner.Kind == "ReplicaSet":
			via = schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "replicasets"}
		case kind == "CronJob" && owner.Kind == "Job":
			via = jobsGVR
		default:
			continue
		}
		middle, err := wh.k8sAPI.DynamicClient.Resource(via).Namespace(namespace).Get(ctx, owner.Name, metav1.GetOptions{})
		if err != nil || middle.GetUID() != owner.UID {
			continue
		}
		if hasOwnerReference(middle.GetOwnerReferences(), kind, name, uid) {
			return true
		}
	}
	return false
}

func hasOwnerReference(refs []metav1.OwnerReference, kind, name string, uid types.UID) bool {
	for _, ref := range refs {
		if ref.Kind == kind && ref.Name == name && ref.UID == uid {
			return true
		}
	}
	return false
}

func podIsPresent(pod *corev1.Pod) bool {
	return pod != nil && pod.DeletionTimestamp == nil
}
