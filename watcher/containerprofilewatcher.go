package watcher

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/armosec/armoapi-go/apis"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/instanceidhandler/v1/containerinstance"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/operator/utils"
	spdxv1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/panjf2000/ants/v2"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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
	apEvents := make(<-chan watch.Event)

	// The watcher is considered unavailable by default
	apWatcherUnavailable := make(chan struct{}, 1)
	apWatcherUnavailable <- struct{}{}

	go wh.HandleContainerProfileEvents(ctx, eventQueue, cmdCh, errorCh)

	// notifyWatcherDown notifies the appropriate channel that the watcher
	// is down and backs off for the retry interval to not produce
	// unnecessary events
	notifyWatcherDown := func(watcherDownCh chan<- struct{}) {
		timer := time.NewTimer(retryInterval)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		select {
		case watcherDownCh <- struct{}{}:
		case <-ctx.Done():
		default:
		}
	}

	// get the initial profiles
	if err := pager.New(func(ctx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
		return wh.storageClient.SpdxV1beta1().ContainerProfiles("").List(ctx, opts)
	}).EachListItem(ctx, metav1.ListOptions{}, func(obj runtime.Object) error {
		ap := obj.(*spdxv1beta1.ContainerProfile)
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
	var err error
	for {
		select {
		case <-ctx.Done():
			if watcher != nil {
				watcher.Stop()
			}
			eventQueue.Stop()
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

func (wh *WatchHandler) HandleContainerProfileEvents(ctx context.Context, eventQueue *CooldownQueue, producedCommands chan<- *apis.Command, errorCh chan<- error) {
	defer close(errorCh)

	// This handler outlives individual watch connections.
	lastSentVersion := make(map[types.UID]string)

	for {
		var e watch.Event
		var ok bool
		select {
		case <-ctx.Done():
			return
		case e, ok = <-eventQueue.ResultChan:
			if !ok {
				return
			}
		}
		obj, ok := e.Object.(*spdxv1beta1.ContainerProfile)
		if !ok {
			select {
			case <-ctx.Done():
				return
			case errorCh <- ErrUnsupportedObject:
			}
			continue
		}

		switch e.Type {
		case watch.Deleted:
			delete(lastSentVersion, obj.UID)
			continue
		case watch.Added, watch.Modified:
		default:
			continue
		}

		versioned := obj.UID != "" && obj.ResourceVersion != ""
		if versioned && lastSentVersion[obj.UID] == obj.ResourceVersion {
			continue
		}

		if skip, _ := utils.SkipContainerProfile(obj.ObjectMeta.Annotations); skip {
			continue
		}

		if wh.cfg != nil && wh.cfg.SkipNamespace(utils.ContainerProfileFilterNamespace(obj.Annotations[helpersv1.WlidMetadataKey], obj.Namespace)) {
			continue
		}

		var pod *corev1.Pod
		// The host profile has no pod: its instance is the Node it was learned on.
		if node, ok := hostProfileNode(obj); ok {
			if wh.cfg.SkipProfilesWithoutInstances() && !wh.nodeExists(ctx, node) {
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
					continue
				}
				logger.L().Error("failed loading pod spec", helpers.String("wlid", obj.Annotations[helpersv1.WlidMetadataKey]), helpers.String("name", obj.Name), helpers.String("namespace", obj.Namespace), helpers.Error(err))
				continue
			}
			// eventually skip processing if there is no matching pod
			if wh.cfg.SkipProfilesWithoutInstances() && !podIsPresent(pod) {
				continue
			}
		}

		wh.sendContainerProfileCommand(ctx, obj, pod, producedCommands)
		if versioned {
			lastSentVersion[obj.UID] = obj.ResourceVersion
		}
	}
}

// sendContainerProfileCommand asks kubevuln to scan the profile, passing the pod when there is one.
func (wh *WatchHandler) sendContainerProfileCommand(ctx context.Context, obj *spdxv1beta1.ContainerProfile, pod *corev1.Pod, producedCommands chan<- *apis.Command) {
	// assemble command arguments
	args := map[string]interface{}{
		utils.ArgsName:      obj.Name,
		utils.ArgsNamespace: obj.Namespace,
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
	case <-ctx.Done():
	case producedCommands <- cmd:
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
	if obj.Labels[helpersv1.RelatedKindMetadataKey] != "Node" {
		return "", false
	}
	return utils.HostNodeFromWlid(obj.Annotations[helpersv1.WlidMetadataKey])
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
	// get the unstructured workload object
	workloadObj, err := wh.k8sAPI.DynamicClient.Resource(gvr).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		logger.L().Debug("matchingPod - failed to get workload matching labels", helpers.String("gvr", gvr.String()), helpers.String("namespace", namespace), helpers.String("name", name), helpers.Error(err))
		return nil
	}
	// extract the workload's complete pod selector
	selectorMap, found, err := unstructured.NestedMap(workloadObj.Object, "spec", "selector")
	if err != nil || !found {
		logger.L().Debug("matchingPod - failed to get pod selector from workload", helpers.String("gvr", gvr.String()), helpers.String("namespace", namespace), helpers.String("name", name), helpers.Error(err))
		return nil
	}
	var selector metav1.LabelSelector
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(selectorMap, &selector); err != nil {
		logger.L().Debug("matchingPod - invalid pod selector from workload", helpers.String("gvr", gvr.String()), helpers.String("namespace", namespace), helpers.String("name", name), helpers.Error(err))
		return nil
	}
	labelSelector, err := metav1.LabelSelectorAsSelector(&selector)
	if err != nil || labelSelector.Empty() {
		logger.L().Debug("matchingPod - empty pod selector from workload", helpers.String("gvr", gvr.String()), helpers.String("namespace", namespace), helpers.String("name", name))
		return nil
	}
	var revisionLabel, revisionConstraint string
	workloadKind := labels[helpersv1.RelatedKindMetadataKey]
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
		if wh.ownsPod(ctx, pod, workloadKind, name, namespace, workloadObj.GetUID()) {
			return pod
		}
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
			via = schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}
		default:
			continue
		}
		middle, err := wh.k8sAPI.DynamicClient.Resource(via).Namespace(namespace).Get(ctx, owner.Name, metav1.GetOptions{})
		if err != nil || middle.GetUID() != owner.UID {
			continue
		}
		for _, grand := range middle.GetOwnerReferences() {
			if grand.Kind == kind && grand.Name == name && grand.UID == uid {
				return true
			}
		}
	}
	return false
}

func podIsPresent(pod *corev1.Pod) bool {
	return pod != nil && pod.DeletionTimestamp == nil
}
