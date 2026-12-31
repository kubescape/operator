package nodeagentautoscaler

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/telemetry"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	coreinformers "k8s.io/client-go/informers/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/workqueue"
)

const (
	// ManagedByLabel is the label used to identify DaemonSets managed by the autoscaler
	ManagedByLabel = "kubescape.io/managed-by"
	// ManagedByValue is the value for the managed-by label
	ManagedByValue = "operator-autoscaler"
	// NodeGroupLabel is the label used to identify which node group a DaemonSet targets
	NodeGroupLabelKey = "kubescape.io/node-group"

	// ArgoCD annotations to prevent pruning of operator-managed resources
	ArgoCDCompareOptionsAnnotation = "argocd.argoproj.io/compare-options"
	ArgoCDSyncOptionsAnnotation    = "argocd.argoproj.io/sync-options"
)

// Event reasons for Kubernetes events
const (
	EventReasonCreated = "Created"
	EventReasonDeleted = "Deleted"
	EventReasonFailed  = "Failed"
)

// Autoscaler manages node-agent DaemonSets based on node groups
type Autoscaler struct {
	client             kubernetes.Interface
	config             config.NodeAgentAutoscalerConfig
	namespace          string
	nodeGrouper        *NodeGrouper
	templateRenderer   *TemplateRenderer
	stopCh             chan struct{}
	stopOnce           sync.Once
	operatorDeployment string // Name of the operator deployment (for owner references)
	ownerRef           *metav1.OwnerReference
	ownerTerminating   bool // Pause provisioning until a live successor is visible.
	eventRecorder      record.EventRecorder
}

// NewAutoscaler creates a new Autoscaler instance
func NewAutoscaler(client kubernetes.Interface, cfg config.NodeAgentAutoscalerConfig, namespace string, operatorDeploymentName string) (*Autoscaler, error) {
	templateRenderer, err := NewTemplateRenderer(cfg.TemplatePath, cfg.GoMemLimitPercentage, cfg.NodeGroupLabel, cfg.SELinuxType)
	if err != nil {
		return nil, err
	}

	// Create event broadcaster and recorder
	eventBroadcaster := record.NewBroadcaster()
	eventBroadcaster.StartRecordingToSink(&typedcorev1.EventSinkImpl{
		Interface: client.CoreV1().Events(namespace),
	})
	eventRecorder := eventBroadcaster.NewRecorder(scheme.Scheme, corev1.EventSource{
		Component: "node-agent-autoscaler",
	})

	return &Autoscaler{
		client:             client,
		config:             cfg,
		namespace:          namespace,
		nodeGrouper:        NewNodeGrouper(client, cfg, namespace),
		templateRenderer:   templateRenderer,
		stopCh:             make(chan struct{}),
		operatorDeployment: operatorDeploymentName,
		eventRecorder:      eventRecorder,
	}, nil
}

// initOwnerReference reads the current Deployment identity. Its name can
// outlive its UID, so a failed read must never reuse an earlier UID.
func (a *Autoscaler) initOwnerReference(ctx context.Context) error {
	a.ownerRef = nil
	if a.operatorDeployment == "" {
		return nil
	}

	deployment, err := a.client.AppsV1().Deployments(a.namespace).Get(ctx, a.operatorDeployment, metav1.GetOptions{})
	if err != nil {
		return err
	}
	a.ownerTerminating = deployment.DeletionTimestamp != nil
	if a.ownerTerminating {
		return fmt.Errorf("operator Deployment %s is terminating", deployment.Name)
	}

	blockOwnerDeletion := true
	controller := true
	a.ownerRef = &metav1.OwnerReference{
		APIVersion:         "apps/v1",
		Kind:               "Deployment",
		Name:               deployment.Name,
		UID:                deployment.UID,
		BlockOwnerDeletion: &blockOwnerDeletion,
		Controller:         &controller,
	}

	logger.L().Debug("initialized owner reference",
		helpers.String("deployment", deployment.Name),
		helpers.String("uid", string(deployment.UID)))

	return nil
}

// Start coalesces node events and periodic recovery into one reconciliation
// queue. Only this goroutine mutates DaemonSets; informer callbacks never block
// on API writes, and transient errors retry with bounded exponential backoff.
func (a *Autoscaler) Start(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	interval := a.config.ReconcileInterval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.NewTypedItemExponentialFailureRateLimiter[string](time.Second, max(interval, time.Second)))
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-a.stopCh:
			cancel()
		case <-ctx.Done():
		}
		queue.ShutDown()
	}()
	defer func() { cancel(); queue.ShutDown(); <-stopped }()
	logger.L().Info("starting node agent autoscaler", helpers.String("namespace", a.namespace), helpers.String("reconcileInterval", interval.String()))
	if a.operatorDeployment == "" {
		logger.L().Warning("operator deployment name not set, owner references will not be added to managed DaemonSets")
	}
	// Keep registration retries on a separate key so a successful reconciliation
	// cannot reset their backoff. Queue shutdown cancels pending retries.
	const watchTemplate = "watch-template"
	watchRegistered := false
	queue.Add(watchTemplate)
	defer a.templateRenderer.StopWatching()
	informer := coreinformers.NewNodeInformer(a.client, 0, cache.Indexers{})
	notify := func(_ interface{}) { queue.AddAfter("reconcile", time.Second) }
	_, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: notify, DeleteFunc: notify,
		UpdateFunc: func(oldObj, newObj interface{}) {
			oldNode, oldOK := oldObj.(*corev1.Node)
			newNode, newOK := newObj.(*corev1.Node)
			if oldOK && newOK && a.nodeChanged(oldNode, newNode) {
				notify(newObj)
			}
		},
	})
	if err != nil {
		logger.L().Error("failed to register node watcher, periodic reconciliation remains active", helpers.Error(err))
	}
	watcherDone := make(chan struct{})
	go func() { defer close(watcherDone); informer.Run(ctx.Done()) }()
	defer func() { cancel(); <-watcherDone }()
	queue.Add("reconcile")
	for {
		key, shutdown := queue.Get()
		if shutdown {
			return
		}
		if ctx.Err() != nil {
			queue.Done(key)
			return
		}
		if key == watchTemplate {
			if !watchRegistered {
				if err := a.templateRenderer.StartWatching(ctx); err != nil {
					logger.L().Error("failed to start template file watcher, retrying", helpers.Error(err))
					queue.AddRateLimited(key)
					queue.Done(key)
					continue
				}
				watchRegistered = true
				queue.Forget(key)
			}
			// Catch up on writes made before the directory was watched. Retry
			// a failed reload with the existing watch still attached.
			if err := a.templateRenderer.ReloadTemplate(); err != nil {
				logger.L().Error("failed to reload template after watch registration, retrying", helpers.Error(err))
				queue.AddRateLimited(key)
			} else {
				queue.Forget(key)
			}
			queue.Done(key)
			continue
		}
		if err := a.Reconcile(ctx); err != nil {
			logger.L().Error("reconciliation failed", helpers.Error(err))
			queue.AddRateLimited(key)
		} else if a.operatorDeployment != "" && a.ownerRef == nil {
			// Coverage can succeed without an owner. Retry the lookup without
			// waiting for another node event or the full periodic interval.
			queue.AddRateLimited(key)
		} else {
			queue.Forget(key)
			queue.AddAfter(key, interval)
		}
		queue.Done(key)
	}
}

// nodeChanged ignores readiness heartbeat timestamps and unrelated labels.
func (a *Autoscaler) nodeChanged(oldNode, newNode *corev1.Node) bool {
	oldLabel, oldPresent := oldNode.Labels[a.config.NodeGroupLabel]
	newLabel, newPresent := newNode.Labels[a.config.NodeGroupLabel]
	return oldPresent != newPresent || oldLabel != newLabel ||
		isNodeReady(oldNode) != isNodeReady(newNode) ||
		oldNode.Status.Allocatable.Cpu().Cmp(*newNode.Status.Allocatable.Cpu()) != 0 ||
		oldNode.Status.Allocatable.Memory().Cmp(*newNode.Status.Allocatable.Memory()) != 0 ||
		(a.config.BottlerocketAutoDetect && isBottlerocketNode(oldNode) != isBottlerocketNode(newNode))
}

// Stop is safe to call repeatedly and cancels an in-flight reconciliation.
func (a *Autoscaler) Stop() { a.stopOnce.Do(func() { close(a.stopCh) }) }

// Reconcile performs a single reconciliation cycle
func (a *Autoscaler) Reconcile(ctx context.Context) (err error) {
	ctx, finish := telemetry.Reconcile(ctx)
	defer func() { finish(err) }()
	logger.L().Debug("starting reconciliation")

	// Get current node groups
	nodeGroups, err := a.nodeGrouper.getNodeGroups(ctx, true)
	if err != nil {
		return err
	}

	// Get existing managed DaemonSets
	existingDaemonSets, err := a.getManagedDaemonSets(ctx)
	if err != nil {
		return err
	}

	// Build a map of existing DaemonSets by name. The DaemonSet name (derived from
	// the group's sanitized, collision-resolved name) is the unique per-group
	// identity. The kubescape.io/node-group label value is NOT unique: the default
	// group and a real group can legitimately share a label value (e.g. "default").
	existingByName := make(map[string]*appsv1.DaemonSet, len(existingDaemonSets))
	for i := range existingDaemonSets {
		ds := &existingDaemonSets[i]
		existingByName[ds.Name] = ds
	}

	if err := a.initOwnerReference(ctx); err != nil {
		// Once uninstall has begun, do not create unowned DaemonSets,
		// even if the next read returns NotFound.
		if a.ownerTerminating {
			return a.deleteUnownedOrphans(ctx, existingByName, nodeGroups)
		}
		logger.L().Error("failed to refresh owner reference, deferring ownership repair", helpers.Error(err))
	}

	// Provision new groups before spending API calls updating existing groups.
	sort.SliceStable(nodeGroups, func(i, j int) bool {
		_, left := existingByName[GenerateDaemonSetName(nodeGroups[i])]
		_, right := existingByName[GenerateDaemonSetName(nodeGroups[j])]
		return !left && right
	})

	// Track which DaemonSets we've processed (by name)
	processedNames := make(map[string]bool)
	provisionedNames := make(map[string]bool)
	nameConflicts := make(map[string]NodeGroup)
	var failures, maintenanceErrors []error

	// Create or update DaemonSets for each node group
	for _, group := range nodeGroups {
		dsName := GenerateDaemonSetName(group)
		// Presence, rather than readiness, determines whether a DS is orphaned.
		// Keep its last valid template until a member is ready for sizing again.
		if group.ReadyNodeCount == 0 {
			// Canonical names can change when another colliding group appears
			// or disappears. Retain old coverage by group identity, not name.
			for name, ds := range existingByName {
				if !a.daemonSetTargetsGroup(ds, group) {
					continue
				}
				processedNames[name] = true
				if err := a.restoreRetainedOwner(ctx, ds); err != nil {
					if a.ownerTerminating {
						if len(failures) == 0 {
							maintenanceErrors = append(maintenanceErrors, a.deleteUnownedOrphans(ctx, existingByName, nodeGroups))
						}
						return errors.Join(append(failures, maintenanceErrors...)...)
					}
					maintenanceErrors = append(maintenanceErrors, fmt.Errorf("restore owner of %s: %w", name, err))
				}
			}
			continue
		}

		processedNames[dsName] = true

		// Calculate resources for this group
		resources, err := a.nodeGrouper.CalculateResources(group)
		if err != nil {
			logger.L().Error("failed to calculate resources",
				helpers.String("nodeGroup", group.LabelValue),
				helpers.Error(err))
			failures = append(failures, fmt.Errorf("calculate resources for %s: %w", dsName, err))
			continue
		}

		// Render the DaemonSet
		desiredDS, err := a.templateRenderer.RenderDaemonSet(group, resources)
		if err != nil {
			logger.L().Error("failed to render DaemonSet",
				helpers.String("nodeGroup", group.LabelValue),
				helpers.Error(err))
			failures = append(failures, fmt.Errorf("render %s: %w", dsName, err))
			continue
		}

		// Ensure labels are set
		if desiredDS.Labels == nil {
			desiredDS.Labels = make(map[string]string)
		}
		desiredDS.Labels[ManagedByLabel] = ManagedByValue
		desiredDS.Labels[NodeGroupLabelKey] = group.LabelValue

		// Add ArgoCD annotations to prevent pruning
		if desiredDS.Annotations == nil {
			desiredDS.Annotations = make(map[string]string)
		}
		desiredDS.Annotations[ArgoCDCompareOptionsAnnotation] = "IgnoreExtraneous"
		desiredDS.Annotations[ArgoCDSyncOptionsAnnotation] = "Prune=false"

		// Set owner reference to operator deployment for garbage collection
		if a.ownerRef != nil {
			desiredDS.OwnerReferences = []metav1.OwnerReference{*a.ownerRef}
		}

		// Check if DaemonSet exists
		if existingDS, exists := existingByName[dsName]; exists {
			if !a.daemonSetTargetsGroup(existingDS, group) {
				// A retained historical name may now be canonical for another
				// group. Its selector cannot be changed in place. Keep any
				// surviving aliases until the next successful reconciliation.
				ownerPresent := false
				for _, candidate := range nodeGroups {
					if a.daemonSetTargetsGroup(existingDS, candidate) {
						ownerPresent = true
						nameConflicts[dsName] = candidate
						break
					}
				}
				if ownerPresent {
					// Resolve after all groups have had a chance to provision.
					continue
				} else if err := a.deleteDaemonSet(ctx, existingDS); err != nil {
					failures = append(failures, fmt.Errorf("release DaemonSet name %s: %w", dsName, err))
				} else {
					failures = append(failures, fmt.Errorf("released DaemonSet name %s from departed group; retry provisioning", dsName))
				}
				continue
			}
			// Update if needed
			if err := a.updateDaemonSetIfNeeded(ctx, existingDS, desiredDS); err != nil {
				logger.L().Error("failed to update DaemonSet",
					helpers.String("name", desiredDS.Name),
					helpers.Error(err))
				failures = append(failures, fmt.Errorf("reconcile %s: %w", desiredDS.Name, err))
			} else {
				provisionedNames[dsName] = true
			}
		} else {
			// Create new DaemonSet
			if err := a.createDaemonSet(ctx, desiredDS); err != nil {
				logger.L().Error("failed to create DaemonSet",
					helpers.String("name", desiredDS.Name),
					helpers.Error(err))
				failures = append(failures, fmt.Errorf("reconcile %s: %w", desiredDS.Name, err))
			} else {
				provisionedNames[dsName] = true
			}
		}
	}

	// A historical alias can occupy another present group's canonical name.
	// Release it only after its owner's canonical replacement succeeded in this
	// pass, regardless of group iteration order. Retain other aliases on retry.
	for name, owner := range nameConflicts {
		if replacement := GenerateDaemonSetName(owner); replacement == name || !provisionedNames[replacement] {
			failures = append(failures, fmt.Errorf("DaemonSet name %s targets another present group without replacement", name))
		} else if err := a.deleteDaemonSet(ctx, existingByName[name]); err != nil {
			failures = append(failures, fmt.Errorf("release historical DaemonSet name %s: %w", name, err))
		} else {
			failures = append(failures, fmt.Errorf("released historical DaemonSet name %s after owner replacement; retry provisioning", name))
		}
	}

	// A partial desired-state transition (for example a naming collision change)
	// must not remove old coverage before its replacement was provisioned.
	// A failed ownership update alone does not change node coverage.
	if len(failures) > 0 {
		return errors.Join(append(failures, maintenanceErrors...)...)
	}

	// Delete orphaned DaemonSets (node groups that no longer exist)
	for name, ds := range existingByName {
		if !processedNames[name] {
			if err := a.deleteDaemonSet(ctx, ds); err != nil {
				logger.L().Error("failed to delete orphaned DaemonSet",
					helpers.String("name", ds.Name),
					helpers.Error(err))
				maintenanceErrors = append(maintenanceErrors, fmt.Errorf("delete %s: %w", ds.Name, err))
			}
		}
	}

	logger.L().Debug("reconciliation completed",
		helpers.Int("nodeGroups", len(nodeGroups)),
		helpers.Int("existingDaemonSets", len(existingDaemonSets)))

	return errors.Join(maintenanceErrors...)
}

// Ownership can recover before sizing data does. Only replace a stale
// controller for this Deployment. Preserve other references and the template.
func (a *Autoscaler) restoreRetainedOwner(ctx context.Context, ds *appsv1.DaemonSet) error {
	if a.ownerRef == nil {
		return nil
	}
	if len(ds.OwnerReferences) > 0 {
		controller := metav1.GetControllerOfNoCopy(ds)
		if controller == nil || controller.APIVersion != a.ownerRef.APIVersion ||
			controller.Kind != a.ownerRef.Kind || controller.Name != a.ownerRef.Name ||
			controller.UID == a.ownerRef.UID {
			return nil
		}
	}

	// Provisioning ready groups can take time. Recheck the UID immediately
	// before adoption to avoid writing an identity retired during those writes.
	if err := a.initOwnerReference(ctx); err != nil {
		return err
	}
	desired := ds.DeepCopy()
	if controller := metav1.GetControllerOfNoCopy(desired); controller != nil {
		controller.UID = a.ownerRef.UID
	} else {
		desired.OwnerReferences = []metav1.OwnerReference{*a.ownerRef}
	}
	return a.updateDaemonSetIfNeeded(ctx, ds, desired)
}

// Uninstall pauses provisioning. Kubernetes cannot collect an ownerless
// DaemonSet, so still delete it if its entire group has departed.
func (a *Autoscaler) deleteUnownedOrphans(ctx context.Context, sets map[string]*appsv1.DaemonSet, groups []NodeGroup) error {
	var errs []error
	for _, ds := range sets {
		if len(ds.OwnerReferences) != 0 || slices.ContainsFunc(groups, func(group NodeGroup) bool {
			return a.daemonSetTargetsGroup(ds, group)
		}) {
			continue
		}
		if err := a.deleteDaemonSet(ctx, ds); err != nil {
			errs = append(errs, fmt.Errorf("delete %s: %w", ds.Name, err))
		}
	}
	return errors.Join(errs...)
}

// daemonSetTargetsGroup distinguishes the synthetic label-less group from a
// real group with the same label value using their mutually exclusive selectors.
func (a *Autoscaler) daemonSetTargetsGroup(ds *appsv1.DaemonSet, group NodeGroup) bool {
	if ds.Labels[NodeGroupLabelKey] != group.LabelValue {
		return false
	}
	value, present := ds.Spec.Template.Spec.NodeSelector[a.config.NodeGroupLabel]
	if group.IsDefault {
		return !present
	}
	return present && value == group.LabelValue
}

// getManagedDaemonSets returns all DaemonSets managed by the autoscaler
func (a *Autoscaler) getManagedDaemonSets(ctx context.Context) ([]appsv1.DaemonSet, error) {
	labelSelector := ManagedByLabel + "=" + ManagedByValue

	dsList, err := a.client.AppsV1().DaemonSets(a.namespace).List(ctx, metav1.ListOptions{
		LabelSelector: labelSelector,
	})
	if err != nil {
		return nil, err
	}

	return dsList.Items, nil
}

// createDaemonSet creates a new DaemonSet
func (a *Autoscaler) createDaemonSet(ctx context.Context, ds *appsv1.DaemonSet) error {
	logger.L().Info("creating DaemonSet",
		helpers.String("name", ds.Name),
		helpers.String("namespace", a.namespace))

	createdDS, err := a.client.AppsV1().DaemonSets(a.namespace).Create(ctx, ds, metav1.CreateOptions{})
	if err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Check if the existing DaemonSet is managed by us before updating
			existing, getErr := a.client.AppsV1().DaemonSets(a.namespace).Get(ctx, ds.Name, metav1.GetOptions{})
			if getErr != nil {
				return getErr
			}
			// Only update if managed by us - don't overwrite user-managed resources
			if existing.Labels[ManagedByLabel] != ManagedByValue {
				logger.L().Warning("DaemonSet already exists but is not managed by autoscaler, skipping",
					helpers.String("name", ds.Name),
					helpers.String("existingManagedBy", existing.Labels[ManagedByLabel]))
				return fmt.Errorf("DaemonSet %s already exists but is not managed by autoscaler", ds.Name)
			}
			logger.L().Debug("DaemonSet already exists and is managed by us, will update",
				helpers.String("name", ds.Name))
			return a.updateDaemonSetIfNeeded(ctx, existing, ds)
		}
		a.recordEvent(ds, corev1.EventTypeWarning, EventReasonFailed,
			fmt.Sprintf("Failed to create DaemonSet: %v", err))
		return err
	}

	// Record success event on the created DaemonSet
	nodeGroup := ds.Labels[NodeGroupLabelKey]
	a.recordEvent(createdDS, corev1.EventTypeNormal, EventReasonCreated,
		fmt.Sprintf("Created DaemonSet for node group %q", nodeGroup))

	return nil
}

// updateDaemonSetIfNeeded updates a DaemonSet to match the desired state
// We always call Update() and let Kubernetes handle idempotency.
// This is simpler than comparing specs field-by-field, and Kubernetes
// won't restart pods unless the PodTemplateSpec actually changes.
func (a *Autoscaler) updateDaemonSetIfNeeded(ctx context.Context, existing, desired *appsv1.DaemonSet) error {
	// Preserve existing metadata (resourceVersion is required for update)
	desired.ObjectMeta.ResourceVersion = existing.ObjectMeta.ResourceVersion
	desired.ObjectMeta.UID = existing.ObjectMeta.UID
	desired.ObjectMeta.CreationTimestamp = existing.ObjectMeta.CreationTimestamp
	// An unknown owner must not remove the owner reference set earlier.
	if len(desired.OwnerReferences) == 0 {
		desired.OwnerReferences = existing.OwnerReferences
	}

	// Ensure our management labels are set
	if desired.Labels == nil {
		desired.Labels = make(map[string]string)
	}
	desired.Labels[ManagedByLabel] = ManagedByValue

	logger.L().Debug("updating DaemonSet",
		helpers.String("name", desired.Name),
		helpers.String("namespace", a.namespace))

	_, err := a.client.AppsV1().DaemonSets(a.namespace).Update(ctx, desired, metav1.UpdateOptions{})
	if err != nil {
		a.recordEvent(desired, corev1.EventTypeWarning, EventReasonFailed,
			fmt.Sprintf("Failed to update DaemonSet: %v", err))
		return err
	}

	// Note: We don't record "Updated" events here since we always call Update()
	// and can't easily tell if anything actually changed. Create/Delete events
	// are still recorded and provide meaningful audit trail.

	return nil
}

// deleteDaemonSet deletes a DaemonSet
func (a *Autoscaler) deleteDaemonSet(ctx context.Context, ds *appsv1.DaemonSet) error {
	logger.L().Info("deleting orphaned DaemonSet",
		helpers.String("name", ds.Name),
		helpers.String("namespace", a.namespace))

	nodeGroup := ds.Labels[NodeGroupLabelKey]

	// Record event before deletion (since we can't record on a deleted object)
	a.recordEvent(ds, corev1.EventTypeNormal, EventReasonDeleted,
		fmt.Sprintf("Deleting DaemonSet for removed node group %q", nodeGroup))

	err := a.client.AppsV1().DaemonSets(a.namespace).Delete(ctx, ds.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &ds.UID}})
	if err != nil {
		a.recordEvent(ds, corev1.EventTypeWarning, EventReasonFailed,
			fmt.Sprintf("Failed to delete DaemonSet: %v", err))
		return err
	}

	return nil
}

// recordEvent records a Kubernetes event on the given object
func (a *Autoscaler) recordEvent(obj runtime.Object, eventType, reason, message string) {
	if a.eventRecorder != nil {
		a.eventRecorder.Event(obj, eventType, reason, message)
	}
}
