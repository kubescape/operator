package mainhandler

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	"github.com/armosec/armoapi-go/apis"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/armosec/utils-go/boolutils"
	"github.com/armosec/utils-go/httputils"
	pkgwlid "github.com/armosec/utils-k8s-go/wlid"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	instanceidhandlerv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1"
	"github.com/kubescape/k8s-interface/k8sinterface"
	v1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	utilsmetav1 "github.com/kubescape/opa-utils/httpserver/meta/v1"
	exporters "github.com/kubescape/operator/admission/exporter"
	"github.com/kubescape/operator/config"
	cs "github.com/kubescape/operator/continuousscanning"
	"github.com/kubescape/operator/mainhandler/remediators"
	"github.com/kubescape/operator/telemetry"
	"github.com/kubescape/operator/utils"
	"github.com/kubescape/operator/watcher"
	kssc "github.com/kubescape/storage/pkg/generated/clientset/versioned"
	"github.com/panjf2000/ants/v2"
	"go.opentelemetry.io/otel"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/pager"
)

type MainHandler struct {
	eventWorkerPool        *ants.PoolWithFunc
	k8sAPI                 *k8sinterface.KubernetesApi
	ksStorageClient        kssc.Interface
	commandResponseChannel *commandResponseChannelData
	config                 config.IConfig
	exporter               exporters.Exporter
	workTelemetry          *telemetry.Recorder
}

type ActionHandler struct {
	scanStatusHandled      bool
	sessionObj             *utils.SessionObj
	config                 config.IConfig
	k8sAPI                 *k8sinterface.KubernetesApi
	ksStorageClient        kssc.Interface
	commandResponseChannel *commandResponseChannelData
	wlid                   string
	exporter               exporters.Exporter
	// actionResults collects the results of a multi-target operator action
	// while it runs, so its command status is written once, at the end.
	// It is nil otherwise.
	actionResults *[]remediators.Result
}

type waitFunc func(clusterConfig config.IConfig)

var k8sNamesRegex *regexp.Regexp
var actionNeedToBeWaitOnStartUp = map[apis.NotificationPolicyType]waitFunc{}
var KubescapeHttpClient httputils.IHttpClient
var VulnScanHttpClient httputils.IHttpClient

func init() {
	var err error
	k8sNamesRegex, err = regexp.Compile("[^A-Za-z0-9-]+")
	if err != nil {
		logger.L().Fatal(err.Error(), helpers.Error(err))
	}

	actionNeedToBeWaitOnStartUp[apis.TypeScanImages] = waitForVulnScanReady
	actionNeedToBeWaitOnStartUp[apis.TypeRunKubescape] = waitForKubescapeReady
}

// CreateWebSocketHandler Create ws-handler obj
func NewMainHandler(config config.IConfig, k8sAPI *k8sinterface.KubernetesApi, exporter exporters.Exporter, ksStorageClient kssc.Interface) *MainHandler {

	commandResponseChannel := make(chan *CommandResponseData, 100)
	limitedGoRoutinesCommandResponseChannel := make(chan *timerData, 10)
	mainHandler := &MainHandler{
		k8sAPI:          k8sAPI,
		ksStorageClient: ksStorageClient,
		commandResponseChannel: &commandResponseChannelData{
			done:                                    make(chan struct{}),
			commandResponseChannel:                  &commandResponseChannel,
			limitedGoRoutinesCommandResponseChannel: &limitedGoRoutinesCommandResponseChannel,
		},
		config:   config,
		exporter: exporter,
	}
	pool, _ := ants.NewPoolWithFunc(config.ConcurrencyWorkers(), func(i interface{}) {
		j, ok := i.(utils.Job)
		if !ok {
			logger.L().Error("failed to cast job", helpers.Interface("job", i))
			return
		}
		mainHandler.handleRequest(j)
	})
	mainHandler.workTelemetry = telemetry.NewRecorder()
	_, _ = telemetry.ObservePool(pool.Running, pool.Waiting, pool.Cap)
	mainHandler.eventWorkerPool = pool
	return mainHandler
}

// CreateWebSocketHandler Create ws-handler obj
func NewActionHandler(config config.IConfig, k8sAPI *k8sinterface.KubernetesApi, ksStorageClient kssc.Interface, sessionObj *utils.SessionObj, commandResponseChannel *commandResponseChannelData, exporter exporters.Exporter) *ActionHandler {
	return &ActionHandler{
		sessionObj:             sessionObj,
		k8sAPI:                 k8sAPI,
		ksStorageClient:        ksStorageClient,
		commandResponseChannel: commandResponseChannel,
		config:                 config,
		exporter:               exporter,
	}
}

// SetupContinuousScanning sets up the continuous cluster scanning function
func (mainHandler *MainHandler) SetupContinuousScanning(ctx context.Context) error {
	ksStorageClient, err := kssc.NewForConfig(k8sinterface.GetK8sConfig())
	if err != nil {
		logger.L().Ctx(ctx).Fatal("unable to initialize the storage client", helpers.Error(err))
	}

	triggeringHandler := cs.NewTriggeringHandler(mainHandler.eventWorkerPool, mainHandler.config)
	deletingHandler := cs.NewDeletedCleanerHandler(mainHandler.eventWorkerPool, mainHandler.config, ksStorageClient)

	rulesFilename := mainHandler.config.MatchingRulesFilename()
	rulesReader, err := os.Open(rulesFilename)
	if err != nil {
		return err
	}
	defer rulesReader.Close()

	fetcher := cs.NewFileFetcher(rulesReader)
	loader := cs.NewTargetLoader(fetcher)

	dynClient := mainHandler.k8sAPI.DynamicClient
	svc := cs.NewContinuousScanningService(mainHandler.config, dynClient, loader, triggeringHandler, deletingHandler)
	if err := svc.Launch(ctx); err != nil {
		return fmt.Errorf("failed to load matching rules from %q: %w", rulesFilename, err)
	}

	return nil
}

// HandleWatchers starts the watchers the enabled components need: commands,
// SBOMs or pods for image scans and the SBOM export, container profiles and
// security exceptions.
func (mainHandler *MainHandler) HandleWatchers(ctx context.Context) {
	defer func() {
		if err := recover(); err != nil {
			logger.L().Ctx(ctx).Fatal("recover in HandleWatchers", helpers.Interface("error", err))
		}
	}()

	commandWatchHandler := watcher.NewCommandWatchHandler(mainHandler.k8sAPI, mainHandler.config)
	operatorCommandsHandler := watcher.NewOperatorCommandsHandler(ctx, mainHandler.eventWorkerPool, mainHandler.k8sAPI, commandWatchHandler, mainHandler.config)

	kubevulnEnabled := mainHandler.config.Components().Kubevuln.Enabled
	sbomExporter := mainHandler.newSBOMExporter()
	if kubevulnEnabled || sbomExporter != nil {
		eventQueue := watcher.NewCooldownQueue()
		watchHandler := watcher.NewWatchHandler(mainHandler.config, mainHandler.k8sAPI, mainHandler.ksStorageClient, eventQueue)

		if sbomExporter != nil {
			watchHandler.SetSBOMObserver(sbomExporter)
			go sbomExporter.Start(ctx)
		}

		if kubevulnEnabled {
			registryCommandsHandler := watcher.NewRegistryCommandsHandler(ctx, mainHandler.k8sAPI, commandWatchHandler, mainHandler.config)
			go registryCommandsHandler.Start()

			// wait for the kubevuln component to be ready
			logger.L().Info("Waiting for vuln scan to be ready")
			waitFunc := isActionNeedToWait(apis.Command{CommandName: apis.TypeScanImages})
			waitFunc(mainHandler.config)
		} else {
			watchHandler.DisableImageScans()
		}

		// start watching
		if mainHandler.config.NodeSbomGenerationEnabled() {
			go watchHandler.SBOMWatch(ctx, mainHandler.eventWorkerPool)
		} else {
			go watchHandler.PodWatch(ctx, mainHandler.eventWorkerPool)
		}
		if kubevulnEnabled {
			go watchHandler.ContainerProfileWatch(ctx, mainHandler.eventWorkerPool)
			if mainHandler.config.VEXSourcesEnabled() {
				go watcher.WatchVEXSources(ctx, mainHandler.config, mainHandler.k8sAPI.GetDynamicClient(), mainHandler.eventWorkerPool)
			}
		}
	}

	// Watch SecurityException/ClusterSecurityException CRDs and rescan on
	// change or expiry, so exception edits take effect without waiting for the
	// next scheduled scan. Gated on the riskAcceptance capability to match the
	// Helm chart, which only grants the operator get/list/watch on these CRDs when
	// riskAcceptance is enabled; starting the watcher without that RBAC would just
	// loop on permission-denied. Start when at least one scanner is enabled.
	if mainHandler.config.RiskAcceptanceEnabled() && (mainHandler.config.Components().Kubescape.Enabled || mainHandler.config.Components().Kubevuln.Enabled) {
		securityExceptionWatchHandler := watcher.NewSecurityExceptionWatchHandler(mainHandler.config, mainHandler.k8sAPI.GetDynamicClient(), mainHandler.eventWorkerPool)
		go securityExceptionWatchHandler.SecurityExceptionWatch(ctx)
	}

	go operatorCommandsHandler.Start()
	go commandWatchHandler.CommandWatch(ctx)
}

func (h *MainHandler) StartContinuousScanning(_ context.Context) error {
	return nil
}

// HandlePostmanRequest Parse received commands and run the command
func (mainHandler *MainHandler) handleRequest(j utils.Job) {

	ctx := j.Context()
	sessionObj := j.Obj()

	ctx, span := otel.Tracer("").Start(ctx, "operator.request")

	isToItemizeScopeCommand := sessionObj.Command.WildWlid != "" || sessionObj.Command.WildSid != "" || len(sessionObj.Command.Designators) > 0
	switch sessionObj.Command.CommandName {
	case apis.TypeRunKubescape, apis.TypeRunKubescapeJob, apis.TypeSetKubescapeCronJob, apis.TypeDeleteKubescapeCronJob, apis.TypeUpdateKubescapeCronJob:
		isToItemizeScopeCommand = false

	case apis.TypeSetVulnScanCronJob, apis.TypeDeleteVulnScanCronJob, apis.TypeUpdateVulnScanCronJob:
		isToItemizeScopeCommand = false

	case apis.TypeOperatorAction:
		// operator actions carry their own target (Args.target / Args.selector),
		// so they are handled as a single request rather than itemized per pod.
		isToItemizeScopeCommand = false
	}

	if isToItemizeScopeCommand {
		if sessionObj.Command.CommandName == apis.TypeScanImages {
			err := mainHandler.handleImageScanningScopedRequest(ctx, &sessionObj)
			if j.OnScopedScanComplete != nil {
				j.OnScopedScanComplete(err)
			}
		} else {
			// TODO: handle scope request
			// I'm not sure when we will need this case
			mainHandler.HandleScopedRequest(ctx, &sessionObj) // this might be a heavy action, do not send to a goroutine
		}
	} else {
		// handle requests
		scanStatusHandled, err := mainHandler.handleSingleRequest(ctx, &sessionObj)
		if err != nil {
			logger.L().Ctx(ctx).Error("failed to complete action", helpers.String("command", string(sessionObj.Command.CommandName)), helpers.String("wlid", sessionObj.Command.GetID()), helpers.Error(err))
			sessionObj.SetOperatorCommandStatus(ctx, utils.WithError(err))
		} else {
			if scanStatusHandled {
				logger.L().Info("Kubescape scan accepted; waiting for terminal outcome", helpers.String("command", string(sessionObj.Command.CommandName)))
			} else {
				sessionObj.SetOperatorCommandStatus(ctx, utils.WithSuccess())
				logger.L().Info("action completed successfully", helpers.String("command", string(sessionObj.Command.CommandName)), helpers.String("wlid", sessionObj.Command.GetID()))
			}
		}
	}
	span.End()
}

func (mainHandler *MainHandler) HandleSingleRequest(ctx context.Context, sessionObj *utils.SessionObj) error {
	_, err := mainHandler.handleSingleRequest(ctx, sessionObj)
	return err
}

func (mainHandler *MainHandler) handleSingleRequest(ctx context.Context, sessionObj *utils.SessionObj) (bool, error) {
	var err error
	recorder := mainHandler.workTelemetry
	if recorder == nil {
		recorder = telemetry.NewRecorder()
	}
	ctx, finish := recorder.Begin(ctx, string(sessionObj.Command.CommandName))
	defer func() { finish(err) }()
	ctx, span := otel.Tracer("").Start(ctx, "mainHandler.HandleSingleRequest")
	defer span.End()

	actionHandler := NewActionHandler(mainHandler.config, mainHandler.k8sAPI, mainHandler.ksStorageClient, sessionObj, mainHandler.commandResponseChannel, mainHandler.exporter)
	err = actionHandler.runCommand(ctx)
	return actionHandler.scanStatusHandled, err

}

func (actionHandler *ActionHandler) runCommand(ctx context.Context) error {
	sessionObj := actionHandler.sessionObj
	c := sessionObj.Command
	if pkgwlid.IsWlid(c.GetID()) {
		actionHandler.wlid = c.GetID()
	}

	// A previously accepted scan still needs its outcome reconciled, even if
	// its namespace has since been excluded from new work.
	if (c.CommandName == apis.TypeRunKubescape || c.CommandName == apis.TypeRunKubescapeJob) && pendingKubescapeScanID(sessionObj) != "" {
		return actionHandler.kubescapeScan(ctx)
	}

	// Namespace-specific work may have been queued before a filter update.
	switch c.CommandName {
	case apis.TypeScanImages, utils.CommandScanContainerProfile, apis.TypeRunKubescape, apis.TypeRunKubescapeJob:
		namespace := pkgwlid.GetNamespaceFromWlid(actionHandler.wlid)
		if namespace == "" {
			if pod, ok := c.Args[utils.ArgsPod].(*corev1.Pod); ok && pod != nil {
				namespace = pod.Namespace
			}
		}
		if c.CommandName == utils.CommandScanContainerProfile {
			targetNamespace, _ := c.Args[utils.ArgsNamespace].(string)
			if filterNamespace := utils.ContainerProfileFilterNamespace(actionHandler.wlid, targetNamespace); filterNamespace != "" {
				namespace = filterNamespace
			}
		}
		if namespace != "" && actionHandler.config.SkipNamespace(namespace) {
			return nil
		}
	}

	switch c.CommandName {
	case apis.TypeScanImages:
		return actionHandler.scanImage(ctx)
	case utils.CommandScanContainerProfile:
		return actionHandler.scanContainerProfile(ctx)
	case apis.TypeRunKubescape, apis.TypeRunKubescapeJob:
		return actionHandler.kubescapeScan(ctx)
	case apis.TypeSetKubescapeCronJob:
		return actionHandler.setKubescapeCronJob(ctx)
	case apis.TypeUpdateKubescapeCronJob:
		return actionHandler.updateKubescapeCronJob(ctx)
	case apis.TypeDeleteKubescapeCronJob:
		return actionHandler.deleteKubescapeCronJob(ctx)
	case apis.TypeSetVulnScanCronJob:
		return actionHandler.setVulnScanCronJob(ctx)
	case apis.TypeUpdateVulnScanCronJob:
		return actionHandler.updateVulnScanCronJob(ctx)
	case apis.TypeDeleteVulnScanCronJob:
		return actionHandler.deleteVulnScanCronJob(ctx)
	case apis.TypeScanRegistryV2:
		return actionHandler.scanRegistriesV2AndUpdateStatus(ctx)
	case apis.TypeOperatorAction:
		return actionHandler.handleOperatorAction(ctx)
	default:
		logger.L().Ctx(ctx).Error(fmt.Sprintf("Command %s not found", c.CommandName))
	}
	return nil
}

// HandleScopedRequest handle a request of a scope e.g. all workloads in a namespace
func (mainHandler *MainHandler) HandleScopedRequest(ctx context.Context, sessionObj *utils.SessionObj) {
	ctx, span := otel.Tracer("").Start(ctx, "mainHandler.HandleScopedRequest")
	defer span.End()

	if sessionObj.Command.GetID() == "" {
		logger.L().Ctx(ctx).Error("Received empty id")
		return
	}

	podLabels := sessionObj.Command.GetLabels()
	fieldSelector := sessionObj.Command.GetFieldSelector()
	namespaces, err := mainHandler.getNamespaces(ctx, sessionObj)
	if err != nil {
		logger.L().Ctx(ctx).Error("failed to list namespaces", helpers.Error(err))
		sessionObj.SetOperatorCommandStatus(ctx, utils.WithError(err))
		return
	}

	info := fmt.Sprintf("%s: id: '%s', namespaces: '%v', labels: '%v', fieldSelector: '%v'", sessionObj.Command.CommandName, sessionObj.Command.GetID(), namespaces, podLabels, fieldSelector)
	logger.L().Info(info)

	listOptions := metav1.ListOptions{}
	if len(podLabels) > 0 {
		set := labels.Set(podLabels)
		listOptions.LabelSelector = k8sinterface.SelectorToString(set)
	}
	if len(fieldSelector) > 0 {
		set := labels.Set(fieldSelector)
		listOptions.FieldSelector = k8sinterface.SelectorToString(set)
	}

	errors := mapset.NewSet[error]()

	for _, ns := range namespaces {
		if mainHandler.config.SkipNamespace(ns) {
			continue
		}

		if err := pager.New(func(ctx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
			return mainHandler.k8sAPI.KubernetesClient.CoreV1().Pods(ns).List(ctx, opts)
		}).EachListItem(ctx, listOptions, func(obj runtime.Object) error {
			pod := obj.(*corev1.Pod)
			podId := pkgwlid.GetWLID(mainHandler.config.ClusterName(), pod.GetNamespace(), "pod", pod.GetName())
			cmd := sessionObj.Command.DeepCopy()

			var err error
			if pkgwlid.IsWlid(podId) {
				cmd.Wlid = podId
				err = pkgwlid.IsWlidValid(cmd.Wlid)
			} else {
				err = fmt.Errorf("unknown id")
			}

			// clean all scope request parameters
			cmd.WildWlid = ""
			cmd.Designators = make([]identifiers.PortalDesignator, 0)

			// send specific command to the channel
			newSessionObj := utils.NewSessionObj(ctx, mainHandler.config, cmd, sessionObj.JobID, "")

			if err != nil {
				err := fmt.Errorf("invalid: %s, id: '%s'", err.Error(), newSessionObj.Command.GetID())
				logger.L().Ctx(ctx).Error(err.Error())
				errors.Add(err)
				return nil
			}

			logger.L().Info("triggering", helpers.String("id", newSessionObj.Command.GetID()))
			if err := mainHandler.HandleSingleRequest(ctx, newSessionObj); err != nil {
				logger.L().Ctx(ctx).Error("failed to complete action", helpers.String("command", string(sessionObj.Command.CommandName)), helpers.String("wlid", sessionObj.Command.GetID()), helpers.Error(err))
				errors.Add(err)
				return nil
			}
			logger.L().Info("action completed successfully", helpers.String("command", string(sessionObj.Command.CommandName)), helpers.String("wlid", sessionObj.Command.GetID()))
			return nil
		}); err != nil {
			logger.L().Ctx(ctx).Warning(err.Error())
			errors.Add(err)
		}
	}

	if errors.Cardinality() > 0 {
		sessionObj.SetOperatorCommandStatus(ctx, utils.WithMultipleErrors(errors.ToSlice()))
	} else {
		sessionObj.SetOperatorCommandStatus(ctx, utils.WithSuccess())
	}
}

// HandleImageScanningScopedRequest submits image scans for the requested scope.
func (mainHandler *MainHandler) HandleImageScanningScopedRequest(ctx context.Context, sessionObj *utils.SessionObj) {
	_ = mainHandler.handleImageScanningScopedRequest(ctx, sessionObj)
}

func (mainHandler *MainHandler) handleImageScanningScopedRequest(ctx context.Context, sessionObj *utils.SessionObj) error {
	ctx, span := otel.Tracer("").Start(ctx, "mainHandler.HandleImageScanningScopedRequest")
	defer span.End()

	if sessionObj.Command.GetID() == "" {
		logger.L().Ctx(ctx).Error("Received empty id")
		return errors.New("empty image scan ID")
	}

	lbls := sessionObj.Command.GetLabels()
	fields := sessionObj.Command.GetFieldSelector()
	namespaces, err := mainHandler.getNamespaces(ctx, sessionObj)
	if err != nil {
		logger.L().Ctx(ctx).Error("failed to list namespaces", helpers.Error(err))
		return errors.Join(err, sessionObj.SetOperatorCommandStatus(ctx, utils.WithError(err)))
	}

	info := fmt.Sprintf("%s: id: '%s', namespaces: '%v', labels: '%v', fieldSelector: '%v'", sessionObj.Command.CommandName, sessionObj.Command.GetID(), namespaces, lbls, fields)
	logger.L().Info(info)

	listOptions := metav1.ListOptions{
		LabelSelector: k8sinterface.SelectorToString(lbls),
		FieldSelector: k8sinterface.SelectorToString(fields),
	}

	failures := mapset.NewSet[error]()
	slugs := map[string]bool{}

	for _, ns := range namespaces {
		if mainHandler.config.SkipNamespace(ns) {
			continue
		}
		if err := pager.New(func(ctx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
			return mainHandler.k8sAPI.KubernetesClient.CoreV1().Pods(ns).List(ctx, opts)
		}).EachListItem(ctx, listOptions, func(obj runtime.Object) error {
			pod := obj.(*corev1.Pod)
			if pod.Status.Phase != corev1.PodRunning {
				// skip non-running pods, for some reason the list includes non-running pods
				return nil
			}
			// need to set APIVersion and Kind before unstructured conversion, preparing for instanceID extraction
			pod.APIVersion = "v1"
			pod.Kind = "Pod"

			instanceIDs, err := instanceidhandlerv1.GenerateInstanceIDFromRuntimeObj(pod, mainHandler.config.ExcludeJsonPaths())
			if err != nil {
				logger.L().Ctx(ctx).Error("failed to generate instance ID for pod", helpers.String("pod", pod.GetName()), helpers.String("namespace", pod.GetNamespace()), helpers.Error(err))
				return nil
			}

			// for naked pods, only handle if pod is older than guard time
			if !utils.PodHasParent(pod) && time.Now().Before(pod.CreationTimestamp.Add(mainHandler.config.GuardTime())) {
				logger.L().Debug("naked pod younger than guard time detected, skipping scan", helpers.String("pod", pod.GetName()), helpers.String("namespace", pod.GetNamespace()), helpers.String("creationTimestamp", pod.CreationTimestamp.String()))
				return nil
			}
			for _, instanceID := range instanceIDs {
				s, _ := instanceID.GetSlug(false)
				if ok := slugs[s]; ok {
					// slug already scanned, there is no need to scan again in this request
					continue
				}

				// get container data
				// Owner resolution uses KubernetesApi.Context for recursive GETs.
				// Keep the deadline local to this lookup, never the shared client.
				ownerAPI := *mainHandler.k8sAPI
				ownerCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				ownerAPI.Context = ownerCtx
				containerData, err := utils.PodToContainerData(&ownerAPI, pod, instanceID, mainHandler.config.ClusterName())
				if err != nil && ownerCtx.Err() != nil {
					err = ownerCtx.Err()
				}
				cancel()
				if err != nil {
					// A running pod may still have containers without an image.
					// Other failures, including owner lookups, need a retry.
					if !errors.Is(err, utils.ErrImageUnavailable) {
						failures.Add(err)
					}
					continue
				}

				if profile := utils.GetContainerProfileForRelevancyScan(ctx, mainHandler.ksStorageClient, s, ns); profile != nil {
					cmd := utils.GetContainerProfileScanCommand(profile, pod)

					// send specific command to the channel
					newSessionObj := utils.NewSessionObj(ctx, mainHandler.config, cmd, sessionObj.JobID, "")
					logger.L().Info("triggering container profile scan", helpers.String("wlid", cmd.Wlid), helpers.String("name", profile.Name), helpers.String("namespace", profile.Namespace))
					if err := mainHandler.HandleSingleRequest(ctx, newSessionObj); err != nil {
						logger.L().Error("failed to complete action", helpers.Error(err), helpers.String("id", newSessionObj.Command.GetID()), helpers.String("name", profile.Name), helpers.String("namespace", profile.Namespace))
						failures.Add(err)
						continue
					}
					logger.L().Info("action completed successfully", helpers.String("name", profile.Name), helpers.String("namespace", profile.Namespace))
					slugs[s] = true
				} else {
					// set scanning command
					cmd := &apis.Command{
						Wlid:        containerData.Wlid,
						CommandName: apis.TypeScanImages,
						Args: map[string]interface{}{
							utils.ArgsContainerData: containerData,
							utils.ArgsPod:           pod,
						},
					}
					// send specific command to the channel
					newSessionObj := utils.NewSessionObj(ctx, mainHandler.config, cmd, sessionObj.JobID, "")
					logger.L().Info("triggering scan image", helpers.String("id", newSessionObj.Command.GetID()), helpers.String("slug", s), helpers.String("containerName", containerData.ContainerName), helpers.String("imageTag", containerData.ImageTag), helpers.String("imageID", containerData.ImageID))

					if err := mainHandler.HandleSingleRequest(ctx, newSessionObj); err != nil {
						logger.L().Error("failed to complete action", helpers.Error(err), helpers.String("id", newSessionObj.Command.GetID()), helpers.String("slug", s), helpers.String("containerName", containerData.ContainerName), helpers.String("imageTag", containerData.ImageTag), helpers.String("imageID", containerData.ImageID))
						failures.Add(err)
						continue
					}
					logger.L().Info("action completed successfully", helpers.String("id", newSessionObj.Command.GetID()), helpers.String("slug", s), helpers.String("containerName", containerData.ContainerName), helpers.String("imageTag", containerData.ImageTag), helpers.String("imageID", containerData.ImageID))
					slugs[s] = true
				}
			}
			return nil
		}); err != nil {
			logger.L().Ctx(ctx).Error("failed to list pods", helpers.String("namespace", ns), helpers.Error(err))
			failures.Add(err)
			continue
		}
	}

	if failures.Cardinality() > 0 {
		errs := failures.ToSlice()
		statusErr := sessionObj.SetOperatorCommandStatus(ctx, utils.WithMultipleErrors(errs))
		return errors.Join(append(errs, statusErr)...)
	}
	return sessionObj.SetOperatorCommandStatus(ctx, utils.WithSuccess())
}

func (mainHandler *MainHandler) getNamespaces(ctx context.Context, sessionObj *utils.SessionObj) ([]string, error) {
	var namespaces []string
	if sessionObj != nil && sessionObj.Command != nil {
		if len(sessionObj.Command.Designators) > 0 {
			for desiIdx := range sessionObj.Command.Designators {
				if ns, ok := sessionObj.Command.Designators[desiIdx].Attributes[identifiers.AttributeNamespace]; ok && ns != "" {
					namespaces = append(namespaces, ns)
				}
			}
			if len(namespaces) == 0 {
				if ns := pkgwlid.GetNamespaceFromWlid(sessionObj.Command.Wlid); ns != "" {
					namespaces = append(namespaces, ns)
				}
			}
		} else {
			// A cluster-wide request has no namespace in its ID. Leaving the list empty makes every
			// namespace be listed below, so each one is filtered and looked up on its own instead of
			// as "".
			if ns := pkgwlid.GetNamespaceFromWlid(sessionObj.Command.GetID()); ns != "" {
				namespaces = append(namespaces, ns)
			}
		}
	}
	if len(namespaces) > 1 {
		seen := make(map[string]bool, len(namespaces))
		dedup := make([]string, 0, len(namespaces))
		for _, ns := range namespaces {
			if !seen[ns] {
				seen[ns] = true
				dedup = append(dedup, ns)
			}
		}
		namespaces = dedup
	}
	if len(namespaces) == 0 {
		namespacesList, err := mainHandler.k8sAPI.KubernetesClient.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		for _, ns := range namespacesList.Items {
			namespaces = append(namespaces, ns.GetName())
		}
	}
	return namespaces, nil
}

// HandlePostmanRequest Parse received commands and run the command
func (mainHandler *MainHandler) StartupTriggerActions(ctx context.Context, actions []apis.Command) {

	for i := range actions {
		go func(index int) {
			waitFunc := isActionNeedToWait(actions[index])
			waitFunc(mainHandler.config)
			sessionObj := utils.NewSessionObj(ctx, mainHandler.config, &actions[index], "", "")
			l := utils.Job{}
			l.SetContext(ctx)
			l.SetObj(*sessionObj)
			if err := mainHandler.eventWorkerPool.Invoke(l); err != nil {
				logger.L().Ctx(ctx).Error("failed to invoke job", helpers.String("wlid", actions[index].GetID()), helpers.String("command", fmt.Sprintf("%v", actions[index].CommandName)), helpers.String("args", fmt.Sprintf("%v", actions[index].Args)), helpers.Error(err))
			}
		}(i)
	}
}

func (mainHandler *MainHandler) EventWorkerPool() *ants.PoolWithFunc {
	return mainHandler.eventWorkerPool
}

func (mainHandler *MainHandler) SendReports(ctx context.Context, period time.Duration) {
	if ctx.Err() != nil {
		return
	}
	// Match the backend's skip semantics before collecting any report metadata.
	if boolutils.StringToBool(os.Getenv(versioncheck.SKIP_VERSION_CHECK_ENV)) ||
		boolutils.StringToBool(os.Getenv(versioncheck.SKIP_VERSION_CHECK_DEPRECATED_ENV)) {
		return
	}
	buildNumber := versioncheck.BuildNumber
	for {
		if ctx.Err() != nil {
			return
		}
		err := mainHandler.sendDailyReport(ctx, buildNumber)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			logger.L().Ctx(ctx).Error("failed to send daily report", helpers.Error(err))
		}
		timer := time.NewTimer(period)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func GetStartupActions(config config.IConfig) []apis.Command {
	return []apis.Command{
		{
			CommandName: apis.TypeRunKubescape,
			WildWlid:    pkgwlid.GetK8sWLID(config.ClusterName(), "", "", ""),
			Args: map[string]interface{}{
				utils.KubescapeScanV1: utilsmetav1.PostScanRequest{
					HostScanner: boolutils.BoolPointer(false),
					TargetType:  v1.KindFramework,
					TargetNames: utils.FrameworksOrDefault(config.DefaultFrameworks(), utils.NativeDefaultFrameworks),
				},
			},
		},
	}
}
