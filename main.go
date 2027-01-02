package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/utils-k8s-go/probes"
	beUtils "github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/go-logger/otelsetup"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/pkg/cloudmetadata"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	"github.com/kubescape/node-agent/pkg/watcher/dynamicwatcher"
	admissioncel "github.com/kubescape/operator/admission/cel"
	exporters "github.com/kubescape/operator/admission/exporter"
	rulebindingcachev1 "github.com/kubescape/operator/admission/rulebinding/cache"
	celrules "github.com/kubescape/operator/admission/rules/cel"
	"github.com/kubescape/operator/admission/rulesupdate"
	"github.com/kubescape/operator/admission/ruleswatcher"
	"github.com/kubescape/operator/admission/webhook"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/mainhandler"
	"github.com/kubescape/operator/nodeagentautoscaler"
	"github.com/kubescape/operator/objectcache"
	"github.com/kubescape/operator/restapihandler"
	"github.com/kubescape/operator/sandboxgateway/gatewayca"
	"github.com/kubescape/operator/sandboxgateway/trustwebhook"
	"github.com/kubescape/operator/servicehandler"
	"github.com/kubescape/operator/telemetry"
	"github.com/kubescape/operator/utils"
	"github.com/kubescape/operator/watcher"
	kssc "github.com/kubescape/storage/pkg/generated/clientset/versioned"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	restclient "k8s.io/client-go/rest"
)

//go:generate swagger generate spec -o ./docs/swagger.yaml
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	flag.Parse()

	isReadinessReady := false
	go probes.InitReadinessV1(&isReadinessReady)

	clusterConfig, err := config.LoadClusterConfig()
	if err != nil {
		logger.L().Ctx(ctx).Fatal("load clusterData error", helpers.Error(err))
	}

	components, err := config.LoadCapabilitiesConfig("/etc/config")
	if err != nil {
		logger.L().Ctx(ctx).Fatal("load components error", helpers.Error(err))
	}

	var credentials *beUtils.Credentials
	if credentials, err = beUtils.LoadCredentialsFromFile("/etc/credentials"); err != nil {
		// Missing credentials are reported after provider and logger initialization.
		credentials = &beUtils.Credentials{}
	}

	cfg, err := config.LoadConfig("/etc/config")
	if err != nil {
		logger.L().Ctx(ctx).Fatal("load config error", helpers.Error(err))
	}

	// wrapper for all configs
	operatorConfig, err := config.NewOperatorConfig(components, clusterConfig, credentials, cfg)
	if err != nil {
		logger.L().Ctx(ctx).Fatal("initialize operator config error", helpers.Error(err))
	}
	validationErr := config.ValidateConfig(operatorConfig)

	apiURL := components.Configurations.Server.DiscoveryURL
	if value, ok := os.LookupEnv("API_URL"); ok {
		apiURL = value
	}
	enabled, discoveryErr := telemetry.ConfigureEndpoint(ctx, apiURL)
	shutdown, telemetryErr := telemetry.Init(ctx, otelsetup.ProviderConfig{
		ServiceName: "operator", ServiceVersion: os.Getenv("RELEASE"),
		AccountID: operatorConfig.AccountID(), AccessKey: operatorConfig.AccessKey(),
		ClusterName: operatorConfig.ClusterName(), Namespace: operatorConfig.Namespace(),
		NodeName: os.Getenv("NODE_NAME"), PodName: os.Getenv("POD_NAME"),
	}, enabled)
	logger.InitDefaultLogger()
	if validationErr != nil {
		logger.L().Ctx(ctx).Error("validate config error", helpers.Error(validationErr))
	}
	if enabled && credentials.AccessKey == "" {
		logger.L().Warning("operational telemetry has no access key; authenticated backends may reject export")
	}
	if discoveryErr != nil {
		logger.L().Warning("operational telemetry discovery unavailable; continuing")
	}
	if telemetryErr != nil {
		logger.L().Warning("operational telemetry initialization failed; continuing")
	}
	if shutdown != nil {
		defer func() {
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = shutdown(flushCtx)
		}()
	}

	displayBuildTag()
	initHttpHandlers(operatorConfig)
	k8sApi := k8sinterface.NewKubernetesApi()
	restclient.SetDefaultWarningHandler(restclient.NoWarnings{})
	if cfg.NamespaceFilterConfigMapName != "" {
		filterWatcher, err := watcher.NewNamespaceFilterWatcher(k8sApi.KubernetesClient, operatorConfig, cfg.NamespaceFilterConfigMapName)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("initialize namespace filter watcher", helpers.Error(err))
		}
		watcherDone := make(chan struct{})
		go func() { defer close(watcherDone); filterWatcher.Run(ctx) }()
		defer func() { stop(); <-watcherDone }()
		if err := filterWatcher.WaitForReady(ctx); err != nil {
			return
		}
	}
	k8sConfig := k8sApi.K8SConfig
	// force GRPC
	k8sConfig.AcceptContentTypes = "application/vnd.kubernetes.protobuf"
	k8sConfig.ContentType = "application/vnd.kubernetes.protobuf"
	ksStorageClient, err := kssc.NewForConfig(k8sConfig)
	if err != nil {
		logger.L().Ctx(ctx).Fatal("unable to initialize the storage client", helpers.Error(err))
	}

	kubernetesCache := objectcache.NewKubernetesCache(k8sApi)

	// Creating the ObjectCache using KubernetesCache
	objectCache := objectcache.NewObjectCache(kubernetesCache)

	if components.ServiceScanConfig.Enabled {
		logger.L().Info("service discovery enabled and started with interval: ", helpers.String("interval", components.ServiceScanConfig.Interval.String()))
		go servicehandler.DiscoveryServiceHandler(ctx, k8sApi, components.ServiceScanConfig.Interval)
	}

	if cfg.RulesUpdateConfig.Enabled {
		rulesUpdater := rulesupdate.NewRulesUpdator(ctx, k8sApi, cfg.RulesUpdateConfig)
		rulesUpdater.Start()
	}

	var cloudMetadata *armotypes.CloudMetadata
	nodeName := os.Getenv("NODE_NAME")
	cloudMetadata, err = cloudmetadata.GetCloudMetadata(ctx, k8sApi, nodeName)
	if err != nil {
		logger.L().Ctx(ctx).Error("error getting cloud metadata", helpers.Error(err))
	} else {
		logger.L().Ctx(ctx).Info("cloud metadata retrieved successfully", helpers.Interface("cloudMetadata", cloudMetadata))
	}

	clusterUID := utils.GetClusterUID(k8sApi.GetKubernetesClient())

	var exporter exporters.Exporter
	if exporterConfig := operatorConfig.HttpExporterConfig(); exporterConfig != nil {
		exporter, err = exporters.InitHTTPExporter(*exporterConfig, operatorConfig.ClusterName(), cloudMetadata, clusterUID)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("failed to initialize HTTP exporter", helpers.Error(err))
		}
	} else {
		exporter = exporters.MockExporter{}
	}

	// setup main handler
	mainHandler := mainhandler.NewMainHandler(operatorConfig, k8sApi, exporter, ksStorageClient)

	if err := mainhandler.MigrateScheduleCronJobs(ctx, k8sApi, operatorConfig.Namespace()); err != nil {
		logger.L().Ctx(ctx).Warning("some schedules still post to the trigger endpoint", helpers.Error(err))
	}

	apiAuth, err := restapihandler.NewAPIAuth(ctx, k8sApi.KubernetesClient)
	if err != nil {
		logger.L().Ctx(ctx).Fatal("API auth setup failed", helpers.Error(err))
	}

	go func() { // open a REST API connection listener
		restAPIHandler := restapihandler.NewHTTPHandler(mainHandler.EventWorkerPool(), operatorConfig)
		if err := restAPIHandler.SetupHTTPListener(cfg.RestAPIBindAddress, cfg.RestAPIPort, apiAuth); err != nil {
			logger.L().Ctx(ctx).Fatal(err.Error(), helpers.Error(err))
		}
	}()

	if components.Components.ServiceDiscovery.Enabled {
		logger.L().Info("triggering a full kubescapeScan on startup",
			helpers.Interface("defaultFrameworks", operatorConfig.DefaultFrameworks()),
			helpers.Interface("effectiveFrameworks", utils.FrameworksOrDefault(operatorConfig.DefaultFrameworks(), utils.NativeDefaultFrameworks)),
		)
		go mainHandler.StartupTriggerActions(ctx, mainhandler.GetStartupActions(operatorConfig))
	}

	// When continuous scanning is disabled, publish readiness now. When it is
	// enabled, delay readiness until SetupContinuousScanning succeeds so a pod
	// with invalid matching rules cannot report ready while terminating.
	if !operatorConfig.ContinuousScanEnabled() {
		isReadinessReady = true
	}

	// wait for requests to come from the websocket or from the REST API
	go mainHandler.HandleCommandResponse(ctx)
	mainHandler.HandleWatchers(ctx)

	if operatorConfig.ContinuousScanEnabled() {
		err := mainHandler.SetupContinuousScanning(ctx)
		if err != nil {
			logger.L().Ctx(ctx).Fatal(err.Error(), helpers.Error(err))
		}
		logger.L().Info("set up cont scanning service")
		isReadinessReady = true
	}

	// Start node agent autoscaler if enabled
	autoscalerConfig := operatorConfig.NodeAgentAutoscalerConfig()
	if autoscalerConfig.Enabled {
		// Get operator deployment name from config, fall back to "operator" if empty
		operatorDeploymentName := autoscalerConfig.OperatorDeploymentName
		if operatorDeploymentName == "" {
			operatorDeploymentName = "operator"
		}
		autoscaler, err := nodeagentautoscaler.NewAutoscaler(
			k8sApi.KubernetesClient,
			autoscalerConfig,
			operatorConfig.Namespace(),
			operatorDeploymentName,
		)
		if err != nil {
			logger.L().Ctx(ctx).Fatal("failed to initialize node agent autoscaler", helpers.Error(err))
		}
		go autoscaler.Start(ctx)
	}

	var gatewayCA *gatewayca.Store
	if operatorConfig.SandboxGatewayEnabled() {
		gatewayCA = gatewayca.NewStore(nil)
		go runSandboxGatewayCA(ctx, k8sApi.KubernetesClient, operatorConfig, gatewayCA, stop)
		if !operatorConfig.AdmissionControllerEnabled() {
			logger.L().Ctx(ctx).Warning("the sandbox trust webhook is served by the admission server; enable the admissionController capability")
		}
	}

	if operatorConfig.AdmissionControllerEnabled() {
		serverContext, serverCancel := context.WithCancel(ctx)

		addr := ":8443"

		// CEL engine for admission rule evaluation
		celEngine, err := admissioncel.NewAdmissionCEL()
		if err != nil {
			logger.L().Ctx(ctx).Fatal("failed to create admission CEL engine", helpers.Error(err))
		}

		// CRD-backed rule creator (replaces hardcoded R2000/R2001)
		celRuleCreator := celrules.NewCelRuleCreator(celEngine)

		// Create watchers
		dWatcher := dynamicwatcher.NewWatchHandler(k8sApi, ksStorageClient.SpdxV1beta1(), operatorConfig.SkipNamespace)

		// create ruleBinding cache with injected rule creator
		ruleBindingCache := rulebindingcachev1.NewCache(k8sApi, celRuleCreator, operatorConfig.RulesUpdateEnabled(), cfg.RulesUpdateConfig.ExcludeClusterObjects)
		ruleBindingCache.Start(ctx)
		dWatcher.AddAdaptor(ruleBindingCache)

		// Rules watcher — syncs k8s-admission rules from CRDs to the creator
		rulesWatcher := ruleswatcher.NewRulesWatcher(k8sApi, celRuleCreator, ruleBindingCache)
		dWatcher.AddAdaptor(rulesWatcher)

		ruleBindingNotify := make(chan rulebindingmanager.RuleBindingNotify, 100)
		ruleBindingCache.AddNotifier(&ruleBindingNotify)

		admissionValidator := webhook.NewAdmissionValidator(k8sApi, objectCache, exporter, ruleBindingCache)
		admissionValidator.SetKindAcceptor(celRuleCreator)
		admissionValidator.Start(serverContext)

		trustRoutes := sandboxTrustRoutes(serverContext, k8sApi, operatorConfig, gatewayCA)
		admissionController := webhook.New(addr, "/etc/certs/tls.crt", "/etc/certs/tls.key", runtime.NewScheme(), admissionValidator, ruleBindingCache, trustRoutes...)
		go func() {
			defer func() {
				serverCancel()
			}()
			err := admissionController.Run(serverContext)
			handleServerExit(serverContext, "admission server", err, stop)
		}()

		dWatcher.Start(ctx)
		defer dWatcher.Stop(ctx)
	}

	if logger.L().GetLevel() == helpers.DebugLevel.String() {
		go func() {
			// start pprof server -> https://pkg.go.dev/net/http/pprof
			logger.L().Info("starting pprof server", helpers.String("port", "6060"))
			logger.L().Error(http.ListenAndServe(":6060", nil).Error())
		}()
	}

	// send reports every 24 hours
	go mainHandler.SendReports(ctx, 24*time.Hour)

	// Wait for shutdown signal
	<-ctx.Done()
	if !mainHandler.WaitForWatchers(6 * time.Second) {
		logger.L().Warning("timed out waiting for watchers to shut down")
	}
}

// displayBuildTag logs the running image version from the RELEASE environment variable.
func displayBuildTag() {
	logger.L().Info("Image version", helpers.String("version", os.Getenv("RELEASE")))
}

func initHttpHandlers(config config.IConfig) {
	mainhandler.KubescapeHttpClient = utils.InitHttpClient(config.KubescapeURL())
	mainhandler.VulnScanHttpClient = utils.InitHttpClient(config.KubevulnURL())
}

// sandboxTrustRoutes starts the trust webhook's caches and returns its route, or none when the capability is off.
func sandboxTrustRoutes(ctx context.Context, k8sApi *k8sinterface.KubernetesApi, operatorConfig *config.OperatorConfig, ca *gatewayca.Store) []webhook.Route {
	if !operatorConfig.SandboxGatewayEnabled() || ca == nil {
		return nil
	}
	settings, err := trustSettings(operatorConfig.SandboxGatewayConfig().TrustWebhook)
	if errors.Is(err, errTrustWebhookOff) {
		logger.L().Ctx(ctx).Error("sandbox trust webhook not served", helpers.Error(err))
		return nil
	}
	if err != nil {
		// Only the second port is dropped: without the webhook, new pods would get no trust preparation at all.
		logger.L().Ctx(ctx).Error("sandbox trust webhook: gatewayHandoffPort ignored", helpers.Error(err))
	}
	settings.Namespace = operatorConfig.Namespace()
	source := trustwebhook.NewClusterSource(k8sApi.KubernetesClient, k8sApi.DynamicClient, settings.BundleConfigMap, settings.BundleKey, 10*time.Minute)
	source.Start(ctx)
	source.SyncBundles(ctx, ca.Bundle, 30*time.Second)
	trustwebhook.StartReporter(ctx, k8sApi.KubernetesClient, 10*time.Minute)
	trustwebhook.LogStartup(settings)
	return []webhook.Route{{Path: trustwebhook.Path, Handler: trustwebhook.NewHandler(settings, source).RequireRoots(ca.RequiredRoots).WriteBundle(ca.Bundle)}}
}

var errTrustWebhookOff = errors.New("initImage, bundleConfigMap, bundleKey and a valid gatewayPort are required")

// trustSettings returns the webhook's settings. errTrustWebhookOff: none. Another error: a gatewayHandoffPort that is
// out of range or equal to gatewayPort, left out of the settings.
func trustSettings(tw config.SandboxTrustWebhookConfig) (trustwebhook.Settings, error) {
	if tw.InitImage == "" || tw.BundleConfigMap == "" || tw.BundleKey == "" || tw.GatewayPort < 1 || tw.GatewayPort > 65535 {
		return trustwebhook.Settings{}, errTrustWebhookOff
	}
	s := trustwebhook.Settings{BundleConfigMap: tw.BundleConfigMap, BundleKey: tw.BundleKey, InitImage: tw.InitImage, NSSInitImage: tw.NSSInitImage, GatewayPort: tw.GatewayPort}
	if tw.GatewayHandoffPort < 0 || tw.GatewayHandoffPort > 65535 || tw.GatewayHandoffPort == tw.GatewayPort {
		return s, fmt.Errorf("gatewayHandoffPort %d must be 0 or a port other than gatewayPort %d", tw.GatewayHandoffPort, tw.GatewayPort)
	}
	s.HandoffPort = tw.GatewayHandoffPort
	return s, nil
}

// runSandboxGatewayCA serves node intermediates to the sandbox gateway; a listener failure stops the operator, like the admission server.
func runSandboxGatewayCA(ctx context.Context, client kubernetes.Interface, operatorConfig *config.OperatorConfig, store *gatewayca.Store, stop func()) {
	gw := operatorConfig.SandboxGatewayConfig()
	ns := operatorConfig.Namespace()
	cfg := gatewayca.Config{
		Namespace: ns,
		Gateway:   gatewayca.GatewayIdentity{Namespace: ns, ServiceAccount: gw.ServiceAccount, DaemonSet: gw.DaemonSet},
		Addr:      ":" + strconv.Itoa(gw.IssuerPort),
		ServiceNames: []string{
			gw.ServiceName + "." + ns + ".svc",
			gw.ServiceName + "." + ns + ".svc.cluster.local",
		},
		IntermediateTTL: gw.IntermediateTTL,
		Policy:          gatewayca.Policy{RootTTL: gw.RootTTL, RotateBefore: gw.RootRotateBefore, Overlap: gw.RootOverlap},
		MinInterval:     30 * time.Second,
		SourceLimit:     gatewayca.SourceLimit{PerSecond: gw.IssuerSourceRate, Burst: gw.IssuerSourceBurst, MaxSources: gw.IssuerMaxSources},
		NextRootGrace:   gw.RootNextGrace,
		Refresh:         time.Minute,
	}
	handleServerExit(ctx, "sandbox gateway CA", gatewayca.Run(ctx, client, cfg, store, time.Minute), stop)
}

// Runtime server failure cancels main so deferred provider flushing can run.
// Cancellation and normal HTTP close are expected shutdown outcomes.
func handleServerExit(ctx context.Context, server string, err error, stop func()) {
	if ctx.Err() != nil || errors.Is(err, http.ErrServerClosed) {
		return
	}
	logger.L().Ctx(ctx).Error(server+" stopped", helpers.Error(err))
	stop()
}
