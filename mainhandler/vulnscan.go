package mainhandler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/armosec/registryx/common"

	"github.com/armosec/armoapi-go/apis"
	apitypes "github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/armosec/registryx/interfaces"
	"github.com/armosec/registryx/registryclients"
	"github.com/armosec/utils-go/httputils"
	"github.com/armosec/utils-k8s-go/armometadata"
	pkgwlid "github.com/armosec/utils-k8s-go/wlid"
	"github.com/distribution/reference"
	"github.com/google/uuid"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/cloudsupport"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/registrylisting"
	"github.com/kubescape/operator/utils"
	dockerregistry "github.com/moby/moby/api/types/registry"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/strings/slices"
)

func getAPScanURL(config config.IConfig) *url.URL {
	return &url.URL{
		Scheme: "http",
		Host:   config.KubevulnURL(),
		Path:   fmt.Sprintf("%s/%s", apis.VulnerabilityScanCommandVersion, apis.ApplicationProfileScanCommandPath),
	}
}

const (
	noImagesToScanError                    = "no images to scan"
	defaultRegistryScanDispatchConcurrency = 10
)

func getVulnScanURL(config config.IConfig) *url.URL {
	return &url.URL{
		Scheme: "http",
		Host:   config.KubevulnURL(),
		Path:   fmt.Sprintf("%s/%s", apis.VulnerabilityScanCommandVersion, apis.ContainerScanCommandPath),
	}
}

func getRegistryScanURL(config config.IConfig) *url.URL {
	return &url.URL{
		Scheme: "http",
		Host:   config.KubevulnURL(),
		Path:   fmt.Sprintf("%s/%s", apis.VulnerabilityScanCommandVersion, apis.RegistryScanCommandPath),
	}
}

// ==========================================================================================================================
// ======================================== Registry scanning ===============================================================
// ==========================================================================================================================
// sendAllImagesToRegistryScan dispatches registry image scan commands to kubevuln
// with bounded concurrency (configured via config.ConcurrencyWorkers(), defaulting
// to defaultRegistryScanDispatchConcurrency). All commands are attempted unless ctx
// is canceled, and any per-image errors are aggregated via errors.Join.
func sendAllImagesToRegistryScan(ctx context.Context, config config.IConfig, registryScanCMDList []*apis.RegistryScanCommand) error {
	if len(registryScanCMDList) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	workers := defaultRegistryScanDispatchConcurrency
	if config != nil && config.ConcurrencyWorkers() > 0 {
		workers = config.ConcurrencyWorkers()
	}
	if workers > len(registryScanCMDList) {
		workers = len(registryScanCMDList)
	}

	sem := make(chan struct{}, workers)
	errs := make([]error, len(registryScanCMDList))
	var wg sync.WaitGroup

	for i, registryScanCMD := range registryScanCMDList {
		if registryScanCMD == nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			errs[i] = err
			continue
		}
		select {
		case <-ctx.Done():
			errs[i] = ctx.Err()
			continue
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(idx int, cmd *apis.RegistryScanCommand) {
			defer wg.Done()
			defer func() { <-sem }()

			if err := sendWorkloadToRegistryScan(ctx, config, cmd); err != nil {
				logger.L().Ctx(ctx).Error("sendWorkloadToRegistryScan failed", helpers.Error(err))
				errs[idx] = err
			}
		}(i, registryScanCMD)
	}

	wg.Wait()

	if joined := errors.Join(errs...); joined != nil {
		return fmt.Errorf("sendAllImagesToRegistryScan errors: %w", joined)
	}
	return nil
}

func (actionHandler *ActionHandler) scanRegistriesV2AndUpdateStatus(ctx context.Context) error {
	ctx, span := otel.Tracer("").Start(ctx, "actionHandler.scanRegistriesV2")
	defer span.End()

	if !actionHandler.config.Components().Kubevuln.Enabled {
		return errors.New("kubevuln is not enabled")
	}

	scanTime := time.Now()
	imageRegistry, err := actionHandler.loadRegistryFromSessionObj()
	if err != nil {
		// Scheduled registry scans have no parent OperatorCommand to patch. Only
		// emit a Failed status when the registry identity is verified against
		// the schedule's operator-managed request ConfigMap annotation.
		if guid, ok := actionHandler.verifiedStandaloneRegistryGUID(ctx); ok {
			actionHandler.exporter.SendRegistryStatus(ctx, guid, apitypes.Failed, err.Error(), scanTime)
		}
		return fmt.Errorf("failed to load registry from sessionObj: %w", err)
	}

	err = actionHandler.scanRegistriesV2(ctx, imageRegistry)
	if err != nil {
		if err.Error() == noImagesToScanError { // nothing to scan
			actionHandler.exporter.SendRegistryStatus(ctx, imageRegistry.GetBase().GUID, apitypes.Completed, "", scanTime)
			return nil
		}
		actionHandler.exporter.SendRegistryStatus(ctx, imageRegistry.GetBase().GUID, apitypes.Failed, err.Error(), scanTime)
		return err
	}

	actionHandler.exporter.SendRegistryStatus(ctx, imageRegistry.GetBase().GUID, apitypes.InProgress, "", scanTime)
	return nil
}

func (actionHandler *ActionHandler) scanRegistriesV2(ctx context.Context, imageRegistry apitypes.ContainerImageRegistry) error {
	if err := actionHandler.loadRegistrySecret(ctx, imageRegistry); err != nil {
		return fmt.Errorf("failed to load secret: %w", err)
	}
	// the registryx ECR client resolves images in RegistryRegion; fill it from the URI
	// when a saved registry has none, so it matches the region the listing uses
	registrylisting.FillECRRegion(imageRegistry)

	options := &common.RegistryOptions{}
	options = options.WithSkipTLSVerify(
		actionHandler.config.RegistryScanningSkipTlsVerify()).
		WithInsecure(actionHandler.config.RegistryScanningInsecure())
	client, err := registryclients.GetRegistryClient(imageRegistry, options)
	if err != nil {
		return fmt.Errorf("failed to get registry client: %w", err)
	}
	if err := resolveRepositoriesForScan(ctx, client, imageRegistry); err != nil {
		return fmt.Errorf("failed to prepare registry scan: %w", err)
	}

	images, err := client.GetImagesToScan(ctx)
	if err != nil {
		return fmt.Errorf("failed to get registry images to scan: %w", err)
	} else if len(images) == 0 {
		return errors.New(noImagesToScanError)
	}

	registryScanCMDList, err := actionHandler.getRegistryImageScanCommands(client, imageRegistry, images)
	if err != nil {
		return fmt.Errorf("failed to get registry images scan commands: %w", err)
	}
	if err = sendAllImagesToRegistryScan(ctx, actionHandler.config, registryScanCMDList); err != nil {
		return fmt.Errorf("failed to send scan commands: %w", err)
	}

	return nil
}

// resolveRepositoriesForScan replaces the saved repository list with the registry's
// current repositories when the registry is set to scan all of them, so repositories
// created after the scan was saved are scanned too. A GitLab registry saved with no
// repositories is also listed, as before. The client holds the same registry, so
// GetImagesToScan sees the new list.
func resolveRepositoriesForScan(ctx context.Context, client interfaces.RegistryClient, imageRegistry apitypes.ContainerImageRegistry) error {
	base := imageRegistry.GetBase()
	gitlabScanAll := base.Provider == apitypes.Gitlab && len(base.Repositories) == 0
	if !base.ScanAllRepositories && !gitlabScanAll {
		return nil
	}

	repositories, err := registrylisting.ListAllRepositories(ctx, client, imageRegistry)
	if err != nil {
		return fmt.Errorf("failed to list repositories: %w", err)
	}
	base.Repositories = repositories
	return nil
}

func (actionHandler *ActionHandler) loadRegistrySecret(ctx context.Context, imageRegistry apitypes.ContainerImageRegistry) error {
	if actionHandler.sessionObj == nil || actionHandler.sessionObj.Command == nil {
		return errors.New("loadRegistrySecret: missing command in sessionObj")
	}
	secretName, ok := actionHandler.sessionObj.Command.Args[apitypes.RegistrySecretNameArgKey].(string)
	if !ok || secretName == "" {
		return fmt.Errorf("loadRegistrySecret: missing or invalid %q command arg", apitypes.RegistrySecretNameArgKey)
	}
	secret, err := actionHandler.k8sAPI.KubernetesClient.CoreV1().Secrets(actionHandler.config.Namespace()).Get(ctx, secretName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("loadRegistrySecret failed to get secret: %w", err)
	}

	var secretMap map[string]interface{}
	err = json.Unmarshal(secret.Data[apitypes.RegistryAuthFieldInSecret], &secretMap)
	if err != nil {
		return fmt.Errorf("loadRegistrySecret failed to unmarshal registry secret: %w", err)
	}
	err = imageRegistry.FillSecret(secretMap)
	if err != nil {
		return fmt.Errorf("loadRegistrySecret failed to fill registry secret: %w", err)
	}
	return nil
}

// verifiedStandaloneRegistryGUID resolves a scheduled scan's registry identity
// from the operator-managed request ConfigMap annotation identified by
// registrySecretName. Both a non-blank standalone AttributeRegistryID and a
// matching ConfigMap annotation are required so neither a caller-supplied ID
// nor an unbound legacy request after a mixed-version rewrite can attribute a
// failure to the wrong or stale registry.
func (actionHandler *ActionHandler) verifiedStandaloneRegistryGUID(ctx context.Context) (string, bool) {
	if actionHandler.sessionObj == nil || actionHandler.sessionObj.Command == nil ||
		actionHandler.k8sAPI == nil || actionHandler.k8sAPI.KubernetesClient == nil {
		return "", false
	}
	secretName, ok := actionHandler.sessionObj.Command.Args[apitypes.RegistrySecretNameArgKey].(string)
	if !ok || strings.TrimSpace(secretName) == "" {
		return "", false
	}
	rawArg, present := actionHandler.sessionObj.Command.Args[identifiers.AttributeRegistryID]
	if !present {
		return "", false
	}
	argGUID, ok := rawArg.(string)
	argGUID = strings.TrimSpace(argGUID)
	if !ok || argGUID == "" {
		return "", false
	}
	cm, err := actionHandler.k8sAPI.KubernetesClient.CoreV1().ConfigMaps(actionHandler.config.Namespace()).Get(ctx, secretName, metav1.GetOptions{})
	if err != nil {
		return "", false
	}
	trustedGUID := strings.TrimSpace(cm.Annotations[utils.RegistryGUIDAnnotation])
	if trustedGUID == "" || argGUID != trustedGUID {
		return "", false
	}
	return trustedGUID, true
}

func (actionHandler *ActionHandler) loadRegistryFromSessionObj() (apitypes.ContainerImageRegistry, error) {
	if actionHandler.sessionObj == nil || actionHandler.sessionObj.Command == nil {
		return nil, errors.New("scanRegistriesV2: missing command in sessionObj")
	}
	regInfo, ok := actionHandler.sessionObj.Command.Args[apitypes.RegistryInfoArgKey].(map[string]interface{})
	if !ok || regInfo == nil {
		return nil, fmt.Errorf("scanRegistriesV2: missing or invalid %q command arg", apitypes.RegistryInfoArgKey)
	}
	regInfoBytes, err := json.Marshal(regInfo)
	if err != nil {
		return nil, fmt.Errorf("scanRegistriesV2 failed to marshal command arg: %w", err)
	}
	imageRegistry, err := safeUnmarshalRegistry(regInfoBytes)
	if err != nil {
		return nil, fmt.Errorf("scanRegistriesV2 failed to unmarshal command: %w", err)
	}
	return imageRegistry, nil
}

// safeUnmarshalRegistry validates the registry provider before delegating to
// armotypes.UnmarshalRegistry, which panics if the provider is missing,
// unsupported, or maps to a nil constructor in RegistryTypeMap.
func safeUnmarshalRegistry(payload []byte) (apitypes.ContainerImageRegistry, error) {
	var providerHolder struct {
		Provider string `json:"provider"`
	}
	if err := json.Unmarshal(payload, &providerHolder); err != nil {
		return nil, err
	}
	provider := providerHolder.Provider
	if strings.TrimSpace(provider) == "" {
		return nil, errors.New("missing registry provider")
	}
	// Match the exact untrimmed value passed to armotypes.UnmarshalRegistry,
	// which indexes RegistryTypeMap without trimming whitespace.
	ctor, ok := apitypes.RegistryTypeMap[apitypes.RegistryProvider(provider)]
	if !ok || ctor == nil {
		return nil, fmt.Errorf("unsupported registry provider %q", provider)
	}
	return apitypes.UnmarshalRegistry(payload)
}

func (actionHandler *ActionHandler) getRegistryImageScanCommands(client interfaces.RegistryClient, imageRegistry apitypes.ContainerImageRegistry, images map[string]string) ([]*apis.RegistryScanCommand, error) {
	scanID := uuid.NewString()
	imagesCount := len(images)
	registryScanCMDList := make([]*apis.RegistryScanCommand, 0, imagesCount)
	for image, tag := range images {
		repository := image
		parts := strings.SplitN(image, "/", 2)
		if len(parts) > 1 {
			repository = parts[1]
		}
		registryScanCommand := &apis.ImageScanParams{
			ParentJobID: actionHandler.sessionObj.JobID,
			JobID:       uuid.NewString(),
			ImageTag:    image + ":" + tag,
			Session:     apis.SessionChain{ActionTitle: "vulnerability-scan", JobIDs: make([]string, 0), Timestamp: actionHandler.sessionObj.Timestamp},
			Args: map[string]interface{}{
				identifiers.AttributeRegistryName:            imageRegistry.GetDisplayName(),
				identifiers.AttributeRepository:              repository,
				identifiers.AttributeTag:                     tag,
				identifiers.AttributeUseHTTP:                 actionHandler.config.RegistryScanningInsecure(),
				identifiers.AttributeSkipTLSVerify:           actionHandler.config.RegistryScanningSkipTlsVerify(),
				identifiers.AttributeSensor:                  imageRegistry.GetBase().ClusterName,
				identifiers.AttributeRegistryID:              imageRegistry.GetBase().GUID,
				identifiers.AttributeRegistryScanID:          scanID,
				identifiers.AttributeRegistryScanImagesCount: strconv.Itoa(imagesCount),
			},
		}
		auth, err := client.GetDockerAuth()
		if err != nil {
			return nil, fmt.Errorf("failed to get docker auth: %w", err)
		}
		registryScanCommand.Credentialslist = append(registryScanCommand.Credentialslist, *auth)
		registryScanCMDList = append(registryScanCMDList, &apis.RegistryScanCommand{
			ImageScanParams: *registryScanCommand,
		})
	}
	return registryScanCMDList, nil
}

func (actionHandler *ActionHandler) scanImage(ctx context.Context) error {
	ctx, span := otel.Tracer("").Start(ctx, "actionHandler.scanImage")
	defer span.End()

	if !actionHandler.config.Components().Kubevuln.Enabled {
		return errors.New("kubevuln is not enabled")
	}

	pod, _ := actionHandler.sessionObj.Command.Args[utils.ArgsPod].(*corev1.Pod)

	containerData, ok := actionHandler.sessionObj.Command.Args[utils.ArgsContainerData].(*utils.ContainerData)
	if !ok {
		return fmt.Errorf("failed to get container for image %s", actionHandler.sessionObj.Command.Args[utils.ArgsContainerData])
	}

	imageScanConfig, err := getImageScanConfig(actionHandler.k8sAPI, actionHandler.config.Namespace(), pod, containerData.ImageTag)
	if err != nil {
		return fmt.Errorf("failed to get auth config for image %s", containerData.ImageTag)
	}

	span.AddEvent("scanning", trace.WithAttributes(attribute.String("wlid", actionHandler.wlid)))
	cmd := actionHandler.getImageScanCommand(containerData, imageScanConfig)

	actionHandler.imageScanSubmitted, err = sendCommandToScanner(ctx, actionHandler.config, cmd, actionHandler.sessionObj.Command.CommandName)
	if err != nil {
		return fmt.Errorf("failed to send command to scanner: %w", err)
	}
	return nil
}

func (actionHandler *ActionHandler) scanContainerProfile(ctx context.Context) error {
	ctx, span := otel.Tracer("").Start(ctx, "actionHandler.scanContainerProfile")
	defer span.End()

	if !actionHandler.config.Components().Kubevuln.Enabled {
		return errors.New("kubevuln is not enabled")
	}

	// get the pod from the session object
	pod, _ := actionHandler.sessionObj.Command.Args[utils.ArgsPod].(*corev1.Pod)

	var authConfigs []dockerregistry.AuthConfig
	if pod != nil {
		// build a list of secrets from the registry secrets
		secrets, err := cloudsupport.GetImageRegistryCredentials(actionHandler.k8sAPI, "", pod)
		if err != nil {
			return fmt.Errorf("failed to get registry credentials: %w", err)
		}
		for i := range secrets {
			authConfigs = append(authConfigs, secrets[i]...)
		}
	}
	// kubevuln pulls the image when it has no SBOM of it, so it needs the credentials of the
	// registry scan secrets too. It uses the first entry for a registry: the pull secrets
	// stay in front. A host has no image to pull.
	isHost := utils.IsHostContainerProfileArgs(actionHandler.wlid, actionHandler.sessionObj.Command.Args, pod != nil)
	if !isHost {
		imageScanConfig, err := getImageScanConfig(actionHandler.k8sAPI, actionHandler.config.Namespace(), nil, "")
		if err != nil {
			return fmt.Errorf("failed to get registry scan credentials: %w", err)
		}
		authConfigs = append(authConfigs, imageScanConfig.authConfigs...)
	}

	span.AddEvent("scanning", trace.WithAttributes(attribute.String("wlid", actionHandler.wlid)))
	cmd := &apis.WebsocketScanCommand{
		Wlid: actionHandler.wlid,
		ImageScanParams: apis.ImageScanParams{
			Args: map[string]interface{}{
				"name":      actionHandler.sessionObj.Command.Args[utils.ArgsName],
				"namespace": actionHandler.sessionObj.Command.Args[utils.ArgsNamespace],
			},
			Credentialslist: authConfigs,
		},
	}

	prepareSessionChain(actionHandler.sessionObj, cmd, actionHandler)

	if pod != nil && pod.Namespace != "" && actionHandler.config.SkipNamespace(pod.Namespace) {
		return nil
	}
	if _, err := dispatchCommandToScanner(ctx, actionHandler.config, cmd, apis.TypeScanApplicationProfile, isHost); err != nil {
		return fmt.Errorf("failed to send command to scanner: %w", err)
	}
	return nil
}

func (actionHandler *ActionHandler) getImageScanCommand(containerData *utils.ContainerData, imageScanConfig *ImageScanConfig) *apis.WebsocketScanCommand {
	cmd := &apis.WebsocketScanCommand{
		ImageScanParams: apis.ImageScanParams{
			Session: apis.SessionChain{
				ActionTitle: string(actionHandler.sessionObj.Command.CommandName),
				JobIDs:      make([]string, 0),
				Timestamp:   actionHandler.sessionObj.Timestamp,
			},
			Args:            map[string]interface{}{},
			ImageTag:        containerData.ImageTag,
			Credentialslist: imageScanConfig.authConfigs,
			JobID:           actionHandler.sessionObj.JobID,
		},
		Wlid:          containerData.Wlid,
		ContainerName: containerData.ContainerName,
		ImageHash:     containerData.ImageID,
	}

	if imageScanConfig.skipTLSVerify != nil && *imageScanConfig.skipTLSVerify {
		logger.L().Debug("setting skipTLSVerify (true) in image scan command", helpers.String("imageTag", containerData.ImageTag))
		cmd.Args[identifiers.AttributeSkipTLSVerify] = true
	}

	if imageScanConfig.insecure != nil && *imageScanConfig.insecure {
		logger.L().Debug("setting insecure (true) in image scan command", helpers.String("imageTag", containerData.ImageTag))
		cmd.Args[identifiers.AttributeUseHTTP] = true
	}

	// Add instanceID only if container is not empty
	if containerData.Slug != "" {
		cmd.InstanceID = &containerData.Slug
	}

	prepareSessionChain(actionHandler.sessionObj, cmd, actionHandler)

	return cmd
}

type ImageScanConfig struct {
	skipTLSVerify *bool
	insecure      *bool
	authConfigs   []dockerregistry.AuthConfig
}

// getImageScanConfig collects the credentials for scanning imageTag from the registry scan
// secrets and, when pod is set, from its image pull secrets. The skipTLSVerify and http
// settings are taken only from the registry scan secret entry for the image's own registry.
func getImageScanConfig(k8sAPI *k8sinterface.KubernetesApi, namespace string, pod *corev1.Pod, imageTag string) (*ImageScanConfig, error) {
	imageScanConfig := ImageScanConfig{}
	registryName := getRegistryNameFromImageTag(imageTag)
	logger.L().Debug("parsed registry name from image tag", helpers.String("registryName", registryName), helpers.String("imageTag", imageTag))

	// build a list of secrets from the ImagePullSecrets
	if secrets, err := getRegistryScanSecrets(k8sAPI, namespace, ""); err == nil && len(secrets) > 0 {
		for i := range secrets {
			if auth, err := parseRegistryAuthSecret(secrets[i]); err == nil {
				for _, authConfig := range auth {
					// if we have a registry name and it matches the current registry, check if we need to skip TLS verification
					if registryName != "" && sameRegistry(authConfig.Registry, registryName) {
						imageScanConfig.skipTLSVerify = authConfig.SkipTLSVerify
						imageScanConfig.insecure = authConfig.Insecure
					}

					imageScanConfig.authConfigs = append(imageScanConfig.authConfigs, dockerregistry.AuthConfig{
						Username:      authConfig.Username,
						Password:      authConfig.Password,
						ServerAddress: authConfig.Registry,
					})
				}
			}
		}
	}

	if pod != nil {
		// TODO: this should not happen every scan
		// build a list of secrets from the registry secrets
		secrets, err := cloudsupport.GetImageRegistryCredentials(k8sAPI, imageTag, pod)
		if err != nil {
			return nil, err
		}
		for i := range secrets {
			imageScanConfig.authConfigs = append(imageScanConfig.authConfigs, secrets[i]...)
		}
	}

	return &imageScanConfig, nil
}

func prepareSessionChain(sessionObj *utils.SessionObj, websocketScanCommand *apis.WebsocketScanCommand, actionHandler *ActionHandler) {
	sessionParentJobId := sessionObj.ParentJobID
	if sessionParentJobId != "" {
		websocketScanCommand.Session.JobIDs = append(websocketScanCommand.Session.JobIDs, sessionParentJobId)
		websocketScanCommand.Session.RootJobID = sessionParentJobId
	}
	sessionJobID := sessionObj.JobID
	if websocketScanCommand.Session.RootJobID == "" {
		websocketScanCommand.Session.RootJobID = sessionJobID
	}
	websocketScanCommand.Session.JobIDs = append(websocketScanCommand.Session.JobIDs, sessionJobID)

	if actionHandler.sessionObj.ParentJobID != "" && !slices.Contains(websocketScanCommand.Session.JobIDs, actionHandler.sessionObj.ParentJobID) {
		websocketScanCommand.Session.JobIDs = append(websocketScanCommand.Session.JobIDs, actionHandler.sessionObj.ParentJobID)
	}

	if actionHandler.sessionObj.JobID != "" && !slices.Contains(websocketScanCommand.Session.JobIDs, actionHandler.sessionObj.JobID) {
		websocketScanCommand.Session.JobIDs = append(websocketScanCommand.Session.JobIDs, actionHandler.sessionObj.JobID)
	}

	websocketScanCommand.ParentJobID = actionHandler.sessionObj.JobID
	websocketScanCommand.SetJobID(uuid.NewString())
	websocketScanCommand.Session.JobIDs = append(websocketScanCommand.Session.JobIDs, websocketScanCommand.GetJobID())
}

// send workload to the kubevuln with credentials
func sendWorkloadWithCredentials(ctx context.Context, scanUrl *url.URL, command apis.ImageScanCommand) error {
	jsonScannerC, err := json.Marshal(command)

	// TODO(dwertent,vladklokun): get instance ID in a more elegant way
	imageScanCommand, ok := command.(*apis.WebsocketScanCommand)
	instanceID := "NOT_A_WEBSOCKET_SCAN_COMMAND"
	if !ok {
		logger.L().Debug("Not an image scan command")
	} else {
		if imageScanCommand.InstanceID != nil {
			instanceID = *imageScanCommand.InstanceID
		}
	}

	if err != nil {
		return fmt.Errorf("failed to marshal websocketScanCommand: %w", err)
	}
	creds := command.GetCreds()
	credsList := command.GetCredentialsList()
	hasCreds := creds != nil && len(creds.Username) > 0 && len(creds.Password) > 0 || len(credsList) > 0
	logger.L().Debug("scan request", helpers.String("url", scanUrl.String()), helpers.String("wlid", command.GetWlid()), helpers.String("instanceID", instanceID), helpers.String("imageTag", command.GetImageTag()), helpers.String("imageHash", command.GetImageHash()), helpers.String("jobID", command.GetJobID()), helpers.Interface("credentials", hasCreds))

	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	headers := map[string]string{"Content-Type": "application/json"}
	otel.GetTextMapPropagator().Inject(ctx, propagation.MapCarrier(headers))
	post := func() (*http.Response, error) {
		return httputils.HttpPostWithContext(ctx, VulnScanHttpClient, scanUrl.String(), headers, jsonScannerC, -1, func(_ *http.Response) bool {
			return true
		})
	}
	resp, err := post()
	for refusedNum := 0; refusedNum < 5 && err != nil && strings.Contains(err.Error(), "connection refused"); refusedNum++ {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		logger.L().Ctx(ctx).Error("failed posting to vulnerability scanner", helpers.String("query", command.GetImageTag()), helpers.Error(err))
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		resp, err = post()
	}
	if authErr := utils.AuthRejected(resp, "kubevuln"); authErr != nil {
		resp.Body.Close()
		logger.L().Ctx(ctx).Error("kubevuln rejected the scan request", helpers.String("query", command.GetImageTag()), helpers.Error(authErr))
		return authErr
	}
	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		return fmt.Errorf("failed posting to vulnerability scanner. query: '%s', reason: %w", command.GetImageTag(), err)
	}
	if resp == nil {
		return fmt.Errorf("failed posting to vulnerability scanner. query: '%s', reason: 'empty response'", command.GetImageTag())
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}

	if resp.StatusCode < 200 || resp.StatusCode > 203 {
		return fmt.Errorf("failed posting to vulnerability scanner. query: '%s', reason: 'received bad status code: %d'", command.GetImageTag(), resp.StatusCode)
	}
	return nil

}

func sendWorkloadToRegistryScan(ctx context.Context, config config.IConfig, registryScanCommand *apis.RegistryScanCommand) error {
	return sendWorkloadWithCredentials(ctx, getRegistryScanURL(config), registryScanCommand)
}

func sendWorkloadToAPScan(ctx context.Context, config config.IConfig, websocketScanCommand *apis.WebsocketScanCommand) error {
	return sendWorkloadWithCredentials(ctx, getAPScanURL(config), websocketScanCommand)
}

func sendWorkloadToCVEScan(ctx context.Context, config config.IConfig, websocketScanCommand *apis.WebsocketScanCommand) error {
	return sendWorkloadWithCredentials(ctx, getVulnScanURL(config), websocketScanCommand)
}

// sendCommandToScanner reports whether the scanner accepted the command.
// A filtered namespace is skipped without an error.
func sendCommandToScanner(ctx context.Context, config config.IConfig, webSocketScanCommand *apis.WebsocketScanCommand, command apis.NotificationPolicyType) (bool, error) {
	return dispatchCommandToScanner(ctx, config, webSocketScanCommand, command, command == apis.TypeScanApplicationProfile)
}

func dispatchCommandToScanner(ctx context.Context, config config.IConfig, webSocketScanCommand *apis.WebsocketScanCommand, command apis.NotificationPolicyType, allowHostExemption bool) (bool, error) {
	// Check at dispatch as a request may have waited in a worker queue while
	// the namespace filters changed. SBOM storage namespaces are not workload namespaces.
	namespace := pkgwlid.GetNamespaceFromWlid(webSocketScanCommand.Wlid)
	if command == apis.TypeScanApplicationProfile {
		targetNamespace, _ := webSocketScanCommand.Args[utils.ArgsNamespace].(string)
		if allowHostExemption {
			if filterNamespace := utils.ContainerProfileFilterNamespace(webSocketScanCommand.Wlid, targetNamespace); filterNamespace != "" {
				namespace = filterNamespace
			}
		} else if targetNamespace != "" {
			namespace = targetNamespace
		}
	}
	if namespace != "" && config.SkipNamespace(namespace) {
		return false, nil
	}
	var err error
	switch command {
	case apis.TypeScanApplicationProfile:
		err = sendWorkloadToAPScan(ctx, config, webSocketScanCommand)
	case apis.TypeScanImages:
		err = sendWorkloadToCVEScan(ctx, config, webSocketScanCommand)
	default:
		err = fmt.Errorf("unknown command: %s", command)
	}
	return err == nil, err
}

func normalizeReference(ref string) string {
	n, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return ref
	}
	return n.String()
}

func getRegistryNameFromImageTag(imageTag string) string {
	imageTagNormalized := normalizeReference(imageTag)
	imageInfo, err := armometadata.ImageTagToImageInfo(imageTagNormalized)
	if err != nil {
		return ""
	}
	return imageInfo.Registry
}

// sameRegistry reports whether a registry scan secret entry names the registry an image is
// pulled from. Both sides are reduced to their host and port first, since an entry may be
// written with a scheme and a path (e.g. "https://index.docker.io/v1/"). A substring match
// would hand an entry's TLS settings to every registry whose name it contains.
func sameRegistry(configured, registry string) bool {
	return registryHost(configured) == registryHost(registry)
}

// registryHost lower-cases a registry reference, strips its scheme and path, and maps Docker
// Hub's other hostnames to docker.io, the name image references resolve to.
func registryHost(registry string) string {
	host := strings.ToLower(strings.TrimSpace(registry))
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	host, _, _ = strings.Cut(host, "/")
	switch host {
	case "index.docker.io", "registry-1.docker.io":
		return "docker.io"
	}
	return host
}
