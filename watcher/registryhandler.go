package watcher

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/armosec/registryx/common"

	"github.com/armosec/armoapi-go/apis"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/armosec/registryx/interfaces"
	"github.com/armosec/registryx/registryclients"
	"github.com/kubescape/backend/pkg/command"
	"github.com/kubescape/backend/pkg/command/types/v1alpha1"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/registrylisting"
	"github.com/kubescape/operator/utils"
	"golang.org/x/sync/errgroup"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"k8s.io/utils/strings/slices"
	"sigs.k8s.io/yaml"
)

const (
	registryCronjobTemplate       = "registry-scan-cronjob-template"
	cronjobTemplateName           = "cronjobTemplate"
	defaultRegistryCommandTimeout = 2 * time.Minute
	defaultRegistryStatusTimeout  = 15 * time.Second
)

var (
	secretGVR = schema.GroupVersionResource{
		Group:    "",
		Version:  "v1",
		Resource: "secrets",
	}

	configMapGVR = schema.GroupVersionResource{
		Group:    "",
		Version:  "v1",
		Resource: "configmaps",
	}

	cronJobGVR = schema.GroupVersionResource{
		Group:    "batch",
		Version:  "v1",
		Resource: "cronjobs",
	}

	jobGVR = schema.GroupVersionResource{
		Group:    "batch",
		Version:  "v1",
		Resource: "jobs",
	}
)

type listRepositoriesFunc func(ctx context.Context, client interfaces.RegistryClient, registry armotypes.ContainerImageRegistry) ([]string, error)

type RegistryCommandsHandler struct {
	ctx              context.Context
	k8sAPI           *k8sinterface.KubernetesApi
	commands         chan v1alpha1.OperatorCommand
	commandsWatcher  *CommandWatchHandler
	config           config.IConfig
	commandTimeout   time.Duration
	statusTimeout    time.Duration
	listRepositories listRepositoriesFunc
}

func NewRegistryCommandsHandler(ctx context.Context, k8sAPI *k8sinterface.KubernetesApi, commandsWatcher *CommandWatchHandler, config config.IConfig) *RegistryCommandsHandler {
	return &RegistryCommandsHandler{
		ctx:              ctx,
		k8sAPI:           k8sAPI,
		commands:         make(chan v1alpha1.OperatorCommand, 100),
		commandsWatcher:  commandsWatcher,
		config:           config,
		commandTimeout:   defaultRegistryCommandTimeout,
		statusTimeout:    defaultRegistryStatusTimeout,
		listRepositories: registrylisting.ListAllRepositories,
	}
}

func (ch *RegistryCommandsHandler) Start() {
	logger.L().Info("starting RegistryCommandsHandler")
	ch.commandsWatcher.RegisterForCommands(ch.commands)

	for {
		select {
		case cmd, ok := <-ch.commands:
			if !ok {
				return
			}
			if !isRegistryCommand(cmd.Spec.CommandType) {
				logger.L().Info("not registry command" + cmd.Spec.CommandType)
				continue
			}
			ch.handleCommand(cmd)

		case <-ch.ctx.Done():
			logger.L().Ctx(ch.ctx).Info("RegistryCommandsHandler: context done")
			return
		}
	}
}

func (ch *RegistryCommandsHandler) handleCommand(cmd v1alpha1.OperatorCommand) {
	timeout := ch.commandTimeout
	if timeout <= 0 {
		timeout = defaultRegistryCommandTimeout
	}
	cmdCtx, cancel := context.WithTimeout(ch.ctx, timeout)
	defer cancel()

	status := v1alpha1.OperatorCommandStatus{
		Executer:  "operator",
		Started:   true,
		StartedAt: &metav1.Time{Time: time.Now()},
	}
	var err error
	var payload []byte

	switch cmd.Spec.CommandType {
	case string(command.OperatorCommandTypeCreateRegistry):
		err = ch.upsertRegistry(cmdCtx, cmd, true)
	case string(command.OperatorCommandTypeUpdateRegistry):
		err = ch.upsertRegistry(cmdCtx, cmd, false)
	case string(command.OperatorCommandTypeDeleteRegistry):
		err = ch.deleteRegistry(cmdCtx, cmd)
	case string(command.OperatorCommandTypeCheckRegistry):
		payload, err = ch.checkRegistry(cmdCtx, cmd)
	}

	status.Completed = true
	status.CompletedAt = &metav1.Time{Time: time.Now()}

	if err != nil {
		status.Error = &v1alpha1.OperatorCommandStatusError{Message: err.Error()}
	} else if len(payload) > 0 {
		status.Payload = payload
	}
	ch.patchCommandStatus(&cmd, status)
}

func (ch *RegistryCommandsHandler) patchCommandStatus(command *v1alpha1.OperatorCommand, status v1alpha1.OperatorCommandStatus) {
	if ch.k8sAPI == nil || ch.k8sAPI.GetDynamicClient() == nil {
		return
	}
	patchBytes, err := json.Marshal(map[string]v1alpha1.OperatorCommandStatus{"status": status})
	if err != nil {
		logger.L().Error("patchCommandStatus - failed to marshal status patch", helpers.Error(err))
		return
	}

	timeout := ch.statusTimeout
	if timeout <= 0 {
		timeout = defaultRegistryStatusTimeout
	}
	baseCtx := ch.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	statusCtx, cancel := context.WithTimeout(baseCtx, timeout)
	defer cancel()

	_, err = ch.k8sAPI.GetDynamicClient().Resource(v1alpha1.SchemaGroupVersionResource).Namespace(command.Namespace).Patch(
		statusCtx,
		command.Name,
		types.MergePatchType,
		patchBytes,
		metav1.PatchOptions{},
		"status",
	)
	if err != nil {
		logger.L().Error("patchCommandStatus - failed to patch command status", helpers.Error(err))
		return
	}
	logger.L().Info("patchCommandStatus: command status patched successfully")
}

func (ch *RegistryCommandsHandler) checkRegistry(ctx context.Context, cmd v1alpha1.OperatorCommand) ([]byte, error) {
	registry, err := armotypes.UnmarshalRegistry(cmd.Spec.Body)
	if err != nil {
		logger.L().Error("checkRegistry - failed to unmarshal command payload", helpers.Error(err))
		return nil, err
	}

	// ECR is listed with the AWS SDK and needs no registryx client: ListAllRepositories
	// never uses client for ECR, and fails if it is nil for any other provider.
	var client interfaces.RegistryClient
	if registry.GetBase().Provider != armotypes.AWS {
		options := &common.RegistryOptions{}
		options = options.WithSkipTLSVerify(
			ch.config.RegistryScanningSkipTlsVerify()).
			WithInsecure(ch.config.RegistryScanningInsecure())
		client, err = registryclients.GetRegistryClient(registry, options)
		if err != nil {
			logger.L().Error("checkRegistry - failed to get registry client", helpers.Error(err))
			return nil, err
		}
	}

	listFn := ch.listRepositories
	if listFn == nil {
		listFn = registrylisting.ListAllRepositories
	}
	repositories, err := listFn(ctx, client, registry)
	if err != nil {
		logger.L().Error("checkRegistry - failed to get registry repositories", helpers.Error(err))
		return nil, err
	}

	payload, err := json.Marshal(repositories)
	if err != nil {
		return nil, err
	}

	return payload, nil
}

// deleteRegistry removes what upsertRegistry created for the registry: its secret, its
// request ConfigMap, the schedule when it had one and the job of an immediate scan. A
// registry without a scan frequency never had a CronJob, so an object that is not there is
// not an error; everything is attempted and the first other error is returned. The jobs
// are deleted with background propagation, since the API's default for a Job leaves its
// pods behind.
func (ch *RegistryCommandsHandler) deleteRegistry(ctx context.Context, cmd v1alpha1.OperatorCommand) error {
	registry, err := armotypes.UnmarshalRegistry(cmd.Spec.Body)
	if err != nil {
		logger.L().Error("deleteRegistry - failed to unmarshal command payload", helpers.Error(err))
		return err
	}
	name, namespace := registry.GetBase().ResourceName, ch.config.Namespace()
	var firstErr error
	attempt := func(what string, err error) {
		if err == nil || apierrors.IsNotFound(err) {
			return
		}
		logger.L().Error("deleteRegistry - failed to delete "+what, helpers.String("name", name), helpers.Error(err))
		if firstErr == nil {
			firstErr = fmt.Errorf("failed to delete %s %s: %w", what, name, err)
		}
	}
	background := metav1.DeleteOptions{PropagationPolicy: ptr.To(metav1.DeletePropagationBackground)}
	attempt("cronjob", ch.k8sAPI.KubernetesClient.BatchV1().CronJobs(namespace).Delete(ctx, name, background))
	attempt("job", ch.k8sAPI.KubernetesClient.BatchV1().Jobs(namespace).Delete(ctx, name, background))
	attempt("secret", ch.k8sAPI.KubernetesClient.CoreV1().Secrets(namespace).Delete(ctx, name, metav1.DeleteOptions{}))
	attempt("configmap", ch.k8sAPI.KubernetesClient.CoreV1().ConfigMaps(namespace).Delete(ctx, name, metav1.DeleteOptions{}))
	if firstErr != nil {
		return firstErr
	}

	logger.L().Info("deleteRegistry: registry deleted successfully", helpers.String("name", name))
	return nil
}

func (ch *RegistryCommandsHandler) upsertRegistry(ctx context.Context, cmd v1alpha1.OperatorCommand, triggerNow bool) error {
	registry, err := armotypes.UnmarshalRegistry(cmd.Spec.Body)
	if err != nil {
		logger.L().Error("upsertRegistry - failed to unmarshal command payload", helpers.Error(err))
		return err
	}
	errGroup, groupCtx := errgroup.WithContext(ctx)
	errGroup.Go(func() error {
		secret, err := ch.generateSecretObject(registry)
		if err != nil {
			logger.L().Error("upsertRegistry - failed to create secret resource", helpers.Error(err))
			return err
		}
		if err = ch.upsertResource(groupCtx, secret, secretGVR, secret.Name); err != nil {
			logger.L().Error("upsertRegistry - failed to upsert secret resource", helpers.Error(err))
			return err
		}
		return nil
	})

	errGroup.Go(func() error {
		configMap, err := ch.generateConfigMapObject(registry)
		if err != nil {
			logger.L().Error("upsertRegistry - failed to create config map resource", helpers.Error(err))
			return err
		}
		if err = ch.upsertResource(groupCtx, configMap, configMapGVR, configMap.Name); err != nil {
			logger.L().Error("upsertRegistry - failed to upsert config map resource", helpers.Error(err))
			return err
		}
		return nil
	})

	errGroup.Go(func() error {
		if triggerNow {
			job, err := ch.generateJobObject(groupCtx, registry)
			if err != nil {
				logger.L().Error("upsertRegistry - failed to create job resource", helpers.Error(err))
				return err
			}
			if err = ch.upsertResource(groupCtx, job, jobGVR, registry.GetBase().ResourceName); err != nil {
				logger.L().Error("upsertRegistry - failed to upsert job resource", helpers.Error(err))
				return err
			}
		}
		if registry.GetBase().ScanFrequency != "" {
			cronjob, err := ch.generateCronJobObject(groupCtx, registry)
			if err != nil {
				logger.L().Error("upsertRegistry - failed to create cron job resource", helpers.Error(err))
				return err

			}
			if err = ch.upsertResource(groupCtx, cronjob, cronJobGVR, registry.GetBase().ResourceName); err != nil {
				logger.L().Error("upsertRegistry - failed to upsert job resource", helpers.Error(err))
				return err
			}
			return nil
		}
		// No schedule: remove the CronJob that an earlier version of the registry had.
		err := ch.k8sAPI.KubernetesClient.BatchV1().CronJobs(ch.config.Namespace()).Delete(groupCtx, registry.GetBase().ResourceName, metav1.DeleteOptions{PropagationPolicy: ptr.To(metav1.DeletePropagationBackground)})
		if err != nil && !apierrors.IsNotFound(err) {
			logger.L().Error("upsertRegistry - failed to delete cron job resource", helpers.Error(err))
			return fmt.Errorf("failed to delete cronjob %s: %w", registry.GetBase().ResourceName, err)
		}
		return nil
	})

	if err := errGroup.Wait(); err != nil {
		logger.L().Error("upsertRegistry - failed to upsert registry", helpers.Error(err))
		return err
	}

	logger.L().Info("upsertRegistry: registry upserted successfully")
	return nil
}

func (ch *RegistryCommandsHandler) upsertResource(ctx context.Context, resource interface{}, gvr schema.GroupVersionResource, name string) error {
	applyOpts := metav1.ApplyOptions{
		FieldManager: "application/apply-patch",
		Force:        true,
	}
	unstructuredResource, err := runtime.DefaultUnstructuredConverter.ToUnstructured(resource)
	if err != nil {
		return err
	}
	_, err = ch.k8sAPI.DynamicClient.Resource(gvr).Namespace(ch.config.Namespace()).Apply(ctx, name, &unstructured.Unstructured{Object: unstructuredResource}, applyOpts)
	return err
}

func (ch *RegistryCommandsHandler) loadRegistryCronJobTemplate(ctx context.Context) (*batchv1.CronJob, error) {
	template, err := ch.k8sAPI.KubernetesClient.CoreV1().ConfigMaps(ch.config.Namespace()).Get(ctx, registryCronjobTemplate, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	jobTemplateStr, ok := template.Data[cronjobTemplateName]
	if !ok {
		return nil, fmt.Errorf("getCronJobTemplate: jobTemplate not found")
	}
	cronjob := &batchv1.CronJob{}
	if err := yaml.Unmarshal([]byte(jobTemplateStr), cronjob); err != nil {
		return nil, err
	}
	return cronjob, nil
}

func setRegistryRequestVolumeName(volumes []corev1.Volume, resourceName string) {
	for i, v := range volumes {
		if v.Name == armotypes.RegistryRequestVolumeName && volumes[i].ConfigMap != nil {
			volumes[i].ConfigMap.Name = resourceName
		}
	}
}

func (ch *RegistryCommandsHandler) generateCronJobObject(ctx context.Context, registry armotypes.ContainerImageRegistry) (*batchv1.CronJob, error) {
	cronjob, err := ch.loadRegistryCronJobTemplate(ctx)
	if err != nil {
		return nil, err
	}
	resourceName := registry.GetBase().ResourceName
	cronjob.Name = resourceName
	cronjob.Spec.Schedule = registry.GetBase().ScanFrequency
	cronjob.Spec.TimeZone = ptr.To("Etc/UTC")
	setRegistryRequestVolumeName(cronjob.Spec.JobTemplate.Spec.Template.Spec.Volumes, resourceName)
	cronjob.ObjectMeta.Labels = map[string]string{"app": resourceName}
	return cronjob, nil
}

func (ch *RegistryCommandsHandler) generateJobObject(ctx context.Context, registry armotypes.ContainerImageRegistry) (*batchv1.Job, error) {
	cronjob, err := ch.loadRegistryCronJobTemplate(ctx)
	if err != nil {
		return nil, err
	}
	resourceName := registry.GetBase().ResourceName
	job := &batchv1.Job{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "batch/v1",
			Kind:       "Job",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      resourceName,
			Namespace: cronjob.Namespace,
			Labels:    map[string]string{"app": resourceName},
		},
		Spec: cronjob.Spec.JobTemplate.Spec,
	}
	setRegistryRequestVolumeName(job.Spec.Template.Spec.Volumes, resourceName)

	return job, nil
}

func (ch *RegistryCommandsHandler) generateSecretObject(registry armotypes.ContainerImageRegistry) (*corev1.Secret, error) {
	secret := corev1.Secret{}
	secret.Name = registry.GetBase().ResourceName
	secret.Kind = armotypes.K8sKindSecret
	secret.APIVersion = armotypes.K8sApiVersionV1
	secret.Type = corev1.SecretTypeOpaque
	secret.Namespace = ch.config.Namespace()
	secret.StringData = make(map[string]string)
	registryAuthBytes, err := json.Marshal(registry.ExtractSecret())
	if err != nil {
		return nil, err
	}
	secret.StringData[armotypes.RegistryAuthFieldInSecret] = string(registryAuthBytes)

	return &secret, err
}

func (ch *RegistryCommandsHandler) generateConfigMapObject(registry armotypes.ContainerImageRegistry) (*corev1.ConfigMap, error) {
	configMap := corev1.ConfigMap{}
	configMap.Name = registry.GetBase().ResourceName
	configMap.Kind = armotypes.K8sKindConfigMap
	configMap.APIVersion = armotypes.K8sApiVersionV1
	configMap.Namespace = ch.config.Namespace()
	configMap.Labels = map[string]string{"app": registry.GetBase().ResourceName}
	if guid := strings.TrimSpace(registry.GetBase().GUID); guid != "" {
		configMap.Annotations = map[string]string{utils.RegistryGUIDAnnotation: guid}
	}
	cmd, err := getCommandForConfigMap(registry, registry.GetBase().ResourceName)
	if err != nil {
		return nil, err
	}
	configMap.Data = map[string]string{armotypes.RegistryCommandBody: cmd}

	return &configMap, nil
}

func getCommandForConfigMap(imageRegistry armotypes.ContainerImageRegistry, resourceName string) (string, error) {
	scanRegistryCommand := apis.Command{}
	scanRegistryCommand.CommandName = apis.TypeScanRegistryV2
	scanRegistryCommand.Args = map[string]interface{}{}
	scanRegistryCommand.Args[armotypes.RegistryInfoArgKey] = *imageRegistry.GetBase()
	scanRegistryCommand.Args[armotypes.RegistrySecretNameArgKey] = resourceName
	// Keep a trustworthy registry identity outside the scan payload so the
	// operator can report failures even when registryInfo is missing/malformed.
	scanRegistryCommand.Args[identifiers.AttributeRegistryID] = imageRegistry.GetBase().GUID

	scanRegistryCommands := apis.Commands{}
	scanRegistryCommands.Commands = append(scanRegistryCommands.Commands, scanRegistryCommand)

	scanV1Bytes, err := json.Marshal(scanRegistryCommands)
	if err != nil {
		return "", err
	}

	return string(scanV1Bytes), nil
}

var registryCommands = []string{
	string(command.OperatorCommandTypeCreateRegistry),
	string(command.OperatorCommandTypeUpdateRegistry),
	string(command.OperatorCommandTypeDeleteRegistry),
	string(command.OperatorCommandTypeCheckRegistry),
}

func isRegistryCommand(commandType string) bool {
	return slices.Contains(registryCommands, commandType)
}
