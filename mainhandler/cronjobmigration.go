package mainhandler

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/armosec/armoapi-go/apis"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/operator/utils"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const scheduleTierLabel = "armo.tier"

// scheduleTemplates maps the tier the chart puts on a schedule's pods to the template
// ConfigMap the schedule is rendered from.
var scheduleTemplates = map[string]string{
	"vuln-scan":      VulnScanCronjobTemplateName,
	"kubescape-scan": KubescapeCronJobTemplateName,
	"registry-scan":  registryCronjobTemplate,
}

// MigrateScheduleCronJobs re-renders the pods of the schedules the operator created for the
// backend from the current templates. A schedule is rendered once, when it is created, and
// an update command rewrites only its schedule and annotations, so a schedule keeps the
// containers of the chart release it was created under after the chart changes them: before
// helm-charts#964 it posts to the operator's trigger port, which the chart's NetworkPolicy
// no longer admits, and after a later template change it can need a ConfigMap or image the
// chart no longer ships. A schedule whose containers differ from the template's is
// re-rendered. Only the pod spec changes: name, schedule and the request ConfigMap stay.
// The pod labels and annotations the template sets, such as the chart's podLabels and
// podAnnotations, are applied to every schedule, and the ones the template does not set,
// such as the job ID the backend gave the schedule, stay. A CronJob that the operator did
// not create, such as the chart's own scheduler with the same tier label, and a template
// that is not installed leave the CronJob alone. The first failed update is returned once
// every schedule was tried.
func MigrateScheduleCronJobs(ctx context.Context, k8sAPI *k8sinterface.KubernetesApi, namespace string) error {
	cronJobs, err := k8sAPI.KubernetesClient.BatchV1().CronJobs(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("failed to list schedules: %w", err)
	}
	templates := map[string]*batchv1.CronJob{}
	var firstErr error
	for i := range cronJobs.Items {
		cronJob := &cronJobs.Items[i]
		templateName, ok := scheduleTemplates[cronJob.Spec.JobTemplate.Spec.Template.Labels[scheduleTierLabel]]
		if !ok || !createdFromTemplate(cronJob) {
			continue
		}
		template, ok := templates[templateName]
		if !ok {
			template, err = getCronJobTemplate(k8sAPI, templateName, namespace)
			if apierrors.IsNotFound(err) {
				continue
			}
			if err != nil {
				logger.L().Ctx(ctx).Error("failed to read the schedule template", helpers.String("template", templateName), helpers.Error(err))
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			templates[templateName] = template
		}
		pod := &cronJob.Spec.JobTemplate.Spec.Template
		templatePod := &template.Spec.JobTemplate.Spec.Template
		podSpec := renderedPodSpec(template, cronJob.Name)
		sameSpec := sameContainers(pod.Spec.Containers, podSpec.Containers)
		labels, labelsChanged := withTemplateMetadata(pod.Labels, templatePod.Labels)
		annotations, annotationsChanged := withTemplateMetadata(pod.Annotations, templatePod.Annotations)
		if sameSpec && !labelsChanged && !annotationsChanged {
			continue
		}
		if !sameSpec {
			pod.Spec = podSpec
		}
		pod.Labels = labels
		pod.Annotations = annotations
		if _, err := k8sAPI.KubernetesClient.BatchV1().CronJobs(namespace).Update(ctx, cronJob, metav1.UpdateOptions{}); err != nil {
			logger.L().Ctx(ctx).Error("failed to migrate the schedule", helpers.String("name", cronJob.Name), helpers.Error(err))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		logger.L().Ctx(ctx).Info("migrated the schedule to the current template", helpers.String("name", cronJob.Name), helpers.String("template", templateName))
	}
	for i := range cronJobs.Items {
		cronJob := &cronJobs.Items[i]
		if scheduleTemplates[cronJob.Spec.JobTemplate.Spec.Template.Labels[scheduleTierLabel]] != registryCronjobTemplate || !createdFromTemplate(cronJob) {
			continue
		}
		if err := reconcileRegistryRequestConfigMap(ctx, k8sAPI, namespace, cronJob.Name); err != nil {
			logger.L().Ctx(ctx).Error("failed to reconcile registry request ConfigMap", helpers.String("name", cronJob.Name), helpers.Error(err))
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// reconcileRegistryRequestConfigMap ensures an existing registry schedule's request
// ConfigMap carries a verified registry GUID annotation and standalone registryID arg,
// without overwriting an already-established annotation if registryInfo-v1 is corrupted.
func reconcileRegistryRequestConfigMap(ctx context.Context, k8sAPI *k8sinterface.KubernetesApi, namespace, name string) error {
	cm, err := k8sAPI.KubernetesClient.CoreV1().ConfigMaps(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to get request ConfigMap %q: %w", name, err)
	}
	rawBody, ok := cm.Data[armotypes.RegistryCommandBody]
	if !ok || strings.TrimSpace(rawBody) == "" {
		return nil
	}

	var commands apis.Commands
	if err := json.Unmarshal([]byte(rawBody), &commands); err != nil {
		return nil
	}

	cmdIdx := slices.IndexFunc(commands.Commands, func(cmd apis.Command) bool {
		return cmd.CommandName == apis.TypeScanRegistryV2
	})
	if cmdIdx < 0 {
		return nil
	}
	cmd := &commands.Commands[cmdIdx]
	if cmd.Args == nil {
		return nil
	}

	existingAnnotation := strings.TrimSpace(cm.Annotations[utils.RegistryGUIDAnnotation])
	payloadGUID := ""
	if regInfo, ok := cmd.Args[armotypes.RegistryInfoArgKey].(map[string]interface{}); ok && regInfo != nil {
		if regInfoBytes, err := json.Marshal(regInfo); err == nil {
			if imageRegistry, err := safeUnmarshalRegistry(regInfoBytes); err == nil && imageRegistry != nil && imageRegistry.GetBase() != nil {
				payloadGUID = strings.TrimSpace(imageRegistry.GetBase().GUID)
			}
		}
	}

	// If registryInfo-v1 parses cleanly with a non-empty GUID, prefer it over a
	// stale annotation left behind by an older watcher's in-place body update.
	// When registryInfo-v1 is missing/malformed, keep the existing annotation so
	// a corrupted payload cannot erase an already-verified identity.
	guid := payloadGUID
	if guid == "" {
		guid = existingAnnotation
	}
	if guid == "" {
		return nil
	}

	changed := false
	if existingAnnotation != guid {
		if cm.Annotations == nil {
			cm.Annotations = map[string]string{}
		}
		cm.Annotations[utils.RegistryGUIDAnnotation] = guid
		changed = true
	}

	if existingArg, ok := cmd.Args[identifiers.AttributeRegistryID].(string); !ok || strings.TrimSpace(existingArg) != guid {
		cmd.Args[identifiers.AttributeRegistryID] = guid
		updatedBody, err := json.Marshal(commands)
		if err != nil {
			return fmt.Errorf("failed to marshal updated request ConfigMap %q: %w", name, err)
		}
		cm.Data[armotypes.RegistryCommandBody] = string(updatedBody)
		changed = true
	}

	if !changed {
		return nil
	}
	if _, err := k8sAPI.KubernetesClient.CoreV1().ConfigMaps(namespace).Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("failed to update request ConfigMap %q: %w", name, err)
	}
	logger.L().Ctx(ctx).Info("reconciled registry identity on request ConfigMap", helpers.String("name", name))
	return nil
}

// createdFromTemplate reports whether the operator created the CronJob from a template. The
// operator points the template's request volume at a ConfigMap with the schedule's own name,
// and the chart's scheduler CronJobs name that volume differently.
func createdFromTemplate(cronJob *batchv1.CronJob) bool {
	return slices.ContainsFunc(cronJob.Spec.JobTemplate.Spec.Template.Spec.Volumes, func(v corev1.Volume) bool {
		return v.Name == requestVolumeName && v.ConfigMap != nil && v.ConfigMap.Name == cronJob.Name
	})
}

// sameContainers compares the fields that decide what a schedule's pod runs. The API server
// defaults none of them, so a schedule rendered from the template compares equal to it.
func sameContainers(current, rendered []corev1.Container) bool {
	return slices.EqualFunc(current, rendered, func(a, b corev1.Container) bool {
		return a.Name == b.Name && a.Image == b.Image && slices.Equal(a.Command, b.Command) && slices.Equal(a.Args, b.Args)
	})
}

// renderedPodSpec is the template's pod spec with the request volume pointing at the
// schedule's own ConfigMap, as it is at creation.
func renderedPodSpec(template *batchv1.CronJob, name string) corev1.PodSpec {
	spec := *template.Spec.JobTemplate.Spec.Template.Spec.DeepCopy()
	for i, v := range spec.Volumes {
		if v.Name == requestVolumeName && v.ConfigMap != nil {
			spec.Volumes[i].ConfigMap.Name = name
		}
	}
	return spec
}

// withTemplateMetadata returns the schedule's pod labels or annotations with every key the
// template sets taken from the template, and reports whether that changed any of them. Keys
// the template does not set are kept, so the operator's per-schedule annotations survive.
func withTemplateMetadata(current, template map[string]string) (map[string]string, bool) {
	changed := false
	for key, value := range template {
		if existing, ok := current[key]; !ok || existing != value {
			changed = true
			break
		}
	}
	if !changed {
		return current, false
	}
	merged := maps.Clone(current)
	if merged == nil {
		merged = make(map[string]string, len(template))
	}
	maps.Copy(merged, template)
	return merged, true
}
