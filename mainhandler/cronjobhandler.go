package mainhandler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	armoapi "github.com/armosec/armoapi-go/apis"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	v1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

const (
	requestBodyFile     = "request-body.json"
	requestVolumeName   = "request-body-volume"
	cronjobTemplateName = "cronjobTemplate"
)

func fixK8sCronJobNameLimit(jobName string) string {
	return fixK8sNameLimit(jobName, 52)
}

// scheduledScanName names the CronJob of a scheduled scan of target. The random
// number at the end is what keeps two schedules of the same target apart, so a
// long target is cut to make room for it rather than the number being cut off.
func scheduledScanName(target string, random int64) string {
	suffix := fmt.Sprintf("-%d", random)
	return fixK8sNameLimit("ks-scheduled-scan-"+target, 52-len(suffix)) + suffix
}

// convert to K8s valid name, lower-case, don't end with '-', maximum X characters
// https://kubernetes.io/docs/concepts/overview/working-with-objects/names/#dns-label-names
func fixK8sNameLimit(jobName string, nameLimit int) string {
	jobName = strings.ToLower(jobName)
	jobName = k8sNamesRegex.ReplaceAllString(jobName, "-")
	jobName = strings.Trim(jobName, "-")
	if jobName == "" {
		jobName = "invalid-name-was-given"
	}
	if nameLimit > 0 && len(jobName) > nameLimit {
		jobName = strings.TrimRight(jobName[:nameLimit], "-")
	}
	return jobName
}

func getCronJobTemplate(k8sAPI *k8sinterface.KubernetesApi, name, namespace string) (*v1.CronJob, error) {
	template, err := k8sAPI.KubernetesClient.CoreV1().ConfigMaps(namespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}

	// create cronJob
	jobTemplateStr, ok := template.Data[cronjobTemplateName]
	if !ok {
		return nil, fmt.Errorf("getCronJobTemplate: jobTemplate not found")
	}

	jobTemplateObj := &v1.CronJob{}
	if err := yaml.Unmarshal([]byte(jobTemplateStr), jobTemplateObj); err != nil {
		return nil, err
	}
	return jobTemplateObj, nil
}

func getJobParams(command *armoapi.Command) *armoapi.CronJobParams {

	if jobParams := command.GetCronJobParams(); jobParams != nil {
		return jobParams
	}

	return nil
}

func createConfigMapForTriggerRequest(k8sAPI *k8sinterface.KubernetesApi, namespace string, name string, req *armoapi.Commands) error {
	reqByte, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return createRequestConfigMap(k8sAPI, namespace, name, reqByte)
}

// createRequestConfigMap creates the ConfigMap a scheduled scan's CronJob mounts
// to read its request body from.
func createRequestConfigMap(k8sAPI *k8sinterface.KubernetesApi, namespace string, name string, body []byte) error {
	configMap := corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{"app": name},
		},
		Data: map[string]string{requestBodyFile: string(body)},
	}
	_, err := k8sAPI.KubernetesClient.CoreV1().ConfigMaps(namespace).Create(context.Background(), &configMap, metav1.CreateOptions{})
	return err
}

// cleanUpRequestConfigMap removes the request ConfigMap of a CronJob whose
// creation failed, but only when the API server rejected the CronJob, so it
// was not stored. After a timeout or a lost response the create may already be
// stored, or still be committed later, and the CronJob would mount this
// ConfigMap, so the ConfigMap is kept (and logged). A failed delete is only
// logged, so the caller can return the creation error.
func cleanUpRequestConfigMap(k8sAPI *k8sinterface.KubernetesApi, namespace string, name string, createErr error) {
	if !createRejected(createErr) {
		logger.L().Warning("keeping the request ConfigMap: the CronJob may have been created", helpers.String("name", name), helpers.Error(createErr))
		return
	}
	if err := k8sAPI.KubernetesClient.CoreV1().ConfigMaps(namespace).Delete(context.Background(), name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		logger.L().Warning("failed to delete the request ConfigMap of a CronJob that was not created", helpers.String("name", name), helpers.Error(err))
	}
}

// createRejected reports whether the API server answered a create request
// with a client error, so the object was not stored. A transport error, a
// timeout or a server error leaves the outcome unknown, and AlreadyExists
// means an object with that name is there.
func createRejected(err error) bool {
	var status apierrors.APIStatus
	if !errors.As(err, &status) {
		return false
	}
	code := status.Status().Code
	return code >= http.StatusBadRequest && code < http.StatusInternalServerError &&
		code != http.StatusRequestTimeout && code != http.StatusConflict
}

func setCronJobForTriggerRequest(jobTemplateObj *v1.CronJob, name, schedule, jobID string) {
	setCronJobNameAndSchedule(jobTemplateObj, name, schedule)

	jobTemplateObj.Spec.JobTemplate.Spec.Template.Annotations[armotypes.CronJobTemplateAnnotationArmoCloudJobIDKeyDeprecated] = jobID // deprecated
	jobTemplateObj.Spec.JobTemplate.Spec.Template.Annotations[armotypes.CronJobTemplateAnnotationJobIDKey] = jobID
}

// setCronJobNameAndSchedule names the CronJob and points it at the request
// ConfigMap of the same name. It leaves the pod template annotations non-nil, so
// callers can add their own.
func setCronJobNameAndSchedule(jobTemplateObj *v1.CronJob, name, schedule string) {
	jobTemplateObj.Name = name
	if schedule != "" {
		jobTemplateObj.Spec.Schedule = schedule
	}

	// update volume name
	for i, v := range jobTemplateObj.Spec.JobTemplate.Spec.Template.Spec.Volumes {
		if v.Name == requestVolumeName {
			jobTemplateObj.Spec.JobTemplate.Spec.Template.Spec.Volumes[i].ConfigMap.Name = name
		}
	}

	if jobTemplateObj.Spec.JobTemplate.Spec.Template.Annotations == nil {
		jobTemplateObj.Spec.JobTemplate.Spec.Template.Annotations = make(map[string]string)
	}

	if jobTemplateObj.ObjectMeta.Labels == nil {
		jobTemplateObj.ObjectMeta.Labels = make(map[string]string)
	}
	jobTemplateObj.ObjectMeta.Labels["app"] = name
}
