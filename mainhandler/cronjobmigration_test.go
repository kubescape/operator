package mainhandler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"testing"

	"github.com/armosec/armoapi-go/apis"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/operator/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"
)

// httpTemplate is a schedule template from before helm-charts#964: the pod posts the
// request body to the operator's trigger endpoint.
const httpTemplate = `apiVersion: batch/v1
kind: CronJob
metadata:
  name: %[1]s
  namespace: kubescape
  labels:
    app: %[1]s
    armo.tier: "%[2]s"
spec:
  schedule: "0 0 * * *"
  jobTemplate:
    spec:
      template:
        metadata:
          labels:
            armo.tier: "%[2]s"
            kubescape.io/tier: "core"
        spec:
          containers:
          - name: %[1]s
            image: "quay.io/kubescape/http-request:v0.2.9"
            args:
              - -method=post
              - -scheme=http
              - -host=operator:4002
              - -path=v1/triggerAction
              - -headers=Content-Type:application/json
              - -path-body=/home/ks/request-body.json
            volumeMounts:
              - name: request-body-volume
                mountPath: /home/ks/request-body.json
                subPath: request-body.json
                readOnly: true
          restartPolicy: Never
          serviceAccountName: kubevuln
          automountServiceAccountToken: false
          volumes:
            - name: request-body-volume
              configMap:
                name: %[1]s
`

// commandTemplate is the template as of helm-charts#964: the pod creates an OperatorCommand
// from the request body.
const commandTemplate = `apiVersion: batch/v1
kind: CronJob
metadata:
  name: %[1]s
  namespace: kubescape
  labels:
    app: %[1]s
    armo.tier: "%[2]s"
spec:
  schedule: "0 0 * * *"
  jobTemplate:
    spec:
      template:
        metadata:
          labels:
            armo.tier: "%[2]s"
            kubescape.io/tier: "core"
        spec:
          containers:
          - name: %[1]s
            image: "quay.io/kubescape/kubectl:v1.31.0"
            command: ["/scripts/create-operator-command.sh"]
            args:
              - --namespace
              - kubescape
              - --request-body
              - /home/ks/request-body.json
              - --generate-name
              - %[1]s-
            volumeMounts:
              - name: request-body-volume
                mountPath: /home/ks/request-body.json
                subPath: request-body.json
                readOnly: true
              - name: command-scripts
                mountPath: /scripts
                readOnly: true
              - name: tmp-dir
                mountPath: /tmp
          restartPolicy: Never
          serviceAccountName: kubevuln
          automountServiceAccountToken: true
          volumes:
            - name: request-body-volume
              configMap:
                name: %[1]s
            - name: command-scripts
              configMap:
                name: kubescape-command-scripts
                defaultMode: 0755
            - name: tmp-dir
              emptyDir: {}
`

// opsToolTemplate is the template once the schedulers run kubescape-ops-tool: the pod
// creates the OperatorCommand without the command-scripts ConfigMap.
const opsToolTemplate = `apiVersion: batch/v1
kind: CronJob
metadata:
  name: %[1]s
  namespace: kubescape
  labels:
    app: %[1]s
    armo.tier: "%[2]s"
spec:
  schedule: "0 0 * * *"
  jobTemplate:
    spec:
      template:
        metadata:
          labels:
            armo.tier: "%[2]s"
            kubescape.io/tier: "core"
        spec:
          containers:
          - name: %[1]s
            image: "quay.io/kubescape/kubescape-ops-tool:0.2.0-r1"
            command: ["/usr/bin/kubescape-ops-tool", "create-operator-command"]
            args:
              - --namespace
              - kubescape
              - --request-body
              - /home/ks/request-body.json
              - --generate-name
              - %[1]s-
            volumeMounts:
              - name: request-body-volume
                mountPath: /home/ks/request-body.json
                subPath: request-body.json
                readOnly: true
          restartPolicy: Never
          serviceAccountName: kubevuln
          automountServiceAccountToken: true
          volumes:
            - name: request-body-volume
              configMap:
                name: %[1]s
`

var schedulerNames = map[string]string{"vuln-scan": "kubevuln-scheduler", "kubescape-scan": "kubescape-scheduler", "registry-scan": "registry-scheduler"}

func parseTemplate(t *testing.T, template, tier string) *batchv1.CronJob {
	t.Helper()
	cronJob := &batchv1.CronJob{}
	require.NoError(t, yaml.Unmarshal([]byte(fmt.Sprintf(template, schedulerNames[tier], tier)), cronJob))
	return cronJob
}

// templateConfigMap is the chart's template ConfigMap for a tier.
func templateConfigMap(t *testing.T, template, tier string) *corev1.ConfigMap {
	t.Helper()
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: scheduleTemplates[tier], Namespace: "kubescape"},
		Data:       map[string]string{cronjobTemplateName: fmt.Sprintf(template, schedulerNames[tier], tier)},
	}
}

// schedule is a CronJob the operator created from template for the backend, with the
// annotations and schedule a set command gives it.
func schedule(t *testing.T, template, tier, name string) *batchv1.CronJob {
	t.Helper()
	cronJob := parseTemplate(t, template, tier)
	cronJob.Namespace = "kubescape"
	setCronJobForTriggerRequest(cronJob, name, "*/30 * * * *", "job-"+name)
	cronJob.Spec.JobTemplate.Spec.Template.Annotations[armotypes.CronJobTemplateAnnotationNamespaceKey] = "team"
	cronJob.Spec.TimeZone = ptr.To("Etc/UTC")
	return cronJob
}

// chartScheduler is the scheduler CronJob that the chart installs for a tier: it has the
// tier label, and its request volume is named after the CronJob.
func chartScheduler(t *testing.T, template, tier string) *batchv1.CronJob {
	t.Helper()
	cronJob := parseTemplate(t, template, tier)
	cronJob.Namespace = "kubescape"
	spec := &cronJob.Spec.JobTemplate.Spec.Template.Spec
	spec.Volumes[0].Name = cronJob.Name
	spec.Containers[0].VolumeMounts[0].Name = cronJob.Name
	return cronJob
}

func newMigrationAPI(objects ...runtime.Object) (*k8sinterface.KubernetesApi, *fake.Clientset) {
	client := fake.NewSimpleClientset(objects...)
	return &k8sinterface.KubernetesApi{KubernetesClient: client}, client
}

func updatedNames(client *fake.Clientset) []string {
	var names []string
	for _, action := range client.Actions() {
		if update, ok := action.(k8stesting.UpdateAction); ok && action.GetResource().Resource == "cronjobs" {
			names = append(names, update.GetObject().(*batchv1.CronJob).Name)
		}
	}
	sort.Strings(names)
	return names
}

func TestMigrateScheduleCronJobsRerendersTheSchedulesThatDifferFromTheTemplate(t *testing.T) {
	var objects []runtime.Object
	for tier := range scheduleTemplates {
		objects = append(objects, templateConfigMap(t, commandTemplate, tier), schedule(t, httpTemplate, tier, "old-"+tier), schedule(t, commandTemplate, tier, "new-"+tier))
	}
	other := schedule(t, httpTemplate, "vuln-scan", "not-a-schedule")
	other.Spec.JobTemplate.Spec.Template.Labels = map[string]string{"app": "something-else"}
	objects = append(objects, other)
	api, client := newMigrationAPI(objects...)

	require.NoError(t, MigrateScheduleCronJobs(context.Background(), api, "kubescape"))

	assert.Equal(t, []string{"old-kubescape-scan", "old-registry-scan", "old-vuln-scan"}, updatedNames(client))
	for tier := range scheduleTemplates {
		before := schedule(t, httpTemplate, tier, "old-"+tier)
		after, err := client.BatchV1().CronJobs("kubescape").Get(context.Background(), "old-"+tier, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, renderedPodSpec(parseTemplate(t, commandTemplate, tier), "old-"+tier), after.Spec.JobTemplate.Spec.Template.Spec, tier)
		assert.Equal(t, "old-"+tier, after.Spec.JobTemplate.Spec.Template.Spec.Volumes[0].ConfigMap.Name, "the request ConfigMap is the schedule's own")
		assert.True(t, sameContainers(after.Spec.JobTemplate.Spec.Template.Spec.Containers, parseTemplate(t, commandTemplate, tier).Spec.JobTemplate.Spec.Template.Spec.Containers))
		assert.Equal(t, before.Spec.Schedule, after.Spec.Schedule)
		assert.Equal(t, before.Spec.TimeZone, after.Spec.TimeZone)
		assert.Equal(t, before.Labels, after.Labels)
		assert.Equal(t, before.Spec.JobTemplate.Spec.Template.Labels, after.Spec.JobTemplate.Spec.Template.Labels)
		assert.Equal(t, before.Spec.JobTemplate.Spec.Template.Annotations, after.Spec.JobTemplate.Spec.Template.Annotations)
	}
}

// A schedule created under the script templates mounts the command-scripts ConfigMap, which
// the chart stops shipping once the templates run kubescape-ops-tool.
func TestMigrateScheduleCronJobsMovesScriptSchedulesToTheOpsTool(t *testing.T) {
	var objects []runtime.Object
	for tier := range scheduleTemplates {
		objects = append(objects, templateConfigMap(t, opsToolTemplate, tier), schedule(t, commandTemplate, tier, "script-"+tier), schedule(t, opsToolTemplate, tier, "current-"+tier))
	}
	api, client := newMigrationAPI(objects...)

	require.NoError(t, MigrateScheduleCronJobs(context.Background(), api, "kubescape"))

	assert.Equal(t, []string{"script-kubescape-scan", "script-registry-scan", "script-vuln-scan"}, updatedNames(client))
	for tier := range scheduleTemplates {
		after, err := client.BatchV1().CronJobs("kubescape").Get(context.Background(), "script-"+tier, metav1.GetOptions{})
		require.NoError(t, err)
		spec := after.Spec.JobTemplate.Spec.Template.Spec
		assert.Equal(t, renderedPodSpec(parseTemplate(t, opsToolTemplate, tier), "script-"+tier), spec, tier)
		require.Len(t, spec.Volumes, 1, "the command-scripts and tmp-dir volumes are gone")
		assert.Equal(t, "script-"+tier, spec.Volumes[0].ConfigMap.Name)
	}
}

func TestMigrateScheduleCronJobsLeavesSchedulesAloneWhenTheTemplateCannotHelp(t *testing.T) {
	tests := []struct {
		name    string
		objects []runtime.Object
	}{
		{name: "the schedule already runs the template's containers", objects: []runtime.Object{templateConfigMap(t, httpTemplate, "vuln-scan"), schedule(t, httpTemplate, "vuln-scan", "old")}},
		{name: "the template is not installed", objects: []runtime.Object{schedule(t, httpTemplate, "vuln-scan", "old")}},
		{name: "the chart installed the CronJob", objects: []runtime.Object{templateConfigMap(t, opsToolTemplate, "vuln-scan"), chartScheduler(t, commandTemplate, "vuln-scan")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, client := newMigrationAPI(tt.objects...)
			require.NoError(t, MigrateScheduleCronJobs(context.Background(), api, "kubescape"))
			assert.Empty(t, updatedNames(client))
		})
	}
}

func TestMigrateScheduleCronJobsReportsTheFirstFailureAfterTryingEverySchedule(t *testing.T) {
	api, client := newMigrationAPI(templateConfigMap(t, commandTemplate, "vuln-scan"), schedule(t, httpTemplate, "vuln-scan", "old-a"), schedule(t, httpTemplate, "vuln-scan", "old-b"))
	boom := errors.New("conflict")
	client.PrependReactor("update", "cronjobs", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.(k8stesting.UpdateAction).GetObject().(*batchv1.CronJob).Name == "old-a" {
			return true, nil, boom
		}
		return false, nil, nil
	})

	err := MigrateScheduleCronJobs(context.Background(), api, "kubescape")

	require.ErrorIs(t, err, boom)
	after, getErr := client.BatchV1().CronJobs("kubescape").Get(context.Background(), "old-b", metav1.GetOptions{})
	require.NoError(t, getErr)
	assert.Equal(t, "quay.io/kubescape/kubectl:v1.31.0", after.Spec.JobTemplate.Spec.Template.Spec.Containers[0].Image, "the other schedule is still migrated")
}

// withPodMetadata is a template as the chart renders it with kubescapeScheduler.podLabels and
// podAnnotations (or the kubevuln and registry equivalents) set.
func withPodMetadata(t *testing.T, template, tier string, labels, annotations map[string]string) *corev1.ConfigMap {
	t.Helper()
	cronJob := parseTemplate(t, template, tier)
	pod := &cronJob.Spec.JobTemplate.Spec.Template
	for key, value := range labels {
		pod.Labels[key] = value
	}
	pod.Annotations = annotations
	data, err := yaml.Marshal(cronJob)
	require.NoError(t, err)
	configMap := templateConfigMap(t, template, tier)
	configMap.Data[cronjobTemplateName] = string(data)
	return configMap
}

func TestMigrateScheduleCronJobsAppliesTheTemplatePodMetadataToExistingSchedules(t *testing.T) {
	labels := map[string]string{"team": "platform"}
	annotations := map[string]string{"sidecar.istio.io/inject": "false"}
	var objects []runtime.Object
	for tier := range scheduleTemplates {
		stale := schedule(t, opsToolTemplate, tier, "stale-"+tier)
		stale.Spec.JobTemplate.Spec.Template.Annotations["sidecar.istio.io/inject"] = "true"
		objects = append(objects,
			withPodMetadata(t, opsToolTemplate, tier, labels, annotations),
			schedule(t, opsToolTemplate, tier, "current-"+tier),
			stale,
			schedule(t, commandTemplate, tier, "script-"+tier),
		)
	}
	api, client := newMigrationAPI(objects...)

	require.NoError(t, MigrateScheduleCronJobs(context.Background(), api, "kubescape"))

	var want []string
	for tier := range scheduleTemplates {
		want = append(want, "current-"+tier, "script-"+tier, "stale-"+tier)
	}
	sort.Strings(want)
	assert.Equal(t, want, updatedNames(client))
	for tier := range scheduleTemplates {
		for _, prefix := range []string{"current-", "stale-", "script-"} {
			name := prefix + tier
			after, err := client.BatchV1().CronJobs("kubescape").Get(context.Background(), name, metav1.GetOptions{})
			require.NoError(t, err)
			pod := after.Spec.JobTemplate.Spec.Template
			assert.Equal(t, "false", pod.Annotations["sidecar.istio.io/inject"], name)
			assert.Equal(t, "platform", pod.Labels["team"], name)
			assert.Equal(t, tier, pod.Labels[scheduleTierLabel], name)
			assert.Equal(t, "job-"+name, pod.Annotations[armotypes.CronJobTemplateAnnotationJobIDKey], "%s keeps its job ID", name)
			assert.Equal(t, "team", pod.Annotations[armotypes.CronJobTemplateAnnotationNamespaceKey], "%s keeps its namespace", name)
			assert.Equal(t, renderedPodSpec(parseTemplate(t, opsToolTemplate, tier), name), pod.Spec, name)
		}
	}
}

func TestMigrateScheduleCronJobsLeavesSchedulesWithTheTemplatePodMetadataAlone(t *testing.T) {
	labels := map[string]string{"team": "platform"}
	annotations := map[string]string{"sidecar.istio.io/inject": "false"}
	current := schedule(t, opsToolTemplate, "vuln-scan", "current")
	current.Spec.JobTemplate.Spec.Template.Labels["team"] = "platform"
	current.Spec.JobTemplate.Spec.Template.Labels["extra"] = "kept"
	current.Spec.JobTemplate.Spec.Template.Annotations["sidecar.istio.io/inject"] = "false"
	api, client := newMigrationAPI(withPodMetadata(t, opsToolTemplate, "vuln-scan", labels, annotations), current)

	require.NoError(t, MigrateScheduleCronJobs(context.Background(), api, "kubescape"))

	assert.Empty(t, updatedNames(client))
}

func TestMigrateScheduleCronJobsBackfillsRegistryRequestConfigMap(t *testing.T) {
	regSchedule := schedule(t, opsToolTemplate, "registry-scan", "reg-a")
	malformedSchedule := schedule(t, opsToolTemplate, "registry-scan", "reg-malformed")
	missingProviderSchedule := schedule(t, opsToolTemplate, "registry-scan", "reg-missing-provider")
	unsupportedProviderSchedule := schedule(t, opsToolTemplate, "registry-scan", "reg-unsupported-provider")
	whitespaceProviderSchedule := schedule(t, opsToolTemplate, "registry-scan", "reg-ws-provider")
	staleAnnotationSchedule := schedule(t, opsToolTemplate, "registry-scan", "reg-stale-annotation")
	annotatedSchedule := schedule(t, opsToolTemplate, "registry-scan", "reg-annotated")

	validCmds := apis.Commands{
		Commands: []apis.Command{
			{
				CommandName: apis.TypeScanRegistryV2,
				Args: map[string]interface{}{
					armotypes.RegistryInfoArgKey: map[string]interface{}{
						"provider":     armotypes.AWS,
						"guid":         "guid-reg-a",
						"resourceName": "reg-a",
					},
					armotypes.RegistrySecretNameArgKey: "reg-a",
				},
			},
		},
	}
	validBody, err := json.Marshal(validCmds)
	require.NoError(t, err)

	malformedCmds := apis.Commands{
		Commands: []apis.Command{
			{
				CommandName: apis.TypeScanRegistryV2,
				Args: map[string]interface{}{
					armotypes.RegistryInfoArgKey:       "not-a-map",
					armotypes.RegistrySecretNameArgKey: "reg-malformed",
				},
			},
		},
	}
	malformedBody, err := json.Marshal(malformedCmds)
	require.NoError(t, err)

	annotatedCmds := apis.Commands{
		Commands: []apis.Command{
			{
				CommandName: apis.TypeScanRegistryV2,
				Args: map[string]interface{}{
					armotypes.RegistryInfoArgKey:       "corrupted",
					armotypes.RegistrySecretNameArgKey: "reg-annotated",
				},
			},
		},
	}
	annotatedBody, err := json.Marshal(annotatedCmds)
	require.NoError(t, err)

	cmA := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "reg-a", Namespace: "kubescape"},
		Data:       map[string]string{armotypes.RegistryCommandBody: string(validBody)},
	}
	cmMalformed := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "reg-malformed", Namespace: "kubescape"},
		Data:       map[string]string{armotypes.RegistryCommandBody: string(malformedBody)},
	}
	missingProviderBody, err := json.Marshal(apis.Commands{
		Commands: []apis.Command{{
			CommandName: apis.TypeScanRegistryV2,
			Args: map[string]interface{}{
				armotypes.RegistryInfoArgKey:       map[string]interface{}{},
				armotypes.RegistrySecretNameArgKey: "reg-missing-provider",
			},
		}},
	})
	require.NoError(t, err)
	cmMissingProvider := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "reg-missing-provider", Namespace: "kubescape"},
		Data:       map[string]string{armotypes.RegistryCommandBody: string(missingProviderBody)},
	}
	unsupportedProviderBody, err := json.Marshal(apis.Commands{
		Commands: []apis.Command{{
			CommandName: apis.TypeScanRegistryV2,
			Args: map[string]interface{}{
				armotypes.RegistryInfoArgKey: map[string]interface{}{
					"provider": "bogus",
					"guid":     "guid-bogus",
				},
				armotypes.RegistrySecretNameArgKey: "reg-unsupported-provider",
			},
		}},
	})
	require.NoError(t, err)
	cmUnsupportedProvider := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "reg-unsupported-provider", Namespace: "kubescape"},
		Data:       map[string]string{armotypes.RegistryCommandBody: string(unsupportedProviderBody)},
	}
	whitespaceProviderBody, err := json.Marshal(apis.Commands{
		Commands: []apis.Command{{
			CommandName: apis.TypeScanRegistryV2,
			Args: map[string]interface{}{
				armotypes.RegistryInfoArgKey: map[string]interface{}{
					"provider": " aws ",
					"guid":     "guid-ws",
				},
				armotypes.RegistrySecretNameArgKey: "reg-ws-provider",
			},
		}},
	})
	require.NoError(t, err)
	cmWhitespaceProvider := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "reg-ws-provider", Namespace: "kubescape"},
		Data:       map[string]string{armotypes.RegistryCommandBody: string(whitespaceProviderBody)},
	}
	staleAnnotationBody, err := json.Marshal(apis.Commands{
		Commands: []apis.Command{{
			CommandName: apis.TypeScanRegistryV2,
			Args: map[string]interface{}{
				armotypes.RegistryInfoArgKey: map[string]interface{}{
					"provider":     armotypes.AWS,
					"guid":         "guid-new-owner",
					"resourceName": "reg-stale-annotation",
				},
				armotypes.RegistrySecretNameArgKey: "reg-stale-annotation",
			},
		}},
	})
	require.NoError(t, err)
	cmStaleAnnotation := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "reg-stale-annotation",
			Namespace:   "kubescape",
			Annotations: map[string]string{utils.RegistryGUIDAnnotation: "guid-old-owner"},
		},
		Data: map[string]string{armotypes.RegistryCommandBody: string(staleAnnotationBody)},
	}
	cmAnnotated := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "reg-annotated",
			Namespace:   "kubescape",
			Annotations: map[string]string{utils.RegistryGUIDAnnotation: "guid-reg-annotated"},
		},
		Data: map[string]string{armotypes.RegistryCommandBody: string(annotatedBody)},
	}

	api, client := newMigrationAPI(
		parseTemplate(t, opsToolTemplate, "registry-scan"),
		regSchedule,
		malformedSchedule,
		missingProviderSchedule,
		unsupportedProviderSchedule,
		whitespaceProviderSchedule,
		staleAnnotationSchedule,
		annotatedSchedule,
		cmA,
		cmMalformed,
		cmMissingProvider,
		cmUnsupportedProvider,
		cmWhitespaceProvider,
		cmStaleAnnotation,
		cmAnnotated,
	)

	require.NotPanics(t, func() {
		require.NoError(t, MigrateScheduleCronJobs(context.Background(), api, "kubescape"))
	})

	// Pre-upgrade valid schedule gets both annotation and standalone registryID.
	gotA, err := client.CoreV1().ConfigMaps("kubescape").Get(context.Background(), "reg-a", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "guid-reg-a", gotA.Annotations[utils.RegistryGUIDAnnotation])
	var parsedA apis.Commands
	require.NoError(t, json.Unmarshal([]byte(gotA.Data[armotypes.RegistryCommandBody]), &parsedA))
	require.Len(t, parsedA.Commands, 1)
	assert.Equal(t, "guid-reg-a", parsedA.Commands[0].Args[identifiers.AttributeRegistryID])

	// Pre-upgrade malformed schedule without annotation is left untouched.
	for _, name := range []string{"reg-malformed", "reg-missing-provider", "reg-unsupported-provider", "reg-ws-provider"} {
		got, err := client.CoreV1().ConfigMaps("kubescape").Get(context.Background(), name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Empty(t, got.Annotations[utils.RegistryGUIDAnnotation], name)
	}

	// Stale annotation left by an older watcher's in-place body rewrite is
	// reconciled to match the valid registryInfo-v1 GUID.
	gotStale, err := client.CoreV1().ConfigMaps("kubescape").Get(context.Background(), "reg-stale-annotation", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "guid-new-owner", gotStale.Annotations[utils.RegistryGUIDAnnotation])
	var parsedStale apis.Commands
	require.NoError(t, json.Unmarshal([]byte(gotStale.Data[armotypes.RegistryCommandBody]), &parsedStale))
	require.Len(t, parsedStale.Commands, 1)
	assert.Equal(t, "guid-new-owner", parsedStale.Commands[0].Args[identifiers.AttributeRegistryID])

	// Already-annotated schedule keeps its verified GUID even when registryInfo is corrupted.
	gotAnnotated, err := client.CoreV1().ConfigMaps("kubescape").Get(context.Background(), "reg-annotated", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "guid-reg-annotated", gotAnnotated.Annotations[utils.RegistryGUIDAnnotation])
	var parsedAnnotated apis.Commands
	require.NoError(t, json.Unmarshal([]byte(gotAnnotated.Data[armotypes.RegistryCommandBody]), &parsedAnnotated))
	require.Len(t, parsedAnnotated.Commands, 1)
	assert.Equal(t, "guid-reg-annotated", parsedAnnotated.Commands[0].Args[identifiers.AttributeRegistryID])

	// Re-running migration is a no-op for ConfigMaps.
	client.ClearActions()
	require.NoError(t, MigrateScheduleCronJobs(context.Background(), api, "kubescape"))
	for _, action := range client.Actions() {
		assert.NotEqual(t, "update", action.GetVerb(), "unexpected update on second migration pass: %s", action.GetResource().Resource)
	}
}
