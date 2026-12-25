package watcher

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/registryx/interfaces"
	utilsmetadata "github.com/armosec/utils-k8s-go/armometadata"
	"github.com/kubescape/backend/pkg/command"
	"github.com/kubescape/backend/pkg/command/types/v1alpha1"
	beUtils "github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/operator/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"
)

func deleteRegistryCommand(t *testing.T, name string) v1alpha1.OperatorCommand {
	t.Helper()
	registry := armotypes.HarborImageRegistry{InstanceURL: "https://harbor.example", Username: "scanner", Password: "secret"}
	registry.Provider = armotypes.Harbor
	registry.ResourceName = name
	body, err := json.Marshal(registry)
	require.NoError(t, err)
	return v1alpha1.OperatorCommand{Spec: v1alpha1.OperatorCommandSpec{CommandType: string(command.OperatorCommandTypeDeleteRegistry), Body: body}}
}

// registryObjects is what upsertRegistry creates for a registry: the secret, the request
// ConfigMap, the job of the immediate scan and, when the registry has a scan frequency,
// the CronJob.
func registryObjects(name string, withSchedule bool) []runtime.Object {
	meta := metav1.ObjectMeta{Namespace: "kubescape", Name: name}
	objects := []runtime.Object{&corev1.Secret{ObjectMeta: meta}, &corev1.ConfigMap{ObjectMeta: meta}, &batchv1.Job{ObjectMeta: meta}}
	if withSchedule {
		objects = append(objects, &batchv1.CronJob{ObjectMeta: meta})
	}
	return objects
}

func newRegistryHandler(t *testing.T, objects ...runtime.Object) (*RegistryCommandsHandler, *fake.Clientset) {
	t.Helper()
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)
	client := fake.NewSimpleClientset(objects...)
	return &RegistryCommandsHandler{ctx: context.Background(), k8sAPI: &k8sinterface.KubernetesApi{KubernetesClient: client}, config: cfg}, client
}

// remaining reports which of a registry's objects still exist.
func remaining(t *testing.T, client *fake.Clientset, name string) map[string]bool {
	t.Helper()
	ctx := context.Background()
	exists := func(err error) bool {
		if err == nil {
			return true
		}
		require.True(t, apierrors.IsNotFound(err), err)
		return false
	}
	_, secretErr := client.CoreV1().Secrets("kubescape").Get(ctx, name, metav1.GetOptions{})
	_, configMapErr := client.CoreV1().ConfigMaps("kubescape").Get(ctx, name, metav1.GetOptions{})
	_, jobErr := client.BatchV1().Jobs("kubescape").Get(ctx, name, metav1.GetOptions{})
	_, cronJobErr := client.BatchV1().CronJobs("kubescape").Get(ctx, name, metav1.GetOptions{})
	return map[string]bool{"secret": exists(secretErr), "configmap": exists(configMapErr), "job": exists(jobErr), "cronjob": exists(cronJobErr)}
}

func TestDeleteRegistryRemovesEverythingTheRegistryHad(t *testing.T) {
	for _, withSchedule := range []bool{true, false} {
		name := "without a schedule"
		if withSchedule {
			name = "with a schedule"
		}
		t.Run(name, func(t *testing.T) {
			objects := append(registryObjects("registry-a", withSchedule), registryObjects("registry-b", true)...)
			h, client := newRegistryHandler(t, objects...)

			require.NoError(t, h.deleteRegistry(context.Background(), deleteRegistryCommand(t, "registry-a")))

			assert.Equal(t, map[string]bool{"secret": false, "configmap": false, "job": false, "cronjob": false}, remaining(t, client, "registry-a"))
			assert.Equal(t, map[string]bool{"secret": true, "configmap": true, "job": true, "cronjob": true}, remaining(t, client, "registry-b"), "another registry's objects stay")
		})
	}
}

func TestDeleteRegistryDeletesJobsWithTheirPods(t *testing.T) {
	h, client := newRegistryHandler(t, registryObjects("registry-a", true)...)

	require.NoError(t, h.deleteRegistry(context.Background(), deleteRegistryCommand(t, "registry-a")))

	policies := map[string]*metav1.DeletionPropagation{}
	for _, action := range client.Actions() {
		if del, ok := action.(k8stesting.DeleteActionImpl); ok {
			policies[del.GetResource().Resource] = del.DeleteOptions.PropagationPolicy
		}
	}
	for _, resource := range []string{"jobs", "cronjobs"} {
		require.NotNil(t, policies[resource], resource)
		assert.Equal(t, metav1.DeletePropagationBackground, *policies[resource], resource)
	}
}

func TestDeleteRegistryReportsTheFirstFailureAfterTryingEverything(t *testing.T) {
	h, client := newRegistryHandler(t, registryObjects("registry-a", true)...)
	boom := errors.New("secrets is forbidden")
	client.PrependReactor("delete", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, boom
	})

	err := h.deleteRegistry(context.Background(), deleteRegistryCommand(t, "registry-a"))

	require.ErrorIs(t, err, boom)
	assert.Equal(t, map[string]bool{"secret": true, "configmap": false, "job": false, "cronjob": false}, remaining(t, client, "registry-a"), "the rest is still removed")
}

// An update carries the whole registry, so one without a scan frequency has no schedule
// any more, and the CronJob of the earlier schedule must not go on scanning.
func TestUpdateRegistryWithoutScanFrequencyRemovesTheSchedule(t *testing.T) {
	for _, withSchedule := range []bool{true, false} {
		name := "had no schedule"
		if withSchedule {
			name = "had a schedule"
		}
		t.Run(name, func(t *testing.T) {
			objects := append(registryObjects("registry-a", withSchedule), registryObjects("registry-b", true)...)
			if withSchedule {
				objects[3].(*batchv1.CronJob).UID = "previous"
			}
			h, client := newRegistryHandler(t, objects...)
			dynamicClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
			dynamicClient.PrependReactor("patch", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, nil // the fake tracker does not support server-side apply
			})
			h.k8sAPI.DynamicClient = dynamicClient
			cmd := deleteRegistryCommand(t, "registry-a") // same body, no scan frequency
			cmd.Spec.CommandType = string(command.OperatorCommandTypeUpdateRegistry)

			require.NoError(t, h.upsertRegistry(context.Background(), cmd, false))

			for _, action := range client.Actions() {
				if del, ok := action.(k8stesting.DeleteActionImpl); ok && del.GetResource().Resource == "cronjobs" {
					require.True(t, withSchedule)
					require.NotNil(t, del.DeleteOptions.Preconditions)
					require.NotNil(t, del.DeleteOptions.Preconditions.UID)
					assert.Equal(t, "previous", string(*del.DeleteOptions.Preconditions.UID))
					assert.Equal(t, ptr.To(metav1.DeletePropagationBackground), del.DeleteOptions.PropagationPolicy)
				}
			}
			assert.Equal(t, map[string]bool{"secret": true, "configmap": true, "job": true, "cronjob": false}, remaining(t, client, "registry-a"))
			assert.True(t, remaining(t, client, "registry-b")["cronjob"], "another registry's schedule stays")
		})
	}
}

// Dynamic fake clients record Apply as a patch but do not implement server-side
// apply. Inspect the requests and use the typed fake for the live schedule.
func TestRegistryUpdateRecovery(t *testing.T) {
	const name = "registry-a"
	const schedule = "15 3 * * *"
	cmd := func(version, frequency string) v1alpha1.OperatorCommand {
		registry := armotypes.HarborImageRegistry{InstanceURL: "https://harbor.example", Username: "scanner", Password: version}
		registry.Provider = armotypes.Harbor
		registry.ResourceName = name
		registry.ScanFrequency = frequency
		registry.Repositories = []string{version}
		body, err := json.Marshal(registry)
		require.NoError(t, err)
		return v1alpha1.OperatorCommand{Spec: v1alpha1.OperatorCommandSpec{Body: body, CommandType: string(command.OperatorCommandTypeUpdateRegistry)}}
	}

	for _, tc := range []struct {
		fail       string
		frequency  string
		wantWrites []string
	}{
		{"template", schedule, nil},
		{"terminating", schedule, nil},
		{"suspend", "", nil},
		{"secrets", "", []string{"secrets"}},
		{"configmaps", "", []string{"secrets", "configmaps"}},
		{"cronjobs", "0 1 * * *", []string{"secrets", "configmaps", "cronjobs"}},
		{"delete", "", []string{"secrets", "configmaps"}},
		{"jobs", "0 1 * * *", []string{"secrets", "configmaps", "jobs"}},
	} {
		t.Run(tc.fail, func(t *testing.T) {
			var template corev1.ConfigMap
			require.NoError(t, yaml.Unmarshal(registryTemplateConfiMap, &template))
			objects := registryObjects(name, true)
			if tc.fail == "terminating" {
				objects[3].(*batchv1.CronJob).DeletionTimestamp = ptr.To(metav1.Now())
			}
			h, client := newRegistryHandler(t, append(objects, &template)...)
			dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
			h.k8sAPI.DynamicClient = dyn
			failure := errors.New("injected write failure")
			fail := tc.fail
			dyn.PrependReactor("patch", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
				if action.GetResource().Resource == fail {
					return true, nil, failure
				}
				return true, nil, nil
			})
			client.PrependReactor("get", "configmaps", func(action k8stesting.Action) (bool, runtime.Object, error) {
				if fail == "template" {
					return true, nil, failure
				}
				return false, nil, nil
			})
			client.PrependReactor("*", "cronjobs", func(action k8stesting.Action) (bool, runtime.Object, error) {
				if (action.GetVerb() == "patch" && fail == "suspend") || (action.GetVerb() == "delete" && fail == "delete") {
					return true, nil, failure
				}
				return false, nil, nil
			})
			ctx := context.Background()
			err := h.upsertRegistry(ctx, cmd("first", tc.frequency), tc.fail == "jobs")
			if tc.fail == "terminating" {
				require.ErrorContains(t, err, "still being deleted")
				require.Empty(t, dyn.Actions())
				return
			}
			require.ErrorIs(t, err, failure)
			var writes []string
			for _, action := range dyn.Actions() {
				writes = append(writes, action.GetResource().Resource)
			}
			assert.Equal(t, tc.wantWrites, writes)
			old, err := client.BatchV1().CronJobs("kubescape").Get(ctx, name, metav1.GetOptions{})
			require.NoError(t, err, "a failed input must not delete the schedule")
			assert.Equal(t, tc.fail != "suspend" && tc.fail != "template", ptr.Deref(old.Spec.Suspend, false), "the old schedule must stay paused after a partial write")

			// A new update can supersede a failed removal. No delayed retry
			// should apply the old inputs or delete the replacement schedule.
			fail = ""
			dyn.ClearActions()
			require.NoError(t, h.upsertRegistry(ctx, cmd("latest", schedule), false))
			actions := dyn.Actions()
			require.Len(t, actions, 3)
			for i, resource := range []string{"secrets", "configmaps", "cronjobs"} {
				require.Equal(t, resource, actions[i].GetResource().Resource)
				patch := actions[i].(k8stesting.PatchAction).GetPatch()
				if resource == "cronjobs" {
					var job batchv1.CronJob
					require.NoError(t, json.Unmarshal(patch, &job))
					require.Equal(t, schedule, job.Spec.Schedule)
					require.NotNil(t, job.Spec.Suspend)
					require.False(t, *job.Spec.Suspend)
				} else {
					require.Contains(t, string(patch), "latest")
					require.NotContains(t, string(patch), "first")
				}
			}
		})
	}
}

// A command can be listed again after a restart if its final status write
// failed. Its old settings must not disturb a newer successful update.
func TestRegistryUpdateReplay(t *testing.T) {
	for _, rejectStart := range []bool{true, false} {
		name := "completion write rejected"
		if rejectStart {
			name = "start write rejected"
		}
		t.Run(name, func(t *testing.T) {
			h, client := newRegistryHandler(t, registryObjects("registry-a", true)...)
			cmd := deleteRegistryCommand(t, "registry-a")
			cmd.Spec.CommandType = string(command.OperatorCommandTypeUpdateRegistry)
			cmd.Name, cmd.Namespace, cmd.ResourceVersion = "update", "kubescape", "1"
			dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
			h.k8sAPI.DynamicClient = dyn
			var statuses []v1alpha1.OperatorCommandStatus
			dyn.PrependReactor("patch", "operatorcommands", func(action k8stesting.Action) (bool, runtime.Object, error) {
				require.Equal(t, "status", action.GetSubresource())
				var patch v1alpha1.OperatorCommand
				require.NoError(t, json.Unmarshal(action.(k8stesting.PatchAction).GetPatch(), &patch))
				statuses = append(statuses, patch.Status)
				require.Equal(t, cmd.ResourceVersion, patch.ResourceVersion)
				if rejectStart || patch.Status.Completed {
					return true, nil, errors.New("status write rejected")
				}
				cmd.Status, cmd.ResourceVersion = patch.Status, "2"
				updated := &unstructured.Unstructured{}
				updated.SetResourceVersion(cmd.ResourceVersion)
				return true, updated, nil
			})
			h.handleCommand(cmd)
			require.NotEmpty(t, statuses)
			require.True(t, statuses[0].Started)
			require.False(t, statuses[0].Completed)
			if rejectStart {
				require.Empty(t, client.Actions())
				require.Len(t, dyn.Actions(), 1)
				return
			}
			require.Len(t, statuses, 2)
			require.True(t, statuses[1].Completed)
			require.NotEmpty(t, client.Actions())

			// Replay exactly what was persisted, with an active schedule.
			restarted, fresh := newRegistryHandler(t, registryObjects("registry-a", true)...)
			restarted.k8sAPI.DynamicClient = dyn
			dyn.ClearActions()
			restarted.handleCommand(cmd)
			require.Empty(t, fresh.Actions())
			require.Empty(t, dyn.Actions())
		})
	}
}

func checkRegistryCommand(t *testing.T, name string) v1alpha1.OperatorCommand {
	t.Helper()
	registry := armotypes.AWSImageRegistry{
		BaseContainerImageRegistry: armotypes.BaseContainerImageRegistry{
			Provider:     armotypes.AWS,
			ResourceName: name,
		},
		RegistryURI: "123456789012.dkr.ecr.us-east-1.amazonaws.com",
	}
	body, err := json.Marshal(registry)
	require.NoError(t, err)
	return v1alpha1.OperatorCommand{
		ObjectMeta: metav1.ObjectMeta{Name: "check-" + name, Namespace: "kubescape"},
		Spec: v1alpha1.OperatorCommandSpec{
			CommandType: string(command.OperatorCommandTypeCheckRegistry),
			Body:        body,
		},
	}
}

func TestRegistryCommandsHandler_CommandTimeoutUnblocksSubsequentCommands(t *testing.T) {
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	k8sClient := fake.NewSimpleClientset(registryObjects("registry-a", true)...)
	dynClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			v1alpha1.SchemaGroupVersionResource: "OperatorCommandList",
		},
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmdWatcher := NewCommandWatchHandler(&k8sinterface.KubernetesApi{KubernetesClient: k8sClient, DynamicClient: dynClient}, cfg)
	h := NewRegistryCommandsHandler(ctx, &k8sinterface.KubernetesApi{KubernetesClient: k8sClient, DynamicClient: dynClient}, cmdWatcher, cfg)
	h.commandTimeout = 50 * time.Millisecond
	h.listRepositories = func(cmdCtx context.Context, _ interfaces.RegistryClient, _ armotypes.ContainerImageRegistry) ([]string, error) {
		// Simulate a hung external registry that only unblocks when cmdCtx is canceled.
		<-cmdCtx.Done()
		return nil, cmdCtx.Err()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.Start()
	}()

	// Queue a hung checkRegistry followed by a deleteRegistry for registry-a.
	h.commands <- checkRegistryCommand(t, "hung-ecr")
	delCmd := deleteRegistryCommand(t, "registry-a")
	delCmd.Name = "delete-registry-a"
	delCmd.Namespace = "kubescape"
	h.commands <- delCmd

	// Once checkRegistry times out, deleteRegistry must run and remove registry-a.
	require.Eventually(t, func() bool {
		rem := remaining(t, k8sClient, "registry-a")
		return !rem["secret"] && !rem["configmap"] && !rem["job"] && !rem["cronjob"]
	}, 2*time.Second, 10*time.Millisecond, "subsequent deleteRegistry must proceed after checkRegistry times out")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RegistryCommandsHandler.Start did not exit on context cancel")
	}
}

func TestRegistryCommandsHandler_StopsOnClosedCommandsChannel(t *testing.T) {
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	k8sClient := fake.NewSimpleClientset()
	cmdWatcher := NewCommandWatchHandler(&k8sinterface.KubernetesApi{KubernetesClient: k8sClient}, cfg)
	h := NewRegistryCommandsHandler(context.Background(), &k8sinterface.KubernetesApi{KubernetesClient: k8sClient}, cmdWatcher, cfg)

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.Start()
	}()

	close(h.commands)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RegistryCommandsHandler.Start did not exit when commands channel closed")
	}
}

func TestDeleteRegistry_RespectsContextCancellation(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	for _, tc := range []struct {
		name        string
		ctx         context.Context
		wantErr     error
		wantDeletes int32
	}{
		{"canceled", canceled, context.Canceled, 0},
		{"background", context.Background(), nil, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Fake client actions omit the context. Let client-go handle cancellation.
			var deletes atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodDelete, r.Method)
				deletes.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(server.Close)

			h, _ := newRegistryHandler(t)
			h.k8sAPI.KubernetesClient = kubernetes.NewForConfigOrDie(&rest.Config{Host: server.URL})

			err := h.deleteRegistry(tc.ctx, deleteRegistryCommand(t, "registry-a"))
			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.wantDeletes, deletes.Load())
		})
	}
}
