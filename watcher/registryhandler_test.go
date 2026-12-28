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

	"github.com/armosec/armoapi-go/apis"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/armosec/registryx/interfaces"
	utilsmetadata "github.com/armosec/utils-k8s-go/armometadata"
	"github.com/kubescape/backend/pkg/command"
	"github.com/kubescape/backend/pkg/command/types/v1alpha1"
	beUtils "github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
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

func TestGetCommandForConfigMap_IncludesStandaloneRegistryID(t *testing.T) {
	registry := armotypes.AWSImageRegistry{
		BaseContainerImageRegistry: armotypes.BaseContainerImageRegistry{
			Provider:     armotypes.AWS,
			GUID:         "reg-guid-configmap",
			ResourceName: "registry-a",
		},
		RegistryURI: "123456789012.dkr.ecr.us-east-1.amazonaws.com",
	}

	body, err := getCommandForConfigMap(&registry, registry.GetBase().ResourceName)
	require.NoError(t, err)

	var commands apis.Commands
	require.NoError(t, json.Unmarshal([]byte(body), &commands))
	require.Len(t, commands.Commands, 1)
	assert.Equal(t, "reg-guid-configmap", commands.Commands[0].Args[identifiers.AttributeRegistryID])

	h, _ := newRegistryHandler(t)
	cm, err := h.generateConfigMapObject(&registry)
	require.NoError(t, err)
	assert.Equal(t, "reg-guid-configmap", cm.Annotations[utils.RegistryGUIDAnnotation])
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
			h, client := newRegistryHandler(t, objects...)
			dynamicClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
			dynamicClient.PrependReactor("patch", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, nil // the fake tracker does not support server-side apply
			})
			h.k8sAPI.DynamicClient = dynamicClient
			cmd := deleteRegistryCommand(t, "registry-a") // same body, no scan frequency
			cmd.Spec.CommandType = string(command.OperatorCommandTypeUpdateRegistry)

			require.NoError(t, h.upsertRegistry(context.Background(), cmd, false))

			assert.Equal(t, map[string]bool{"secret": true, "configmap": true, "job": true, "cronjob": false}, remaining(t, client, "registry-a"))
			assert.True(t, remaining(t, client, "registry-b")["cronjob"], "another registry's schedule stays")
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
