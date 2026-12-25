package watcher

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/armosec/armoapi-go/apis"
	utilsmetadata "github.com/armosec/utils-k8s-go/armometadata"
	"github.com/kubescape/backend/pkg/command"
	"github.com/kubescape/backend/pkg/command/types/v1alpha1"
	beUtils "github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/utils"
	"github.com/panjf2000/ants/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

func TestInvokeCommandCarriesTheJobTrackingOfTheBody(t *testing.T) {
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)
	sessions := make(chan utils.SessionObj, 1)
	pool, err := ants.NewPoolWithFunc(1, func(i interface{}) {
		job := i.(utils.Job)
		sessions <- job.Obj()
	})
	require.NoError(t, err)
	defer pool.Release()
	handler := &OperatorCommandsHandler{ctx: context.Background(), pool: pool, config: cfg}

	tests := []struct {
		name       string
		tracking   apis.JobTracking
		guid       string
		wantJob    string
		wantParent string
	}{
		{name: "parent id from the body, job id from the GUID", tracking: apis.JobTracking{JobID: "job-1", ParentID: "parent-1"}, guid: "guid-1", wantJob: "guid-1", wantParent: "parent-1"},
		{name: "no tracking in the body", guid: "guid-2", wantJob: "guid-2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, err := json.Marshal(apis.Command{CommandName: apis.TypeRunKubescape, JobTracking: tt.tracking})
			require.NoError(t, err)
			handler.invokeCommand(context.Background(), v1alpha1.OperatorCommand{Spec: v1alpha1.OperatorCommandSpec{
				GUID:        tt.guid,
				CommandType: string(command.OperatorCommandTypeOperatorAPI),
				Body:        body,
			}})
			select {
			case session := <-sessions:
				assert.Equal(t, tt.wantJob, session.JobID)
				assert.Equal(t, tt.wantParent, session.ParentJobID)
				assert.Equal(t, apis.TypeRunKubescape, session.Command.CommandName)
			case <-time.After(5 * time.Second):
				t.Fatal("the command was not handed to the worker pool")
			}
		})
	}
}

func TestInvokeCommandClosedPoolUpdatesCommandStatus(t *testing.T) {
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	pool, err := ants.NewPoolWithFunc(1, func(any) {})
	require.NoError(t, err)
	pool.Release()

	dynClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	var patchedRaw []byte
	dynClient.PrependReactor("patch", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
		patchAction, ok := action.(clienttesting.PatchAction)
		require.True(t, ok)
		assert.Equal(t, "status", patchAction.GetSubresource())
		assert.Equal(t, "kubescape", patchAction.GetNamespace())
		assert.Equal(t, "test-cmd", patchAction.GetName())
		patchedRaw = patchAction.GetPatch()
		return true, nil, nil
	})

	k8sAPI := &k8sinterface.KubernetesApi{
		DynamicClient: dynClient,
	}

	handler := &OperatorCommandsHandler{
		ctx:    context.Background(),
		pool:   pool,
		config: cfg,
		k8sAPI: k8sAPI,
	}

	body, err := json.Marshal(apis.Command{CommandName: apis.TypeRunKubescape})
	require.NoError(t, err)

	opcmd := v1alpha1.OperatorCommand{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-cmd",
			Namespace: "kubescape",
		},
		Spec: v1alpha1.OperatorCommandSpec{
			GUID:        "guid-pool-rejection",
			CommandType: string(command.OperatorCommandTypeOperatorAPI),
			Body:        body,
		},
	}

	handler.invokeCommand(context.Background(), opcmd)

	require.NotEmpty(t, patchedRaw, "expected OperatorCommand status to be patched on pool rejection")

	var statusPatch struct {
		Status v1alpha1.OperatorCommandStatus `json:"status"`
	}
	err = json.Unmarshal(patchedRaw, &statusPatch)
	require.NoError(t, err)

	assert.True(t, statusPatch.Status.Started)
	assert.True(t, statusPatch.Status.Completed)
	assert.Equal(t, "operator", statusPatch.Status.Executer)
	require.NotNil(t, statusPatch.Status.Error)
	assert.Contains(t, statusPatch.Status.Error.Message, "failed to queue command for execution")
	assert.Contains(t, statusPatch.Status.Error.Message, ants.ErrPoolClosed.Error())
}

func TestInvokeCommandSaturatedPool(t *testing.T) {
	for _, tc := range []string{"capacity returns", "shutdown"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				busy, release := context.WithCancel(t.Context())
				defer release()
				jobs := make(chan string, 1)
				pool, err := ants.NewPoolWithFunc(1, func(v any) {
					if v == "busy" {
						<-busy.Done()
						return
					}
					job := v.(utils.Job)
					jobs <- job.Obj().JobID
				}, ants.WithNonblocking(true))
				require.NoError(t, err)
				defer pool.Release()
				require.NoError(t, pool.Invoke("busy"))

				client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
				client.PrependReactor("patch", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, nil
				})
				handler := &OperatorCommandsHandler{pool: pool, k8sAPI: &k8sinterface.KubernetesApi{DynamicClient: client}}
				cmd := v1alpha1.OperatorCommand{
					ObjectMeta: metav1.ObjectMeta{Name: "scan", Namespace: "kubescape"},
					Spec:       v1alpha1.OperatorCommandSpec{GUID: "scan", Body: []byte(`{"commandName":"kubescapeScan"}`)},
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan struct{})
				go func() {
					defer close(done)
					handler.invokeCommand(ctx, cmd)
				}()
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("submission returned while the only worker was busy")
				default:
				}
				if tc == "shutdown" {
					cancel()
				} else {
					release()
				}
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("command admission did not return")
				}
				synctest.Wait()
				require.Len(t, client.Actions(), 1, "waiting command must record unstarted claim status once before admission")
				patchAction, ok := client.Actions()[0].(clienttesting.PatchAction)
				require.True(t, ok)
				assert.Equal(t, "status", patchAction.GetSubresource())
				var statusPatch struct {
					Status v1alpha1.OperatorCommandStatus `json:"status"`
				}
				require.NoError(t, json.Unmarshal(patchAction.GetPatch(), &statusPatch))
				assert.False(t, statusPatch.Status.Started)
				assert.False(t, statusPatch.Status.Completed)
				assert.Nil(t, statusPatch.Status.StartedAt)
				assert.Nil(t, statusPatch.Status.CompletedAt)
				assert.Nil(t, statusPatch.Status.Error)
				assert.Equal(t, "operator", statusPatch.Status.Executer)
				if tc == "shutdown" {
					assert.Empty(t, jobs)
				} else {
					require.Len(t, jobs, 1)
					assert.Equal(t, "scan", <-jobs)
				}
			})
		})
	}
}

func TestSaturatedAdmissionCanceledThenDelayedRestart(t *testing.T) {
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	busy, releaseBusy := context.WithCancel(context.Background())
	defer releaseBusy()
	saturatedPool, err := ants.NewPoolWithFunc(1, func(v any) {
		if v == "busy" {
			<-busy.Done()
		}
	}, ants.WithNonblocking(true))
	require.NoError(t, err)
	defer saturatedPool.Release()
	require.NoError(t, saturatedPool.Invoke("busy"))

	client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	var patchedStatus v1alpha1.OperatorCommandStatus
	client.PrependReactor("patch", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
		patchAction := action.(clienttesting.PatchAction)
		var statusPatch struct {
			Status v1alpha1.OperatorCommandStatus `json:"status"`
		}
		if err := json.Unmarshal(patchAction.GetPatch(), &statusPatch); err != nil {
			return true, nil, err
		}
		patchedStatus = statusPatch.Status
		return true, nil, nil
	})
	k8sAPI := &k8sinterface.KubernetesApi{DynamicClient: client}

	oldCreated := metav1.NewTime(time.Now().Add(-31 * time.Minute))
	abandonedCmd := v1alpha1.OperatorCommand{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "abandoned-scan",
			Namespace:         "kubescape",
			CreationTimestamp: oldCreated,
		},
		Spec: v1alpha1.OperatorCommandSpec{
			GUID:        "guid-abandoned",
			CommandType: string(command.OperatorCommandTypeOperatorAPI),
			Body:        []byte(`{"commandName":"kubescapeScan"}`),
		},
	}

	handler := &OperatorCommandsHandler{pool: saturatedPool, k8sAPI: k8sAPI, config: cfg}
	shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.invokeCommand(shutdownCtx, abandonedCmd)
	}()

	require.Eventually(t, func() bool {
		return saturatedPool.Waiting() == 0 && saturatedPool.Running() == 1
	}, time.Second, time.Millisecond)
	cancelShutdown()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("abandoned admission did not return after shutdown")
	}

	// Simulate delayed restart (>30m after creation) with the persisted status.
	abandonedCmd.Status = patchedStatus
	staleCmd := v1alpha1.OperatorCommand{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "unrelated-stale",
			Namespace:         "kubescape",
			CreationTimestamp: oldCreated,
		},
		Spec: v1alpha1.OperatorCommandSpec{
			GUID:        "guid-stale",
			CommandType: string(command.OperatorCommandTypeOperatorAPI),
			Body:        []byte(`{"commandName":"kubescapeScan"}`),
		},
		Status: v1alpha1.OperatorCommandStatus{
			Completed: true,
		},
	}

	restartedJobs := make(chan string, 2)
	restartedPool, err := ants.NewPoolWithFunc(1, func(v any) {
		job := v.(utils.Job)
		restartedJobs <- job.Obj().JobID
	}, ants.WithNonblocking(true))
	require.NoError(t, err)
	defer restartedPool.Release()

	restartCtx, cancelRestart := context.WithCancel(context.Background())
	defer cancelRestart()
	cw := NewCommandWatchHandler(k8sAPI, cfg)
	restartedHandler := NewOperatorCommandsHandler(restartCtx, restartedPool, k8sAPI, cw, cfg)
	go restartedHandler.Start()

	for _, item := range []v1alpha1.OperatorCommand{staleCmd, abandonedCmd} {
		raw, err := json.Marshal(item)
		require.NoError(t, err)
		var obj map[string]any
		require.NoError(t, json.Unmarshal(raw, &obj))
		cw.AddHandler(&unstructured.Unstructured{Object: obj})
	}

	select {
	case jobID := <-restartedJobs:
		assert.Equal(t, "guid-abandoned", jobID)
	case <-time.After(time.Second):
		t.Fatal("abandoned command was skipped after delayed restart")
	}

	select {
	case extra := <-restartedJobs:
		t.Fatalf("unrelated stale command should not be replayed, got %s", extra)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestInvokeCommandUnstartedPatchFailure(t *testing.T) {
	origTimeout, origDelay, origMaxDelay := unstartedPatchTimeout, unstartedPatchRetryDelay, unstartedPatchMaxDelay
	unstartedPatchTimeout = 50 * time.Millisecond
	unstartedPatchRetryDelay = 5 * time.Millisecond
	unstartedPatchMaxDelay = 10 * time.Millisecond
	defer func() {
		unstartedPatchTimeout, unstartedPatchRetryDelay, unstartedPatchMaxDelay = origTimeout, origDelay, origMaxDelay
	}()

	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	busy, releaseBusy := context.WithCancel(context.Background())
	defer releaseBusy()
	pool, err := ants.NewPoolWithFunc(1, func(v any) {
		if v == "busy" {
			<-busy.Done()
		}
	}, ants.WithNonblocking(true))
	require.NoError(t, err)
	defer pool.Release()
	require.NoError(t, pool.Invoke("busy"))

	client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	patchAttempts := 0
	client.PrependReactor("patch", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
		patchAttempts++
		return true, nil, errors.New("apiserver unavailable")
	})
	k8sAPI := &k8sinterface.KubernetesApi{DynamicClient: client}

	cmd := v1alpha1.OperatorCommand{
		ObjectMeta: metav1.ObjectMeta{Name: "scan-patch-fail", Namespace: "kubescape"},
		Spec: v1alpha1.OperatorCommandSpec{
			GUID:        "guid-patch-fail",
			CommandType: string(command.OperatorCommandTypeOperatorAPI),
			Body:        []byte(`{"commandName":"kubescapeScan"}`),
		},
	}

	handler := &OperatorCommandsHandler{pool: pool, k8sAPI: k8sAPI, config: cfg}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.invokeCommand(ctx, cmd)
	}()

	require.Eventually(t, func() bool {
		return pool.Waiting() == 0 && pool.Running() == 1
	}, time.Second, time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("invokeCommand did not return after cancellation when PATCH failed")
	}
	assert.GreaterOrEqual(t, patchAttempts, 3)
}

func TestInvokeCommandUnstartedPatchRetrySucceeds(t *testing.T) {
	origTimeout, origDelay, origMaxDelay := unstartedPatchTimeout, unstartedPatchRetryDelay, unstartedPatchMaxDelay
	unstartedPatchTimeout = 200 * time.Millisecond
	unstartedPatchRetryDelay = 5 * time.Millisecond
	unstartedPatchMaxDelay = 10 * time.Millisecond
	defer func() {
		unstartedPatchTimeout, unstartedPatchRetryDelay, unstartedPatchMaxDelay = origTimeout, origDelay, origMaxDelay
	}()

	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	busy, releaseBusy := context.WithCancel(context.Background())
	defer releaseBusy()
	pool, err := ants.NewPoolWithFunc(1, func(v any) {
		if v == "busy" {
			<-busy.Done()
		}
	}, ants.WithNonblocking(true))
	require.NoError(t, err)
	defer pool.Release()
	require.NoError(t, pool.Invoke("busy"))

	client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	patchAttempts := 0
	var patchedStatus v1alpha1.OperatorCommandStatus
	client.PrependReactor("patch", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
		patchAttempts++
		if patchAttempts <= 4 {
			return true, nil, errors.New("transient apiserver error")
		}
		patchAction := action.(clienttesting.PatchAction)
		var body struct {
			Status v1alpha1.OperatorCommandStatus `json:"status"`
		}
		require.NoError(t, json.Unmarshal(patchAction.GetPatch(), &body))
		patchedStatus = body.Status
		return true, nil, nil
	})
	k8sAPI := &k8sinterface.KubernetesApi{DynamicClient: client}

	cmd := v1alpha1.OperatorCommand{
		ObjectMeta: metav1.ObjectMeta{Name: "scan-patch-retry", Namespace: "kubescape"},
		Spec: v1alpha1.OperatorCommandSpec{
			GUID:        "guid-patch-retry",
			CommandType: string(command.OperatorCommandTypeOperatorAPI),
			Body:        []byte(`{"commandName":"kubescapeScan"}`),
		},
	}

	handler := &OperatorCommandsHandler{pool: pool, k8sAPI: k8sAPI, config: cfg}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.invokeCommand(ctx, cmd)
	}()

	require.Eventually(t, func() bool {
		return pool.Waiting() == 0 && pool.Running() == 1
	}, time.Second, time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("invokeCommand did not return after cancellation when PATCH retried")
	}
	assert.Equal(t, 5, patchAttempts)
	assert.Equal(t, "operator", patchedStatus.Executer)
	assert.False(t, patchedStatus.Started)
	assert.False(t, patchedStatus.Completed)
}

func TestInvokeCommandAbandonedAdmissionReplayedAndUnmarkedOldCommandSkipped(t *testing.T) {
	origTimeout, origDelay, origMaxDelay := unstartedPatchTimeout, unstartedPatchRetryDelay, unstartedPatchMaxDelay
	unstartedPatchTimeout = 100 * time.Millisecond
	unstartedPatchRetryDelay = 5 * time.Millisecond
	unstartedPatchMaxDelay = 10 * time.Millisecond
	defer func() {
		unstartedPatchTimeout, unstartedPatchRetryDelay, unstartedPatchMaxDelay = origTimeout, origDelay, origMaxDelay
	}()

	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	busy, releaseBusy := context.WithCancel(context.Background())
	defer releaseBusy()
	saturatedPool, err := ants.NewPoolWithFunc(1, func(v any) {
		if v == "busy" {
			<-busy.Done()
		}
	}, ants.WithNonblocking(true))
	require.NoError(t, err)
	defer saturatedPool.Release()
	require.NoError(t, saturatedPool.Invoke("busy"))

	client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	patched := make(chan v1alpha1.OperatorCommandStatus, 1)
	client.PrependReactor("patch", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
		patchAction := action.(clienttesting.PatchAction)
		var body struct {
			Status v1alpha1.OperatorCommandStatus `json:"status"`
		}
		require.NoError(t, json.Unmarshal(patchAction.GetPatch(), &body))
		patched <- body.Status
		return true, nil, nil
	})
	k8sAPI := &k8sinterface.KubernetesApi{DynamicClient: client}

	oldCreated := metav1.NewTime(time.Now().Add(-minOperatorCommandAge - 10*time.Minute))
	abandonedCmd := v1alpha1.OperatorCommand{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "scan-abandoned-admission",
			Namespace:         "kubescape",
			CreationTimestamp: oldCreated,
		},
		Spec: v1alpha1.OperatorCommandSpec{
			GUID:        "guid-abandoned-admission",
			CommandType: string(command.OperatorCommandTypeOperatorAPI),
			Body:        []byte(`{"commandName":"kubescapeScan"}`),
		},
	}

	handler := &OperatorCommandsHandler{pool: saturatedPool, k8sAPI: k8sAPI, config: cfg}
	shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.invokeCommand(shutdownCtx, abandonedCmd)
	}()

	var persistedStatus v1alpha1.OperatorCommandStatus
	select {
	case persistedStatus = <-patched:
	case <-time.After(time.Second):
		t.Fatal("expected pre-admission unstarted status patch before waiting")
	}
	assert.Equal(t, "operator", persistedStatus.Executer)
	assert.False(t, persistedStatus.Started)
	assert.False(t, persistedStatus.Completed)

	cancelShutdown()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("abandoned admission did not return after shutdown")
	}

	// Simulate delayed restart (>30m after creation).
	restartedJobs := make(chan string, 2)
	restartedPool, err := ants.NewPoolWithFunc(1, func(v any) {
		job := v.(utils.Job)
		restartedJobs <- job.Obj().JobID
	}, ants.WithNonblocking(true))
	require.NoError(t, err)
	defer restartedPool.Release()

	restartCtx, cancelRestart := context.WithCancel(context.Background())
	defer cancelRestart()
	cw := NewCommandWatchHandler(k8sAPI, cfg)
	restartedHandler := NewOperatorCommandsHandler(restartCtx, restartedPool, k8sAPI, cw, cfg)
	go restartedHandler.Start()

	// Unrelated old, unstarted, unmarked command left while offline must remain skipped.
	unrelatedOldCmd := v1alpha1.OperatorCommand{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "old-unmarked-command",
			Namespace:         "kubescape",
			CreationTimestamp: oldCreated,
		},
		Spec: v1alpha1.OperatorCommandSpec{
			GUID:        "guid-old-unmarked",
			CommandType: string(command.OperatorCommandTypeOperatorAPI),
			Body:        []byte(`{"commandName":"kubescapeScan"}`),
		},
	}
	rawUnrelated, err := json.Marshal(unrelatedOldCmd)
	require.NoError(t, err)
	var unrelatedObj map[string]any
	require.NoError(t, json.Unmarshal(rawUnrelated, &unrelatedObj))
	cw.AddHandler(&unstructured.Unstructured{Object: unrelatedObj})

	// Command marked before admission wait is recovered and replayed.
	abandonedCmd.Status = persistedStatus
	rawAbandoned, err := json.Marshal(abandonedCmd)
	require.NoError(t, err)
	var abandonedObj map[string]any
	require.NoError(t, json.Unmarshal(rawAbandoned, &abandonedObj))
	cw.AddHandler(&unstructured.Unstructured{Object: abandonedObj})

	select {
	case jobID := <-restartedJobs:
		assert.Equal(t, "guid-abandoned-admission", jobID)
	case <-time.After(time.Second):
		t.Fatal("marked abandoned-admission command was skipped after delayed restart")
	}
	select {
	case unexpected := <-restartedJobs:
		t.Fatalf("unexpectedly dispatched unrelated old unmarked command: %s", unexpected)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestInvokeCommandPreAdmissionPatchRetriesBeyondSingleTimeout(t *testing.T) {
	origTimeout, origDelay, origMaxDelay := unstartedPatchTimeout, unstartedPatchRetryDelay, unstartedPatchMaxDelay
	unstartedPatchTimeout = 25 * time.Millisecond
	unstartedPatchRetryDelay = 10 * time.Millisecond
	unstartedPatchMaxDelay = 10 * time.Millisecond
	defer func() {
		unstartedPatchTimeout, unstartedPatchRetryDelay, unstartedPatchMaxDelay = origTimeout, origDelay, origMaxDelay
	}()

	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	busy, releaseBusy := context.WithCancel(context.Background())
	defer releaseBusy()
	saturatedPool, err := ants.NewPoolWithFunc(1, func(v any) {
		if v == "busy" {
			<-busy.Done()
		}
	}, ants.WithNonblocking(true))
	require.NoError(t, err)
	defer saturatedPool.Release()
	require.NoError(t, saturatedPool.Invoke("busy"))

	client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	var patchAttempts int
	patched := make(chan v1alpha1.OperatorCommandStatus, 1)
	client.PrependReactor("patch", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
		patchAttempts++
		if patchAttempts <= 4 {
			return true, nil, errors.New("transient apiserver outage")
		}
		patchAction := action.(clienttesting.PatchAction)
		var body struct {
			Status v1alpha1.OperatorCommandStatus `json:"status"`
		}
		require.NoError(t, json.Unmarshal(patchAction.GetPatch(), &body))
		patched <- body.Status
		return true, nil, nil
	})
	k8sAPI := &k8sinterface.KubernetesApi{DynamicClient: client}

	cmd := v1alpha1.OperatorCommand{
		ObjectMeta: metav1.ObjectMeta{Name: "scan-extended-outage", Namespace: "kubescape"},
		Spec: v1alpha1.OperatorCommandSpec{
			GUID:        "guid-extended-outage",
			CommandType: string(command.OperatorCommandTypeOperatorAPI),
			Body:        []byte(`{"commandName":"kubescapeScan"}`),
		},
	}

	handler := &OperatorCommandsHandler{pool: saturatedPool, k8sAPI: k8sAPI, config: cfg}
	shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
	defer cancelShutdown()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.invokeCommand(shutdownCtx, cmd)
	}()

	var persistedStatus v1alpha1.OperatorCommandStatus
	select {
	case persistedStatus = <-patched:
	case <-time.After(time.Second):
		t.Fatal("expected pre-admission unstarted status patch to keep retrying until API recovery")
	}
	assert.Equal(t, "operator", persistedStatus.Executer)
	assert.False(t, persistedStatus.Started)
	assert.False(t, persistedStatus.Completed)

	cancelShutdown()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("invokeCommand did not return after shutdown")
	}
	assert.Equal(t, 5, patchAttempts)
}

func TestOperatorCommandsHandlerStartStopsOnCanceledContextWithoutDrainingBuffer(t *testing.T) {
	pool, err := ants.NewPoolWithFunc(1, func(v any) {
		t.Fatalf("unexpected job invocation on canceled context: %v", v)
	})
	require.NoError(t, err)
	defer pool.Release()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	handler := &OperatorCommandsHandler{
		ctx:      ctx,
		pool:     pool,
		commands: make(chan v1alpha1.OperatorCommand, 1),
	}
	handler.commands <- v1alpha1.OperatorCommand{
		Spec: v1alpha1.OperatorCommandSpec{
			GUID:        "buffered-after-cancel",
			CommandType: string(command.OperatorCommandTypeOperatorAPI),
			Body:        []byte(`{"commandName":"kubescapeScan"}`),
		},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.Start()
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Start did not exit promptly when context was already canceled")
	}
	assert.Len(t, handler.commands, 1, "buffered command should not be consumed after context cancellation")
}
