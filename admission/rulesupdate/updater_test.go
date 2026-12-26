package rulesupdate

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kubescape/backend/pkg/command/types/v1alpha1"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
)

func newFakeDynamicClient() *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			v1alpha1.SchemaGroupVersionResource: "OperatorCommandList",
		},
	)
}

func TestNewRulesUpdator_NonPositiveIntervalUsesDefault(t *testing.T) {
	for _, interval := range []time.Duration{0, -5 * time.Second} {
		updater := NewRulesUpdator(context.Background(), nil, RulesUpdaterConfig{
			Interval:  interval,
			Namespace: "kubescape",
		})
		assert.Equal(t, defaultUpdateInterval, updater.interval)
		updater.Stop()
	}
}

func TestSendUpdateRulesCommand_CreatesOperatorCommand(t *testing.T) {
	dynClient := newFakeDynamicClient()
	k8sClient := &k8sinterface.KubernetesApi{DynamicClient: dynClient}
	updater := NewRulesUpdator(context.Background(), k8sClient, RulesUpdaterConfig{
		Interval:  time.Minute,
		Namespace: "kubescape",
	})
	defer updater.Stop()

	err := updater.SendUpdateRulesCommand()
	require.NoError(t, err)

	list, err := dynClient.Resource(v1alpha1.SchemaGroupVersionResource).Namespace("kubescape").List(context.Background(), metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, list.Items, 1)

	item := list.Items[0]
	assert.True(t, strings.HasPrefix(item.GetName(), "update-rules-"))
	assert.Equal(t, "kubescape", item.GetNamespace())
	assert.Equal(t, "node-agent", item.GetLabels()["kubescape.io/app-name"])
	assert.Equal(t, "operator", item.GetLabels()["kubescape.io/node-name"])

	var gotCmd v1alpha1.OperatorCommand
	err = runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &gotCmd)
	require.NoError(t, err)
	assert.Equal(t, OperatorCommandTypeRuntimeUpdateRules, gotCmd.Spec.CommandType)
	assert.Equal(t, "v1", gotCmd.Spec.CommandVersion)
	assert.NotEmpty(t, gotCmd.Spec.GUID)
}

func TestSendUpdateRulesCommand_NilClientReturnsError(t *testing.T) {
	updater := NewRulesUpdator(context.Background(), nil, RulesUpdaterConfig{
		Interval:  time.Minute,
		Namespace: "kubescape",
	})
	defer updater.Stop()

	assert.Error(t, updater.SendUpdateRulesCommand())

	updaterWithNilDynamic := NewRulesUpdator(context.Background(), &k8sinterface.KubernetesApi{}, RulesUpdaterConfig{
		Interval:  time.Minute,
		Namespace: "kubescape",
	})
	defer updaterWithNilDynamic.Stop()

	assert.Error(t, updaterWithNilDynamic.SendUpdateRulesCommand())
}

func TestSendUpdateRulesCommand_PropagatesCreateError(t *testing.T) {
	dynClient := newFakeDynamicClient()
	dynClient.PrependReactor("create", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("api server unavailable")
	})

	k8sClient := &k8sinterface.KubernetesApi{DynamicClient: dynClient}
	updater := NewRulesUpdator(context.Background(), k8sClient, RulesUpdaterConfig{
		Interval:  time.Minute,
		Namespace: "kubescape",
	})
	defer updater.Stop()

	err := updater.SendUpdateRulesCommand()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "api server unavailable")
}

func TestStartAndStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dynClient := newFakeDynamicClient()
		k8sClient := &k8sinterface.KubernetesApi{DynamicClient: dynClient}
		updater := NewRulesUpdator(context.Background(), k8sClient, RulesUpdaterConfig{
			Interval:  15 * time.Millisecond,
			Namespace: "kubescape",
		})

		updater.Start()

		require.Eventually(t, func() bool {
			list, err := dynClient.Resource(v1alpha1.SchemaGroupVersionResource).Namespace("kubescape").List(context.Background(), metav1.ListOptions{})
			return err == nil && len(list.Items) >= 2
		}, time.Second, 10*time.Millisecond)

		updater.Stop()

		// Stop must join the updater before returning.
		synctest.Wait()
		listAfterStop, err := dynClient.Resource(v1alpha1.SchemaGroupVersionResource).Namespace("kubescape").List(context.Background(), metav1.ListOptions{})
		require.NoError(t, err)
		countAfterStop := len(listAfterStop.Items)

		time.Sleep(50 * time.Millisecond)
		listLater, err := dynClient.Resource(v1alpha1.SchemaGroupVersionResource).Namespace("kubescape").List(context.Background(), metav1.ListOptions{})
		require.NoError(t, err)
		assert.Equal(t, countAfterStop, len(listLater.Items), "updater should stop creating commands after Stop()")
	})
}

func seedOperatorCommand(t *testing.T, dynClient *dynamicfake.FakeDynamicClient, name, cmdType string, labels map[string]string, completed bool) {
	t.Helper()
	cmd := &v1alpha1.OperatorCommand{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "kubescape.io/v1alpha1",
			Kind:       "OperatorCommand",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "kubescape",
			Labels:    labels,
		},
		Spec: v1alpha1.OperatorCommandSpec{
			GUID:           name + "-guid",
			CommandType:    cmdType,
			CommandVersion: "v1",
		},
		Status: v1alpha1.OperatorCommandStatus{
			Completed: completed,
		},
	}
	un, err := runtime.DefaultUnstructuredConverter.ToUnstructured(cmd)
	require.NoError(t, err)
	_, err = dynClient.Resource(v1alpha1.SchemaGroupVersionResource).Namespace("kubescape").Create(
		context.Background(),
		&unstructured.Unstructured{Object: un},
		metav1.CreateOptions{},
	)
	require.NoError(t, err)
}

func TestRulesUpdater_CleansUpCompletedUpdateCommands(t *testing.T) {
	dynClient := newFakeDynamicClient()
	nodeAgentLabels := map[string]string{
		"kubescape.io/app-name":  "node-agent",
		"kubescape.io/node-name": "operator",
	}
	// Completed update-rules commands from prior ticks should be deleted.
	seedOperatorCommand(t, dynClient, "update-rules-old1", OperatorCommandTypeRuntimeUpdateRules, nodeAgentLabels, true)
	seedOperatorCommand(t, dynClient, "update-rules-old2", OperatorCommandTypeRuntimeUpdateRules, nodeAgentLabels, true)
	// Pending update-rules command must be preserved.
	seedOperatorCommand(t, dynClient, "update-rules-pending", OperatorCommandTypeRuntimeUpdateRules, nodeAgentLabels, false)
	// Unrelated OperatorCommand must be preserved even if completed.
	seedOperatorCommand(t, dynClient, "other-cmd-1", "scan", map[string]string{"kubescape.io/app-name": "operator"}, true)

	k8sClient := &k8sinterface.KubernetesApi{DynamicClient: dynClient}
	updater := NewRulesUpdator(context.Background(), k8sClient, RulesUpdaterConfig{
		Interval:  time.Minute,
		Namespace: "kubescape",
	})
	defer updater.Stop()

	require.NoError(t, updater.SendUpdateRulesCommand())

	list, err := dynClient.Resource(v1alpha1.SchemaGroupVersionResource).Namespace("kubescape").List(context.Background(), metav1.ListOptions{})
	require.NoError(t, err)

	names := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		names = append(names, item.GetName())
	}

	assert.NotContains(t, names, "update-rules-old1")
	assert.NotContains(t, names, "update-rules-old2")
	assert.Contains(t, names, "update-rules-pending")
	assert.Contains(t, names, "other-cmd-1")
	// Remaining items: update-rules-pending, other-cmd-1, and the newly created update-rules-* command.
	assert.Len(t, names, 3)
}

func TestRulesUpdater_CleanupFailureDoesNotBlockNewCommand(t *testing.T) {
	dynClient := newFakeDynamicClient()
	dynClient.PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("temporary list failure")
	})

	k8sClient := &k8sinterface.KubernetesApi{DynamicClient: dynClient}
	updater := NewRulesUpdator(context.Background(), k8sClient, RulesUpdaterConfig{
		Interval:  time.Minute,
		Namespace: "kubescape",
	})
	defer updater.Stop()

	require.NoError(t, updater.SendUpdateRulesCommand())

	// Remove the failing list reactor to inspect created objects.
	dynClient.ReactionChain = dynClient.ReactionChain[1:]
	list, err := dynClient.Resource(v1alpha1.SchemaGroupVersionResource).Namespace("kubescape").List(context.Background(), metav1.ListOptions{})
	require.NoError(t, err)
	assert.Len(t, list.Items, 1)
}

func TestRulesUpdater_StartIsIdempotentAndStopWaits(t *testing.T) {
	dynClient := newFakeDynamicClient()
	createStarted := make(chan struct{}, 4)
	releaseCreate := make(chan struct{})
	dynClient.PrependReactor("create", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		createStarted <- struct{}{}
		<-releaseCreate
		return false, nil, nil
	})

	k8sClient := &k8sinterface.KubernetesApi{DynamicClient: dynClient}
	updater := NewRulesUpdator(context.Background(), k8sClient, RulesUpdaterConfig{
		Interval:  time.Minute,
		Namespace: "kubescape",
	})

	// Calling Start twice must only launch a single worker goroutine.
	updater.Start()
	updater.Start()

	select {
	case <-createStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial SendUpdateRulesCommand")
	}

	stopDone := make(chan struct{})
	go func() {
		updater.Stop()
		close(stopDone)
	}()

	// Stop must wait for the in-flight SendUpdateRulesCommand to finish.
	select {
	case <-stopDone:
		t.Fatal("Stop returned before in-flight SendUpdateRulesCommand completed")
	case <-time.After(30 * time.Millisecond):
	}

	close(releaseCreate)

	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return after in-flight SendUpdateRulesCommand finished")
	}

	// Only 1 create should have been triggered across both Start() calls.
	assert.Empty(t, createStarted)
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestSendUpdateRulesCommand_SlowCleanupDoesNotExpireCreateContext(t *testing.T) {
	var listTimedOut atomic.Bool
	var createCalled atomic.Bool

	dynClient, err := dynamic.NewForConfig(&rest.Config{
		Host: "http://localhost",
		Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			switch r.Method {
			case http.MethodGet:
				// Hold the List request until its context expires.
				<-r.Context().Done()
				listTimedOut.Store(true)
				return nil, r.Context().Err()
			case http.MethodPost:
				createCalled.Store(true)
				if err := r.Context().Err(); err != nil {
					return nil, err
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					return nil, err
				}
				return &http.Response{
					StatusCode: http.StatusCreated,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(bytes.NewReader(body)),
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusMethodNotAllowed,
					Body:       io.NopCloser(strings.NewReader("unexpected method")),
				}, nil
			}
		}),
	})
	require.NoError(t, err)

	k8sClient := &k8sinterface.KubernetesApi{DynamicClient: dynClient}
	updater := NewRulesUpdator(context.Background(), k8sClient, RulesUpdaterConfig{
		Interval:  time.Minute,
		Namespace: "kubescape",
	})
	updater.commandTimeout = 30 * time.Millisecond
	defer updater.Stop()

	require.NoError(t, updater.SendUpdateRulesCommand())
	assert.True(t, listTimedOut.Load(), "cleanup List should have hit its own timeout")
	assert.True(t, createCalled.Load(), "Create should still run with a fresh timeout after cleanup times out")
}

func TestRulesUpdater_StopRacesFirstStart(t *testing.T) {
	for i := 0; i < 50; i++ {
		dynClient := newFakeDynamicClient()
		var stopped atomic.Bool
		var listAfterStop atomic.Bool
		var createAfterStop atomic.Bool
		dynClient.PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
			if stopped.Load() {
				listAfterStop.Store(true)
			}
			return false, nil, nil
		})
		dynClient.PrependReactor("create", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
			if stopped.Load() {
				createAfterStop.Store(true)
			}
			return false, nil, nil
		})

		k8sClient := &k8sinterface.KubernetesApi{DynamicClient: dynClient}
		updater := NewRulesUpdator(context.Background(), k8sClient, RulesUpdaterConfig{
			Interval:  time.Minute,
			Namespace: "kubescape",
		})

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			updater.Start()
		}()
		go func() {
			defer wg.Done()
			updater.Stop()
			stopped.Store(true)
		}()
		wg.Wait()
		// Ensure any worker started concurrently has exited before asserting.
		updater.wg.Wait()

		assert.False(t, listAfterStop.Load(), "worker must not run List after Stop() returned (iteration %d)", i)
		assert.False(t, createAfterStop.Load(), "worker must not run Create after Stop() returned (iteration %d)", i)
	}
}

// pausingCtx wraps a context and parks the first Err() call after it has
// computed its result, until release is closed. Start checks ru.ctx.Err()
// while holding ru.mu, so this parks Start between that check and
// ru.wg.Add(1): the window a concurrent Stop must not slip through.
type pausingCtx struct {
	context.Context
	once    sync.Once
	reached chan struct{}
	release chan struct{}
}

func (c *pausingCtx) Err() error {
	err := c.Context.Err()
	c.once.Do(func() {
		close(c.reached)
		<-c.release
	})
	return err
}

// TestRulesUpdater_StopDuringStartWaitsForWorker drives the Start/Stop
// interleaving from #641 deterministically: Start has seen a live context but
// not yet registered its worker when Stop is called. Stop must not return
// before that worker can be waited for, and nothing may reach the API server
// after Stop returns.
func TestRulesUpdater_StopDuringStartWaitsForWorker(t *testing.T) {
	dynClient := newFakeDynamicClient()
	var stopped atomic.Bool
	var callsAfterStop atomic.Int32
	dynClient.PrependReactor("*", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		if stopped.Load() {
			callsAfterStop.Add(1)
		}
		return false, nil, nil
	})

	updater := NewRulesUpdator(context.Background(), &k8sinterface.KubernetesApi{DynamicClient: dynClient}, RulesUpdaterConfig{
		Interval:  time.Minute,
		Namespace: "kubescape",
	})
	ctx := &pausingCtx{Context: updater.ctx, reached: make(chan struct{}), release: make(chan struct{})}
	updater.ctx = ctx

	startDone := make(chan struct{})
	go func() {
		defer close(startDone)
		updater.Start()
	}()
	select {
	case <-ctx.reached:
	case <-time.After(5 * time.Second):
		t.Fatal("Start never checked the context")
	}

	// Start has seen a live context and holds ru.mu.
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		updater.Stop()
		stopped.Store(true)
	}()

	// Wait until Stop has either returned (it did not wait for Start) or is
	// parked acquiring ru.mu inside Stop, which the goroutine stacks show. Only
	// then let Start go on, so the interleaving is the same on every run.
	deadline := time.After(5 * time.Second)
waitForStop:
	for !stopBlockedOnMutex() {
		select {
		case <-stopDone:
			t.Error("Stop returned while Start was between its context check and registering the worker")
			break waitForStop
		case <-deadline:
			t.Fatal("Stop neither returned nor blocked on ru.mu within 5s")
		case <-time.After(time.Millisecond):
		}
	}

	close(ctx.release)
	select {
	case <-startDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return")
	}
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after Start released ru.mu")
	}
	// Any worker Start launched has exited before we count its calls.
	updater.wg.Wait()

	assert.Zero(t, callsAfterStop.Load(), "the worker reached the API server after Stop returned")
}

// stopBlockedOnMutex reports whether some goroutine is inside
// RulesUpdater.Stop, blocked acquiring a sync.Mutex.
func stopBlockedOnMutex() bool {
	buf := make([]byte, 1<<20)
	buf = buf[:goruntime.Stack(buf, true)]
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "(*RulesUpdater).Stop(") && strings.Contains(g, "sync.(*Mutex).Lock") {
			return true
		}
	}
	return false
}
