package utils

import (
	"context"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/apis"
	utilsmetadata "github.com/armosec/utils-k8s-go/armometadata"
	beUtils "github.com/kubescape/backend/pkg/utils"
	instanceidhandlerv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1"
	"github.com/kubescape/operator/config"
	"github.com/panjf2000/ants/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"
)

func TestExtractContainersToImageIDsFromPod(t *testing.T) {
	tests := []struct {
		pod      *corev1.Pod
		expected map[string]string
		name     string
	}{
		{
			name: "one container",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "pod1",
					Namespace: "namespace1",
				},
				Status: corev1.PodStatus{
					ContainerStatuses: []corev1.ContainerStatus{
						{
							State: corev1.ContainerState{
								Running: &corev1.ContainerStateRunning{},
							},
							ImageID: "docker-pullable://alpine@sha256:1",
							Name:    "container1",
						},
					},
				},
			},
			expected: map[string]string{
				"container1": "alpine@sha256:1",
			},
		},
		{
			name: "two containers",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "pod2",
					Namespace: "namespace2",
				},
				Status: corev1.PodStatus{
					ContainerStatuses: []corev1.ContainerStatus{
						{
							State: corev1.ContainerState{
								Running: &corev1.ContainerStateRunning{},
							},
							ImageID: "docker-pullable://alpine@sha256:1",
							Name:    "container1",
						},
						{
							State: corev1.ContainerState{
								Running: &corev1.ContainerStateRunning{},
							},
							ImageID: "docker-pullable://alpine@sha256:2",
							Name:    "container2",
						},
					},
				},
			},
			expected: map[string]string{
				"container1": "alpine@sha256:1",
				"container2": "alpine@sha256:2",
			},
		},
		{
			name: "init container",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "pod2",
					Namespace: "namespace2",
				},
				Status: corev1.PodStatus{
					InitContainerStatuses: []corev1.ContainerStatus{
						{
							State: corev1.ContainerState{
								Running: &corev1.ContainerStateRunning{},
							},
							ImageID: "docker-pullable://alpine@sha256:1",
							Name:    "container1",
						},
						{
							State: corev1.ContainerState{
								Running: &corev1.ContainerStateRunning{},
							},
							ImageID: "docker-pullable://alpine@sha256:2",
							Name:    "container2",
						},
					},
				},
			},
			expected: map[string]string{
				"container1": "alpine@sha256:1",
				"container2": "alpine@sha256:2",
			},
		},
		{
			name: "ephemeral container running",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "pod3",
					Namespace: "namespace3",
				},
				Status: corev1.PodStatus{
					EphemeralContainerStatuses: []corev1.ContainerStatus{
						{
							State: corev1.ContainerState{
								Running: &corev1.ContainerStateRunning{},
							},
							ImageID: "docker-pullable://busybox@sha256:3",
							Name:    "debugger",
						},
					},
				},
			},
			expected: map[string]string{
				"debugger": "busybox@sha256:3",
			},
		},
		{
			name: "ephemeral container terminated (should be ignored)",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "pod-terminated-debug",
					Namespace: "namespace3",
				},
				Status: corev1.PodStatus{
					EphemeralContainerStatuses: []corev1.ContainerStatus{
						{
							State: corev1.ContainerState{
								Terminated: &corev1.ContainerStateTerminated{
									ExitCode: 0,
									Reason:   "Completed",
								},
							},
							ImageID: "docker-pullable://busybox@sha256:3",
							Name:    "debugger",
						},
					},
				},
			},
			expected: map[string]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.True(t, reflect.DeepEqual(ExtractContainersToImageIDsFromPod(tt.pod), tt.expected))
		})
	}
}

func TestPodToContainerData_EphemeralContainer(t *testing.T) {
	pod := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{
			Kind:       "Pod",
			APIVersion: "v1",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-pod",
			Namespace: "default",
		},
		Spec: corev1.PodSpec{
			EphemeralContainers: []corev1.EphemeralContainer{
				{
					EphemeralContainerCommon: corev1.EphemeralContainerCommon{
						Name:  "debugger",
						Image: "busybox:latest",
					},
				},
			},
		},
		Status: corev1.PodStatus{
			EphemeralContainerStatuses: []corev1.ContainerStatus{
				{
					Name:    "debugger",
					Image:   "busybox:latest",
					ImageID: "docker-pullable://busybox@sha256:33333",
				},
			},
		},
	}

	k8sClient := k8sfake.NewClientset(pod)
	k8sAPI := NewK8sInterfaceFake(k8sClient)

	instanceIDs, err := instanceidhandlerv1.GenerateInstanceIDFromRuntimeObj(pod, nil)
	require.NoError(t, err)
	require.Len(t, instanceIDs, 1)

	debugData, err := PodToContainerData(k8sAPI, pod, instanceIDs[0], "test-cluster")
	require.NoError(t, err)
	assert.Equal(t, "debugger", debugData.ContainerName)
	assert.Equal(t, "busybox:latest", debugData.ImageTag)
	assert.Equal(t, "busybox@sha256:33333", debugData.ImageID)
	assert.Equal(t, "ephemeralContainer", debugData.ContainerType)
}

func TestPodHasParent(t *testing.T) {
	trueVal := true
	falseVal := false

	tests := []struct {
		name     string
		pod      *corev1.Pod
		expected bool
	}{
		{
			name:     "nil pod",
			pod:      nil,
			expected: false,
		},
		{
			name: "naked pod without ownerReferences or hash",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "naked-pod",
				},
			},
			expected: false,
		},
		{
			name: "pod with apps/v1 ownerReference at index 0",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "deployment-pod",
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: "apps/v1",
							Kind:       "ReplicaSet",
							Name:       "my-deploy-rs",
						},
					},
				},
			},
			expected: true,
		},
		{
			name: "pod with batch/v1 ownerReference at index 0",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "job-pod",
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: "batch/v1",
							Kind:       "Job",
							Name:       "my-job",
						},
					},
				},
			},
			expected: true,
		},
		{
			name: "pod with non-workload ownerReference at index 0 and apps/v1 ownerReference at index 1",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "multi-owner-pod",
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: "custom.io/v1",
							Kind:       "CustomResource",
							Name:       "custom",
							Controller: &falseVal,
						},
						{
							APIVersion: "apps/v1",
							Kind:       "ReplicaSet",
							Name:       "my-deploy-rs",
							Controller: &trueVal,
						},
					},
				},
			},
			expected: true,
		},
		{
			name: "pod with owner reference where Controller is true but APIVersion is custom",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "custom-controller-pod",
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: "argoproj.io/v1alpha1",
							Kind:       "Rollout",
							Name:       "my-rollout",
							Controller: &trueVal,
						},
					},
				},
			},
			expected: true,
		},
		{
			name: "pod with non-matching owner references and no pod-template-hash",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "other-owner-pod",
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: "custom.io/v1",
							Kind:       "CustomResource",
							Name:       "custom",
							Controller: &falseVal,
						},
					},
				},
			},
			expected: false,
		},
		{
			name: "pod with non-workload ownerReference at index 0 but has pod-template-hash label",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "custom-owner-with-hash",
					Labels: map[string]string{
						"pod-template-hash": "5d5885c7b4",
					},
					OwnerReferences: []metav1.OwnerReference{
						{
							APIVersion: "custom.io/v1",
							Kind:       "CustomResource",
							Name:       "custom",
							Controller: &falseVal,
						},
					},
				},
			},
			expected: true,
		},
		{
			name: "pod without ownerReferences but has pod-template-hash label",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "hash-pod",
					Labels: map[string]string{
						"pod-template-hash": "5d5885c7b4",
					},
				},
			},
			expected: true,
		},
		{
			name: "pod with empty pod-template-hash label and no owner references",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "empty-hash-pod",
					Labels: map[string]string{
						"pod-template-hash": "",
					},
				},
			},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, PodHasParent(tt.pod))
		})
	}
}

func TestAddCommandToChannel_ContextCancellationOnSaturatedPool(t *testing.T) {
	cfg, err := config.LoadConfig("../configuration")
	require.NoError(t, err)
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
	require.NoError(t, err)

	workerStarted := make(chan struct{})
	releaseWorker := make(chan struct{})
	var canceledJobExecuted atomic.Bool
	pool, err := ants.NewPoolWithFunc(1, func(i interface{}) {
		if j, ok := i.(Job); ok && j.Obj().Command != nil {
			canceledJobExecuted.Store(true)
			return
		}
		select {
		case <-workerStarted:
		default:
			close(workerStarted)
		}
		<-releaseWorker
	}, ants.WithNonblocking(true))
	require.NoError(t, err)
	defer pool.Release()

	require.NoError(t, pool.Invoke(Job{}))
	<-workerStarted

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- AddCommandToChannel(ctx, operatorConfig, &apis.Command{CommandName: CommandScanContainerProfile}, pool)
	}()

	// Ensure AddCommandToChannel is waiting for capacity rather than returning early.
	select {
	case err := <-errCh:
		t.Fatalf("AddCommandToChannel returned before context cancellation: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	cancel()

	select {
	case err := <-errCh:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("AddCommandToChannel did not return after context cancellation on saturated pool")
	}

	// Release the busy worker and verify the canceled admission was withdrawn and never runs.
	close(releaseWorker)
	require.Eventually(t, func() bool {
		return pool.Running() == 0
	}, 2*time.Second, 10*time.Millisecond)
	assert.False(t, canceledJobExecuted.Load(), "canceled job should not be submitted after capacity returns")
}

func TestAddCommandToChannel_PreservesDeliveryWhenCapacityBecomesAvailable(t *testing.T) {
	cfg, err := config.LoadConfig("../configuration")
	require.NoError(t, err)
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
	require.NoError(t, err)

	workerStarted := make(chan struct{})
	releaseWorker := make(chan struct{})
	delivered := make(chan string, 2)
	pool, err := ants.NewPoolWithFunc(1, func(i interface{}) {
		j, ok := i.(Job)
		if ok && j.Obj().Command != nil {
			delivered <- string(j.Obj().Command.CommandName)
			return
		}
		select {
		case <-workerStarted:
		default:
			close(workerStarted)
		}
		<-releaseWorker
	}, ants.WithNonblocking(true))
	require.NoError(t, err)
	defer pool.Release()

	require.NoError(t, pool.Invoke(Job{}))
	<-workerStarted

	errCh := make(chan error, 1)
	go func() {
		errCh <- AddCommandToChannel(context.Background(), operatorConfig, &apis.Command{CommandName: CommandScanContainerProfile}, pool)
	}()

	select {
	case err := <-errCh:
		t.Fatalf("AddCommandToChannel returned while pool was saturated: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	close(releaseWorker)

	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("AddCommandToChannel did not complete after pool capacity became available")
	}

	select {
	case cmdName := <-delivered:
		assert.Equal(t, string(CommandScanContainerProfile), cmdName)
	case <-time.After(2 * time.Second):
		t.Fatal("command was not delivered to worker pool after capacity became available")
	}
}

func TestAddCommandToChannel_CompetingSubmissionsCancelPromptly(t *testing.T) {
	cfg, err := config.LoadConfig("../configuration")
	require.NoError(t, err)
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
	require.NoError(t, err)

	winnerStarted := make(chan struct{})
	releaseWinner := make(chan struct{})
	var executedJobs []string
	var mu sync.Mutex

	pool, err := ants.NewPoolWithFunc(1, func(i interface{}) {
		j, ok := i.(Job)
		if !ok || j.Obj().Command == nil {
			return
		}
		name := string(j.Obj().Command.CommandName)
		mu.Lock()
		executedJobs = append(executedJobs, name)
		mu.Unlock()
		if name == "winner" {
			close(winnerStarted)
			<-releaseWinner
		}
	}, ants.WithNonblocking(true))
	require.NoError(t, err)
	defer pool.Release()

	winnerCtx, winnerCancel := context.WithCancel(context.Background())
	defer winnerCancel()
	loserCtx, loserCancel := context.WithCancel(context.Background())

	winnerErrCh := make(chan error, 1)
	loserErrCh := make(chan error, 1)

	// Start the winner first so it occupies the single worker, then submit a competing caller.
	go func() {
		winnerErrCh <- AddCommandToChannel(winnerCtx, operatorConfig, &apis.Command{CommandName: "winner"}, pool)
	}()
	<-winnerStarted

	go func() {
		loserErrCh <- AddCommandToChannel(loserCtx, operatorConfig, &apis.Command{CommandName: "loser"}, pool)
	}()

	select {
	case err := <-loserErrCh:
		t.Fatalf("competing caller returned before cancellation while pool was occupied: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	loserCancel()

	select {
	case err := <-loserErrCh:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(300 * time.Millisecond):
		t.Fatal("competing caller did not return promptly after context cancellation")
	}

	close(releaseWinner)
	require.NoError(t, <-winnerErrCh)
	time.Sleep(30 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"winner"}, executedJobs, "canceled competing job must never execute")
}

func TestAddCommandToChannel_PromptDeliveryAfterWorkerBecomesIdle(t *testing.T) {
	cfg, err := config.LoadConfig("../configuration")
	require.NoError(t, err)
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
	require.NoError(t, err)

	firstDone := make(chan struct{})
	delivered := make(chan string, 2)
	pool, err := ants.NewPoolWithFunc(1, func(i interface{}) {
		j, ok := i.(Job)
		if !ok || j.Obj().Command == nil {
			return
		}
		name := string(j.Obj().Command.CommandName)
		delivered <- name
		if name == "first" {
			close(firstDone)
		}
	}, ants.WithNonblocking(true), ants.WithExpiryDuration(10*time.Second))
	require.NoError(t, err)
	defer pool.Release()

	require.NoError(t, AddCommandToChannel(context.Background(), operatorConfig, &apis.Command{CommandName: "first"}, pool))
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first command did not execute")
	}

	// Give ants a moment to return the finished worker to its idle queue.
	// With ExpiryDuration=10s, ants still counts the idle live worker in Running() (Free() == 0).
	time.Sleep(20 * time.Millisecond)
	require.Equal(t, 0, pool.Free(), "expected idle live worker to keep ants Free() at 0")

	done := make(chan error, 1)
	go func() {
		done <- AddCommandToChannel(context.Background(), operatorConfig, &apis.Command{CommandName: "second"}, pool)
	}()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(200 * time.Millisecond):
		t.Fatal("AddCommandToChannel stalled waiting for idle worker expiry")
	}

	assert.Equal(t, "first", <-delivered)
	select {
	case cmdName := <-delivered:
		assert.Equal(t, "second", cmdName)
	case <-time.After(200 * time.Millisecond):
		t.Fatal("second command was not delivered promptly to idle worker")
	}
}
