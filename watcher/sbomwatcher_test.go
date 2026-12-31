package watcher

import (
	"context"
	_ "embed"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/armosec/armoapi-go/apis"
	utilsmetadata "github.com/armosec/utils-k8s-go/armometadata"
	beUtils "github.com/kubescape/backend/pkg/utils"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/utils"
	spdxv1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	kssfake "github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	"github.com/panjf2000/ants/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	testImageID       = "docker.io/library/nginx@sha256:aa0afebbb3cfa473099a62c4b32e9b3fb73ed23f2a75a65ce1d4b4f55a5c2ef2"
	testImageHashOnly = "aa0afebbb3cfa473099a62c4b32e9b3fb73ed23f2a75a65ce1d4b4f55a5c2ef2"
	testImageTag      = "nginx:1.14.0"
	testWlid          = "wlid://cluster-test/namespace-default/deployment-nginx"
	testContainerName = "nginx"
)

func newTestHandler(t *testing.T, startingObjects ...runtime.Object) *WatchHandler {
	t.Helper()
	clusterConfig := utilsmetadata.ClusterConfig{}
	cfg, err := config.LoadConfig("../configuration")
	assert.NoError(t, err)
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, clusterConfig, &beUtils.Credentials{}, cfg)
	assert.NoError(t, err)

	k8sClient := k8sfake.NewClientset()
	k8sAPI := utils.NewK8sInterfaceFake(k8sClient)
	storageClient := kssfake.NewSimpleClientset(startingObjects...)
	return NewWatchHandler(operatorConfig, k8sAPI, storageClient, nil)
}

func TestHandleSBOMEvents(t *testing.T) {
	tt := []struct {
		name                string
		seedContainerData   bool // pre-populate ImageToContainerData so Wlid is known
		inputEvents         []watch.Event
		expectedObjectNames []string
		expectedCommands    []*apis.Command
		expectedErrors      []error
	}{
		{
			name:              "Adding a new SBOM with known Wlid produces a matching scan command",
			seedContainerData: true,
			inputEvents: []watch.Event{
				{
					Type: watch.Added,
					Object: &spdxv1beta1.SBOMSyft{
						ObjectMeta: metav1.ObjectMeta{
							Name: "replicaset-nginx-6ccd565b7d-nginx-49d3-1861",
							Annotations: map[string]string{
								helpersv1.ImageIDMetadataKey:  testImageID,
								helpersv1.ImageTagMetadataKey: testImageTag,
							},
						},
					},
				},
				{
					Type: watch.Modified,
					Object: &spdxv1beta1.SBOMSyft{
						ObjectMeta: metav1.ObjectMeta{
							Name: "replicaset-nginx-6ccd565b7d-nginx-e4ff-657a",
							Annotations: map[string]string{
								helpersv1.ImageIDMetadataKey:  testImageID,
								helpersv1.ImageTagMetadataKey: testImageTag,
							},
						},
					},
				},
			},
			expectedCommands: []*apis.Command{
				{
					Wlid:        testWlid,
					CommandName: apis.TypeScanImages,
					Args: map[string]interface{}{
						utils.ArgsContainerData: &utils.ContainerData{
							ContainerName: testContainerName,
							ImageID:       testImageID,
							ImageTag:      testImageTag,
							Wlid:          testWlid,
						},
					},
				},
				{
					Wlid:        testWlid,
					CommandName: apis.TypeScanImages,
					Args: map[string]interface{}{
						utils.ArgsContainerData: &utils.ContainerData{
							ContainerName: testContainerName,
							ImageID:       testImageID,
							ImageTag:      testImageTag,
							Wlid:          testWlid,
						},
					},
				},
			},
			expectedObjectNames: []string{
				"replicaset-nginx-6ccd565b7d-nginx-49d3-1861",
				"replicaset-nginx-6ccd565b7d-nginx-e4ff-657a",
			},
		},
		{
			name:              "Missing image tag",
			seedContainerData: true,
			inputEvents: []watch.Event{
				{
					Type: watch.Added,
					Object: &spdxv1beta1.SBOMSyft{
						ObjectMeta: metav1.ObjectMeta{
							Name: "replicaset-nginx-6ccd565b7d-nginx-49d3-1861",
							Annotations: map[string]string{
								helpersv1.ImageIDMetadataKey:  testImageID,
								helpersv1.ImageTagMetadataKey: "", // missing image tag
							},
						},
					},
				},
			},
			expectedObjectNames: []string{"replicaset-nginx-6ccd565b7d-nginx-49d3-1861"},
			expectedErrors: []error{
				ErrMissingImageTag,
			},
		},
		{
			name: "Delete event",
			inputEvents: []watch.Event{
				{
					Type:   watch.Deleted,
					Object: &spdxv1beta1.SBOMSyft{},
				},
			},
			expectedObjectNames: []string{""},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			var startingObjects []runtime.Object
			for _, e := range tc.inputEvents {
				startingObjects = append(startingObjects, e.Object)
			}

			ctx := context.Background()
			wh := newTestHandler(t, startingObjects...)
			if tc.seedContainerData {
				wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{
					ContainerName: testContainerName,
					Wlid:          testWlid,
				})
			}

			eventQueue := NewCooldownQueueWithParams(0, 0)
			cmdCh := make(chan *apis.Command)
			errorCh := make(chan error)

			go wh.HandleSBOMEvents(eventQueue, cmdCh, errorCh)

			go func() {
				for _, e := range tc.inputEvents {
					eventQueue.Enqueue(e)
				}
				// Deliver the coalesced batch before closing the queue.
				eventQueue.seenEvents.EvictExpired()
				eventQueue.Stop()
			}()

			done := false
			var actualErrors []error
			var actualCommands []*apis.Command
			for !done {
				select {
				case err, ok := <-errorCh:
					if !ok {
						done = true
						break
					}
					actualErrors = append(actualErrors, err)
				case cmd, ok := <-cmdCh:
					if !ok {
						done = true
						break
					}
					actualCommands = append(actualCommands, cmd)
				}
			}

			actualObjects, _ := wh.storageClient.SpdxV1beta1().SBOMSyfts("").List(ctx, metav1.ListOptions{})

			var actualObjectNames []string
			for _, obj := range actualObjects.Items {
				actualObjectNames = append(actualObjectNames, obj.ObjectMeta.Name)
			}

			assert.Equal(t, tc.expectedObjectNames, actualObjectNames, "Objects in the storage don't match")
			assert.Equal(t, tc.expectedErrors, actualErrors, "Errors don't match")
			assert.ElementsMatch(t, tc.expectedCommands, actualCommands, "Commands don't match")
		})
	}
}

// TestValidateContainerData covers the validation gate directly, including the
// new ErrMissingWlid case added to fix kubescape/operator#378.
func TestValidateContainerData(t *testing.T) {
	cases := []struct {
		name    string
		data    *utils.ContainerData
		wantErr error
	}{
		{
			name:    "all fields present",
			data:    &utils.ContainerData{ImageID: testImageID, ImageTag: testImageTag, Wlid: testWlid},
			wantErr: nil,
		},
		{
			name:    "missing ImageID",
			data:    &utils.ContainerData{ImageTag: testImageTag, Wlid: testWlid},
			wantErr: ErrMissingImageID,
		},
		{
			name:    "missing ImageTag",
			data:    &utils.ContainerData{ImageID: testImageID, Wlid: testWlid},
			wantErr: ErrMissingImageTag,
		},
		{
			name:    "missing Wlid (regression for #378)",
			data:    &utils.ContainerData{ImageID: testImageID, ImageTag: testImageTag},
			wantErr: ErrMissingWlid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorIs(t, validateContainerData(tc.data), tc.wantErr)
		})
	}
}

// TestSBOMRetryBackoff verifies the bounded exponential backoff schedule.
func TestSBOMRetryBackoff(t *testing.T) {
	// Force a known schedule.
	origInit, origMax := sbomRetryInitialDelay, sbomRetryMaxDelay
	sbomRetryInitialDelay = 1 * time.Second
	sbomRetryMaxDelay = 8 * time.Second
	t.Cleanup(func() {
		sbomRetryInitialDelay = origInit
		sbomRetryMaxDelay = origMax
	})

	assert.Equal(t, 1*time.Second, sbomRetryBackoff(0))
	assert.Equal(t, 2*time.Second, sbomRetryBackoff(1))
	assert.Equal(t, 4*time.Second, sbomRetryBackoff(2))
	assert.Equal(t, 8*time.Second, sbomRetryBackoff(3))
	// Capped.
	assert.Equal(t, 8*time.Second, sbomRetryBackoff(4))
	assert.Equal(t, 8*time.Second, sbomRetryBackoff(20))
	// Even a huge attempt that would overflow the shift stays capped.
	assert.Equal(t, 8*time.Second, sbomRetryBackoff(64))
}

func TestHandleSBOMEvents_ReconnectReplay(t *testing.T) {
	wh := newTestHandler(t)
	wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{ContainerName: testContainerName, Wlid: testWlid})

	sbom := testSBOM("nginx")
	sbom.UID, sbom.ResourceVersion = "original", "1"
	updated := sbom.DeepCopy()
	updated.ResourceVersion = "2"
	recreated := sbom.DeepCopy()
	recreated.UID = "replacement"
	noUID := sbom.DeepCopy()
	noUID.UID = ""
	noVersion := sbom.DeepCopy()
	noVersion.ResourceVersion = ""

	add := watch.Event{Type: watch.Added, Object: sbom}
	for _, tc := range []struct {
		name         string
		events       []watch.Event
		wantCommands int
	}{
		{"replayed add", []watch.Event{add, add}, 1},
		{"unchanged modification", []watch.Event{add, {Type: watch.Modified, Object: sbom}}, 1},
		{"updated version", []watch.Event{add, {Type: watch.Modified, Object: updated}}, 2},
		{"same name with new UID", []watch.Event{add, {Type: watch.Added, Object: recreated}}, 2},
		{"delete clears version", []watch.Event{add, {Type: watch.Deleted, Object: sbom}, add}, 2},
		{"missing UID", []watch.Event{{Type: watch.Added, Object: noUID}, {Type: watch.Added, Object: noUID}}, 2},
		{"missing version", []watch.Event{{Type: watch.Added, Object: noVersion}, {Type: watch.Added, Object: noVersion}}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observer := &recordingObserver{}
			wh.SetSBOMObserver(observer)
			// Deliver events after cooldown, as on successive watch connections.
			events := make(chan watch.Event, len(tc.events))
			for _, event := range tc.events {
				events <- event
			}
			close(events)
			commands := make(chan *apis.Command, len(tc.events))
			errCh := make(chan error, len(tc.events))
			wh.HandleSBOMEvents(&CooldownQueue{ResultChan: events}, commands, errCh)
			assert.Empty(t, errCh)
			assert.Len(t, commands, tc.wantCommands)
			_, observed := observer.seen()
			assert.Len(t, observed, len(tc.events))
		})
	}
}

// TestHandleSBOMEvents_WlidArrivesLate reproduces the issue: an SBOM event
// arrives before the owning pod is observed. The handler must NOT dispatch a
// scan command with Wlid="". Once the pod information lands, the re-enqueued
// SBOM should produce a correctly-attributed scan command.
func TestHandleSBOMEvents_WlidArrivesLate(t *testing.T) {
	origInit, origMax, origAttempts := sbomRetryInitialDelay, sbomRetryMaxDelay, sbomRetryMaxAttempts
	sbomRetryInitialDelay = 100 * time.Millisecond
	sbomRetryMaxDelay = 200 * time.Millisecond
	sbomRetryMaxAttempts = 10
	t.Cleanup(func() {
		sbomRetryInitialDelay = origInit
		sbomRetryMaxDelay = origMax
		sbomRetryMaxAttempts = origAttempts
	})

	sbom := &spdxv1beta1.SBOMSyft{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "replicaset-nginx-late-wlid",
			UID:             "late-wlid",
			ResourceVersion: "1",
			Namespace:       "default",
			Annotations: map[string]string{
				helpersv1.ImageIDMetadataKey:  testImageID,
				helpersv1.ImageTagMetadataKey: testImageTag,
			},
		},
	}

	wh := newTestHandler(t, sbom)
	eventQueue := NewCooldownQueueWithParams(150*time.Millisecond, 50*time.Millisecond)
	cmdCh := make(chan *apis.Command, 4)
	errorCh := make(chan error, 4)

	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		wh.HandleSBOMEvents(eventQueue, cmdCh, errorCh)
	}()
	t.Cleanup(func() {
		eventQueue.Stop()
		<-handlerDone
	})

	// Enqueue the SBOM while ImageToContainerData is empty.
	eventQueue.Enqueue(watch.Event{Type: watch.Added, Object: sbom})

	// After a couple of retry cycles, simulate the pod informer populating the map.
	time.AfterFunc(350*time.Millisecond, func() {
		wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{
			ContainerName: testContainerName,
			Wlid:          testWlid,
		})
	})

	var cmd *apis.Command
	select {
	case cmd = <-cmdCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("expected a scan command after Wlid became available")
	}

	assert.Equal(t, testWlid, cmd.Wlid, "scan command must carry the correct Wlid, not an empty string")
	assert.Equal(t, apis.TypeScanImages, cmd.CommandName)

	// No errors should have been emitted (re-enqueue path does not produce errors
	// until retries are exhausted).
	select {
	case err := <-errorCh:
		t.Fatalf("unexpected error before retry exhaustion: %v", err)
	default:
	}

	// Bookkeeping should be cleared after success.
	key := sbom.Namespace + "/" + sbom.Name
	_, exists := wh.sbomRetryAttempts.Load(key)
	assert.False(t, exists, "retry counter must be cleared on success")
}

func TestHandleSBOMEvents_LateWlidStorageIdentity(t *testing.T) {
	stored := testSBOM("nginx")
	stored.UID, stored.ResourceVersion = "current", "2"
	for _, tc := range []struct {
		name     string
		uid      types.UID
		version  string
		inStore  bool
		wantScan bool
	}{
		{"matching identity", "current", "2", true, true},
		{"payload only", "current", "2", false, false},
		{"missing UID", "", "2", true, false},
		{"missing version", "current", "", true, false},
		{"recreated", "previous", "2", true, false},
		{"updated", "current", "1", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var objects []runtime.Object
			if tc.inStore {
				objects = append(objects, stored.DeepCopy())
			}
			wh := newTestHandler(t, objects...)
			sbom := stored.DeepCopy()
			sbom.UID, sbom.ResourceVersion = tc.uid, tc.version
			key := sbom.Namespace + "/" + sbom.Name
			synctest.Test(t, func(t *testing.T) {
				events := make(chan watch.Event)
				commands := make(chan *apis.Command, 2)
				errs := make(chan error, 1)
				go wh.HandleSBOMEvents(&CooldownQueue{ResultChan: events}, commands, errs)
				events <- watch.Event{Type: watch.Added, Object: sbom}
				synctest.Wait()
				assert.NotNil(t, wh.sbomRetryAttempts.Get(key), "expected a pending retry while waiting for the workload ID")
				assert.Empty(t, commands, "cannot scan before the workload ID arrives")

				// Supply the workload, then advance the fake clock to the first retry.
				wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{ContainerName: testContainerName, Wlid: testWlid})
				time.Sleep(sbomRetryBackoff(0))
				synctest.Wait()
				close(events)
				for err := range errs {
					assert.NoError(t, err)
				}
				assert.Nil(t, wh.sbomRetryAttempts.Get(key))
				if tc.wantScan {
					require.Len(t, commands, 1)
					cmd := <-commands
					assert.Equal(t, apis.TypeScanImages, cmd.CommandName)
					assert.Equal(t, testWlid, cmd.Wlid)
				} else {
					assert.Empty(t, commands)
				}
			})
		})
	}
}

// TestHandleSBOMEvents_WlidNeverArrives_ExhaustsRetries verifies the
// "don't retry forever" requirement from the issue discussion: after a bounded
// number of attempts, the SBOM is dropped with ErrMissingWlid and no malformed
// scan command is ever produced.
func TestHandleSBOMEvents_WlidNeverArrives_ExhaustsRetries(t *testing.T) {
	origInit, origMax, origAttempts := sbomRetryInitialDelay, sbomRetryMaxDelay, sbomRetryMaxAttempts
	sbomRetryInitialDelay = 50 * time.Millisecond
	sbomRetryMaxDelay = 50 * time.Millisecond
	sbomRetryMaxAttempts = 3
	t.Cleanup(func() {
		sbomRetryInitialDelay = origInit
		sbomRetryMaxDelay = origMax
		sbomRetryMaxAttempts = origAttempts
	})

	sbom := &spdxv1beta1.SBOMSyft{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "replicaset-orphan-sbom",
			Namespace: "default",
			Annotations: map[string]string{
				helpersv1.ImageIDMetadataKey:  testImageID,
				helpersv1.ImageTagMetadataKey: testImageTag,
			},
		},
	}

	wh := newTestHandler(t, sbom)
	eventQueue := NewCooldownQueueWithParams(60*time.Millisecond, 20*time.Millisecond)
	cmdCh := make(chan *apis.Command, 4)
	errorCh := make(chan error, 4)

	// Drain cmdCh in the background so we can assert nothing was sent.
	var cmdMu sync.Mutex
	var receivedCmds []*apis.Command
	cmdDone := make(chan struct{})
	go func() {
		defer close(cmdDone)
		for c := range cmdCh {
			cmdMu.Lock()
			receivedCmds = append(receivedCmds, c)
			cmdMu.Unlock()
		}
	}()

	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		wh.HandleSBOMEvents(eventQueue, cmdCh, errorCh)
	}()
	t.Cleanup(func() {
		eventQueue.Stop()
		<-handlerDone
		close(cmdCh)
		<-cmdDone
	})

	eventQueue.Enqueue(watch.Event{Type: watch.Added, Object: sbom})

	var finalErr error
	select {
	case finalErr = <-errorCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("expected ErrMissingWlid after retries exhausted")
	}
	assert.ErrorIs(t, finalErr, ErrMissingWlid)

	cmdMu.Lock()
	assert.Empty(t, receivedCmds, "no scan commands should be dispatched when Wlid never resolves")
	cmdMu.Unlock()

	// Bookkeeping must be cleared on exhaustion to avoid leaking memory if the
	// SBOM is later re-observed.
	key := sbom.Namespace + "/" + sbom.Name
	_, exists := wh.sbomRetryAttempts.Load(key)
	assert.False(t, exists, "retry counter must be cleared on exhaustion")
}

// TestSBOMWatch_LearnsWorkloadsWithoutBackend covers a cluster with no backend, where the
// chart leaves ServiceDiscovery disabled. HandleSBOMEvents drops any SBOM whose Wlid it
// cannot find, and only pod events supply that Wlid, so the pods must be watched there too.
func TestSBOMWatch_LearnsWorkloadsWithoutBackend(t *testing.T) {
	wh := newTestHandler(t)
	assert.False(t, wh.cfg.Components().ServiceDiscovery.Enabled)
	wh.eventQueue = NewCooldownQueueWithParams(50*time.Millisecond, 10*time.Millisecond)

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "nginx", Namespace: "default"},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{Name: testContainerName, ImageID: testImageID}},
		},
	}
	_, err := wh.k8sAPI.KubernetesClient.CoreV1().Pods(pod.Namespace).Create(context.Background(), pod, metav1.CreateOptions{})
	assert.NoError(t, err)

	pool, err := ants.NewPoolWithFunc(1, func(interface{}) {})
	assert.NoError(t, err)
	defer pool.Release()

	go wh.SBOMWatch(context.Background(), pool)

	assert.Eventuallyf(t, func() bool {
		return wh.ImageToContainerData.Get(testImageHashOnly).Wlid != ""
	}, 3*time.Second, 20*time.Millisecond, "the Wlid of image %s was never learned from its pod", testImageHashOnly)
}

func TestSBOMWatchStopsOnContextCancel(t *testing.T) {
	wh := newTestHandler(t)
	wh.eventQueue = NewCooldownQueueWithParams(50*time.Millisecond, 10*time.Millisecond)
	t.Cleanup(wh.eventQueue.Stop)

	fakeWatcher := watch.NewFake()
	watchStarted := make(chan struct{})
	wh.storageClient.(*kssfake.Clientset).PrependWatchReactor("sbomsyfts", func(action k8stesting.Action) (bool, watch.Interface, error) {
		close(watchStarted)
		return true, fakeWatcher, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		wh.SBOMWatch(ctx, nil)
	}()

	select {
	case <-watchStarted:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("timed out waiting for SBOM watch to start")
	}

	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SBOMWatch did not exit after context cancellation")
	}

	assert.True(t, fakeWatcher.IsStopped(), "expected SBOM watcher to be stopped on context cancellation")
}

func TestHandleSBOMEventsStopsOnContextCancelWhenSendBlocked(t *testing.T) {
	wh := newTestHandler(t)
	wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{
		ContainerName: testContainerName,
		Wlid:          testWlid,
	})

	sbom := &spdxv1beta1.SBOMSyft{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "nginx-sbom",
			Namespace: "default",
			Annotations: map[string]string{
				helpersv1.ImageIDMetadataKey:  testImageID,
				helpersv1.ImageTagMetadataKey: testImageTag,
			},
		},
	}

	t.Run("blocked command send", func(t *testing.T) {
		observer := newSignalingObserver()
		wh.SetSBOMObserver(observer)
		events := make(chan watch.Event, 1)
		events <- watch.Event{Type: watch.Added, Object: sbom}
		cmdCh := make(chan *apis.Command) // unbuffered, no receiver
		errCh := make(chan error)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			wh.handleSBOMEvents(ctx, &CooldownQueue{ResultChan: events}, cmdCh, errCh)
		}()

		// Cancel only once the handler is past its ctx.Err() check, so it can
		// only return through the send's cancellation case.
		observer.waitForSBOM(t)
		cancel()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("handleSBOMEvents remained blocked on command send after context cancellation")
		}
	})

	t.Run("blocked error send", func(t *testing.T) {
		observer := newSignalingObserver()
		wh.SetSBOMObserver(observer)
		// No image tag, so validation fails and the handler reports the error.
		untagged := sbom.DeepCopy()
		delete(untagged.Annotations, helpersv1.ImageTagMetadataKey)
		events := make(chan watch.Event, 1)
		events <- watch.Event{Type: watch.Added, Object: untagged}
		cmdCh := make(chan *apis.Command)
		errCh := make(chan error) // unbuffered, no receiver

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			wh.handleSBOMEvents(ctx, &CooldownQueue{ResultChan: events}, cmdCh, errCh)
		}()

		observer.waitForSBOM(t)
		cancel()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("handleSBOMEvents remained blocked on error send after context cancellation")
		}
	})
}

// signalingObserver reports each SBOM handleSBOMEvents observes, which it does
// after its ctx.Err() check and before it sends a command or an error.
type signalingObserver struct {
	sboms chan struct{}
}

func newSignalingObserver() *signalingObserver {
	return &signalingObserver{sboms: make(chan struct{}, 1)}
}

func (o *signalingObserver) ObservePod(watch.EventType, *corev1.Pod) {}

func (o *signalingObserver) ObserveSBOM(watch.EventType, *spdxv1beta1.SBOMSyft) {
	o.sboms <- struct{}{}
}

func (o *signalingObserver) waitForSBOM(t *testing.T) {
	t.Helper()
	select {
	case <-o.sboms:
	case <-time.After(2 * time.Second):
		t.Fatal("handleSBOMEvents did not take the SBOM event")
	}
}

func TestSBOMDispatchRecovery(t *testing.T) {
	wh := newTestHandler(t)
	wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{ContainerName: testContainerName, Wlid: testWlid})
	sbom := testSBOM("nginx")
	sbom.UID, sbom.ResourceVersion = "original", "1"
	updated := sbom.DeepCopy()
	updated.ResourceVersion = "2"
	events := make(chan watch.Event, 6)
	for _, obj := range []*spdxv1beta1.SBOMSyft{sbom, sbom, sbom, sbom, updated, updated} {
		events <- watch.Event{Type: watch.Added, Object: obj}
	}
	close(events)
	errors := make(chan error, cap(events))
	var attempts int
	var previousFailure func()
	wh.dispatchSBOMEvents(t.Context(), &CooldownQueue{ResultChan: events}, errors, func(cmd *apis.Command, failed func()) error {
		attempts++
		switch attempts {
		case 1:
			return ants.ErrPoolOverload
		case 2:
			// The pool accepted the job, but the scanner rejected it.
			failed()
		case 3:
			previousFailure = failed
		case 4:
			// The older worker failed after a newer version arrived.
			previousFailure()
		}
		return nil
	})
	assert.Len(t, errors, 1)
	assert.ErrorIs(t, <-errors, ants.ErrPoolOverload)
	assert.Equal(t, 4, attempts)
}

func TestSBOMReplayWhileSubmissionPending(t *testing.T) {
	sbom := testSBOM("nginx")
	sbom.UID, sbom.ResourceVersion = "original", "1"
	wh := newTestHandler(t, sbom.DeepCopy())
	observer := &recordingObserver{}
	wh.SetSBOMObserver(observer)
	wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{ContainerName: testContainerName, Wlid: testWlid})
	events := make(chan watch.Event)
	errs := make(chan error, 1)
	attempts := make(chan func(), 4)
	go wh.dispatchSBOMEvents(t.Context(), &CooldownQueue{ResultChan: events}, errs, func(_ *apis.Command, failed func()) error {
		attempts <- failed
		return nil
	})
	add := watch.Event{Type: watch.Added, Object: sbom}
	events <- add
	fail := <-attempts
	events <- add
	events <- add
	// The unbuffered send is a barrier for both earlier replays.
	events <- watch.Event{Type: watch.Bookmark, Object: sbom}
	assert.Empty(t, attempts, "the original dispatch is still pending")
	fail()
	select {
	case <-attempts:
	case <-time.After(3 * time.Second):
		t.Fatal("the replay was lost when the pending scan failed")
	}
	events <- add
	events <- watch.Event{Type: watch.Bookmark, Object: sbom}
	close(events)
	// The last send only confirms receipt. Wait for the dispatcher to
	// finish observing the bookmark before taking the snapshot.
	for err := range errs {
		assert.NoError(t, err)
	}
	assert.Empty(t, attempts, "coalesce replays and retain the successful reservation")
	_, seen := observer.seen()
	assert.Len(t, seen, 6, "the internal retry must not appear as a new watch event")
}

func TestSBOMRetryChecksCurrentVersion(t *testing.T) {
	for _, tc := range []struct{ name, uid, version string }{
		{"deleted", "", ""},
		{"replaced", "replacement", "1"},
		{"updated", "original", "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sbom := testSBOM("nginx")
			sbom.UID, sbom.ResourceVersion = "original", "1"
			wh := newTestHandler(t)
			wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{ContainerName: testContainerName, Wlid: testWlid})
			events := make(chan watch.Event)
			errs := make(chan error, 1)
			attempts := make(chan func(), 2)
			go wh.dispatchSBOMEvents(t.Context(), &CooldownQueue{ResultChan: events}, errs, func(_ *apis.Command, failed func()) error {
				attempts <- failed
				return nil
			})
			add := watch.Event{Type: watch.Added, Object: sbom}
			events <- add
			fail := <-attempts
			events <- add
			events <- watch.Event{Type: watch.Bookmark, Object: sbom}

			// Storage has changed but the newer event is still in cooldown.
			if tc.uid != "" {
				current := sbom.DeepCopy()
				current.UID, current.ResourceVersion = types.UID(tc.uid), tc.version
				_, err := wh.storageClient.SpdxV1beta1().SBOMSyfts(sbom.Namespace).Create(t.Context(), current, metav1.CreateOptions{})
				require.NoError(t, err)
			}
			checked := make(chan struct{})
			wh.storageClient.(*kssfake.Clientset).PrependReactor("get", "sbomsyfts", func(k8stesting.Action) (bool, runtime.Object, error) {
				close(checked)
				return false, nil, nil
			})
			fail()
			select {
			case <-checked:
			case <-attempts:
				t.Error("retry submitted before checking the current SBOM")
			case <-time.After(3 * time.Second):
				t.Fatal("retry was not processed")
			}
			close(events)
			for err := range errs {
				assert.NoError(t, err)
			}
			assert.Empty(t, attempts, "stale replay must not reach the scanner")
		})
	}
}

func TestSBOMReplayRetainsTargetAcrossTransientReadFailure(t *testing.T) {
	original := sbomRetryInitialDelay
	sbomRetryInitialDelay = time.Millisecond
	t.Cleanup(func() { sbomRetryInitialDelay = original })
	sbom := testSBOM("nginx")
	sbom.UID, sbom.ResourceVersion = "original", "1"
	wh := newTestHandler(t, sbom)
	wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{ContainerName: testContainerName, Wlid: testWlid})
	reads := 0
	wh.storageClient.(*kssfake.Clientset).PrependReactor("get", "sbomsyfts", func(k8stesting.Action) (bool, runtime.Object, error) {
		reads++
		if reads == 1 {
			return true, nil, context.DeadlineExceeded
		}
		return false, nil, nil
	})
	events := make(chan watch.Event)
	errs := make(chan error, 4)
	attempts := make(chan func(), 3)
	go wh.dispatchSBOMEvents(t.Context(), &CooldownQueue{ResultChan: events}, errs, func(cmd *apis.Command, failed func()) error {
		assert.Equal(t, testWlid, cmd.Wlid)
		assert.Equal(t, testContainerName, cmd.Args[utils.ArgsContainerData].(*utils.ContainerData).ContainerName)
		attempts <- failed
		return nil
	})
	add := watch.Event{Type: watch.Added, Object: sbom}
	events <- add
	fail := <-attempts
	events <- add
	events <- watch.Event{Type: watch.Bookmark, Object: sbom}
	wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{ContainerName: "other", Wlid: "other"})
	fail()
	select {
	case <-attempts:
	case <-time.After(2 * time.Second):
		t.Error("expected recovery after a transient storage error without another watch event")
	}
	close(events)
	for err := range errs {
		assert.NoError(t, err)
	}
	assert.Equal(t, 2, reads)
	assert.Empty(t, attempts)
}

func TestSBOMWlidTimerChecksCurrentVersion(t *testing.T) {
	original := sbomRetryInitialDelay
	sbomRetryInitialDelay = 10 * time.Millisecond
	t.Cleanup(func() { sbomRetryInitialDelay = original })
	sbom := testSBOM("nginx")
	sbom.UID, sbom.ResourceVersion = "original", "1"
	current := sbom.DeepCopy()
	current.ResourceVersion = "2"
	wh := newTestHandler(t, current)
	checked := make(chan struct{}, 1)
	wh.storageClient.(*kssfake.Clientset).PrependReactor("get", "sbomsyfts", func(k8stesting.Action) (bool, runtime.Object, error) {
		checked <- struct{}{}
		return false, nil, nil
	})
	events := make(chan watch.Event)
	errs := make(chan error, 1)
	commands := make(chan *apis.Command, 3)
	go wh.handleSBOMEvents(t.Context(), &CooldownQueue{ResultChan: events}, commands, errs)
	events <- watch.Event{Type: watch.Added, Object: sbom}
	events <- watch.Event{Type: watch.Bookmark, Object: sbom}
	wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{ContainerName: testContainerName, Wlid: testWlid})
	select {
	case <-checked:
	case <-time.After(time.Second):
		t.Error("timer did not revalidate the SBOM")
	}
	events <- watch.Event{Type: watch.Modified, Object: current}
	events <- watch.Event{Type: watch.Added, Object: current}
	close(events)
	for err := range errs {
		assert.NoError(t, err)
	}
	assert.Len(t, commands, 1, "only the current version should be submitted")
}

func TestSBOMBlockedRetryDoesNotBlockWatch(t *testing.T) {
	sbom := testSBOM("nginx")
	sbom.UID, sbom.ResourceVersion = "original", "1"
	wh := newTestHandler(t, sbom)
	wh.ImageToContainerData.Set(testImageHashOnly, utils.ContainerData{ContainerName: testContainerName, Wlid: testWlid})
	observer := &recordingObserver{}
	wh.SetSBOMObserver(observer)
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	wh.storageClient.(*kssfake.Clientset).PrependReactor("get", "sbomsyfts", func(k8stesting.Action) (bool, runtime.Object, error) {
		close(started)
		<-release
		return false, nil, nil
	})
	events := make(chan watch.Event)
	errs := make(chan error, 1)
	attempts := make(chan func(), 4)
	go wh.dispatchSBOMEvents(t.Context(), &CooldownQueue{ResultChan: events}, errs, func(_ *apis.Command, failed func()) error {
		attempts <- failed
		return nil
	})
	defer func() {
		unblock()
		close(events)
		for err := range errs {
			assert.NoError(t, err)
		}
	}()
	add := watch.Event{Type: watch.Added, Object: sbom}
	events <- add
	fail := <-attempts
	events <- add
	// Receiving the bookmark confirms the dispatch loop processed the replay.
	events <- watch.Event{Type: watch.Bookmark, Object: sbom}
	fail()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("retry never reached storage")
	}
	other := testSBOM("other")
	other.UID, other.ResourceVersion = "other", "1"
	select {
	case events <- watch.Event{Type: watch.Added, Object: other}:
	case <-time.After(time.Second):
		t.Fatal("unrelated SBOM waited for a blocked storage read")
	}
	select {
	case <-attempts:
		_, seen := observer.seen()
		assert.Len(t, seen, 4)
	case <-time.After(time.Second):
		t.Fatal("unrelated SBOM was never dispatched")
	}
	unblock()
	select {
	case <-attempts:
	case <-time.After(time.Second):
		t.Fatal("the original retry was lost")
	}
}
