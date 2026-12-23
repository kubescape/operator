package continuousscanning

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	armoapi "github.com/armosec/armoapi-go/apis"
	utilsmetadata "github.com/armosec/utils-k8s-go/armometadata"
	armowlid "github.com/armosec/utils-k8s-go/wlid"
	uuid "github.com/google/uuid"
	beUtils "github.com/kubescape/backend/pkg/utils"
	opautilsmetav1 "github.com/kubescape/opa-utils/httpserver/meta/v1"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/utils"
	"github.com/kubescape/operator/watcher"
	"github.com/panjf2000/ants/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/utils/ptr"
)

type syncSlice[T any] struct {
	data []T
	mx   sync.Mutex
}

func newSyncSlice[T any]() *syncSlice[T] {
	return &syncSlice[T]{
		data: []T{},
		mx:   sync.Mutex{},
	}
}

func (s *syncSlice[T]) Add(v T) {
	s.mx.Lock()
	s.data = append(s.data, v)
	s.mx.Unlock()
}

func (s *syncSlice[T]) Commands() []T {
	s.mx.Lock()
	result := s.data
	s.mx.Unlock()
	return result
}

func makePod(namespace, name, uid string) *corev1.Pod {
	if uid == "" {
		uid = uuid.NewString()
	}
	return &corev1.Pod{
		TypeMeta: metav1.TypeMeta{
			Kind:       "Pod",
			APIVersion: "v1",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			UID:       types.UID(uid),
		},
	}
}

func makeWlid(clusterName, namespace, kind, name string) string {
	return armowlid.GetK8sWLID(clusterName, namespace, kind, name)
}

func createUnstructuredPod(t *testing.T, ctx context.Context, dClient dynamic.Interface, gvr schema.GroupVersionResource, namespace string, pod *corev1.Pod, createOpts metav1.CreateOptions) error {
	t.Helper()

	dynPods := dClient.Resource(gvr).Namespace(namespace)
	podRaw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(pod)
	if err != nil {
		t.Fatalf("unable to convert object to unstructured: %v", err)
		return err
	}

	podUnstructured := &unstructured.Unstructured{Object: podRaw}
	_, err = dynPods.Create(ctx, podUnstructured, createOpts)
	if err != nil {
		t.Fatalf("Unable to create pod dynamically: %v", err)
		return err
	}
	return nil
}

type spyHandler struct {
	mx     *sync.RWMutex
	called bool
	wg     *sync.WaitGroup
}

func (h *spyHandler) Handle(ctx context.Context, e watch.Event) error {
	if !h.Called() {
		h.mx.Lock()
		h.called = true
		h.mx.Unlock()

		h.wg.Done()
	}

	return nil
}

func (h *spyHandler) Called() bool {
	h.mx.RLock()
	res := h.called
	h.mx.RUnlock()
	return res
}

var podMatchRules *MatchingRules = &MatchingRules{
	APIResources: []APIResourceMatch{
		{
			Groups:    []string{""},
			Versions:  []string{"v1"},
			Resources: []string{"Pods"},
		},
	},
}

func TestAddEventHandler(t *testing.T) {
	namespaceStub := "default"
	tt := []struct {
		name  string
		input []*corev1.Pod
	}{
		{
			name: "an added event handler should be called on new events",
			input: []*corev1.Pod{
				makePod("default", "first", ""),
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			resourcesCreatedWg := &sync.WaitGroup{}
			dynClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
			f := &stubFetcher{data: podMatchRules}
			tl := NewTargetLoader(f)
			// We use the spy handler later to verify if it's been called
			spyH := &spyHandler{called: false, wg: resourcesCreatedWg, mx: &sync.RWMutex{}}
			operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
			require.NoError(t, err)
			css := NewContinuousScanningService(operatorConfig, dynClient, tl, spyH)
			require.NoError(t, css.Launch(ctx))

			// Create Pods to be listened
			podsGvr := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "Pods"}
			createOpts := metav1.CreateOptions{}
			for _, podToCreate := range tc.input {
				// Since the fake K8s client does not wait for
				// creates to write to the event channel, try
				// to sync with a WaitGroup
				resourcesCreatedWg.Add(1)
				pod := podToCreate
				createUnstructuredPod(t, ctx, dynClient, podsGvr, namespaceStub, pod, createOpts) //nolint: errcheck
			}

			// wait for all Creates to complete
			resourcesCreatedWg.Wait()
			css.Stop()

			assert.Equal(t, true, spyH.Called())
		})
	}
}

func makePodScanObject(p *corev1.Pod) *objectsenvelopes.ScanObject {
	gvk := p.GroupVersionKind()
	so := &objectsenvelopes.ScanObject{
		ApiVersion: gvk.GroupVersion().String(),
		Kind:       gvk.Kind,
		Metadata: objectsenvelopes.ScanObjectMetadata{
			Name:      p.GetName(),
			Namespace: p.GetNamespace(),
		},
	}
	return so
}

func TestContinuousScanningService(t *testing.T) {
	clusterNameStub := "clusterCHANGEME"
	namespaceStub := "default"
	tt := []struct {
		name  string
		input []*corev1.Pod
		want  []armoapi.Command
	}{
		{
			name: "recognized event should produce a scan command",
			input: []*corev1.Pod{
				makePod("default", "first", ""),
				makePod("default", "second", ""),
				makePod("default", "third", ""),
			},
			want: []armoapi.Command{
				{
					CommandName: armoapi.TypeRunKubescape,
					Wlid:        makeWlid(clusterNameStub, namespaceStub, "Pod", "first"),
					Args: map[string]interface{}{
						utils.KubescapeScanV1: opautilsmetav1.PostScanRequest{
							ScanObject:          makePodScanObject(makePod("default", "first", "")),
							HostScanner:         ptr.To(false),
							IsDeletedScanObject: ptr.To(false),
						},
					},
				},
				{
					CommandName: armoapi.TypeRunKubescape,
					Wlid:        makeWlid(clusterNameStub, namespaceStub, "Pod", "second"),
					Args: map[string]interface{}{
						utils.KubescapeScanV1: opautilsmetav1.PostScanRequest{
							ScanObject:          makePodScanObject(makePod("default", "second", "")),
							HostScanner:         ptr.To(false),
							IsDeletedScanObject: ptr.To(false),
						},
					},
				},
				{
					CommandName: armoapi.TypeRunKubescape,
					Wlid:        makeWlid(clusterNameStub, namespaceStub, "Pod", "third"),
					Args: map[string]interface{}{
						utils.KubescapeScanV1: opautilsmetav1.PostScanRequest{
							ScanObject:          makePodScanObject(makePod("default", "third", "")),
							HostScanner:         ptr.To(false),
							IsDeletedScanObject: ptr.To(false),
						},
					},
				},
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dynClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
			resourcesCreatedWg := &sync.WaitGroup{}
			podsGvr := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "Pods"}
			gotCommands := newSyncSlice[armoapi.Command]()

			// Attach processing function as closure so it captures
			// the commands being created
			processingFunc := func(i interface{}) {
				j := i.(utils.Job)

				command := j.Obj().Command
				gotCommands.Add(*command)

				resourcesCreatedWg.Done()
			}
			wp, _ := ants.NewPoolWithFunc(1, processingFunc)
			operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{ClusterName: clusterNameStub}, &beUtils.Credentials{}, config.Config{})
			require.NoError(t, err)
			triggeringHandler := NewTriggeringHandler(wp, operatorConfig)
			stubFetcher := &stubFetcher{data: podMatchRules}
			loader := NewTargetLoader(stubFetcher)
			css := NewContinuousScanningService(operatorConfig, dynClient, loader, triggeringHandler)
			require.NoError(t, css.Launch(ctx))

			// Create Pods to be listened
			createOpts := metav1.CreateOptions{}
			for _, podToCreate := range tc.input {
				createUnstructuredPod(t, ctx, dynClient, podsGvr, namespaceStub, podToCreate, createOpts) //nolint: errcheck

				// Since the fake K8s client does not wait for
				// creates to write to the event channel, try
				// to sync with WaitGroups
				resourcesCreatedWg.Add(1)
			}

			// wait for all Creates to complete
			resourcesCreatedWg.Wait()
			css.Stop()

			assert.ElementsMatch(t, tc.want, gotCommands.Commands())
		})
	}
}

func TestLaunch_InvalidMatchingRules(t *testing.T) {
	tt := []struct {
		name  string
		input string
	}{
		{name: "null", input: "null"},
		{name: "malformed JSON", input: "{not json"},
		{name: "empty file", input: ""},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Launch panicked: %v", r)
				}
			}()

			ctx := context.Background()
			dynClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
			loader := NewTargetLoader(NewFileFetcher(strings.NewReader(tc.input)))
			operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
			require.NoError(t, err)
			css := NewContinuousScanningService(operatorConfig, dynClient, loader)

			err = css.Launch(ctx)
			require.Error(t, err)
		})
	}
}

type testCustomHandler struct {
	handleFunc func(ctx context.Context, e watch.Event) error
}

func (m *testCustomHandler) Handle(ctx context.Context, e watch.Event) error {
	if m.handleFunc != nil {
		return m.handleFunc(ctx, e)
	}
	return nil
}

func TestServiceWork_NonMetaObjectAndNil(t *testing.T) {
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	var typedNilUnstructured *unstructured.Unstructured
	events := make(chan watch.Event, 4)
	events <- watch.Event{Type: watch.Added, Object: nil}
	events <- watch.Event{Type: watch.Added, Object: typedNilUnstructured}
	events <- watch.Event{Type: watch.Error, Object: &metav1.Status{Status: "Failure", Message: "something went wrong"}}
	events <- watch.Event{Type: watch.Added, Object: makePod("default", "test-pod", "")}
	close(events)

	var handledEvents []watch.Event
	mockHandler := &testCustomHandler{
		handleFunc: func(ctx context.Context, e watch.Event) error {
			handledEvents = append(handledEvents, e)
			return nil
		},
	}

	s := &ContinuousScanningService{
		cfg:           cfg,
		eventQueue:    &watcher.CooldownQueue{ResultChan: events},
		workDone:      make(chan struct{}),
		eventHandlers: []EventHandler{mockHandler},
	}

	assert.NotPanics(t, func() {
		s.work(context.Background())
	})
	// literal nil and typed-nil objects are dropped; status and valid pod are handled
	assert.Len(t, handledEvents, 2)
}

func TestServiceListen_DropsNilAndTypedNilObjects(t *testing.T) {
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	q := watcher.NewCooldownQueueWithParams(20*time.Millisecond, 10*time.Millisecond)
	defer q.Stop()

	resourceEventsCh := make(chan watch.Event, 10)
	shutdownCh := make(chan struct{})
	defer close(shutdownCh)

	s := &ContinuousScanningService{
		cfg: cfg,
	}

	go s.listenEvents(context.Background(), shutdownCh, resourceEventsCh, q)

	var typedNilUnstructured *unstructured.Unstructured
	var typedNilPod *corev1.Pod

	resourceEventsCh <- watch.Event{Type: watch.Added, Object: nil}
	resourceEventsCh <- watch.Event{Type: watch.Added, Object: typedNilUnstructured}
	resourceEventsCh <- watch.Event{Type: watch.Added, Object: typedNilPod}
	resourceEventsCh <- watch.Event{Type: watch.Added, Object: makePod("default", "valid-pod", "")}

	select {
	case e := <-q.ResultChan:
		assert.Equal(t, "valid-pod", e.Object.(metav1.Object).GetName())
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event from cooldown queue")
	}

	// Ensure no extra events reach the queue
	select {
	case extra := <-q.ResultChan:
		t.Fatalf("unexpected extra event received: %v", extra)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestContinuousScanningService_DoubleStop(t *testing.T) {
	ctx := context.Background()
	dynClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	loader := NewTargetLoader(&stubFetcher{data: podMatchRules})
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	css := NewContinuousScanningService(operatorConfig, dynClient, loader)
	require.NoError(t, css.Launch(ctx))

	done := make(chan struct{})
	go func() {
		defer close(done)
		css.Stop()
		css.Stop()
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for double Stop()")
	}
}

func TestContinuousScanningService_StopAfterFailedLaunch(t *testing.T) {
	t.Run("stop after failed launch", func(t *testing.T) {
		ctx := context.Background()
		dynClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
		loader := NewTargetLoader(NewFileFetcher(strings.NewReader("null")))
		operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
		require.NoError(t, err)

		css := NewContinuousScanningService(operatorConfig, dynClient, loader)
		require.Error(t, css.Launch(ctx))

		done := make(chan struct{})
		go func() {
			defer close(done)
			css.Stop()
		}()

		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Stop() deadlocked after failed Launch()")
		}
	})

	t.Run("stop without launch", func(t *testing.T) {
		dynClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
		loader := NewTargetLoader(&stubFetcher{data: podMatchRules})
		operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
		require.NoError(t, err)

		css := NewContinuousScanningService(operatorConfig, dynClient, loader)

		done := make(chan struct{})
		go func() {
			defer close(done)
			css.Stop()
		}()

		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Stop() deadlocked when Launch() was never called")
		}
	})
}

func TestContinuousScanningService_ContextCancelStopsWork(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dynClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	loader := NewTargetLoader(&stubFetcher{data: podMatchRules})
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)

	css := NewContinuousScanningService(operatorConfig, dynClient, loader)
	require.NoError(t, css.Launch(ctx))

	cancel()

	select {
	case <-css.workDone:
	case <-time.After(2 * time.Second):
		t.Fatal("work did not exit after context cancellation without Stop()")
	}
}
