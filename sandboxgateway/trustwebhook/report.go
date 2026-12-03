package trustwebhook

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
)

// FallbackReason is the reason of the event that reports dropped image roots.
const FallbackReason = "SandboxGatewayTrustFallback"

const maxEventMessage = 1024

// Reporter turns a fallback an init container reports into a Warning event on its pod.
type Reporter struct {
	recorder record.EventRecorder
	mu       sync.Mutex
	seen     map[string]bool
}

// NewReporter returns a reporter that records through recorder.
func NewReporter(recorder record.EventRecorder) *Reporter {
	return &Reporter{recorder: recorder, seen: map[string]bool{}}
}

// StartReporter watches the pods the webhook labelled and reports their fallbacks until ctx ends.
func StartReporter(ctx context.Context, client kubernetes.Interface, resync time.Duration) {
	broadcaster := record.NewBroadcaster(record.WithContext(ctx))
	broadcaster.StartRecordingToSink(&typedcorev1.EventSinkImpl{Interface: client.CoreV1().Events("")})
	r := NewReporter(broadcaster.NewRecorder(scheme.Scheme, corev1.EventSource{Component: "kubescape-operator"}))
	selector := labels.SelectorFromSet(labels.Set{ReportLabel: "true"}).String()
	factory := informers.NewSharedInformerFactoryWithOptions(client, resync, informers.WithTweakListOptions(func(o *metav1.ListOptions) {
		o.LabelSelector = selector
	}))
	inf := factory.Core().V1().Pods().Informer()
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { r.Observe(obj) },
		UpdateFunc: func(_, obj any) { r.Observe(obj) },
		DeleteFunc: r.Forget,
	})
	factory.Start(ctx.Done())
	go func() {
		<-ctx.Done()
		broadcaster.Shutdown()
	}()
}

// Observe records one event per init container that ended with a fallback.
func (r *Reporter) Observe(obj any) {
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return
	}
	for _, st := range pod.Status.InitContainerStatuses {
		if !strings.HasPrefix(st.Name, InitContainerName) || st.State.Terminated == nil {
			continue
		}
		msg := st.State.Terminated.Message
		if !strings.HasPrefix(msg, trustbundle.FallbackPrefix) {
			continue
		}
		key := string(pod.UID) + "/" + st.Name
		r.mu.Lock()
		done := r.seen[key]
		r.seen[key] = true
		r.mu.Unlock()
		if done {
			continue
		}
		if len(msg) > maxEventMessage {
			msg = strings.ToValidUTF8(msg[:maxEventMessage], "")
		}
		r.recorder.Event(pod, corev1.EventTypeWarning, FallbackReason, "init container "+st.Name+": "+msg)
	}
}

// Forget drops what was recorded for a deleted pod.
func (r *Reporter) Forget(obj any) {
	if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = d.Obj
	}
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return
	}
	prefix := string(pod.UID) + "/"
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.seen {
		if strings.HasPrefix(k, prefix) {
			delete(r.seen, k)
		}
	}
}
