package watcher

import (
	"context"
	"errors"
	"testing"
	"time"

	utilsmetadata "github.com/armosec/utils-k8s-go/armometadata"
	"github.com/cenkalti/backoff/v4"
	beUtils "github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/utils"
	kssfake "github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func newPodWatchHandler(t *testing.T, k8sClient *k8sfake.Clientset) *WatchHandler {
	t.Helper()
	cfg, err := config.LoadConfig("../configuration")
	require.NoError(t, err)
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{ClusterName: "test"}, &beUtils.Credentials{}, cfg)
	require.NoError(t, err)
	return NewWatchHandler(operatorConfig, utils.NewK8sInterfaceFake(k8sClient), kssfake.NewSimpleClientset(), NewCooldownQueue())
}

func runWatchRetry(ctx context.Context, wh *WatchHandler) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		wh.watchRetry(ctx, metav1.ListOptions{Watch: true})
	}()
	return done
}

func requireReturns(t *testing.T, done <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal(msg)
	}
}

func TestWatchRetryStopsIdleWatchOnCancel(t *testing.T) {
	k8sClient := k8sfake.NewClientset()
	watches := newScriptedWatches()
	k8sClient.PrependWatchReactor("pods", watches.react)
	wh := newPodWatchHandler(t, k8sClient)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := runWatchRetry(ctx, wh)

	fw, _ := watches.next(t)
	cancel()

	requireReturns(t, done, "watchRetry kept waiting on an idle pod watch after its context was canceled")
	assert.True(t, fw.IsStopped(), "the pod watch must be stopped when watchRetry returns")

	// Nothing reconnects once the caller has stopped.
	select {
	case <-watches.versions:
		t.Fatal("a new pod watch was opened after cancellation")
	default:
	}
}

// waitingBackOff never ends its wait on its own, and reports when watchRetry
// asks for it, which is after a failed attempt and before the wait.
type waitingBackOff struct {
	waiting chan struct{}
}

func (b *waitingBackOff) NextBackOff() time.Duration {
	b.waiting <- struct{}{}
	return time.Hour
}

func (b *waitingBackOff) Reset() {}

func TestWatchRetryStopsDuringBackoffOnCancel(t *testing.T) {
	k8sClient := k8sfake.NewClientset()
	attempts := make(chan struct{}, 16)
	k8sClient.PrependWatchReactor("pods", func(k8stesting.Action) (bool, watch.Interface, error) {
		attempts <- struct{}{}
		return true, nil, errors.New("apiserver unavailable")
	})
	wh := newPodWatchHandler(t, k8sClient)
	policy := &waitingBackOff{waiting: make(chan struct{}, 1)}
	wh.podWatchBackOff = func() backoff.BackOff { return policy }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := runWatchRetry(ctx, wh)

	select {
	case <-policy.waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("watchRetry did not back off after a failed pod watch")
	}
	cancel()

	requireReturns(t, done, "watchRetry kept waiting out its backoff after its context was canceled")
	assert.Len(t, attempts, 1, "no pod watch is retried after cancellation")
}
