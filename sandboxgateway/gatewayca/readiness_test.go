package gatewayca

import (
	"context"
	"testing"

	"github.com/kubescape/operator/sandboxgateway/trustwebhook"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func nodePod(name, node, prepared string, phase corev1.PodPhase) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "team"},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     corev1.PodStatus{Phase: phase},
	}
	if prepared != "" {
		p.Annotations = map[string]string{trustwebhook.PreparedAnnotation: prepared}
	}
	return p
}

func TestPodsCarry(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		pods []*corev1.Pod
		want bool
	}{
		"every prepared pod has it":     {[]*corev1.Pod{nodePod("a", "n1", "aaa,next", corev1.PodRunning), nodePod("b", "n1", "next", corev1.PodPending)}, true},
		"one prepared pod lacks it":     {[]*corev1.Pod{nodePod("a", "n1", "aaa,next", corev1.PodRunning), nodePod("b", "n1", "aaa", corev1.PodRunning)}, false},
		"a prefix is not a match":       {[]*corev1.Pod{nodePod("a", "n1", "nextx", corev1.PodRunning)}, false},
		"unprepared pods are not bound": {[]*corev1.Pod{nodePod("a", "n1", "", corev1.PodRunning)}, true},
		"finished pods do not count":    {[]*corev1.Pod{nodePod("a", "n1", "aaa", corev1.PodSucceeded), nodePod("b", "n1", "aaa", corev1.PodFailed)}, true},
		"other nodes do not count":      {[]*corev1.Pod{nodePod("a", "n2", "aaa", corev1.PodRunning)}, true},
	} {
		t.Run(name, func(t *testing.T) {
			client := fake.NewClientset()
			for _, p := range tc.pods {
				_, err := client.CoreV1().Pods(p.Namespace).Create(ctx, p, metav1.CreateOptions{})
				require.NoError(t, err)
			}
			got, err := PodsCarry(client)(ctx, "n1", "next")
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
