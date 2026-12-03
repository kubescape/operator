package gatewayca

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/kubescape/operator/sandboxgateway/trustwebhook"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/kubernetes"
)

// NodeReadiness reports whether every prepared pod on a node trusts the root with fingerprint fp.
type NodeReadiness func(ctx context.Context, node, fp string) (bool, error)

// PodsCarry checks the prepared-pod annotation of the node's pods; a pod the webhook did not prepare is never bound, so it does not count.
func PodsCarry(client kubernetes.Interface) NodeReadiness {
	return func(ctx context.Context, node, fp string) (bool, error) {
		pods, err := client.CoreV1().Pods("").List(ctx, metav1.ListOptions{
			FieldSelector: fields.OneTermEqualSelector("spec.nodeName", node).String(),
		})
		if err != nil {
			return false, fmt.Errorf("list pods on node %s: %w", node, err)
		}
		for i := range pods.Items {
			p := &pods.Items[i]
			if p.Spec.NodeName != node || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			v, ok := p.Annotations[trustwebhook.PreparedAnnotation]
			if ok && !slices.Contains(strings.Split(v, ","), fp) {
				return false, nil
			}
		}
		return true, nil
	}
}
