package gatewayca

import (
	"context"
	"errors"
	"fmt"
	"slices"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Audience is the token audience the node controller must request.
const Audience = "sandbox-gateway.kubescape.io"

// Extras the API server sets on a pod-bound service-account token.
const (
	extraPodName  = "authentication.kubernetes.io/pod-name"
	extraPodUID   = "authentication.kubernetes.io/pod-uid"
	extraNodeName = "authentication.kubernetes.io/node-name"
)

var (
	// ErrUnauthenticated marks a token the API server does not accept for Audience.
	ErrUnauthenticated = errors.New("token not valid")
	// ErrForbidden marks a valid token that does not belong to a gateway pod.
	ErrForbidden = errors.New("not a sandbox gateway pod")
)

// GatewayIdentity names the gateway DaemonSet and its service account.
type GatewayIdentity struct {
	Namespace, ServiceAccount, DaemonSet string
}

// Caller is the gateway pod a token was issued to.
type Caller struct {
	Namespace, Pod, PodUID, Node string
}

// Authenticator maps a node controller's token to its pod and node.
type Authenticator struct {
	client kubernetes.Interface
	id     GatewayIdentity
}

// NewAuthenticator returns an authenticator for the given gateway.
func NewAuthenticator(client kubernetes.Interface, id GatewayIdentity) *Authenticator {
	return &Authenticator{client: client, id: id}
}

// Authenticate validates token with a TokenReview and checks that it is bound
// to a running pod of the gateway DaemonSet. The node is that pod's
// spec.nodeName. Errors wrap ErrUnauthenticated or ErrForbidden when the
// caller is refused; any other error means the API server could not be asked.
func (a *Authenticator) Authenticate(ctx context.Context, token string) (Caller, error) {
	if token == "" {
		return Caller{}, fmt.Errorf("%w: empty", ErrUnauthenticated)
	}
	review, err := a.client.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: token, Audiences: []string{Audience}},
	}, metav1.CreateOptions{})
	if err != nil {
		return Caller{}, fmt.Errorf("token review: %w", err)
	}
	st := review.Status
	if !st.Authenticated || !slices.Contains(st.Audiences, Audience) {
		return Caller{}, fmt.Errorf("%w: %s", ErrUnauthenticated, st.Error)
	}
	want := "system:serviceaccount:" + a.id.Namespace + ":" + a.id.ServiceAccount
	if st.User.Username != want {
		return Caller{}, fmt.Errorf("%w: user %q", ErrForbidden, st.User.Username)
	}
	podName, podUID := single(st.User.Extra[extraPodName]), single(st.User.Extra[extraPodUID])
	if podName == "" || podUID == "" {
		return Caller{}, fmt.Errorf("%w: token is not bound to a pod", ErrForbidden)
	}

	pod, err := a.client.CoreV1().Pods(a.id.Namespace).Get(ctx, podName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return Caller{}, fmt.Errorf("%w: pod %s not found", ErrForbidden, podName)
	}
	if err != nil {
		return Caller{}, fmt.Errorf("read pod %s: %w", podName, err)
	}
	if err := a.checkPod(ctx, pod, podUID); err != nil {
		return Caller{}, err
	}
	if n := single(st.User.Extra[extraNodeName]); n != "" && n != pod.Spec.NodeName {
		return Caller{}, fmt.Errorf("%w: token node %q is not the pod's node %q", ErrForbidden, n, pod.Spec.NodeName)
	}
	return Caller{Namespace: pod.Namespace, Pod: pod.Name, PodUID: string(pod.UID), Node: pod.Spec.NodeName}, nil
}

func (a *Authenticator) checkPod(ctx context.Context, pod *corev1.Pod, uid string) error {
	switch {
	case string(pod.UID) != uid:
		return fmt.Errorf("%w: pod %s was replaced", ErrForbidden, pod.Name)
	case pod.Spec.ServiceAccountName != a.id.ServiceAccount:
		return fmt.Errorf("%w: pod %s runs as %q", ErrForbidden, pod.Name, pod.Spec.ServiceAccountName)
	case pod.DeletionTimestamp != nil:
		return fmt.Errorf("%w: pod %s is terminating", ErrForbidden, pod.Name)
	case pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed:
		return fmt.Errorf("%w: pod %s has finished", ErrForbidden, pod.Name)
	case pod.Spec.NodeName == "":
		return fmt.Errorf("%w: pod %s is not scheduled", ErrForbidden, pod.Name)
	}
	owner := metav1.GetControllerOf(pod)
	if owner == nil || owner.APIVersion != "apps/v1" || owner.Kind != "DaemonSet" || owner.Name != a.id.DaemonSet {
		return fmt.Errorf("%w: pod %s is not owned by DaemonSet %s", ErrForbidden, pod.Name, a.id.DaemonSet)
	}
	ds, err := a.client.AppsV1().DaemonSets(a.id.Namespace).Get(ctx, a.id.DaemonSet, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return fmt.Errorf("%w: DaemonSet %s not found", ErrForbidden, a.id.DaemonSet)
	}
	if err != nil {
		return fmt.Errorf("read DaemonSet %s: %w", a.id.DaemonSet, err)
	}
	if ds.UID != owner.UID {
		return fmt.Errorf("%w: pod %s names another DaemonSet %s", ErrForbidden, pod.Name, a.id.DaemonSet)
	}
	return nil
}

func single(v authenticationv1.ExtraValue) string {
	if len(v) != 1 {
		return ""
	}
	return v[0]
}
