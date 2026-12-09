//go:build integration

package gatewayca

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"testing"
	"time"

	"github.com/kubescape/operator/sandboxgateway/trustwebhook"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/k3s"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// Without the DaemonSet, pod GC and node lifecycle controllers, hand-made pods on kubelet-less nodes stay put.
func startCluster(t *testing.T, ctx context.Context) *rest.Config {
	t.Helper()
	c, err := k3s.Run(ctx, "docker.io/rancher/k3s:v1.31.4-k3s1",
		testcontainers.WithCmdArgs("--kube-controller-manager-arg=controllers=*,-daemonset,-podgc,-nodelifecycle"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	kubeconfig, err := c.GetKubeConfig(ctx)
	require.NoError(t, err)
	cfg, err := clientcmd.RESTConfigFromKubeConfig(kubeconfig)
	require.NoError(t, err)
	return cfg
}

func as(t *testing.T, cfg *rest.Config, sa string) kubernetes.Interface {
	t.Helper()
	c := rest.CopyConfig(cfg)
	c.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + ns + ":" + sa,
		Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}}
	return kubernetes.NewForConfigOrDie(c)
}

// operatorRBAC mirrors what the chart grants the operator for the gateway CA.
func operatorRBAC() []any {
	return []any{
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "operator-gateway-ca", Namespace: ns}, Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{RootSecretName}, Verbs: []string{"get", "update"}},
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"create"}},
			{APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{TrustConfigMapName}, Verbs: []string{"get", "update"}},
			{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"create"}},
			{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}},
			{APIGroups: []string{"apps"}, Resources: []string{"daemonsets"}, Verbs: []string{"get"}},
		}},
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "operator-gateway-ca", Namespace: ns},
			RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "operator-gateway-ca"},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "operator", Namespace: ns}}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "operator-gateway-ca"}, Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"tokenreviews"}, Verbs: []string{"create"}},
			{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"list"}},
		}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "operator-gateway-ca"},
			RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "operator-gateway-ca"},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "operator", Namespace: ns}}},
		// The gateway's own grant today: write its node status, nothing in the namespace.
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "sandbox-gateway"}, Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{"kubescape.io"}, Resources: []string{"sandboxgatewaynodestatuses"}, Verbs: []string{"get", "create"}},
		}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "sandbox-gateway"},
			RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "sandbox-gateway"},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "sandbox-gateway", Namespace: ns}}},
	}
}

func seed(t *testing.T, ctx context.Context, admin kubernetes.Interface) *appsv1.DaemonSet {
	t.Helper()
	_, err := admin.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{})
	require.NoError(t, err)
	for _, sa := range []string{"operator", "sandbox-gateway", "intruder"} {
		_, err := admin.CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: sa}}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	for _, n := range []string{"node-a", "node-b"} {
		_, err := admin.CoreV1().Nodes().Create(ctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: n}}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	for _, obj := range operatorRBAC() {
		var err error
		switch o := obj.(type) {
		case *rbacv1.Role:
			_, err = admin.RbacV1().Roles(ns).Create(ctx, o, metav1.CreateOptions{})
		case *rbacv1.RoleBinding:
			_, err = admin.RbacV1().RoleBindings(ns).Create(ctx, o, metav1.CreateOptions{})
		case *rbacv1.ClusterRole:
			_, err = admin.RbacV1().ClusterRoles().Create(ctx, o, metav1.CreateOptions{})
		case *rbacv1.ClusterRoleBinding:
			_, err = admin.RbacV1().ClusterRoleBindings().Create(ctx, o, metav1.CreateOptions{})
		}
		require.NoError(t, err)
	}
	labels := map[string]string{"app": "sandbox-gateway"}
	ds, err := admin.AppsV1().DaemonSets(ns).Create(ctx, &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: "sandbox-gateway"},
		Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec:       corev1.PodSpec{ServiceAccountName: "sandbox-gateway", Containers: []corev1.Container{{Name: "c", Image: "registry.k8s.io/pause:3.10"}}},
			},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	return ds
}

func createPod(t *testing.T, ctx context.Context, admin kubernetes.Interface, ds *appsv1.DaemonSet, name, sa, node string) *corev1.Pod {
	t.Helper()
	yes := true
	pod, err := admin.CoreV1().Pods(ns).Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: ds.Spec.Template.Labels,
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", Name: ds.Name, UID: ds.UID, Controller: &yes}}},
		Spec: corev1.PodSpec{ServiceAccountName: sa, NodeName: node, Containers: []corev1.Container{{Name: "c", Image: "registry.k8s.io/pause:3.10"}}},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	return pod
}

// token asks the API server for a service-account token bound to pod.
func token(t *testing.T, ctx context.Context, admin kubernetes.Interface, pod *corev1.Pod, audiences ...string) string {
	t.Helper()
	exp := int64(600)
	tr, err := admin.CoreV1().ServiceAccounts(ns).CreateToken(ctx, pod.Spec.ServiceAccountName, &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{
		Audiences: audiences, ExpirationSeconds: &exp,
		BoundObjectRef: &authenticationv1.BoundObjectReference{Kind: "Pod", APIVersion: "v1", Name: pod.Name, UID: pod.UID},
	}}, metav1.CreateOptions{})
	require.NoError(t, err)
	return tr.Status.Token
}

func TestIntegrationIntermediatesAndRootSecret(t *testing.T) {
	ctx := context.Background()
	cfg := startCluster(t, ctx)
	admin := kubernetes.NewForConfigOrDie(cfg)
	ds := seed(t, ctx, admin)
	operator := as(t, cfg, "operator")

	podA := createPod(t, ctx, admin, ds, "gw-a", "sandbox-gateway", "node-a")
	podB := createPod(t, ctx, admin, ds, "gw-b", "sandbox-gateway", "node-b")
	intruder := createPod(t, ctx, admin, ds, "intruder", "intruder", "node-a")

	// The operator creates and reads the root with only its own grants.
	policy := Policy{RootTTL: 365 * 24 * time.Hour, RotateBefore: 120 * 24 * time.Hour, Overlap: 90 * 24 * time.Hour}
	st, _, err := Reconcile(ctx, operator, ns, policy, time.Now())
	require.NoError(t, err)
	require.NoError(t, PublishTrust(ctx, operator, ns, st, time.Now()))
	again, _, err := Reconcile(ctx, operator, ns, policy, time.Now())
	require.NoError(t, err)
	assert.Equal(t, Fingerprint(st.Current.Cert), Fingerprint(again.Current.Cert))
	store := NewStore(nil)
	store.Set(st)

	t.Run("root secret unreadable by the gateway", func(t *testing.T) {
		for _, sa := range []string{"sandbox-gateway", "intruder"} {
			_, err := as(t, cfg, sa).CoreV1().Secrets(ns).Get(ctx, RootSecretName, metav1.GetOptions{})
			assert.True(t, apierrors.IsForbidden(err), "%s: %v", sa, err)
		}
		_, err := as(t, cfg, "sandbox-gateway").CoreV1().Secrets(ns).List(ctx, metav1.ListOptions{})
		assert.True(t, apierrors.IsForbidden(err), "list: %v", err)
	})

	auth := NewAuthenticator(operator, GatewayIdentity{Namespace: ns, ServiceAccount: "sandbox-gateway", DaemonSet: "sandbox-gateway"})
	// Every request here comes from one address.
	h := NewHandler(auth, NewIssuer(24*time.Hour, testServiceNames, nil), store, PodsCarry(operator), 0).LimitSources(SourceLimit{PerSecond: 1000, Burst: 1000})
	issue := func(tok, node string) (int, *x509.Certificate) {
		csr, _ := newCSR(t, nil)
		w := post(t, h, tok, map[string]string{"csr": string(csr), "node": node})
		if w.Code != http.StatusOK {
			return w.Code, nil
		}
		var resp IssueResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		block, _ := pem.Decode([]byte(resp.Certificate))
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		return w.Code, cert
	}

	t.Run("each node gets its own intermediate", func(t *testing.T) {
		code, a := issue(token(t, ctx, admin, podA, Audience), "node-a")
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, "node-a", a.Subject.CommonName)
		require.NoError(t, a.CheckSignatureFrom(st.Current.Cert))
		code, b := issue(token(t, ctx, admin, podB, Audience), "node-b")
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, "node-b", b.Subject.CommonName)
		code, _ = issue(token(t, ctx, admin, podB, Audience), "node-a")
		assert.Equal(t, http.StatusForbidden, code, "node-b's token must never yield node-a")
	})

	t.Run("refusals", func(t *testing.T) {
		code, _ := issue(token(t, ctx, admin, intruder, Audience), "node-a")
		assert.Equal(t, http.StatusForbidden, code, "another service account")
		code, _ = issue(token(t, ctx, admin, podA), "node-a")
		assert.Equal(t, http.StatusUnauthorized, code, "API server audience")
		code, _ = issue(token(t, ctx, admin, podA, "other.example"), "node-a")
		assert.Equal(t, http.StatusUnauthorized, code, "another audience")
		code, _ = issue("not-a-token", "node-a")
		assert.Equal(t, http.StatusUnauthorized, code, "garbage token")
	})

	t.Run("planned rotation moves a node only once its pods trust the next root", func(t *testing.T) {
		s, err := admin.CoreV1().Secrets(ns).Get(ctx, RootSecretName, metav1.GetOptions{})
		require.NoError(t, err)
		s.Annotations = map[string]string{RotateAnnotation: TriggerPlanned}
		_, err = admin.CoreV1().Secrets(ns).Update(ctx, s, metav1.UpdateOptions{})
		require.NoError(t, err)
		rotating, reasons, err := Reconcile(ctx, operator, ns, policy, time.Now())
		require.NoError(t, err)
		require.Equal(t, []string{"planned rotation started"}, reasons)
		require.NotNil(t, rotating.Next)
		store.Set(rotating)

		// A prepared workload pod on node-a that carries only the current root holds node-a back.
		_, err = admin.CoreV1().Pods(ns).Create(ctx, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "agent", Annotations: map[string]string{trustwebhook.PreparedAnnotation: Fingerprint(rotating.Current.Cert)}},
			Spec:       corev1.PodSpec{NodeName: "node-a", Containers: []corev1.Container{{Name: "c", Image: "registry.k8s.io/pause:3.10"}}},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
		code, a := issue(token(t, ctx, admin, podA, Audience), "node-a")
		require.Equal(t, http.StatusOK, code)
		require.NoError(t, a.CheckSignatureFrom(rotating.Current.Cert), "node-a stays on the current root")
		code, b := issue(token(t, ctx, admin, podB, Audience), "node-b")
		require.Equal(t, http.StatusOK, code)
		require.NoError(t, b.CheckSignatureFrom(rotating.Next.Cert), "node-b has no pod holding it back")
	})

	t.Run("token of a deleted pod", func(t *testing.T) {
		tok := token(t, ctx, admin, podB, Audience)
		require.NoError(t, admin.CoreV1().Pods(ns).Delete(ctx, podB.Name, metav1.DeleteOptions{GracePeriodSeconds: new(int64)}))
		require.Eventually(t, func() bool {
			_, err := admin.CoreV1().Pods(ns).Get(ctx, podB.Name, metav1.GetOptions{})
			return apierrors.IsNotFound(err)
		}, 30*time.Second, 200*time.Millisecond)
		code, _ := issue(tok, "node-b")
		assert.Contains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, code)
	})
}
