//go:build integration

package trustwebhook

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/operator/sandboxgateway/internal/testca"
	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/k3s"
	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apiextensionsclient "k8s.io/apiextensions-apiserver/pkg/client/clientset/clientset"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/utils/ptr"
)

const (
	itOperatorNS = "kubescape"
	itInitImage  = "sandbox-trust-init:it"
	itWorkload   = "docker.io/library/busybox:1.37"
)

// recorder is a stand-in mesh injector: it records the annotations it saw and adds a sidecar.
type recorder struct {
	mu   sync.Mutex
	seen map[string]map[string]string
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	var review admissionv1.AdmissionReview
	_ = json.Unmarshal(body, &review)
	var pod corev1.Pod
	_ = json.Unmarshal(review.Request.Object.Raw, &pod)
	r.mu.Lock()
	r.seen[pod.Labels["case"]] = pod.Annotations
	r.mu.Unlock()
	patch := `[{"op":"add","path":"/spec/containers/-","value":{"name":"istio-proxy","image":"` + itWorkload + `","command":["sleep","3600"]}}]`
	pt := admissionv1.PatchTypeJSONPatch
	out, _ := json.Marshal(admissionv1.AdmissionReview{TypeMeta: review.TypeMeta, Response: &admissionv1.AdmissionResponse{
		UID: review.Request.UID, Allowed: true, Patch: []byte(patch), PatchType: &pt}})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

func (r *recorder) get(c string) (map[string]string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.seen[c]
	return a, ok
}

// buildInitImage builds the init binary into a local image and returns its name.
func buildInitImage(t *testing.T, ctx context.Context) string {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command("go", "build", "-o", filepath.Join(dir, "sandbox-trust-init"), "../../cmd/sandbox-trust-init")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	dockerfile := "FROM gcr.io/distroless/static-debian13:nonroot\nCOPY sandbox-trust-init /usr/bin/sandbox-trust-init\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600))
	p, err := testcontainers.NewDockerProvider()
	require.NoError(t, err)
	defer func() { _ = p.Close() }()
	repo, tag, _ := strings.Cut(itInitImage, ":")
	_, err = p.BuildImage(ctx, &testcontainers.ContainerRequest{FromDockerfile: testcontainers.FromDockerfile{
		Context: dir, Repo: repo, Tag: tag, KeepImage: true}})
	require.NoError(t, err)
	return itInitImage
}

func TestIntegrationTrustWebhook(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	// The webhook server listens on the host; the API server reaches it through the host-access tunnel.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	serverCA := testca.New(t, "webhook-ca")
	serving := testca.Leaf(t, serverCA, "webhook", testcontainers.HostInternal)

	k3sC, err := k3s.Run(ctx, "docker.io/rancher/k3s:v1.31.4-k3s1", testcontainers.WithHostPortAccess(port))
	testcontainers.CleanupContainer(t, k3sC)
	require.NoError(t, err)
	require.NoError(t, k3sC.LoadImages(ctx, buildInitImage(t, ctx)))
	kubeconfig, err := k3sC.GetKubeConfig(ctx)
	require.NoError(t, err)
	cfg, err := clientcmd.RESTConfigFromKubeConfig(kubeconfig)
	require.NoError(t, err)
	admin := kubernetes.NewForConfigOrDie(cfg)

	installCRDs(t, ctx, cfg)
	seedRBAC(t, ctx, admin)

	gateway := testca.New(t, "gateway-root")
	roots, err := trustbundle.ParseRoots([]byte(gateway.PEM))
	require.NoError(t, err)
	marker := strings.Split(gateway.PEM, "\n")[1]
	for _, ns := range []string{"team", "nobundle"} {
		_, err := admin.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns, Labels: map[string]string{"sandbox-test": "true"}}}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	// A pod that exists before its policy is never touched.
	early := createPod(t, ctx, admin, "team", "early", map[string]string{"app": "agent"}, marker)
	_, err = admin.CoreV1().ConfigMaps("team").Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "sandbox-gateway-trust"}, Data: map[string]string{"ca.crt": gateway.PEM}}, metav1.CreateOptions{})
	require.NoError(t, err)

	// The source reads as the operator, under the RBAC the chart grants.
	asOperator := rest.CopyConfig(cfg)
	asOperator.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + itOperatorNS + ":operator"}
	settings := Settings{BundleConfigMap: "sandbox-gateway-trust", BundleKey: "ca.crt", InitImage: itInitImage, GatewayPort: 18443}
	source := NewClusterSource(kubernetes.NewForConfigOrDie(asOperator), dynamic.NewForConfigOrDie(asOperator), settings.BundleConfigMap, settings.BundleKey, 0)
	source.Start(ctx)
	require.Eventually(t, source.Synced, time.Minute, 100*time.Millisecond, "informers sync under the chart's RBAC")

	istio := &recorder{seen: map[string]map[string]string{}}
	mux := http.NewServeMux()
	mux.Handle(Path, NewHandler(settings, source))
	mux.Handle("/istio", istio)
	cert, err := tls.X509KeyPair([]byte(serving.PEM), testca.KeyPEM(t, serving))
	require.NoError(t, err)
	srv := &http.Server{Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })

	dyn := dynamic.NewForConfigOrDie(cfg)
	for _, ns := range []string{"team", "nobundle"} {
		_, err := dyn.Resource(SandboxPolicyResource).Namespace(ns).Create(ctx, &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kubescape.io/v1alpha1", "kind": "SandboxPolicy", "metadata": map[string]any{"name": "agents"},
			"spec": map[string]any{"selector": map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "agent"}}},
				"containers": []any{"*"}, "mode": "audit", "http": map[string]any{}},
		}}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	require.Eventually(t, func() bool {
		sel, _, err := source.Select(ctx, "team", map[string]string{"app": "agent"})
		return err == nil && sel.AllRegular
	}, time.Minute, 100*time.Millisecond)

	url := func(path string) *string {
		return ptr.To(fmt.Sprintf("https://%s:%d%s", testcontainers.HostInternal, port, path))
	}
	webhook := func(name, path string, reinvoke admissionregistrationv1.ReinvocationPolicyType) admissionregistrationv1.MutatingWebhook {
		return admissionregistrationv1.MutatingWebhook{
			Name:                    name,
			ClientConfig:            admissionregistrationv1.WebhookClientConfig{URL: url(path), CABundle: []byte(serverCA.PEM)},
			Rules:                   []admissionregistrationv1.RuleWithOperations{{Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create}, Rule: admissionregistrationv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}}}},
			NamespaceSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"sandbox-test": "true"}},
			FailurePolicy:           ptr.To(admissionregistrationv1.Ignore),
			SideEffects:             ptr.To(admissionregistrationv1.SideEffectClassNone),
			ReinvocationPolicy:      ptr.To(reinvoke),
			AdmissionReviewVersions: []string{"v1"},
			TimeoutSeconds:          ptr.To(int32(5)),
		}
	}
	// Istio's injector does not ask to be reinvoked by default.
	_, err = admin.AdmissionregistrationV1().MutatingWebhookConfigurations().Create(ctx, &admissionregistrationv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "istio-sidecar-injector"},
		Webhooks:   []admissionregistrationv1.MutatingWebhook{webhook("sidecar-injector.istio.io", "/istio", admissionregistrationv1.NeverReinvocationPolicy)},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	register := func(name string) func() {
		_, err := admin.AdmissionregistrationV1().MutatingWebhookConfigurations().Create(ctx, &admissionregistrationv1.MutatingWebhookConfiguration{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Webhooks:   []admissionregistrationv1.MutatingWebhook{webhook("sandbox-gateway-trust.kubescape.io", Path, admissionregistrationv1.IfNeededReinvocationPolicy)},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
		// The API server picks up webhook configurations asynchronously.
		time.Sleep(3 * time.Second)
		return func() {
			require.NoError(t, admin.AdmissionregistrationV1().MutatingWebhookConfigurations().Delete(ctx, name, metav1.DeleteOptions{}))
			time.Sleep(3 * time.Second)
		}
	}

	t.Run("a name sorting after the injector's misses it", func(t *testing.T) {
		defer register("kubescape-sandbox-gateway-trust")()
		pod := createPod(t, ctx, admin, "team", "late-order", map[string]string{"app": "agent", "case": "late-order"}, marker)
		seen, ok := istio.get("late-order")
		require.True(t, ok, "the stand-in injector ran")
		assert.NotContains(t, seen, IstioExcludeOutboundPorts)
		assert.NotEmpty(t, pod.Annotations[PreparedAnnotation], "the pod is still prepared, but after the injector")
	})

	t.Run("the shipped name runs before the injector", func(t *testing.T) {
		defer register("0-kubescape-sandbox-gateway-trust")()

		pod := createPod(t, ctx, admin, "team", "agent", map[string]string{"app": "agent", "case": "agent"}, marker)
		seen, ok := istio.get("agent")
		require.True(t, ok)
		assert.Equal(t, "18443", seen[IstioExcludeOutboundPorts], "the injector sees the exclusion")
		assert.Equal(t, trustbundle.PreparedValue(roots), pod.Annotations[PreparedAnnotation])
		assert.Equal(t, "18443", pod.Annotations[LinkerdSkipOutboundPorts])
		var inits []string
		for _, c := range pod.Spec.InitContainers {
			inits = append(inits, c.Name)
		}
		assert.Equal(t, []string{InitContainerName}, inits, "reinvocation after the injector added a container changes nothing")
		require.Len(t, pod.Spec.Containers, 2)
		assert.Equal(t, BundleFile, envMap(pod.Spec.Containers[0])["SSL_CERT_FILE"])
		assert.Empty(t, envMap(pod.Spec.Containers[1]), "the injector's sidecar, added after, is not touched")

		// The init container ran: the workload reads a bundle holding the gateway root.
		logs := waitForLogs(t, ctx, admin, "team", "agent", "app")
		assert.Contains(t, logs, "gateway root found")
		assert.Contains(t, logs, "truststore present")

		web := createPod(t, ctx, admin, "team", "web", map[string]string{"app": "web", "case": "web"}, marker)
		assert.Empty(t, web.Spec.InitContainers, "a pod no policy selects is unchanged")
		assert.NotContains(t, web.Annotations, PreparedAnnotation)

		missing := createPod(t, ctx, admin, "nobundle", "agent", map[string]string{"app": "agent", "case": "nobundle"}, marker)
		assert.Empty(t, missing.Spec.InitContainers, "no bundle in the namespace: left unprepared")
		assert.NotContains(t, missing.Annotations, PreparedAnnotation)

		got, err := admin.CoreV1().Pods("team").Get(ctx, early.Name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, early.UID, got.UID)
		assert.Empty(t, got.Spec.InitContainers, "a pod created before its policy is never changed")
	})
}

// createPod starts a pod whose app reports whether its SSL_CERT_FILE holds the marker line of the gateway root.
func createPod(t *testing.T, ctx context.Context, admin kubernetes.Interface, ns, name string, labels map[string]string, marker string) *corev1.Pod {
	t.Helper()
	script := `grep -qF "$MARKER" "$SSL_CERT_FILE" && echo gateway root found; test -s ` + TrustStoreFile + ` && echo truststore present; sleep 3600`
	pod, err := admin.CoreV1().Pods(ns).Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{
			Name: "app", Image: itWorkload, Command: []string{"sh", "-c", script},
			Env: []corev1.EnvVar{{Name: "MARKER", Value: marker}},
		}}},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	return pod
}

func waitForLogs(t *testing.T, ctx context.Context, admin kubernetes.Interface, ns, pod, container string) string {
	t.Helper()
	var logs string
	require.Eventually(t, func() bool {
		raw, err := admin.CoreV1().Pods(ns).GetLogs(pod, &corev1.PodLogOptions{Container: container}).DoRaw(ctx)
		logs = string(raw)
		return err == nil && strings.Contains(logs, "truststore present")
	}, 3*time.Minute, time.Second, "pod logs: %s", logs)
	return logs
}

func installCRDs(t *testing.T, ctx context.Context, cfg *rest.Config) {
	t.Helper()
	ext := apiextensionsclient.NewForConfigOrDie(cfg)
	for _, c := range []struct {
		plural, kind string
		scope        apiextensionsv1.ResourceScope
	}{{"sandboxpolicies", "SandboxPolicy", apiextensionsv1.NamespaceScoped}, {"clustersandboxpolicies", "ClusterSandboxPolicy", apiextensionsv1.ClusterScoped}} {
		_, err := ext.ApiextensionsV1().CustomResourceDefinitions().Create(ctx, &apiextensionsv1.CustomResourceDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: c.plural + ".kubescape.io"},
			Spec: apiextensionsv1.CustomResourceDefinitionSpec{
				Group: "kubescape.io", Scope: c.scope,
				Names: apiextensionsv1.CustomResourceDefinitionNames{Plural: c.plural, Kind: c.kind, ListKind: c.kind + "List"},
				Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: "v1alpha1", Served: true, Storage: true,
					Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
						Type: "object", XPreserveUnknownFields: ptr.To(true)}}}},
			},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	dyn := dynamic.NewForConfigOrDie(cfg)
	require.Eventually(t, func() bool {
		_, err := dyn.Resource(ClusterSandboxPolicyResource).List(ctx, metav1.ListOptions{})
		return err == nil
	}, time.Minute, 200*time.Millisecond)
}

// seedRBAC grants the operator what the chart grants it for the trust webhook.
func seedRBAC(t *testing.T, ctx context.Context, admin kubernetes.Interface) {
	t.Helper()
	_, err := admin.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: itOperatorNS}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = admin.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "operator-sandbox-trust"}, Rules: []rbacv1.PolicyRule{
		{APIGroups: []string{"kubescape.io"}, Resources: []string{"sandboxpolicies", "clustersandboxpolicies"}, Verbs: []string{"get", "list", "watch"}},
		{APIGroups: []string{""}, Resources: []string{"namespaces"}, Verbs: []string{"get", "list", "watch"}},
		{APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"sandbox-gateway-trust"}, Verbs: []string{"get", "list", "watch"}},
	}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = admin.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "operator-sandbox-trust"},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "operator-sandbox-trust"},
		Subjects: []rbacv1.Subject{{Kind: "User", Name: "system:serviceaccount:" + itOperatorNS + ":operator"}}}, metav1.CreateOptions{})
	require.NoError(t, err)
}
