package trustwebhook

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
)

const operatorNamespace = "kubescape"

// labelSource has namespaces without a bundle and one policy with no http section.
func labelSource(t *testing.T) *ClusterSource {
	t.Helper()
	var objs []runtime.Object
	for _, ns := range []string{"sandboxed", "kube-system", operatorNamespace} {
		objs = append(objs, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	}
	client := fake.NewClientset(objs...)
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		SandboxPolicyResource: "SandboxPolicyList", ClusterSandboxPolicyResource: "ClusterSandboxPolicyList",
	}, policy("SandboxPolicy", "sandboxed", "kernel-only", map[string]any{"selector": map[string]any{"podSelector": labelSel("app", "agent")}, "containers": []any{"*"}, "mode": "audit"}))
	s := NewClusterSource(client, dyn, "sandbox-gateway-trust", "ca.crt", 0)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s.Start(ctx)
	require.Eventually(t, s.Synced, 5*time.Second, 10*time.Millisecond)
	return s
}

func reviewIn(t *testing.T, h http.Handler, namespace string, pod *corev1.Pod, dryRun bool) *admissionv1.AdmissionResponse {
	t.Helper()
	raw, err := json.Marshal(pod)
	require.NoError(t, err)
	body, err := json.Marshal(admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{Kind: "AdmissionReview", APIVersion: "admission.k8s.io/v1"},
		Request: &admissionv1.AdmissionRequest{
			UID: "uid-1", Kind: metav1.GroupVersionKind{Version: "v1", Kind: "Pod"}, Operation: admissionv1.Create,
			Namespace: namespace, Object: runtime.RawExtension{Raw: raw}, DryRun: &dryRun,
		},
	})
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, Path, bytes.NewReader(body)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out admissionv1.AdmissionReview
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.NotNil(t, out.Response)
	return out.Response
}

// A pod with the sandbox label is prepared by the label alone: no policy with an http section selects it and its
// namespace has no bundle yet. Pods the gateway cannot serve, and pods without the label, are left alone.
func TestSandboxLabelSelectsThePod(t *testing.T) {
	t.Parallel()
	bundle, fingerprint := bundleFor(t)
	roots, err := trustbundle.ParseRoots(bundle)
	require.NoError(t, err)
	required := func() ([]string, bool) { return []string{trustbundle.Fingerprint(roots[0])}, true }
	settings := testSettings
	settings.Namespace = operatorNamespace

	sandboxed := map[string]string{SandboxLabel: SandboxLabelValue, "app": "agent"}
	for name, tc := range map[string]struct {
		namespace   string
		labels      map[string]string
		hostNetwork bool
		dryRun      bool
		prepared    bool
		written     bool
	}{
		"sandbox label, policy without http": {namespace: "sandboxed", labels: sandboxed, prepared: true, written: true},
		"sandbox label, no policy":           {namespace: "sandboxed", labels: map[string]string{SandboxLabel: SandboxLabelValue}, prepared: true, written: true},
		"no sandbox label":                   {namespace: "sandboxed", labels: map[string]string{"app": "agent"}},
		"sandbox label set to another value": {namespace: "sandboxed", labels: map[string]string{SandboxLabel: "false", "app": "agent"}},
		"host network":                       {namespace: "sandboxed", labels: sandboxed, hostNetwork: true},
		"kube-system":                        {namespace: "kube-system", labels: sandboxed},
		"the operator's namespace":           {namespace: operatorNamespace, labels: sandboxed},
		"dry run writes no bundle":           {namespace: "sandboxed", labels: sandboxed, dryRun: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := labelSource(t)
			h := NewHandler(settings, s).RequireRoots(required).WriteBundle(func() ([]byte, bool) { return bundle, true })
			pod := testPod(corev1.Container{Name: "app", Image: "agent:1"})
			pod.Namespace, pod.Labels, pod.Spec.HostNetwork = tc.namespace, tc.labels, tc.hostNetwork

			resp := reviewIn(t, h, tc.namespace, pod, tc.dryRun)
			cm, err := s.client.CoreV1().ConfigMaps(tc.namespace).Get(context.Background(), "sandbox-gateway-trust", metav1.GetOptions{})
			if tc.written {
				require.NoError(t, err, "the webhook writes the bundle for the namespace's first sandboxed pod")
				assert.Equal(t, string(bundle), cm.Data["ca.crt"])
				assert.Equal(t, "true", cm.Labels[ManagedLabel])
			} else {
				assert.Error(t, err, "no bundle is written")
			}
			if !tc.prepared {
				if resp.Patch != nil {
					assert.NotContains(t, applyPatch(t, pod, resp.Patch).Annotations, PreparedAnnotation)
				}
				return
			}
			require.NotNil(t, resp.Patch, "warnings: %v", resp.Warnings)
			got := applyPatch(t, pod, resp.Patch)
			assert.Equal(t, fingerprint, got.Annotations[PreparedAnnotation])
			assert.Equal(t, InitContainerName, got.Spec.InitContainers[0].Name)
		})
	}
}

// The bundle sync keeps a bundle the webhook wrote up to date, also where no policy covers the namespace.
func TestCoveredNamespacesKeepWrittenBundles(t *testing.T) {
	t.Parallel()
	s := labelSource(t)
	ctx := context.Background()
	require.NoError(t, s.EnsureBundle(ctx, "sandboxed", []byte("OLD")))
	require.Eventually(t, func() bool { got, _ := s.CoveredNamespaces(); return len(got) == 1 }, 5*time.Second, 10*time.Millisecond)
	got, err := s.CoveredNamespaces()
	require.NoError(t, err)
	assert.Equal(t, []string{"sandboxed"}, got)

	s.syncOnce(ctx, "NEW")
	cm, err := s.client.CoreV1().ConfigMaps("sandboxed").Get(ctx, "sandbox-gateway-trust", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "NEW", cm.Data["ca.crt"])
}
