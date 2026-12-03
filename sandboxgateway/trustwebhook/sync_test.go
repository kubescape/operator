package trustwebhook

import (
	"context"
	"testing"
	"time"

	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func syncPolicies() []runtime.Object {
	http := map[string]any{"decrypt": map[string]any{}}
	return []runtime.Object{
		policy("SandboxPolicy", "team", "agents", map[string]any{"selector": map[string]any{"podSelector": labelSel("app", "agent")}, "containers": []any{"*"}, "mode": "audit", "http": http}),
		policy("ClusterSandboxPolicy", "", "dev", map[string]any{"selector": map[string]any{"podSelector": map[string]any{}, "namespaceSelector": labelSel("env", "dev")}, "containers": []any{"*"}, "mode": "audit", "http": http}),
		policy("SandboxPolicy", "ghost", "no-http", map[string]any{"selector": map[string]any{"podSelector": labelSel("app", "agent")}, "containers": []any{"*"}, "mode": "audit"}),
	}
}

func TestCoveredNamespaces(t *testing.T) {
	t.Parallel()
	s := newTestSource(t, syncPolicies()...)
	require.Eventually(t, func() bool { got, _ := s.CoveredNamespaces(); return len(got) == 2 }, 5*time.Second, 10*time.Millisecond)
	got, err := s.CoveredNamespaces()
	require.NoError(t, err)
	assert.Equal(t, []string{"other", "team"}, got, "a policy without an http section covers nothing")
}

func TestSyncWritesTheBundleIntoCoveredNamespaces(t *testing.T) {
	t.Parallel()
	s := newTestSource(t, syncPolicies()...)
	client := s.client.(*fake.Clientset)
	require.Eventually(t, func() bool { got, _ := s.CoveredNamespaces(); return len(got) == 2 }, 5*time.Second, 10*time.Millisecond)
	ctx := context.Background()

	s.syncOnce(ctx, "ROOTS")
	for _, ns := range []string{"team", "other"} {
		cm, err := client.CoreV1().ConfigMaps(ns).Get(ctx, "sandbox-gateway-trust", metav1.GetOptions{})
		require.NoError(t, err, ns)
		assert.Equal(t, "ROOTS", cm.Data["ca.crt"], ns)
	}
	created, _ := client.CoreV1().ConfigMaps("other").Get(ctx, "sandbox-gateway-trust", metav1.GetOptions{})
	assert.Equal(t, "true", created.Labels[ManagedLabel])

	// Once the cache has the written content, a pass writes nothing.
	require.Eventually(t, func() bool {
		cm, err := s.configMaps.ConfigMaps("other").Get("sandbox-gateway-trust")
		return err == nil && cm.Data["ca.crt"] == "ROOTS"
	}, 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		cm, err := s.configMaps.ConfigMaps("team").Get("sandbox-gateway-trust")
		return err == nil && cm.Data["ca.crt"] == "ROOTS"
	}, 5*time.Second, 10*time.Millisecond)
	writes := 0
	client.PrependReactor("*", "configmaps", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetVerb() == "create" || a.GetVerb() == "update" {
			writes++
		}
		return false, nil, nil
	})
	s.syncOnce(ctx, "ROOTS")
	assert.Zero(t, writes)
}

func TestSyncKeepsOtherKeys(t *testing.T) {
	t.Parallel()
	s := newTestSource(t, syncPolicies()...)
	client := s.client.(*fake.Clientset)
	ctx := context.Background()
	cm, err := client.CoreV1().ConfigMaps("team").Get(ctx, "sandbox-gateway-trust", metav1.GetOptions{})
	require.NoError(t, err)
	cm.Data["rotation.json"] = "{}"
	_, err = client.CoreV1().ConfigMaps("team").Update(ctx, cm, metav1.UpdateOptions{})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		c, err := s.configMaps.ConfigMaps("team").Get("sandbox-gateway-trust")
		return err == nil && c.Data["rotation.json"] == "{}"
	}, 5*time.Second, 10*time.Millisecond)

	require.NoError(t, s.ensureBundle(ctx, "team", "NEW"))
	cm, err = client.CoreV1().ConfigMaps("team").Get(ctx, "sandbox-gateway-trust", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"ca.crt": "NEW", "rotation.json": "{}"}, cm.Data)
}

func TestHandlerRequiresTheGatewayRoots(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	roots, err := trustbundle.ParseRoots(bundle)
	require.NoError(t, err)
	fp := trustbundle.Fingerprint(roots[0])
	pod := testPod(corev1.Container{Name: "app", Image: "agent:1"})
	src := fakeSource{synced: true, sel: allRegular(), bundle: bundle, found: true}

	for name, tc := range map[string]struct {
		required func() ([]string, bool)
		prepared bool
		warning  string
	}{
		"bundle holds the roots": {func() ([]string, bool) { return []string{fp}, true }, true, ""},
		"bundle lacks the next root": {func() ([]string, bool) {
			return []string{fp, "ab" + fp[2:]}, true
		}, false, "lacks the gateway root"},
		"CA not ready": {func() ([]string, bool) { return nil, false }, false, "not ready"},
	} {
		t.Run(name, func(t *testing.T) {
			h := NewHandler(testSettings, src).RequireRoots(tc.required)
			resp := review(t, h, "Pod", admissionv1.Create, pod)
			if tc.prepared {
				require.NotNil(t, resp.Patch)
				assert.Contains(t, applyPatch(t, pod, resp.Patch).Annotations, PreparedAnnotation)
				return
			}
			assert.Nil(t, resp.Patch, "a pod whose bundle lacks a gateway root is left unprepared")
			require.Len(t, resp.Warnings, 1)
			assert.Contains(t, resp.Warnings[0], tc.warning)
		})
	}
}
