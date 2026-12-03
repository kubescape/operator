package trustwebhook

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
)

func policy(kind, namespace, name string, spec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1alpha1", "kind": kind,
		"metadata": map[string]any{"name": name},
		"spec":     spec,
	}}
	if namespace != "" {
		u.SetNamespace(namespace)
	}
	return u
}

func labelSel(kv ...string) map[string]any {
	m := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return map[string]any{"matchLabels": m}
}

func newTestSource(t *testing.T, objs ...runtime.Object) *ClusterSource {
	t.Helper()
	client := fake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team", Labels: map[string]string{"env": "prod"}, Annotations: map[string]string{LinkerdSkipOutboundPorts: "25"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other", Labels: map[string]string{"env": "dev"}}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "sandbox-gateway-trust", Namespace: "team"}, Data: map[string]string{"ca.crt": "PEM"}},
	)
	scheme := runtime.NewScheme()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		SandboxPolicyResource: "SandboxPolicyList", ClusterSandboxPolicyResource: "ClusterSandboxPolicyList",
	}, objs...)
	s := NewClusterSource(client, dyn, "sandbox-gateway-trust", "ca.crt", 0)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s.Start(ctx)
	require.Eventually(t, s.Synced, 5*time.Second, 10*time.Millisecond)
	return s
}

func TestClusterSourceSelect(t *testing.T) {
	t.Parallel()
	http := map[string]any{"decrypt": map[string]any{}}
	s := newTestSource(t,
		policy("SandboxPolicy", "team", "agents", map[string]any{"selector": map[string]any{"podSelector": labelSel("app", "agent")}, "containers": []any{"*"}, "mode": "audit", "http": http}),
		policy("SandboxPolicy", "team", "no-http", map[string]any{"selector": map[string]any{"podSelector": labelSel("app", "agent")}, "containers": []any{"nohttp"}, "mode": "audit"}),
		policy("SandboxPolicy", "team", "off", map[string]any{"selector": map[string]any{"podSelector": labelSel("app", "agent")}, "containers": []any{"off"}, "mode": "off", "http": http}),
		policy("ClusterSandboxPolicy", "", "prod", map[string]any{"selector": map[string]any{"podSelector": map[string]any{}, "namespaceSelector": labelSel("env", "prod")}, "containers": []any{"tool"}, "mode": "enforce", "http": http}),
		policy("ClusterSandboxPolicy", "", "no-ns-selector", map[string]any{"selector": map[string]any{"podSelector": map[string]any{}}, "containers": []any{"bad"}, "mode": "enforce", "http": http}),
	)
	ctx := context.Background()

	sel, nsAnn, err := s.Select(ctx, "team", map[string]string{"app": "agent"})
	require.NoError(t, err)
	assert.True(t, sel.AllRegular)
	assert.Equal(t, map[string]bool{"tool": true}, sel.Names, "no http section, mode off and a cluster policy without a namespace selector select nothing")
	assert.Equal(t, "25", nsAnn[LinkerdSkipOutboundPorts])

	sel, _, err = s.Select(ctx, "team", map[string]string{"app": "web"})
	require.NoError(t, err)
	assert.False(t, sel.AllRegular)
	assert.Equal(t, map[string]bool{"tool": true}, sel.Names)

	sel, _, err = s.Select(ctx, "other", map[string]string{"app": "agent"})
	require.NoError(t, err)
	assert.True(t, sel.Empty(), "a namespaced policy selects only in its namespace")

	_, _, err = s.Select(ctx, "missing", nil)
	assert.Error(t, err)
}

func TestClusterSourceBundle(t *testing.T) {
	t.Parallel()
	s := newTestSource(t)
	data, found, err := s.Bundle(context.Background(), "team")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "PEM", string(data))

	_, found, err = s.Bundle(context.Background(), "other")
	require.NoError(t, err)
	assert.False(t, found)
}

// Synced waits for the policy handler, not only the informer, so the first Select after it sees every policy.
func TestClusterSourceSyncedWaitsForThePolicyHandler(t *testing.T) {
	t.Parallel()
	http := map[string]any{"decrypt": map[string]any{}}
	const n = 2000
	var objs []runtime.Object
	for i := range n {
		objs = append(objs, policy("SandboxPolicy", "team", fmt.Sprintf("p%d", i),
			map[string]any{"selector": map[string]any{"podSelector": labelSel("app", "agent")}, "containers": []any{"*"}, "mode": "audit", "http": http}))
	}
	client := fake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team"}})
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		SandboxPolicyResource: "SandboxPolicyList", ClusterSandboxPolicyResource: "ClusterSandboxPolicyList",
	}, objs...)
	s := NewClusterSource(client, dyn, "sandbox-gateway-trust", "ca.crt", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx)
	deadline := time.Now().Add(10 * time.Second)
	for !s.Synced() {
		require.True(t, time.Now().Before(deadline), "never synced")
	}
	s.mu.RLock()
	got := len(s.policies)
	s.mu.RUnlock()
	assert.Equal(t, n, got)
}

// The first sync runs as soon as the bundle is ready, not after a whole interval.
func TestSyncBundlesStartsWithoutWaitingAnInterval(t *testing.T) {
	t.Parallel()
	http := map[string]any{"decrypt": map[string]any{}}
	s := newTestSource(t, policy("SandboxPolicy", "team", "agents",
		map[string]any{"selector": map[string]any{"podSelector": labelSel("app", "agent")}, "containers": []any{"*"}, "mode": "audit", "http": http}))
	var calls atomic.Int32
	ready := func() ([]byte, bool) { return []byte("ROOTS"), calls.Add(1) > 2 }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.SyncBundles(ctx, ready, time.Hour)
	require.Eventually(t, func() bool {
		cm, err := s.client.CoreV1().ConfigMaps("team").Get(ctx, "sandbox-gateway-trust", metav1.GetOptions{})
		return err == nil && cm.Data["ca.crt"] == "ROOTS"
	}, 10*time.Second, 50*time.Millisecond)
}
