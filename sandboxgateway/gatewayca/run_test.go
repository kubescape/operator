package gatewayca

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/kubernetes/fake"
)

// The names intermediates may not sign are exactly the serving certificate's names.
func TestEndpointExcludesServingNames(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	cfg := Config{Namespace: "kubescape", Gateway: gateway, ServiceNames: testServiceNames, IntermediateTTL: time.Hour}
	h, sc, err := newEndpoint(fake.NewClientset(), cfg, storeOf(root))
	require.NoError(t, err)

	served, err := sc.get(nil)
	require.NoError(t, err)
	csr, _ := newCSR(t, nil)
	inter, err := h.issuer.Issue(csr, "node-a", root)
	require.NoError(t, err)
	assert.Equal(t, testServiceNames, served.Leaf.DNSNames)
	assert.Equal(t, served.Leaf.DNSNames, inter.ExcludedDNSDomains)
}

func TestEndpointRefusesNoServiceNames(t *testing.T) {
	_, _, err := newEndpoint(fake.NewClientset(), Config{Gateway: gateway}, storeOf(newTestRoot(t, time.Hour)))
	assert.Error(t, err)
}

func TestRunRefusesBadNamesBeforeTouchingTheStore(t *testing.T) {
	for _, names := range [][]string{nil, {"Bad_Name"}} {
		client := fake.NewClientset()
		store := NewStore(nil)
		err := Run(context.Background(), client, Config{Namespace: "kubescape", Gateway: gateway, ServiceNames: names}, store, time.Millisecond)
		require.Error(t, err)
		assert.Empty(t, client.Actions())
		_, ok := store.Get()
		assert.False(t, ok)
	}
}

func TestEndpointNamesIgnoreLaterMutation(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	names := []string{"operator.kubescape.svc", "operator.kubescape.svc.cluster.local"}
	cfg := Config{Namespace: "kubescape", Gateway: gateway, ServiceNames: names, IntermediateTTL: time.Hour}
	h, sc, err := newEndpoint(fake.NewClientset(), cfg, storeOf(root))
	require.NoError(t, err)
	names[0] = "evil.example"

	served, err := sc.get(nil)
	require.NoError(t, err)
	csr, _ := newCSR(t, nil)
	inter, err := h.issuer.Issue(csr, "node-a", root)
	require.NoError(t, err)
	assert.Equal(t, []string{"operator.kubescape.svc", "operator.kubescape.svc.cluster.local"}, served.Leaf.DNSNames)
	assert.Equal(t, served.Leaf.DNSNames, inter.ExcludedDNSDomains)
}

func TestRunStopsRefreshGoroutineWhenServeFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	client := fake.NewClientset()
	store := NewStore(nil)
	cfg := Config{
		Namespace:       "kubescape",
		Gateway:         gateway,
		Addr:            ln.Addr().String(),
		ServiceNames:    testServiceNames,
		IntermediateTTL: time.Hour,
		Policy:          testPolicy,
		Refresh:         5 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err = Run(ctx, client, cfg, store, time.Millisecond)
	require.Error(t, err)

	actionsAfterReturn := len(client.Actions())
	time.Sleep(40 * time.Millisecond)
	assert.Equal(t, actionsAfterReturn, len(client.Actions()), "refresh goroutine continued running after Run returned")
}
