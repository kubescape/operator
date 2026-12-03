package gatewayca

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A root-only client reaches the issuer by its service name and by nothing else.
func TestServingCertVerifiesAgainstRoot(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	sc := &servingCert{store: storeOf(root), names: []string{"operator.kubescape.svc"}, ttl: 24 * time.Hour, now: time.Now}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: sc.get}
	srv.StartTLS()
	defer srv.Close()

	call := func(pool *x509.CertPool, name string) error {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}}}
		resp, err := c.Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(root.Cert)
	require.NoError(t, call(pool, "operator.kubescape.svc"))
	assert.Error(t, call(pool, "other.kubescape.svc"))
	other := x509.NewCertPool()
	other.AddCert(newTestRoot(t, time.Hour).Cert)
	assert.Error(t, call(other, "operator.kubescape.svc"))
}

func TestServingCertRenewsAtHalfLife(t *testing.T) {
	now := time.Now()
	sc := &servingCert{store: storeOf(newTestRoot(t, 365*24*time.Hour)), names: []string{"a"}, ttl: 2 * time.Hour, now: func() time.Time { return now }}
	first, err := sc.get(nil)
	require.NoError(t, err)
	now = now.Add(59 * time.Minute)
	same, err := sc.get(nil)
	require.NoError(t, err)
	assert.Same(t, first, same)
	now = now.Add(2 * time.Minute)
	renewed, err := sc.get(nil)
	require.NoError(t, err)
	assert.NotSame(t, first, renewed)
}

// A leaf cut short by a near-expiry root is reused for half its actual life, not re-made per handshake.
func TestServingCertReusesLeafCutByRoot(t *testing.T) {
	root := newTestRoot(t, time.Hour)
	now := time.Now()
	sc := &servingCert{store: storeOf(root), names: []string{"a"}, ttl: 24 * time.Hour, now: func() time.Time { return now }}
	first, err := sc.get(nil)
	require.NoError(t, err)
	now = now.Add(time.Minute)
	same, err := sc.get(nil)
	require.NoError(t, err)
	assert.Same(t, first, same)
}

func TestServingCertRefusesExpiredRoot(t *testing.T) {
	root := newTestRoot(t, time.Hour)
	sc := &servingCert{store: storeOf(root), names: []string{"a"}, ttl: time.Hour, now: func() time.Time { return root.Cert.NotAfter }}
	_, err := sc.get(nil)
	assert.ErrorIs(t, err, ErrRootExpired)
}

func TestServerLimitsHeaders(t *testing.T) {
	srv := newServer(":0", http.NotFoundHandler(), &servingCert{})
	assert.Equal(t, 16<<10, srv.MaxHeaderBytes)
	assert.NotZero(t, srv.ReadHeaderTimeout)
}

func storeOf(root Root) *Store {
	s := NewStore(nil)
	s.Set(State{Current: root})
	return s
}

// When the signing root changes, the serving leaf is re-signed by the new one before its half-life.
func TestServingCertFollowsTheSigningRoot(t *testing.T) {
	old, next := newTestRoot(t, 365*24*time.Hour), newTestRoot(t, 365*24*time.Hour)
	store := storeOf(old)
	sc := &servingCert{store: store, names: []string{"a"}, ttl: 24 * time.Hour, now: time.Now}
	first, err := sc.get(nil)
	require.NoError(t, err)
	require.NoError(t, first.Leaf.CheckSignatureFrom(old.Cert))
	store.Set(State{Current: next, Previous: old.Cert})
	second, err := sc.get(nil)
	require.NoError(t, err)
	assert.NotSame(t, first, second)
	require.NoError(t, second.Leaf.CheckSignatureFrom(next.Cert))
}

func TestServingCertNeedsAReadyCA(t *testing.T) {
	_, err := (&servingCert{store: NewStore(nil), names: []string{"a"}, ttl: time.Hour, now: time.Now}).get(nil)
	assert.Error(t, err)
}
