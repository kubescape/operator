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

// A client that trusts only the root (as the node controller does from the
// trust ConfigMap) reaches the issuer by its service name, and nothing else.
func TestServingCertVerifiesAgainstRoot(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	sc := &servingCert{root: root, names: []string{"operator.kubescape.svc"}, ttl: 24 * time.Hour, now: time.Now}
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
	sc := &servingCert{root: newTestRoot(t, 365*24*time.Hour), names: []string{"a"}, ttl: 2 * time.Hour, now: func() time.Time { return now }}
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

func TestServingCertRefusesExpiredRoot(t *testing.T) {
	root := newTestRoot(t, time.Hour)
	sc := &servingCert{root: root, names: []string{"a"}, ttl: time.Hour, now: func() time.Time { return root.Cert.NotAfter }}
	_, err := sc.get(nil)
	assert.ErrorIs(t, err, ErrRootExpired)
}

func TestServerLimitsHeaders(t *testing.T) {
	srv := newServer(":0", http.NotFoundHandler(), &servingCert{})
	assert.Equal(t, 16<<10, srv.MaxHeaderBytes)
	assert.NotZero(t, srv.ReadHeaderTimeout)
}
