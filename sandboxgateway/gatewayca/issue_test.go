package gatewayca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestRoot(t *testing.T, ttl time.Duration) Root {
	t.Helper()
	root, err := NewRoot(ttl, time.Now())
	require.NoError(t, err)
	return root
}

// newCSR is what the node controller sends: a fresh key and a CSR over it.
func newCSR(t *testing.T, tmpl *x509.CertificateRequest) ([]byte, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	if tmpl == nil {
		tmpl = &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node controller"}}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), key
}

// mintLeaf signs a server leaf for name with a node intermediate, as the node controller does.
func mintLeaf(t *testing.T, inter *x509.Certificate, interKey crypto.Signer, name string, ttl time.Duration) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(ttl),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, inter, key.Public(), interKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return leaf
}

func verifyLeaf(leaf, inter, root *x509.Certificate, at time.Time) error {
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inters.AddCert(inter)
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: leaf.DNSNames[0], Roots: roots, Intermediates: inters, CurrentTime: at})
	return err
}

// A root-only client verifies a node leaf; another root does not, nor does an expired intermediate.
func TestPerNodeIntermediate(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	issuer := testIssuer(24*time.Hour, nil)
	csr, key := newCSR(t, nil)
	inter, err := issuer.Issue(csr, "node-a", root)
	require.NoError(t, err)

	leaf := mintLeaf(t, inter, key, "api.anthropic.com", time.Hour)
	require.NoError(t, verifyLeaf(leaf, inter, root.Cert, time.Now()), "leaf via node intermediate must verify against the root alone")

	other := newTestRoot(t, 365*24*time.Hour)
	assert.Error(t, verifyLeaf(leaf, inter, other.Cert, time.Now()), "leaf must not verify against another root")

	longLeaf := mintLeaf(t, inter, key, "api.anthropic.com", 48*time.Hour)
	assert.Error(t, verifyLeaf(longLeaf, inter, root.Cert, inter.NotAfter.Add(time.Minute)), "leaf must not verify after its intermediate expired")
}

// A node intermediate cannot sign a further CA (path length 0), even under a root with no path limit.
func TestIntermediateCannotSignCA(t *testing.T) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "unlimited root"}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: -1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	require.NoError(t, err)
	rootCert, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	root := Root{Cert: rootCert, Key: rootKey}
	csr, key := newCSR(t, nil)
	inter, err := testIssuer(24*time.Hour, nil).Issue(csr, "node-a", root)
	require.NoError(t, err)

	subKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	subTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "sub"}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	subDER, err := x509.CreateCertificate(rand.Reader, subTmpl, inter, subKey.Public(), key)
	require.NoError(t, err)
	sub, err := x509.ParseCertificate(subDER)
	require.NoError(t, err)
	leaf := mintLeaf(t, sub, subKey, "api.anthropic.com", time.Hour)

	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.Cert)
	inters.AddCert(inter)
	inters.AddCert(sub)
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: "api.anthropic.com", Roots: roots, Intermediates: inters})
	assert.Error(t, err)
	require.NoError(t, verifyLeaf(mintLeaf(t, inter, key, "api.anthropic.com", time.Hour), inter, rootCert, time.Now()), "the intermediate itself must still sign leaves")
}

func TestIssueProfile(t *testing.T) {
	now := time.Now()
	root := newTestRoot(t, 365*24*time.Hour)
	issuer := testIssuer(24*time.Hour, func() time.Time { return now })
	// The CSR asks for a name, a CA path length and a subject; none of it is used.
	csr, key := newCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node-b"}, DNSNames: []string{"evil.example"}})
	inter, err := issuer.Issue(csr, "node-a", root)
	require.NoError(t, err)

	assert.True(t, inter.IsCA)
	assert.Equal(t, 0, inter.MaxPathLen)
	assert.True(t, inter.MaxPathLenZero)
	assert.Equal(t, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, inter.KeyUsage)
	assert.Empty(t, inter.DNSNames)
	assert.Equal(t, "node-a", inter.Subject.CommonName)
	assert.WithinDuration(t, now.Add(24*time.Hour), inter.NotAfter, time.Second)
	assert.True(t, key.Public().(*ecdsa.PublicKey).Equal(inter.PublicKey), "intermediate must carry the CSR's key")
	require.NoError(t, inter.CheckSignatureFrom(root.Cert))
}

func TestIssueCappedAtRootExpiry(t *testing.T) {
	root := newTestRoot(t, 2*time.Hour)
	csr, _ := newCSR(t, nil)
	inter, err := testIssuer(24*time.Hour, nil).Issue(csr, "node-a", root)
	require.NoError(t, err)
	assert.Equal(t, root.Cert.NotAfter, inter.NotAfter)
}

func TestIssueRefusesBadRequests(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	issuer := testIssuer(24*time.Hour, nil)
	good, _ := newCSR(t, nil)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, rsaKey)
	require.NoError(t, err)
	rsaCSR := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: rsaDER})
	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	p521DER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, p521Key)
	require.NoError(t, err)
	p521CSR := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: p521DER})

	block, _ := pem.Decode(good)
	tampered := append([]byte(nil), block.Bytes...)
	tampered[len(tampered)-1] ^= 0xff
	tamperedCSR := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: tampered})

	for name, tc := range map[string]struct {
		csr  []byte
		node string
	}{
		"no node":         {good, ""},
		"not PEM":         {[]byte("hello"), "node-a"},
		"wrong PEM type":  {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}), "node-a"},
		"bad signature":   {tamperedCSR, "node-a"},
		"RSA key refused": {rsaCSR, "node-a"},
		"P-521 refused":   {p521CSR, "node-a"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := issuer.Issue(tc.csr, tc.node, root)
			assert.ErrorIs(t, err, ErrBadRequest)
		})
	}
}

// testServiceNames are the issuer's own service names, as Run derives them.
var testServiceNames = []string{"operator.kubescape.svc", "operator.kubescape.svc.cluster.local"}

// testIssuer is an issuer that excludes testServiceNames.
func testIssuer(ttl time.Duration, now func() time.Time) *Issuer {
	issuer, err := NewIssuer(ttl, testServiceNames, now)
	if err != nil {
		panic(err)
	}
	return issuer
}

// signIntermediate signs a node intermediate with exactly the given exclusions, bypassing NewIssuer's checks.
func signIntermediate(t *testing.T, root Root, excluded []string) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "node-a"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		ExcludedDNSDomains: excluded,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.Cert, key.Public(), root.Key)
	require.NoError(t, err)
	inter, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return inter, key
}

// An issuer with no names, or a blank or relative one, would let intermediates sign the issuer's own name.
func TestNewIssuerRefusesMissingNames(t *testing.T) {
	for name, names := range map[string][]string{
		"nil":          nil,
		"empty":        {},
		"blank":        {""},
		"leading dot":  {".kubescape.svc"},
		"one bad name": {"operator.kubescape.svc", ".kubescape.svc.cluster.local"},
		"uppercase":    {"Operator.kubescape.svc"},
	} {
		t.Run(name, func(t *testing.T) {
			issuer, err := NewIssuer(24*time.Hour, names, nil)
			assert.Error(t, err)
			assert.Nil(t, issuer)
		})
	}
	_, err := NewIssuer(24*time.Hour, testServiceNames, nil)
	require.NoError(t, err)
}

// verifyAs verifies leaf for name against root alone, through inter.
func verifyAs(leaf, inter, root *x509.Certificate, name string) error {
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inters.AddCert(inter)
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: inters})
	return err
}

// assertNameExcluded fails unless err is the name-constraint refusal.
func assertNameExcluded(t *testing.T, err error, msg string) {
	t.Helper()
	var invalid x509.CertificateInvalidError
	if assert.ErrorAs(t, err, &invalid, msg) {
		assert.Equal(t, x509.CANotAuthorizedForThisName, invalid.Reason, msg)
	}
}

// A node intermediate signs every in-cluster name except the issuer's own service names.
func TestIntermediateExcludesOnlyIssuerNames(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	csr, key := newCSR(t, nil)
	inter, err := testIssuer(24*time.Hour, nil).Issue(csr, "node-a", root)
	require.NoError(t, err)
	assert.Equal(t, testServiceNames, inter.ExcludedDNSDomains)
	assert.Empty(t, inter.PermittedDNSDomains)

	for _, name := range []string{"api.default.svc", "api.default.svc.cluster.local", "kubernetes.default.svc", "other.kubescape.svc", "kubescape.svc", "svc.cluster.local", "bedrock-runtime.us-east-1.amazonaws.com"} {
		assert.NoError(t, verifyAs(mintLeaf(t, inter, key, name, time.Hour), inter, root.Cert, name), name)
	}

	for minted, dialed := range map[string]string{
		"operator.kubescape.svc":                 "operator.kubescape.svc",
		"operator.kubescape.svc.cluster.local":   "operator.kubescape.svc.cluster.local",
		"x.operator.kubescape.svc":               "x.operator.kubescape.svc",
		"x.operator.kubescape.svc.cluster.local": "x.operator.kubescape.svc.cluster.local",
		"Operator.Kubescape.SVC":                 "operator.kubescape.svc",
		"OPERATOR.kubescape.svc.CLUSTER.local":   "operator.kubescape.svc.cluster.local",
		"*.kubescape.svc":                        "operator.kubescape.svc",
		"*.kubescape.svc.cluster.local":          "operator.kubescape.svc.cluster.local",
	} {
		assertNameExcluded(t, verifyAs(mintLeaf(t, inter, key, minted, time.Hour), inter, root.Cert, dialed), minted)
	}
}

// Without the exclusion the same leaves verify, so the refusals above come from it.
func TestIssuerNamesVerifyWithoutExclusion(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	inter, key := signIntermediate(t, root, nil)
	assert.Empty(t, inter.ExcludedDNSDomains)
	for minted, dialed := range map[string]string{"operator.kubescape.svc": "operator.kubescape.svc", "Operator.Kubescape.SVC": "operator.kubescape.svc", "*.kubescape.svc": "operator.kubescape.svc"} {
		assert.NoError(t, verifyAs(mintLeaf(t, inter, key, minted, time.Hour), inter, root.Cert, dialed), minted)
	}
}

// The issuer's names are copied, so a caller changing its slice cannot widen what intermediates sign.
func TestIssuerCopiesReservedNames(t *testing.T) {
	names := slices.Clone(testServiceNames)
	issuer, err := NewIssuer(24*time.Hour, names, nil)
	require.NoError(t, err)
	names[0] = "changed.example"
	csr, _ := newCSR(t, nil)
	inter, err := issuer.Issue(csr, "node-a", newTestRoot(t, 365*24*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, testServiceNames, inter.ExcludedDNSDomains)
}

// An intermediate issued before the exclusion was narrowed keeps working for public names until it expires.
func TestLegacyWideExclusionIntermediate(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	legacy, key := signIntermediate(t, root, []string{"svc", "cluster.local"})

	require.NoError(t, verifyAs(mintLeaf(t, legacy, key, "api.anthropic.com", time.Hour), legacy, root.Cert, "api.anthropic.com"))
	for _, name := range []string{"api.default.svc", "api.default.svc.cluster.local", "operator.kubescape.svc"} {
		assertNameExcluded(t, verifyAs(mintLeaf(t, legacy, key, name, time.Hour), legacy, root.Cert, name), name)
	}
}

// A plain root-trusting TLS client refuses a stolen intermediate's leaf for the issuer's names, without the node controller's root-signed-only check.
func TestRootTrustingClientRefusesIssuerNameLeaf(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	csr, key := newCSR(t, nil)
	inter, err := testIssuer(24*time.Hour, nil).Issue(csr, "node-a", root)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(root.Cert)

	dial := func(name string) error {
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, inter, leafKey.Public(), key)
		require.NoError(t, err)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, inter.Raw}, PrivateKey: leafKey}}}
		srv.StartTLS()
		defer srv.Close()
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}}}
		resp, err := c.Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}

	require.NoError(t, dial("api.default.svc"), "an in-cluster name that is not the issuer's must be accepted")
	for _, name := range testServiceNames {
		err := dial(name)
		require.Error(t, err, name)
		assertNameExcluded(t, err, name)
	}
}

func TestIntermediateCommonNameFitsLongNodeNames(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	issuer := testIssuer(24*time.Hour, nil)
	node63 := "ip-10-100-200-250.eu-central-1.compute.internal-abcdefghijklmno"
	require.Len(t, node63, 63)
	csr, _ := newCSR(t, nil)
	inter, err := issuer.Issue(csr, node63, root)
	require.NoError(t, err)
	assert.Equal(t, node63, inter.Subject.CommonName)

	long := strings.Repeat("n", 100)
	inter, err = issuer.Issue(csr, long, root)
	require.NoError(t, err)
	assert.Len(t, inter.Subject.CommonName, 64)
}

func TestIssueRefusesExpiredRoot(t *testing.T) {
	root := newTestRoot(t, time.Hour)
	csr, _ := newCSR(t, nil)
	_, err := testIssuer(24*time.Hour, func() time.Time { return root.Cert.NotAfter }).Issue(csr, "node-a", root)
	assert.ErrorIs(t, err, ErrRootExpired)
	assert.NotErrorIs(t, err, ErrBadRequest)
	inter, err := testIssuer(24*time.Hour, func() time.Time { return root.Cert.NotAfter.Add(-time.Minute) }).Issue(csr, "node-a", root)
	require.NoError(t, err)
	assert.True(t, inter.NotAfter.After(inter.NotBefore))
}

func TestRootExpiring(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	assert.False(t, rootExpiring(root.Cert, root.Cert.NotAfter.Add(-31*24*time.Hour)))
	assert.True(t, rootExpiring(root.Cert, root.Cert.NotAfter.Add(-29*24*time.Hour)))
}

// A configured lifetime above the cap is cut to it, so a leaked node key stays useful for a bounded time.
func TestIssuerCapsIntermediateLifetime(t *testing.T) {
	now := time.Now()
	root := newTestRoot(t, 365*24*time.Hour)
	csr, _ := newCSR(t, nil)
	inter, err := testIssuer(90*24*time.Hour, func() time.Time { return now }).Issue(csr, "node-a", root)
	require.NoError(t, err)
	assert.WithinDuration(t, now.Add(maxIntermediateTTL), inter.NotAfter, time.Second)
}
