package gatewayca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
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
	issuer := NewIssuer(24*time.Hour, nil)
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
	inter, err := NewIssuer(24*time.Hour, nil).Issue(csr, "node-a", root)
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
	issuer := NewIssuer(24*time.Hour, func() time.Time { return now })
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
	inter, err := NewIssuer(24*time.Hour, nil).Issue(csr, "node-a", root)
	require.NoError(t, err)
	assert.Equal(t, root.Cert.NotAfter, inter.NotAfter)
}

func TestIssueRefusesBadRequests(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	issuer := NewIssuer(24*time.Hour, nil)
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

// A compromised node cannot mint in-cluster names, such as the issuer's own service.
func TestIntermediateCannotMintClusterNames(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	csr, key := newCSR(t, nil)
	inter, err := NewIssuer(24*time.Hour, nil).Issue(csr, "node-a", root)
	require.NoError(t, err)
	assert.False(t, inter.PermittedDNSDomainsCritical)
	for _, name := range []string{"operator.kubescape.svc", "operator.kubescape.svc.cluster.local", "kubernetes.default.svc"} {
		leaf := mintLeaf(t, inter, key, name, time.Hour)
		assert.Error(t, verifyLeaf(leaf, inter, root.Cert, time.Now()), name)
	}
	require.NoError(t, verifyLeaf(mintLeaf(t, inter, key, "bedrock-runtime.us-east-1.amazonaws.com", time.Hour), inter, root.Cert, time.Now()))
}

func TestIntermediateCommonNameFitsLongNodeNames(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	issuer := NewIssuer(24*time.Hour, nil)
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
	_, err := NewIssuer(24*time.Hour, func() time.Time { return root.Cert.NotAfter }).Issue(csr, "node-a", root)
	assert.ErrorIs(t, err, ErrRootExpired)
	assert.NotErrorIs(t, err, ErrBadRequest)
	inter, err := NewIssuer(24*time.Hour, func() time.Time { return root.Cert.NotAfter.Add(-time.Minute) }).Issue(csr, "node-a", root)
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
	inter, err := NewIssuer(90*24*time.Hour, func() time.Time { return now }).Issue(csr, "node-a", root)
	require.NoError(t, err)
	assert.WithinDuration(t, now.Add(maxIntermediateTTL), inter.NotAfter, time.Second)
}
