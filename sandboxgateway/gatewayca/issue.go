package gatewayca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// ErrBadRequest marks a signing request the issuer refuses.
var ErrBadRequest = errors.New("bad signing request")

// ErrRootExpired marks a root that can no longer sign.
var ErrRootExpired = errors.New("root CA has expired")

// rootWarnWindow is how long before the root expires a warning is logged.
const rootWarnWindow = 30 * 24 * time.Hour

// rootExpiring reports whether root expires within rootWarnWindow of now.
func rootExpiring(root *x509.Certificate, now time.Time) bool {
	return root.NotAfter.Sub(now) < rootWarnWindow
}

// excludedDomains keeps intermediates from minting in-cluster names, such as the issuer's own service.
var excludedDomains = []string{"svc", "cluster.local"}

// maxCNLength is the X.520 upper bound on a common name.
const maxCNLength = 64

// Issuer signs node intermediates with the root.
type Issuer struct {
	root Root
	ttl  time.Duration
	now  func() time.Time
}

// NewIssuer returns an issuer of intermediates that live ttl (24 hours when
// ttl <= 0). now nil means time.Now.
func NewIssuer(root Root, ttl time.Duration, now func() time.Time) *Issuer {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if now == nil {
		now = time.Now
	}
	return &Issuer{root: root, ttl: ttl, now: now}
}

// Root returns the root the issuer signs with.
func (i *Issuer) Root() Root { return i.root }

// Issue signs a node intermediate over the CSR's key only; errors wrap ErrBadRequest for a refused CSR.
func (i *Issuer) Issue(csrPEM []byte, node string) (*x509.Certificate, error) {
	if node == "" {
		return nil, fmt.Errorf("%w: no node", ErrBadRequest)
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("%w: no PEM CERTIFICATE REQUEST", ErrBadRequest)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrBadRequest, err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || (pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384()) {
		return nil, fmt.Errorf("%w: key must be ECDSA P-256 or P-384", ErrBadRequest)
	}
	now := i.now()
	if !now.Before(i.root.Cert.NotAfter) {
		return nil, fmt.Errorf("%w on %s", ErrRootExpired, i.root.Cert.NotAfter.Format(time.RFC3339))
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(i.ttl)
	if notAfter.After(i.root.Cert.NotAfter) {
		notAfter = i.root.Cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: node[:min(len(node), maxCNLength)], OrganizationalUnit: []string{"node intermediate"}, Organization: []string{organization}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		ExcludedDNSDomains:    excludedDomains,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, i.root.Cert, pub, i.root.Key)
	if err != nil {
		return nil, fmt.Errorf("sign intermediate: %w", err)
	}
	return x509.ParseCertificate(der)
}
