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
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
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

// maxCNLength is the X.520 upper bound on a common name.
const maxCNLength = 64

// maxIntermediateTTL bounds how long a leaked node key stays useful.
const maxIntermediateTTL = 7 * 24 * time.Hour

// Issuer signs node intermediates.
type Issuer struct {
	ttl      time.Duration
	reserved []string // the issuer's own service names, which intermediates may not sign
	now      func() time.Time
}

// NewIssuer returns an issuer of ttl-long intermediates (24h if ttl <= 0, at most 7 days) that may not sign reserved; now nil means time.Now.
func NewIssuer(ttl time.Duration, reserved []string, now func() time.Time) (*Issuer, error) {
	if len(reserved) == 0 {
		return nil, errors.New("no issuer names to exclude from intermediates")
	}
	for _, name := range reserved {
		if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
			return nil, fmt.Errorf("issuer name %q: %s", name, strings.Join(errs, "; "))
		}
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	ttl = min(ttl, maxIntermediateTTL)
	if now == nil {
		now = time.Now
	}
	return &Issuer{ttl: ttl, reserved: slices.Clone(reserved), now: now}, nil
}

// Issue signs a node intermediate with root over the CSR's key only; errors wrap ErrBadRequest for a refused CSR.
func (i *Issuer) Issue(csrPEM []byte, node string, root Root) (*x509.Certificate, error) {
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
	if !now.Before(root.Cert.NotAfter) {
		return nil, fmt.Errorf("%w on %s", ErrRootExpired, root.Cert.NotAfter.Format(time.RFC3339))
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(i.ttl)
	if notAfter.After(root.Cert.NotAfter) {
		notAfter = root.Cert.NotAfter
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
		ExcludedDNSDomains:    i.reserved,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.Cert, pub, root.Key)
	if err != nil {
		return nil, fmt.Errorf("sign intermediate: %w", err)
	}
	return x509.ParseCertificate(der)
}
