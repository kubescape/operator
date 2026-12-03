// Package gatewayca holds the sandbox gateway's cluster root CA and signs per-node intermediates.
package gatewayca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"time"

	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	corev1 "k8s.io/api/core/v1"
)

// RootSecretName is the Secret, in the operator's namespace, that holds the roots.
const RootSecretName = "sandbox-gateway-root-ca"

// RotateAnnotation on the root Secret asks for a rotation: "planned" or "emergency".
const RotateAnnotation = "sandbox.kubescape.io/rotate-root"

// Secret keys besides tls.crt and tls.key, which hold the signing root.
const (
	nextCertKey     = "next.crt"
	nextKeyKey      = "next.key"
	previousCertKey = "previous.crt"
	windowEndsKey   = "window-ends"
	emergencyKey    = "emergency"
)

const organization = "Kubescape Sandbox Gateway"

// clockSkew backdates certificates so a node with a slightly late clock accepts them.
const clockSkew = 5 * time.Minute

// Root is a CA certificate and its key.
type Root struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// Fingerprint is the SHA-256 of a certificate's DER form, in lower-case hex.
func Fingerprint(cert *x509.Certificate) string { return trustbundle.Fingerprint(cert) }

// NewRoot creates a root that may sign one level of intermediates (path length 1).
func NewRoot(ttl time.Duration, now time.Time) (Root, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Root{}, fmt.Errorf("root key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return Root{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Kubescape Sandbox Gateway root " + now.UTC().Format("2006-01-02"), Organization: []string{organization}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return Root{}, fmt.Errorf("root certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Root{}, fmt.Errorf("root certificate: %w", err)
	}
	return Root{Cert: cert, Key: key}, nil
}

// State is the CA's roots: the signing root, a next root during a planned rotation, and a retired root still trusted until it expires.
type State struct {
	Current    Root
	Next       *Root
	Previous   *x509.Certificate
	WindowEnds time.Time // when Next becomes Current; zero outside a rotation
	Emergency  bool      // the last rotation dropped the old root at once
}

// TrustedRoots are the roots pods must trust at now, oldest first.
func (s State) TrustedRoots(now time.Time) []*x509.Certificate {
	var out []*x509.Certificate
	if s.Previous != nil && now.Before(s.Previous.NotAfter) {
		out = append(out, s.Previous)
	}
	out = append(out, s.Current.Cert)
	if s.Next != nil {
		out = append(out, s.Next.Cert)
	}
	return out
}

// RequiredRoots are the fingerprints a newly prepared pod must carry: the signing root and the next one.
func (s State) RequiredRoots() []string {
	out := []string{Fingerprint(s.Current.Cert)}
	if s.Next != nil {
		out = append(out, Fingerprint(s.Next.Cert))
	}
	return out
}

// Bundle is the PEM of TrustedRoots.
func (s State) Bundle(now time.Time) []byte {
	var out []byte
	for _, c := range s.TrustedRoots(now) {
		out = append(out, encodeCert(c)...)
	}
	return out
}

// stateFromSecret reads the roots and rotation fields of the root Secret.
func stateFromSecret(s *corev1.Secret) (State, error) {
	current, err := rootFromPEM(s.Data[corev1.TLSCertKey], s.Data[corev1.TLSPrivateKeyKey])
	if err != nil {
		return State{}, fmt.Errorf("root secret: current: %w", err)
	}
	st := State{Current: current, Emergency: string(s.Data[emergencyKey]) == "true"}
	if len(s.Data[nextCertKey]) > 0 {
		next, err := rootFromPEM(s.Data[nextCertKey], s.Data[nextKeyKey])
		if err != nil {
			return State{}, fmt.Errorf("root secret: next: %w", err)
		}
		ends, err := time.Parse(time.RFC3339, string(s.Data[windowEndsKey]))
		if err != nil {
			return State{}, fmt.Errorf("root secret: %s: %w", windowEndsKey, err)
		}
		st.Next, st.WindowEnds = &next, ends
	}
	if len(s.Data[previousCertKey]) > 0 {
		prev, err := parseCert(s.Data[previousCertKey])
		if err != nil {
			return State{}, fmt.Errorf("root secret: previous: %w", err)
		}
		st.Previous = prev
	}
	return st, nil
}

// secretData encodes a state as the root Secret's data.
func secretData(st State) (map[string][]byte, error) {
	key, err := encodeKey(st.Current.Key)
	if err != nil {
		return nil, err
	}
	data := map[string][]byte{
		corev1.TLSCertKey:       encodeCert(st.Current.Cert),
		corev1.TLSPrivateKeyKey: key,
		emergencyKey:            []byte(strconv.FormatBool(st.Emergency)),
	}
	if st.Next != nil {
		nextKey, err := encodeKey(st.Next.Key)
		if err != nil {
			return nil, err
		}
		data[nextCertKey], data[nextKeyKey] = encodeCert(st.Next.Cert), nextKey
		data[windowEndsKey] = []byte(st.WindowEnds.UTC().Format(time.RFC3339))
	}
	if st.Previous != nil {
		data[previousCertKey] = encodeCert(st.Previous)
	}
	return data, nil
}

func rootFromPEM(certPEM, keyPEM []byte) (Root, error) {
	cert, err := parseCert(certPEM)
	if err != nil {
		return Root{}, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return Root{}, errors.New("no key")
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return Root{}, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return Root{}, errors.New("key is not a signer")
	}
	if !cert.IsCA {
		return Root{}, errors.New("certificate is not a CA")
	}
	if pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(cert.PublicKey) {
		return Root{}, errors.New("key does not match the certificate")
	}
	return Root{Cert: cert, Key: signer}, nil
}

func parseCert(data []byte) (*x509.Certificate, error) {
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate")
	}
	return x509.ParseCertificate(b.Bytes)
}

func encodeKey(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode root key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func encodeCert(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func newSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("serial: %w", err)
	}
	return serial, nil
}
