// Package gatewayca holds the sandbox gateway's root CA and issues one
// short-lived intermediate per node to the gateway's node controller.
package gatewayca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// RootSecretName is the Secret, in the operator's namespace, that holds the root.
const RootSecretName = "sandbox-gateway-root-ca"

const organization = "Kubescape Sandbox Gateway"

// clockSkew backdates certificates so a node with a slightly late clock accepts them.
const clockSkew = 5 * time.Minute

// Root is the CA every prepared pod trusts.
type Root struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// Fingerprint is the SHA-256 of a certificate's DER form, in lower-case hex.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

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
		Subject:               pkix.Name{CommonName: "Kubescape Sandbox Gateway root", Organization: []string{organization}},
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

// EnsureRoot returns the root stored in the namespace's root Secret, creating
// it when missing. When another replica creates it first, its root is used.
func EnsureRoot(ctx context.Context, client kubernetes.Interface, namespace string, ttl time.Duration, now time.Time) (Root, error) {
	secrets := client.CoreV1().Secrets(namespace)
	s, err := secrets.Get(ctx, RootSecretName, metav1.GetOptions{})
	if err == nil {
		return rootFromSecret(s)
	}
	if !apierrors.IsNotFound(err) {
		return Root{}, fmt.Errorf("read root secret %s/%s: %w", namespace, RootSecretName, err)
	}
	root, err := NewRoot(ttl, now)
	if err != nil {
		return Root{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(root.Key)
	if err != nil {
		return Root{}, fmt.Errorf("encode root key: %w", err)
	}
	s = &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: RootSecretName, Namespace: namespace},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       encodeCert(root.Cert),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		},
	}
	if _, err := secrets.Create(ctx, s, metav1.CreateOptions{}); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return Root{}, fmt.Errorf("create root secret %s/%s: %w", namespace, RootSecretName, err)
		}
		if s, err = secrets.Get(ctx, RootSecretName, metav1.GetOptions{}); err != nil {
			return Root{}, fmt.Errorf("read root secret %s/%s: %w", namespace, RootSecretName, err)
		}
		return rootFromSecret(s)
	}
	return root, nil
}

func rootFromSecret(s *corev1.Secret) (Root, error) {
	cb, _ := pem.Decode(s.Data[corev1.TLSCertKey])
	if cb == nil || cb.Type != "CERTIFICATE" {
		return Root{}, errors.New("root secret: no certificate")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return Root{}, fmt.Errorf("root secret: %w", err)
	}
	kb, _ := pem.Decode(s.Data[corev1.TLSPrivateKeyKey])
	if kb == nil {
		return Root{}, errors.New("root secret: no key")
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return Root{}, fmt.Errorf("root secret: %w", err)
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return Root{}, errors.New("root secret: key is not a signer")
	}
	if !cert.IsCA {
		return Root{}, errors.New("root secret: certificate is not a CA")
	}
	if pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(cert.PublicKey) {
		return Root{}, errors.New("root secret: key does not match the certificate")
	}
	return Root{Cert: cert, Key: signer}, nil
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
