// Package trustbundle holds what the trust webhook and its init container share.
package trustbundle

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Files the init container writes and the webhook points a pod's runtimes at.
const (
	TrustDir       = "/etc/kubescape-sandbox-trust"
	CAFile         = TrustDir + "/ca.crt"
	BundleFile     = TrustDir + "/bundle.pem"
	TrustStoreFile = TrustDir + "/truststore.p12"
	// TrustStorePassword protects nothing secret: the store holds public certificates only.
	TrustStorePassword = "changeit"
	// HelperFile is the init binary, copied so it can run in images without a shell.
	HelperFile = TrustDir + "/bin/sandbox-trust-init"
	// TrustStoreName is the Java trust store's file name in a container's directory.
	TrustStoreName = "truststore.p12"
	// FallbackPrefix starts a termination message that reports dropped image roots.
	FallbackPrefix = "fallback: "
)

// BundleVars are the trust variables that name a PEM file.
var BundleVars = []string{"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH"}

// ContainerDir is where the copy step writes the files of the n-th container that needs one.
func ContainerDir(n int) string { return TrustDir + "/c" + strconv.Itoa(n) }

// VarFile is the file a container's trust variable points at in its directory.
func VarFile(dir, name string) string { return dir + "/" + name + ".pem" }

// ErrNoRoots is returned when a bundle holds no CA certificate.
var ErrNoRoots = errors.New("trust bundle holds no CA certificate")

// Fingerprint is the SHA-256 of a certificate's DER, lower-case hex, as node-agent compares it.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// ParseRoots returns the CA certificates of a PEM bundle, in order and without duplicates.
func ParseRoots(bundle []byte) ([]*x509.Certificate, error) {
	var roots []*x509.Certificate
	seen := map[string]bool{}
	for rest := bundle; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		if !cert.BasicConstraintsValid || !cert.IsCA {
			continue
		}
		if fp := Fingerprint(cert); !seen[fp] {
			seen[fp] = true
			roots = append(roots, cert)
		}
	}
	if len(roots) == 0 {
		return nil, ErrNoRoots
	}
	return roots, nil
}

// PreparedValue is the prepared-pod annotation value for a set of roots.
func PreparedValue(roots []*x509.Certificate) string {
	fps := make([]string, 0, len(roots))
	for _, r := range roots {
		fps = append(fps, Fingerprint(r))
	}
	slices.Sort(fps)
	return strings.Join(fps, ",")
}
