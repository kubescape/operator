package trustinit

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// Extend runs in the workload's own image with its environment. For each trust
// variable it writes the file the variable names followed by the gateway roots,
// and for Java a trust store with the store JAVA_TOOL_OPTIONS names plus the roots.
// A variable that is unset gets the shared files from trustDir. A file it cannot
// read falls back to the shared files and is returned in fallbacks.
func Extend(trustDir, out string, getenv func(string) (string, bool)) (fallbacks []string, err error) {
	rootsPEM, err := os.ReadFile(filepath.Join(trustDir, filepath.Base(trustbundle.CAFile)))
	if err != nil {
		return nil, fmt.Errorf("reading the gateway roots: %w", err)
	}
	shared, err := os.ReadFile(filepath.Join(trustDir, filepath.Base(trustbundle.BundleFile)))
	if err != nil {
		return nil, fmt.Errorf("reading the shared bundle: %w", err)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, fmt.Errorf("creating %s: %w", out, err)
	}
	for _, name := range trustbundle.BundleVars {
		base := shared
		if name == "NODE_EXTRA_CA_CERTS" {
			// Node adds this file to its built-in roots, so the roots alone are enough.
			base = rootsPEM
		}
		content := base
		if path, ok := getenv(name); ok && path != "" {
			if own, err := os.ReadFile(path); err != nil {
				fallbacks = append(fallbacks, fmt.Sprintf("%s=%s: %v", name, path, err))
			} else {
				content = append(append(bytes.TrimRight(own, "\n"), '\n'), rootsPEM...)
			}
		}
		if err := writeFile(trustbundle.VarFile(out, name), content, 0o644); err != nil {
			return fallbacks, err
		}
	}
	store, fallback, err := javaStore(trustDir, rootsPEM, getenv)
	if err != nil {
		return fallbacks, err
	}
	if fallback != "" {
		fallbacks = append(fallbacks, fallback)
	}
	return fallbacks, writeFile(filepath.Join(out, trustbundle.TrustStoreName), store, 0o644)
}

// javaStore returns the trust store the workload's JVM should load.
func javaStore(trustDir string, rootsPEM []byte, getenv func(string) (string, bool)) (store []byte, fallback string, err error) {
	shared, err := os.ReadFile(filepath.Join(trustDir, filepath.Base(trustbundle.TrustStoreFile)))
	if err != nil {
		return nil, "", fmt.Errorf("reading the shared trust store: %w", err)
	}
	opts, _ := getenv("JAVA_TOOL_OPTIONS")
	path, password := javaTrustStore(opts)
	if path == "" {
		return shared, "", nil
	}
	own, err := loadStore(path, password)
	if err != nil {
		return shared, fmt.Sprintf("JAVA_TOOL_OPTIONS trust store %s: %v", path, err), nil
	}
	store, err = pkcs12.LegacyDES.EncodeTrustStore(append(own, parseCerts(rootsPEM)...), trustbundle.TrustStorePassword)
	if err != nil {
		return nil, "", fmt.Errorf("encoding trust store: %w", err)
	}
	return store, "", nil
}

// javaTrustStore returns the last trust store and password set in JVM options.
func javaTrustStore(opts string) (path, password string) {
	for f := range strings.FieldsSeq(opts) {
		if v, ok := strings.CutPrefix(f, "-Djavax.net.ssl.trustStore="); ok {
			path = v
		}
		if v, ok := strings.CutPrefix(f, "-Djavax.net.ssl.trustStorePassword="); ok {
			password = v
		}
	}
	return path, password
}

// loadStore reads the certificates of a PKCS#12, JKS or JCEKS trust store.
func loadStore(path, password string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if isJKS(data) {
		return decodeJKS(data)
	}
	var lastErr error
	var tried []string
	for _, p := range []string{password, trustbundle.TrustStorePassword, ""} {
		if slices.Contains(tried, p) {
			continue
		}
		tried = append(tried, p)
		certs, err := pkcs12.DecodeTrustStore(data, p)
		if err == nil {
			return certs, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
