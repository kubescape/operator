// Package trustinit builds the trust files the sandbox trust webhook points a pod's runtimes at.
package trustinit

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// Build writes ca.crt (the roots), bundle.pem (system roots then the roots) and
// truststore.p12 (both, for Java) into out, and copies helperSrc to helperDst when
// both are set. A missing or empty CA file still gets the system roots written, and
// the problem is returned as a warning. A CA file that lacks a root of expect
// (the fingerprints in the pod's prepared annotation) is an error.
func Build(caFile, systemFile, out, helperSrc, helperDst string, expect []string) (warning string, err error) {
	system, err := os.ReadFile(systemFile)
	if err != nil {
		return "", fmt.Errorf("reading system roots: %w", err)
	}
	systemCerts := parseCerts(system)
	if len(systemCerts) == 0 {
		return "", fmt.Errorf("no certificate in %s", systemFile)
	}
	var roots []*x509.Certificate
	if data, err := os.ReadFile(caFile); err != nil {
		warning = "gateway CA not added: " + err.Error()
	} else if roots, err = trustbundle.ParseRoots(data); err != nil {
		warning = "gateway CA not added: " + err.Error()
	} else if err := checkExpected(roots, expect); err != nil {
		return "", err
	}
	rootsPEM := encode(roots)
	bundle := append(bytes.TrimRight(system, "\n"), '\n')
	bundle = append(bundle, rootsPEM...)
	store, err := pkcs12.LegacyDES.EncodeTrustStore(append(systemCerts, roots...), trustbundle.TrustStorePassword)
	if err != nil {
		return "", fmt.Errorf("encoding truststore: %w", err)
	}
	for name, data := range map[string][]byte{
		filepath.Base(trustbundle.CAFile):         rootsPEM,
		filepath.Base(trustbundle.BundleFile):     bundle,
		filepath.Base(trustbundle.TrustStoreFile): store,
	} {
		if err := writeFile(filepath.Join(out, name), data, 0o644); err != nil {
			return "", err
		}
	}
	if helperSrc != "" && helperDst != "" {
		bin, err := os.ReadFile(helperSrc)
		if err != nil {
			return "", fmt.Errorf("reading helper: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(helperDst), 0o755); err != nil {
			return "", fmt.Errorf("creating helper directory: %w", err)
		}
		if err := writeFile(helperDst, bin, 0o755); err != nil {
			return "", err
		}
	}
	return warning, nil
}

// checkExpected fails when the mounted roots lack one the annotation lists; extra roots (a rotation's next or previous root) are fine.
func checkExpected(roots []*x509.Certificate, expect []string) error {
	have := map[string]bool{}
	for _, r := range roots {
		have[trustbundle.Fingerprint(r)] = true
	}
	var missing []string
	for _, fp := range expect {
		if fp != "" && !have[fp] {
			missing = append(missing, fp)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("gateway CA lacks root(s) %s that the pod's prepared annotation lists", strings.Join(missing, ","))
	}
	return nil
}

func parseCerts(data []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return certs
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			certs = append(certs, cert)
		}
	}
}

func encode(certs []*x509.Certificate) []byte {
	var buf bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return buf.Bytes()
}

// writeFile writes through a temporary file so a reader never sees a partial file.
func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return errors.Join(fmt.Errorf("renaming %s: %w", path, err), os.Remove(tmp))
	}
	return nil
}
