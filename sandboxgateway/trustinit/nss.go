package trustinit

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/kubescape/operator/sandboxgateway/trustbundle"
)

// NSS copies the image's NSS store from home into db, then imports the gateway roots
// with the image's certutil. Without certutil the copy is left as it was and the
// returned fallback says so. With readable, the browser runs as a user this step
// may not be, so the store is left readable by every user in the pod (see shareStore).
func NSS(home, db, caFile string, readable bool, lookPath func(string) (string, error)) (fallback string, err error) {
	if err := copyDir(filepath.Join(home, ".pki", "nssdb"), db); err != nil {
		return "chromium: the image's NSS store was not copied: " + err.Error(), nil
	}
	data, err := os.ReadFile(caFile)
	if err != nil {
		return "", fmt.Errorf("reading the gateway roots: %w", err)
	}
	roots, err := trustbundle.ParseRoots(data)
	if errors.Is(err, trustbundle.ErrNoRoots) {
		// The build step already reported why the bundle is empty; the pod still starts.
		return "chromium: no gateway roots to import", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading the gateway roots: %w", err)
	}
	certutil, err := lookPath("certutil")
	if err != nil {
		return "chromium: certutil not found in the image; the NSS store was not changed", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	run := func(args ...string) error {
		out, err := exec.CommandContext(ctx, certutil, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("certutil %s: %v: %s", args[0], err, bytes.TrimSpace(out))
		}
		return nil
	}
	dbArg := "sql:" + db
	created := false
	if _, err := os.Stat(filepath.Join(db, "cert9.db")); errors.Is(err, fs.ErrNotExist) {
		if err := run("-N", "-d", dbArg, "--empty-password"); err != nil {
			return "chromium: " + err.Error(), nil
		}
		created = true
	}
	for _, root := range roots {
		fp := trustbundle.Fingerprint(root)
		tmp := filepath.Join(db, ".kubescape-root-"+fp[:16]+".pem")
		if err := writeFile(tmp, encode([]*x509.Certificate{root}), 0o644); err != nil {
			return "", err
		}
		err := run("-A", "-d", dbArg, "-t", "C,,", "-n", "kubescape sandbox gateway "+fp[:16], "-i", tmp)
		_ = os.Remove(tmp)
		if err != nil {
			return "chromium: " + err.Error(), nil
		}
	}
	if readable {
		return shareStore(db, created)
	}
	return "", nil
}

// shareStore makes the store readable (not writable) by the browser's user, as a system-wide
// NSS store is; NSS opens it read-only. A key4.db copied from the image may hold private
// keys, so it stays private and the returned fallback says the browser may not open the store.
func shareStore(db string, created bool) (string, error) {
	files := []string{"cert9.db", "pkcs11.txt"}
	if created {
		// Made here with an empty password: it holds no key.
		files = append(files, "key4.db")
	}
	for _, f := range files {
		if err := os.Chmod(filepath.Join(db, f), 0o644); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
	}
	if !created {
		if _, err := os.Stat(filepath.Join(db, "key4.db")); err == nil {
			return "chromium: the image's key4.db was kept private, so a browser running as another user may not open the store; set runAsUser on the browser container", nil
		}
	}
	return "", nil
}

// copyDir copies the regular files of src into dst; a missing src copies nothing.
func copyDir(src, dst string) error {
	entries, err := os.ReadDir(src)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			return err
		}
		if err := writeFile(filepath.Join(dst, e.Name()), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
