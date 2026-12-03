package trustinit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/operator/sandboxgateway/internal/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeCertutil logs its arguments and creates cert9.db on -N, like the real one.
func fakeCertutil(t *testing.T) (path, log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$@\" >> " + log + "\n" +
		"if [ \"$1\" = -N ]; then touch \"${3#sql:}/cert9.db\"; fi\n"
	path = filepath.Join(dir, "certutil")
	require.NoError(t, os.WriteFile(path, []byte(script), 0o755))
	return path, log
}

func TestNSSImportsIntoACopyOfTheImageStore(t *testing.T) {
	t.Parallel()
	certutil, log := fakeCertutil(t)
	home, db := t.TempDir(), t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".pki", "nssdb"), 0o755))
	writeTemp(t, filepath.Join(home, ".pki", "nssdb"), "cert9.db", "image store")
	ca := writeTemp(t, t.TempDir(), "ca.crt", testca.New(t, "gw").PEM)

	fallback, err := NSS(home, db, ca, false, func(string) (string, error) { return certutil, nil })
	require.NoError(t, err)
	assert.Empty(t, fallback)
	assert.Equal(t, "image store", read(t, db, "cert9.db"), "the image's own store is kept")
	calls := strings.Split(strings.TrimSpace(read(t, filepath.Dir(log), "calls")), "\n")
	require.Len(t, calls, 1, "an existing store is not re-created")
	assert.True(t, strings.HasPrefix(calls[0], "-A -d sql:"+db+" -t C,, -n kubescape sandbox gateway "), calls[0])
	entries, _ := os.ReadDir(db)
	assert.Len(t, entries, 1, "the temporary root file is removed")
}

func TestNSSCreatesAStore(t *testing.T) {
	t.Parallel()
	certutil, log := fakeCertutil(t)
	db := t.TempDir()
	ca := writeTemp(t, t.TempDir(), "ca.crt", testca.New(t, "gw").PEM)
	fallback, err := NSS(t.TempDir(), db, ca, false, func(string) (string, error) { return certutil, nil })
	require.NoError(t, err)
	assert.Empty(t, fallback)
	calls := strings.Split(strings.TrimSpace(read(t, filepath.Dir(log), "calls")), "\n")
	require.Len(t, calls, 2)
	assert.Equal(t, "-N -d sql:"+db+" --empty-password", calls[0])
}

func TestNSSWithoutCertutilFallsBack(t *testing.T) {
	t.Parallel()
	ca := writeTemp(t, t.TempDir(), "ca.crt", testca.New(t, "gw").PEM)
	fallback, err := NSS(t.TempDir(), t.TempDir(), ca, false, func(string) (string, error) { return "", errors.New("not found") })
	require.NoError(t, err)
	assert.Contains(t, fallback, "certutil not found")
}

func TestNSSReportsACertutilFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	failing := filepath.Join(dir, "certutil")
	require.NoError(t, os.WriteFile(failing, []byte("#!/bin/sh\necho bad db >&2\nexit 1\n"), 0o755))
	ca := writeTemp(t, t.TempDir(), "ca.crt", testca.New(t, "gw").PEM)
	fallback, err := NSS(t.TempDir(), t.TempDir(), ca, false, func(string) (string, error) { return failing, nil })
	require.NoError(t, err, "a failing import must not stop the pod")
	assert.Contains(t, fallback, "bad db")
}

// An empty bundle after a build fallback is reported, not fatal, so the pod still starts.
func TestNSSWithoutRootsFallsBack(t *testing.T) {
	t.Parallel()
	certutil, _ := fakeCertutil(t)
	ca := writeTemp(t, t.TempDir(), "ca.crt", "")
	fallback, err := NSS(t.TempDir(), t.TempDir(), ca, false, func(string) (string, error) { return certutil, nil })
	require.NoError(t, err)
	assert.Contains(t, fallback, "no gateway roots")
}

// For a browser of unknown user, a store made here is readable by all; an image's key4.db stays private.
func TestNSSReadableStore(t *testing.T) {
	t.Parallel()
	certutil := filepath.Join(t.TempDir(), "certutil")
	script := "#!/bin/sh\nif [ \"$1\" = -N ]; then d=\"${3#sql:}\"; for f in cert9.db key4.db pkcs11.txt; do touch \"$d/$f\"; chmod 600 \"$d/$f\"; done; fi\n"
	require.NoError(t, os.WriteFile(certutil, []byte(script), 0o755))
	look := func(string) (string, error) { return certutil, nil }
	ca := writeTemp(t, t.TempDir(), "ca.crt", testca.New(t, "gw").PEM)
	mode := func(dir, f string) os.FileMode {
		st, err := os.Stat(filepath.Join(dir, f))
		require.NoError(t, err)
		return st.Mode().Perm()
	}

	db := t.TempDir()
	fallback, err := NSS(t.TempDir(), db, ca, true, look)
	require.NoError(t, err)
	assert.Empty(t, fallback)
	for _, f := range []string{"cert9.db", "key4.db", "pkcs11.txt"} {
		assert.Equal(t, os.FileMode(0o644), mode(db, f), f)
	}

	private := t.TempDir()
	_, err = NSS(t.TempDir(), private, ca, false, look)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), mode(private, "cert9.db"), "without readable the modes are left alone")

	home, copied := t.TempDir(), t.TempDir()
	store := filepath.Join(home, ".pki", "nssdb")
	require.NoError(t, os.MkdirAll(store, 0o755))
	writeTemp(t, store, "cert9.db", "image")
	writeTemp(t, store, "key4.db", "image keys")
	fallback, err = NSS(home, copied, ca, true, look)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), mode(copied, "cert9.db"))
	assert.Equal(t, os.FileMode(0o600), mode(copied, "key4.db"), "a key database from the image stays private")
	assert.Contains(t, fallback, "runAsUser")
}
