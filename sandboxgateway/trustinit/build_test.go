package trustinit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/operator/sandboxgateway/internal/testca"
	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func writeTemp(t *testing.T, dir, name, data string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(data), 0o600))
	return p
}

func TestBuildWritesEveryFile(t *testing.T) {
	t.Parallel()
	dir, out := t.TempDir(), t.TempDir()
	sys1, sys2, gw := testca.New(t, "public-1"), testca.New(t, "public-2"), testca.New(t, "gateway")
	system := writeTemp(t, dir, "system.pem", sys1.PEM+sys2.PEM)
	ca := writeTemp(t, dir, "ca.crt", gw.PEM)

	warning, err := Build(ca, system, out, "", "", nil)
	require.NoError(t, err)
	assert.Empty(t, warning)

	caOut := read(t, out, trustbundle.CAFile)
	assert.Equal(t, gw.PEM, caOut)
	assert.Equal(t, sys1.PEM+sys2.PEM+gw.PEM, read(t, out, trustbundle.BundleFile))

	certs, err := pkcs12.DecodeTrustStore([]byte(read(t, out, trustbundle.TrustStoreFile)), trustbundle.TrustStorePassword)
	require.NoError(t, err)
	var names []string
	for _, c := range certs {
		names = append(names, c.Subject.CommonName)
	}
	assert.ElementsMatch(t, []string{"public-1", "public-2", "gateway"}, names)
}

func TestBuildWithoutCAKeepsSystemRoots(t *testing.T) {
	t.Parallel()
	for name, caData := range map[string]*string{"missing": nil, "no root": ptr(testca.Leaf(t, testca.New(t, "x"), "leaf").PEM)} {
		t.Run(name, func(t *testing.T) {
			dir, out := t.TempDir(), t.TempDir()
			sys := testca.New(t, "public")
			system := writeTemp(t, dir, "system.pem", sys.PEM)
			ca := filepath.Join(dir, "ca.crt")
			if caData != nil {
				writeTemp(t, dir, "ca.crt", *caData)
			}
			warning, err := Build(ca, system, out, "", "", nil)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(warning, "gateway CA not added"), warning)
			assert.Equal(t, sys.PEM, read(t, out, trustbundle.BundleFile))
			assert.Empty(t, read(t, out, trustbundle.CAFile))
		})
	}
}

// The mounted bundle must hold every root the prepared annotation lists; extra roots from a rotation are fine.
func TestBuildChecksTheExpectedRoots(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cur, next, other := testca.New(t, "current"), testca.New(t, "next"), testca.New(t, "other")
	fp := func(c testca.Cert) string {
		roots, err := trustbundle.ParseRoots([]byte(c.PEM))
		require.NoError(t, err)
		return trustbundle.Fingerprint(roots[0])
	}
	system := writeTemp(t, dir, "system.pem", testca.New(t, "public").PEM)
	both := writeTemp(t, dir, "both.crt", cur.PEM+next.PEM)

	warning, err := Build(both, system, t.TempDir(), "", "", []string{fp(cur)})
	require.NoError(t, err, "a next root added after admission is allowed")
	assert.Empty(t, warning)
	_, err = Build(both, system, t.TempDir(), "", "", []string{fp(cur), fp(next)})
	require.NoError(t, err)

	_, err = Build(both, system, t.TempDir(), "", "", []string{fp(cur), fp(other)})
	require.Error(t, err, "an annotated root missing from the mount fails")
	assert.Contains(t, err.Error(), fp(other))

	warning, err = Build(filepath.Join(dir, "absent.crt"), system, t.TempDir(), "", "", []string{fp(cur)})
	require.NoError(t, err, "a missing CA stays a warning")
	assert.True(t, strings.HasPrefix(warning, "gateway CA not added"), warning)
}

func TestBuildFailsWithoutSystemRoots(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ca := writeTemp(t, dir, "ca.crt", testca.New(t, "gw").PEM)
	_, err := Build(ca, filepath.Join(dir, "absent.pem"), t.TempDir(), "", "", nil)
	assert.Error(t, err)
	_, err = Build(ca, writeTemp(t, dir, "empty.pem", ""), t.TempDir(), "", "", nil)
	assert.Error(t, err)
}

func read(t *testing.T, dir, file string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, filepath.Base(file)))
	require.NoError(t, err)
	return string(data)
}

func ptr(s string) *string { return &s }
