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

	warning, err := Build(ca, system, out, "", "")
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
			warning, err := Build(ca, system, out, "", "")
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(warning, "gateway CA not added"), warning)
			assert.Equal(t, sys.PEM, read(t, out, trustbundle.BundleFile))
			assert.Empty(t, read(t, out, trustbundle.CAFile))
		})
	}
}

func TestBuildFailsWithoutSystemRoots(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ca := writeTemp(t, dir, "ca.crt", testca.New(t, "gw").PEM)
	_, err := Build(ca, filepath.Join(dir, "absent.pem"), t.TempDir(), "", "")
	assert.Error(t, err)
	_, err = Build(ca, writeTemp(t, dir, "empty.pem", ""), t.TempDir(), "", "")
	assert.Error(t, err)
}

func read(t *testing.T, dir, file string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, filepath.Base(file)))
	require.NoError(t, err)
	return string(data)
}

func ptr(s string) *string { return &s }
