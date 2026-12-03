package trustinit

import (
	"bytes"
	"encoding/binary"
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

// mismatchedStorePass is not the test store's password.
const mismatchedStorePass = "not-the-store-pass" // ggignore

// sharedDir is what the build step leaves: the gateway root, the shared bundle and store.
func sharedDir(t *testing.T) (dir string, gw, public testca.Cert) {
	t.Helper()
	dir, out := t.TempDir(), t.TempDir()
	gw, public = testca.New(t, "gateway"), testca.New(t, "public")
	_, err := Build(writeTemp(t, dir, "ca.crt", gw.PEM), writeTemp(t, dir, "system.pem", public.PEM), out, "", "", nil)
	require.NoError(t, err)
	return out, gw, public
}

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func storeNames(t *testing.T, file string) []string {
	t.Helper()
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	certs, err := pkcs12.DecodeTrustStore(data, trustbundle.TrustStorePassword)
	require.NoError(t, err)
	var names []string
	for _, c := range certs {
		names = append(names, c.Subject.CommonName)
	}
	return names
}

func TestExtendAppendsToTheImageFiles(t *testing.T) {
	t.Parallel()
	trust, gw, public := sharedDir(t)
	own := testca.New(t, "image-own")
	ownFile := writeTemp(t, t.TempDir(), "own.pem", own.PEM)
	out := filepath.Join(t.TempDir(), "c0")

	fallbacks, err := Extend(trust, out, env(map[string]string{"SSL_CERT_FILE": ownFile, "NODE_EXTRA_CA_CERTS": ownFile, "AWS_CA_BUNDLE": "", "GIT_SSL_CAINFO": ownFile}))
	require.NoError(t, err)
	assert.Empty(t, fallbacks)

	assert.Equal(t, own.PEM+gw.PEM, read(t, out, "SSL_CERT_FILE.pem"), "the image's own roots are kept")
	assert.Equal(t, own.PEM+gw.PEM, read(t, out, "NODE_EXTRA_CA_CERTS.pem"))
	assert.Equal(t, public.PEM+gw.PEM, read(t, out, "REQUESTS_CA_BUNDLE.pem"), "unset: the shared bundle")
	assert.Equal(t, public.PEM+gw.PEM, read(t, out, "AWS_CA_BUNDLE.pem"), "empty counts as unset")
	assert.Equal(t, own.PEM+gw.PEM, read(t, out, "GIT_SSL_CAINFO.pem"), "git keeps the image's roots")
	assert.Equal(t, public.PEM+gw.PEM, read(t, out, "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH.pem"), "gRPC unset: the shared bundle")
	assert.ElementsMatch(t, []string{"public", "gateway"}, storeNames(t, filepath.Join(out, "truststore.p12")))
}

func TestExtendUnsetNodeGetsTheRootsOnly(t *testing.T) {
	t.Parallel()
	trust, gw, _ := sharedDir(t)
	out := t.TempDir()
	_, err := Extend(trust, out, env(nil))
	require.NoError(t, err)
	assert.Equal(t, gw.PEM, read(t, out, "NODE_EXTRA_CA_CERTS.pem"))
}

func TestExtendFallsBackOnAnUnreadableFile(t *testing.T) {
	t.Parallel()
	trust, gw, public := sharedDir(t)
	out := t.TempDir()
	fallbacks, err := Extend(trust, out, env(map[string]string{"SSL_CERT_FILE": "/does/not/exist.pem"}))
	require.NoError(t, err)
	require.Len(t, fallbacks, 1)
	assert.True(t, strings.HasPrefix(fallbacks[0], "SSL_CERT_FILE=/does/not/exist.pem: "), fallbacks[0])
	assert.Equal(t, public.PEM+gw.PEM, read(t, out, "SSL_CERT_FILE.pem"))
}

func TestExtendMergesTheJavaTrustStore(t *testing.T) {
	t.Parallel()
	for _, store := range []string{"own-jdk8.jks", "own-jdk21.jks", "own-jdk8.p12", "own-jdk21.p12"} {
		t.Run(store, func(t *testing.T) {
			t.Parallel()
			trust, _, _ := sharedDir(t)
			out := t.TempDir()
			opts := "-Xmx1g -Djavax.net.ssl.trustStore=testdata/" + store + " -Djavax.net.ssl.trustStorePassword=secret123"
			fallbacks, err := Extend(trust, out, env(map[string]string{"JAVA_TOOL_OPTIONS": opts}))
			require.NoError(t, err)
			assert.Empty(t, fallbacks)
			assert.ElementsMatch(t, []string{"image-own-root", "gateway"}, storeNames(t, filepath.Join(out, "truststore.p12")))
		})
	}
}

func TestExtendJavaFallback(t *testing.T) {
	t.Parallel()
	trust, _, _ := sharedDir(t)
	cases := map[string]string{
		"missing store":  "-Djavax.net.ssl.trustStore=/nope.jks",
		"wrong password": "-Djavax.net.ssl.trustStore=testdata/own-jdk21.p12 -Djavax.net.ssl.trustStorePassword=" + mismatchedStorePass, // ggignore
		"not a store":    "-Djavax.net.ssl.trustStore=testdata/own-root.pem",
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			out := t.TempDir()
			fallbacks, err := Extend(trust, out, env(map[string]string{"JAVA_TOOL_OPTIONS": opts}))
			require.NoError(t, err)
			require.Len(t, fallbacks, 1)
			assert.Contains(t, fallbacks[0], "JAVA_TOOL_OPTIONS trust store")
			assert.ElementsMatch(t, []string{"public", "gateway"}, storeNames(t, filepath.Join(out, "truststore.p12")))
		})
	}
}

func TestJavaTrustStoreTakesTheLastValue(t *testing.T) {
	t.Parallel()
	path, pass := javaTrustStore("-Djavax.net.ssl.trustStore=/a -Djavax.net.ssl.trustStorePassword=x -Djavax.net.ssl.trustStore=/b")
	assert.Equal(t, "/b", path)
	assert.Equal(t, "x", pass)
}

func TestDecodeJKSRejectsTruncated(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/own-jdk21.jks")
	require.NoError(t, err)
	_, err = decodeJKS(data[:len(data)/2])
	assert.Error(t, err)
}

// A key entry's certificate is a leaf Java does not trust; only certificate entries count.
func TestDecodeJKSSkipsKeyEntries(t *testing.T) {
	t.Parallel()
	ca := testca.New(t, "trusted-ca")
	leaf := testca.Leaf(t, ca, "server-leaf")
	var b bytes.Buffer
	put := func(v any) { require.NoError(t, binary.Write(&b, binary.BigEndian, v)) }
	utf := func(s string) { put(uint16(len(s))); b.WriteString(s) }
	cert := func(der []byte) { utf("X.509"); put(uint32(len(der))); b.Write(der) }
	put(uint32(jksMagic))
	put(uint32(2))
	put(uint32(2))
	put(uint32(1)) // private key entry
	utf("server")
	put(uint64(0))
	put(uint32(4))
	b.WriteString("key!")
	put(uint32(1))
	cert(leaf.Cert.Raw)
	put(uint32(2)) // trusted certificate entry
	utf("ca")
	put(uint64(0))
	cert(ca.Cert.Raw)
	b.Write(make([]byte, 20))

	certs, err := decodeJKS(b.Bytes())
	require.NoError(t, err)
	require.Len(t, certs, 1)
	assert.Equal(t, "trusted-ca", certs[0].Subject.CommonName)
}
