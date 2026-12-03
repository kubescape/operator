package trustbundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"slices"
	"strings"
	"testing"

	"github.com/kubescape/operator/sandboxgateway/internal/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseRootsAndPreparedValue(t *testing.T) {
	t.Parallel()
	a, b := testca.New(t, "root-a"), testca.New(t, "root-b")
	leaf := testca.Leaf(t, a, "leaf")
	bundle := strings.Join([]string{a.PEM, "junk between blocks\n", leaf.PEM, b.PEM, a.PEM}, "")

	roots, err := ParseRoots([]byte(bundle))
	require.NoError(t, err)
	require.Len(t, roots, 2, "the leaf is skipped and the duplicate root counted once")

	want := []string{sha256Hex(t, a.PEM), sha256Hex(t, b.PEM)}
	if want[0] > want[1] {
		want[0], want[1] = want[1], want[0]
	}
	assert.Equal(t, strings.Join(want, ","), PreparedValue(roots))
}

func TestParseRootsRejects(t *testing.T) {
	t.Parallel()
	a := testca.New(t, "root-a")
	for name, bundle := range map[string]string{
		"empty":     "",
		"leaf only": testca.Leaf(t, a, "leaf").PEM,
		"garbage":   "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseRoots([]byte(bundle))
			assert.Error(t, err)
		})
	}
}

// sha256Hex is the fingerprint computed independently of Fingerprint.
func sha256Hex(t *testing.T, certPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	require.NotNil(t, block)
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}

func TestPreparedValueIsSorted(t *testing.T) {
	t.Parallel()
	var bundle strings.Builder
	for _, n := range []string{"r1", "r2", "r3", "r4", "r5", "r6"} {
		bundle.WriteString(testca.New(t, n).PEM)
	}
	roots, err := ParseRoots([]byte(bundle.String()))
	require.NoError(t, err)
	fps := strings.Split(PreparedValue(roots), ",")
	assert.Len(t, fps, 6)
	assert.True(t, slices.IsSorted(fps), "the value does not depend on the bundle's order: %v", fps)
}
