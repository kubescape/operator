package gatewayca

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const ns = "kubescape"

func TestNewRootProfile(t *testing.T) {
	now := time.Now()
	root, err := NewRoot(365*24*time.Hour, now)
	require.NoError(t, err)
	assert.True(t, root.Cert.IsCA)
	assert.Equal(t, 1, root.Cert.MaxPathLen)
	assert.WithinDuration(t, now.Add(365*24*time.Hour), root.Cert.NotAfter, time.Second)
	assert.Len(t, Fingerprint(root.Cert), 64)
}

func TestEnsureRootCreatesOnceAndReuses(t *testing.T) {
	ctx := context.Background()
	client := fake.NewClientset()
	first, err := EnsureRoot(ctx, client, ns, time.Hour, time.Now())
	require.NoError(t, err)

	s, err := client.CoreV1().Secrets(ns).Get(ctx, RootSecretName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, corev1.SecretTypeTLS, s.Type)

	second, err := EnsureRoot(ctx, client, ns, time.Hour, time.Now())
	require.NoError(t, err)
	assert.Equal(t, Fingerprint(first.Cert), Fingerprint(second.Cert))
}

// When another replica creates the Secret between our read and our create, its root wins.
func TestEnsureRootLosesCreateRace(t *testing.T) {
	ctx := context.Background()
	seeded := fake.NewClientset()
	_, err := EnsureRoot(ctx, seeded, ns, time.Hour, time.Now())
	require.NoError(t, err)
	winner, err := seeded.CoreV1().Secrets(ns).Get(ctx, RootSecretName, metav1.GetOptions{})
	require.NoError(t, err)

	client := fake.NewClientset()
	gets := 0
	client.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		gets++
		if gets == 1 {
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, RootSecretName)
		}
		return true, winner, nil
	})
	client.PrependReactor("create", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "secrets"}, RootSecretName)
	})
	got, err := EnsureRoot(ctx, client, ns, time.Hour, time.Now())
	require.NoError(t, err)
	want, err := rootFromSecret(winner)
	require.NoError(t, err)
	assert.Equal(t, Fingerprint(want.Cert), Fingerprint(got.Cert))
}

func TestRootFromSecretRefusesMismatchedKey(t *testing.T) {
	ctx := context.Background()
	a, b := fake.NewClientset(), fake.NewClientset()
	_, err := EnsureRoot(ctx, a, ns, time.Hour, time.Now())
	require.NoError(t, err)
	_, err = EnsureRoot(ctx, b, ns, time.Hour, time.Now())
	require.NoError(t, err)
	sa, _ := a.CoreV1().Secrets(ns).Get(ctx, RootSecretName, metav1.GetOptions{})
	sb, _ := b.CoreV1().Secrets(ns).Get(ctx, RootSecretName, metav1.GetOptions{})
	sa.Data[corev1.TLSPrivateKeyKey] = sb.Data[corev1.TLSPrivateKeyKey]
	_, err = rootFromSecret(sa)
	assert.ErrorContains(t, err, "does not match")
}

func TestPublishTrust(t *testing.T) {
	ctx := context.Background()
	root := newTestRoot(t, time.Hour)
	client := fake.NewClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: TrustConfigMapName, Namespace: ns},
		Data:       map[string]string{"other": "kept"},
	})
	require.NoError(t, PublishTrust(ctx, client, ns, root))

	cm, err := client.CoreV1().ConfigMaps(ns).Get(ctx, TrustConfigMapName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "kept", cm.Data["other"])
	assert.Equal(t, string(encodeCert(root.Cert)), cm.Data[TrustBundleKey])

	// The exact shape node-agent parses: nulls outside a rotation.
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(cm.Data[RotationKey]), &raw))
	assert.Equal(t, map[string]any{"currentRoot": Fingerprint(root.Cert), "nextRoot": nil, "windowEnds": nil, "emergency": false}, raw)
}

func TestPublishTrustCreatesAndSkipsNoop(t *testing.T) {
	ctx := context.Background()
	root := newTestRoot(t, time.Hour)
	client := fake.NewClientset()
	require.NoError(t, PublishTrust(ctx, client, ns, root))
	updates := 0
	client.PrependReactor("update", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		updates++
		return false, nil, nil
	})
	require.NoError(t, PublishTrust(ctx, client, ns, root))
	assert.Zero(t, updates, "an unchanged ConfigMap must not be rewritten")
}

// A restart or rollback during a rotation must not wipe the published next root.
func TestPublishTrustKeepsRotationInProgress(t *testing.T) {
	ctx := context.Background()
	root := newTestRoot(t, time.Hour)
	rotation := `{"currentRoot":"aa","nextRoot":"bb","windowEnds":"2027-03-01T00:00:00Z","emergency":false}`
	client := fake.NewClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: TrustConfigMapName, Namespace: ns},
		Data:       map[string]string{TrustBundleKey: "both roots", RotationKey: rotation},
	})
	require.NoError(t, PublishTrust(ctx, client, ns, root))
	cm, err := client.CoreV1().ConfigMaps(ns).Get(ctx, TrustConfigMapName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "both roots", cm.Data[TrustBundleKey])
	assert.Equal(t, rotation, cm.Data[RotationKey])

	for _, idle := range []string{`{"currentRoot":"aa","nextRoot":null,"windowEnds":null,"emergency":false}`, `not json`} {
		assert.False(t, rotationInProgress(idle), idle)
	}
}
