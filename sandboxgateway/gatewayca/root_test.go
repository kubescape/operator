package gatewayca

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/kubescape/operator/sandboxgateway/trustbundle"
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

var testPolicy = Policy{RootTTL: 365 * 24 * time.Hour, RotateBefore: 120 * 24 * time.Hour, Overlap: 90 * 24 * time.Hour}

func TestNewRootProfile(t *testing.T) {
	now := time.Now()
	root, err := NewRoot(365*24*time.Hour, now)
	require.NoError(t, err)
	assert.True(t, root.Cert.IsCA)
	assert.Equal(t, 1, root.Cert.MaxPathLen)
	assert.Equal(t, root.Cert.Subject.String(), root.Cert.Issuer.String(), "self-signed")
	assert.WithinDuration(t, now.Add(365*24*time.Hour), root.Cert.NotAfter, time.Second)
	assert.Len(t, Fingerprint(root.Cert), 64)
}

func TestReconcileCreatesOnceAndReuses(t *testing.T) {
	ctx := context.Background()
	client := fake.NewClientset()
	first, reasons, err := Reconcile(ctx, client, ns, testPolicy, time.Now())
	require.NoError(t, err)
	assert.Equal(t, []string{"created the root"}, reasons)

	s, err := client.CoreV1().Secrets(ns).Get(ctx, RootSecretName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, corev1.SecretTypeTLS, s.Type)
	assert.Equal(t, "false", string(s.Data[emergencyKey]))

	second, reasons, err := Reconcile(ctx, client, ns, testPolicy, time.Now())
	require.NoError(t, err)
	assert.Empty(t, reasons)
	assert.Equal(t, Fingerprint(first.Current.Cert), Fingerprint(second.Current.Cert))
	assert.Nil(t, second.Next)
}

// When another replica creates the Secret between our read and our create, its root wins.
func TestReconcileLosesCreateRace(t *testing.T) {
	ctx := context.Background()
	seeded := fake.NewClientset()
	_, _, err := Reconcile(ctx, seeded, ns, testPolicy, time.Now())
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
	got, _, err := Reconcile(ctx, client, ns, testPolicy, time.Now())
	require.NoError(t, err)
	want, err := stateFromSecret(winner)
	require.NoError(t, err)
	assert.Equal(t, Fingerprint(want.Current.Cert), Fingerprint(got.Current.Cert))
}

func TestStateRoundTripsThroughTheSecret(t *testing.T) {
	cur, next, prev := newTestRoot(t, time.Hour), newTestRoot(t, 2*time.Hour), newTestRoot(t, time.Hour)
	ends := time.Now().Add(time.Hour).Truncate(time.Second).UTC()
	st := State{Current: cur, Next: &next, Previous: prev.Cert, WindowEnds: ends, Emergency: true}
	data, err := secretData(st)
	require.NoError(t, err)
	_, hasPrevKey := data["previous.key"]
	assert.False(t, hasPrevKey, "a retired root's key is not kept")
	got, err := stateFromSecret(&corev1.Secret{Data: data})
	require.NoError(t, err)
	assert.Equal(t, Fingerprint(cur.Cert), Fingerprint(got.Current.Cert))
	require.NotNil(t, got.Next)
	assert.Equal(t, Fingerprint(next.Cert), Fingerprint(got.Next.Cert))
	assert.Equal(t, Fingerprint(prev.Cert), Fingerprint(got.Previous))
	assert.True(t, ends.Equal(got.WindowEnds))
	assert.True(t, got.Emergency)
}

func TestStateFromSecretRefusesMismatchedKeys(t *testing.T) {
	a, b := newTestRoot(t, time.Hour), newTestRoot(t, time.Hour)
	data, err := secretData(State{Current: a, Next: &b, WindowEnds: time.Now()})
	require.NoError(t, err)
	bad := map[string][]byte{}
	for k, v := range data {
		bad[k] = v
	}
	bad[corev1.TLSPrivateKeyKey] = data[nextKeyKey]
	_, err = stateFromSecret(&corev1.Secret{Data: bad})
	assert.ErrorContains(t, err, "does not match")

	bad[corev1.TLSPrivateKeyKey], bad[nextKeyKey] = data[corev1.TLSPrivateKeyKey], data[corev1.TLSPrivateKeyKey]
	_, err = stateFromSecret(&corev1.Secret{Data: bad})
	assert.ErrorContains(t, err, "next")
}

func TestBundleAndRequiredRoots(t *testing.T) {
	now := time.Now()
	cur, next := newTestRoot(t, time.Hour), newTestRoot(t, 2*time.Hour)
	expired := newTestRoot(t, -time.Minute)
	live := newTestRoot(t, time.Hour)

	st := State{Current: cur, Next: &next, Previous: live.Cert}
	roots, err := trustbundle.ParseRoots(st.Bundle(now))
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(live.Cert), Fingerprint(cur.Cert), Fingerprint(next.Cert)}, fingerprints(roots))
	assert.Equal(t, []string{Fingerprint(cur.Cert), Fingerprint(next.Cert)}, st.RequiredRoots(), "a retired root is trusted but not required")

	st = State{Current: cur, Previous: expired.Cert}
	roots, err = trustbundle.ParseRoots(st.Bundle(now))
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(cur.Cert)}, fingerprints(roots), "an expired retired root leaves the bundle")
}

func TestPublishTrust(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	cur, next := newTestRoot(t, time.Hour), newTestRoot(t, 2*time.Hour)
	client := fake.NewClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: TrustConfigMapName, Namespace: ns},
		Data:       map[string]string{"other": "kept"},
	})
	require.NoError(t, PublishTrust(ctx, client, ns, State{Current: cur}, now))

	cm, err := client.CoreV1().ConfigMaps(ns).Get(ctx, TrustConfigMapName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "kept", cm.Data["other"])
	assert.Equal(t, string(encodeCert(cur.Cert)), cm.Data[TrustBundleKey])
	// The exact shape node-agent parses: nulls outside a rotation.
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(cm.Data[RotationKey]), &raw))
	assert.Equal(t, map[string]any{"currentRoot": Fingerprint(cur.Cert), "nextRoot": nil, "windowEnds": nil, "emergency": false}, raw)

	ends := now.Add(time.Hour).UTC().Truncate(time.Second)
	require.NoError(t, PublishTrust(ctx, client, ns, State{Current: cur, Next: &next, WindowEnds: ends}, now))
	cm, err = client.CoreV1().ConfigMaps(ns).Get(ctx, TrustConfigMapName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, string(encodeCert(cur.Cert))+string(encodeCert(next.Cert)), cm.Data[TrustBundleKey])
	require.NoError(t, json.Unmarshal([]byte(cm.Data[RotationKey]), &raw))
	assert.Equal(t, map[string]any{"currentRoot": Fingerprint(cur.Cert), "nextRoot": Fingerprint(next.Cert), "windowEnds": ends.Format(time.RFC3339), "emergency": false}, raw)
}

func TestPublishTrustCreatesAndSkipsNoop(t *testing.T) {
	ctx := context.Background()
	st := State{Current: newTestRoot(t, time.Hour)}
	client := fake.NewClientset()
	require.NoError(t, PublishTrust(ctx, client, ns, st, time.Now()))
	updates := 0
	client.PrependReactor("update", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		updates++
		return false, nil, nil
	})
	require.NoError(t, PublishTrust(ctx, client, ns, st, time.Now()))
	assert.Zero(t, updates, "an unchanged ConfigMap must not be rewritten")
}

// Losing the create race to another replica reads its ConfigMap back and updates it, instead of failing.
func TestPublishTrustAfterAnotherReplicaCreatedIt(t *testing.T) {
	ctx := context.Background()
	client := fake.NewClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: TrustConfigMapName, Namespace: ns},
		Data:       map[string]string{"other": "kept"},
	})
	gets := 0
	client.PrependReactor("get", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		gets++
		if gets == 1 {
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Resource: "configmaps"}, TrustConfigMapName)
		}
		return false, nil, nil
	})
	cur := newTestRoot(t, time.Hour)
	require.NoError(t, PublishTrust(ctx, client, ns, State{Current: cur}, time.Now()))
	cm, err := client.CoreV1().ConfigMaps(ns).Get(ctx, TrustConfigMapName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, string(encodeCert(cur.Cert)), cm.Data[TrustBundleKey])
	assert.Equal(t, "kept", cm.Data["other"])
}
