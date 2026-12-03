package gatewayca

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const day = 24 * time.Hour

func fingerprints(certs []*x509.Certificate) []string {
	out := make([]string, 0, len(certs))
	for _, c := range certs {
		out = append(out, Fingerprint(c))
	}
	return out
}

func rootAt(t *testing.T, created time.Time, ttl time.Duration) Root {
	t.Helper()
	r, err := NewRoot(ttl, created)
	require.NoError(t, err)
	return r
}

func TestPlanLeavesAYoungRootAlone(t *testing.T) {
	now := time.Now()
	st := State{Current: rootAt(t, now.Add(-100*day), 365*day)}
	got, reasons, err := Plan(st, "", now, testPolicy)
	require.NoError(t, err)
	assert.Empty(t, reasons)
	assert.Nil(t, got.Next)
}

func TestPlanStartsAPlannedRotation(t *testing.T) {
	now := time.Now()
	cur := rootAt(t, now.Add(-250*day), 365*day) // 115 days left, under RotateBefore
	got, reasons, err := Plan(State{Current: cur}, "", now, testPolicy)
	require.NoError(t, err)
	assert.Equal(t, []string{"planned rotation started"}, reasons)
	require.NotNil(t, got.Next)
	assert.Equal(t, Fingerprint(cur.Cert), Fingerprint(got.Current.Cert), "the current root keeps signing")
	assert.Equal(t, now.Add(90*day), got.WindowEnds)
	assert.WithinDuration(t, now.Add(365*day), got.Next.Cert.NotAfter, time.Second)
	assert.False(t, got.Emergency)
}

func TestPlanWindowNeverOutlivesTheCurrentRoot(t *testing.T) {
	now := time.Now()
	cur := rootAt(t, now.Add(-360*day), 365*day) // five days left
	got, _, err := Plan(State{Current: cur}, "", now, testPolicy)
	require.NoError(t, err)
	require.NotNil(t, got.Next)
	assert.Equal(t, cur.Cert.NotAfter, got.WindowEnds)
}

func TestPlanPlannedTrigger(t *testing.T) {
	now := time.Now()
	cur := rootAt(t, now.Add(-10*day), 365*day)
	got, reasons, err := Plan(State{Current: cur}, TriggerPlanned, now, testPolicy)
	require.NoError(t, err)
	assert.Equal(t, []string{"planned rotation started"}, reasons)
	require.NotNil(t, got.Next)

	again, reasons, err := Plan(got, TriggerPlanned, now, testPolicy)
	require.NoError(t, err)
	assert.Empty(t, reasons, "a planned trigger during a rotation changes nothing")
	assert.Equal(t, Fingerprint(got.Next.Cert), Fingerprint(again.Next.Cert))
}

func TestPlanPromotesAtTheWindowEnd(t *testing.T) {
	now := time.Now()
	cur, next := rootAt(t, now.Add(-340*day), 365*day), rootAt(t, now.Add(-90*day), 365*day)
	st := State{Current: cur, Next: &next, WindowEnds: now.Add(time.Minute)}

	same, reasons, err := Plan(st, "", now, testPolicy)
	require.NoError(t, err)
	assert.Empty(t, reasons, "before the window ends nothing changes")
	assert.Equal(t, Fingerprint(cur.Cert), Fingerprint(same.Current.Cert))

	got, reasons, err := Plan(st, "", now.Add(time.Minute), testPolicy)
	require.NoError(t, err)
	assert.Equal(t, []string{"the next root now signs"}, reasons)
	assert.Equal(t, Fingerprint(next.Cert), Fingerprint(got.Current.Cert))
	assert.Nil(t, got.Next)
	assert.True(t, got.WindowEnds.IsZero())
	assert.Equal(t, Fingerprint(cur.Cert), Fingerprint(got.Previous), "the old root stays trusted until it expires")

	gone, reasons, err := Plan(got, "", cur.Cert.NotAfter, testPolicy)
	require.NoError(t, err)
	assert.Equal(t, []string{"dropped the expired previous root"}, reasons)
	assert.Nil(t, gone.Previous)
}

func TestPlanEmergencyTrustsOnlyANewRoot(t *testing.T) {
	now := time.Now()
	cur, next, prev := rootAt(t, now.Add(-300*day), 365*day), rootAt(t, now, 365*day), rootAt(t, now.Add(-400*day), 420*day)
	st := State{Current: cur, Next: &next, Previous: prev.Cert, WindowEnds: now.Add(30 * day)}
	got, reasons, err := Plan(st, TriggerEmergency, now, testPolicy)
	require.NoError(t, err)
	assert.Equal(t, []string{"emergency rotation requested"}, reasons)
	assert.True(t, got.Emergency)
	assert.Nil(t, got.Next)
	assert.Nil(t, got.Previous)
	assert.Equal(t, []string{Fingerprint(got.Current.Cert)}, fingerprints(got.TrustedRoots(now)), "no old root stays trusted")
	for _, old := range []Root{cur, next, prev} {
		assert.NotEqual(t, Fingerprint(old.Cert), Fingerprint(got.Current.Cert))
	}
}

func TestPlanReplacesAnExpiredRoot(t *testing.T) {
	now := time.Now()
	cur := rootAt(t, now.Add(-366*day), 365*day)
	got, reasons, err := Plan(State{Current: cur}, "", now, testPolicy)
	require.NoError(t, err)
	assert.Equal(t, []string{"the signing root expired with no next root"}, reasons)
	assert.True(t, got.Emergency)
	assert.True(t, now.Before(got.Current.Cert.NotAfter))
}

// Rolling the clock over five years: rotations never overlap, every one gets its window, and a valid root always signs.
func TestPlanOverYears(t *testing.T) {
	start := time.Now()
	st := State{Current: rootAt(t, start, testPolicy.RootTTL)}
	rotations, promotions := 0, 0
	for now := start; now.Before(start.Add(5 * 365 * day)); now = now.Add(day) {
		next, reasons, err := Plan(st, "", now, testPolicy)
		require.NoError(t, err)
		for _, r := range reasons {
			switch r {
			case "planned rotation started":
				rotations++
				assert.Nil(t, st.Next, "a rotation starts only when none is running")
			case "the next root now signs":
				promotions++
				assert.False(t, now.Before(st.WindowEnds), "promotion waits for the window")
			}
		}
		st = next
		assert.True(t, now.Before(st.Current.Cert.NotAfter), "the signing root is valid on %s", now)
		assert.False(t, st.Emergency)
	}
	assert.GreaterOrEqual(t, rotations, 5)
	assert.InDelta(t, rotations, promotions, 1)
}

func TestPolicyNormalizedNeverLoops(t *testing.T) {
	for _, p := range []Policy{{}, {RootTTL: 10 * day, RotateBefore: 20 * day, Overlap: 30 * day}, {RootTTL: 100 * day, RotateBefore: 40 * day, Overlap: 50 * day}} {
		n := p.normalized()
		assert.Less(t, n.RotateBefore, n.RootTTL/2, "%+v", p)
		assert.Less(t, n.Overlap, n.RotateBefore, "%+v", p)
		assert.Positive(t, n.Overlap, "%+v", p)
	}
}

func setAnnotation(t *testing.T, client *fake.Clientset, value string) {
	t.Helper()
	ctx := context.Background()
	s, err := client.CoreV1().Secrets(ns).Get(ctx, RootSecretName, metav1.GetOptions{})
	require.NoError(t, err)
	s.Annotations = map[string]string{RotateAnnotation: value}
	_, err = client.CoreV1().Secrets(ns).Update(ctx, s, metav1.UpdateOptions{})
	require.NoError(t, err)
}

func TestReconcileTriggersAndClearsTheAnnotation(t *testing.T) {
	ctx := context.Background()
	client := fake.NewClientset()
	first, _, err := Reconcile(ctx, client, ns, testPolicy, time.Now())
	require.NoError(t, err)

	setAnnotation(t, client, TriggerPlanned)
	planned, reasons, err := Reconcile(ctx, client, ns, testPolicy, time.Now())
	require.NoError(t, err)
	assert.Equal(t, []string{"planned rotation started"}, reasons)
	require.NotNil(t, planned.Next)
	s, err := client.CoreV1().Secrets(ns).Get(ctx, RootSecretName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.NotContains(t, s.Annotations, RotateAnnotation)
	reread, err := stateFromSecret(s)
	require.NoError(t, err)
	require.NotNil(t, reread.Next, "the rotation is stored")
	assert.Equal(t, Fingerprint(planned.Next.Cert), Fingerprint(reread.Next.Cert))

	setAnnotation(t, client, " emergency ")
	emergency, _, err := Reconcile(ctx, client, ns, testPolicy, time.Now())
	require.NoError(t, err)
	assert.True(t, emergency.Emergency)
	assert.NotEqual(t, Fingerprint(first.Current.Cert), Fingerprint(emergency.Current.Cert))

	setAnnotation(t, client, "now please")
	same, reasons, err := Reconcile(ctx, client, ns, testPolicy, time.Now())
	require.NoError(t, err)
	assert.Equal(t, Fingerprint(emergency.Current.Cert), Fingerprint(same.Current.Cert))
	assert.Contains(t, reasons[0], "ignored unknown")
	s, err = client.CoreV1().Secrets(ns).Get(ctx, RootSecretName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.NotContains(t, s.Annotations, RotateAnnotation)
}

// A write that loses to another replica returns what that replica wrote, read back at once.
func TestReconcileUsesTheWinnerOnAConflict(t *testing.T) {
	ctx := context.Background()
	client := fake.NewClientset()
	winner, _, err := Reconcile(ctx, client, ns, testPolicy, time.Now())
	require.NoError(t, err)
	setAnnotation(t, client, TriggerPlanned)
	client.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, RootSecretName, nil)
	})
	got, reasons, err := Reconcile(ctx, client, ns, testPolicy, time.Now())
	require.NoError(t, err)
	assert.Equal(t, Fingerprint(winner.Current.Cert), Fingerprint(got.Current.Cert))
	assert.Nil(t, got.Next, "the planned next root this replica made was not written, so it is not used")
	assert.Contains(t, reasons, "another replica updated the root; using its state")
}
