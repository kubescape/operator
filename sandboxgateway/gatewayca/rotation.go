package gatewayca

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Rotation triggers an admin may set in RotateAnnotation.
const (
	TriggerPlanned   = "planned"
	TriggerEmergency = "emergency"
)

// Policy sets the root lifetime and when a planned rotation starts and ends.
type Policy struct {
	RootTTL      time.Duration // lifetime of a new root
	RotateBefore time.Duration // a planned rotation starts this long before the signing root expires
	Overlap      time.Duration // how long the next root is published before it signs
}

// normalized fills defaults and keeps a rotation inside the root's life, so rotations never loop.
func (p Policy) normalized() Policy {
	if p.RootTTL <= 0 {
		p.RootTTL = 365 * 24 * time.Hour
	}
	if p.RotateBefore <= 0 || p.RotateBefore >= p.RootTTL/2 {
		p.RotateBefore = p.RootTTL / 3
	}
	if p.Overlap <= 0 || p.Overlap >= p.RotateBefore {
		p.Overlap = p.RotateBefore * 3 / 4
	}
	return p
}

// Plan returns the state after applying expiry, promotion, a trigger and the planned schedule at now; reasons is empty when nothing changed.
func Plan(st State, trigger string, now time.Time, p Policy) (State, []string, error) {
	p = p.normalized()
	var reasons []string
	if st.Previous != nil && !now.Before(st.Previous.NotAfter) {
		st.Previous = nil
		reasons = append(reasons, "dropped the expired previous root")
	}
	if trigger == TriggerEmergency {
		return replaceNow(now, p, append(reasons, "emergency rotation requested"))
	}
	if st.Next != nil && (!now.Before(st.WindowEnds) || !now.Before(st.Current.Cert.NotAfter)) {
		st.Previous, st.Current, st.Next, st.WindowEnds, st.Emergency = st.Current.Cert, *st.Next, nil, time.Time{}, false
		reasons = append(reasons, "the next root now signs")
	}
	if !now.Before(st.Current.Cert.NotAfter) {
		return replaceNow(now, p, append(reasons, "the signing root expired with no next root"))
	}
	if st.Next == nil && (trigger == TriggerPlanned || st.Current.Cert.NotAfter.Sub(now) < p.RotateBefore) {
		next, err := NewRoot(p.RootTTL, now)
		if err != nil {
			return State{}, nil, err
		}
		st.Next, st.WindowEnds = &next, now.Add(p.Overlap)
		if st.WindowEnds.After(st.Current.Cert.NotAfter) {
			st.WindowEnds = st.Current.Cert.NotAfter
		}
		reasons = append(reasons, "planned rotation started")
	}
	return st, reasons, nil
}

// replaceNow makes a new signing root and trusts nothing older.
func replaceNow(now time.Time, p Policy, reasons []string) (State, []string, error) {
	root, err := NewRoot(p.RootTTL, now)
	if err != nil {
		return State{}, nil, err
	}
	return State{Current: root, Emergency: true}, reasons, nil
}

// Reconcile loads or creates the root Secret, applies Plan and writes back a change; losing a write race returns the winner's state.
func Reconcile(ctx context.Context, client kubernetes.Interface, namespace string, p Policy, now time.Time) (State, []string, error) {
	secrets := client.CoreV1().Secrets(namespace)
	s, err := secrets.Get(ctx, RootSecretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return create(ctx, client, namespace, p, now)
	}
	if err != nil {
		return State{}, nil, fmt.Errorf("read root secret %s/%s: %w", namespace, RootSecretName, err)
	}
	st, err := stateFromSecret(s)
	if err != nil {
		return State{}, nil, err
	}
	trigger, triggered := s.Annotations[RotateAnnotation]
	trigger = strings.TrimSpace(trigger)
	next, reasons, err := Plan(st, trigger, now, p)
	if err != nil {
		return State{}, nil, err
	}
	if triggered && trigger != TriggerPlanned && trigger != TriggerEmergency {
		reasons = append(reasons, fmt.Sprintf("ignored unknown %s value %q", RotateAnnotation, trigger))
	}
	if len(reasons) == 0 && !triggered {
		return st, nil, nil
	}
	data, err := secretData(next)
	if err != nil {
		return State{}, nil, err
	}
	s = s.DeepCopy()
	s.Data = data
	delete(s.Annotations, RotateAnnotation)
	if _, err := secrets.Update(ctx, s, metav1.UpdateOptions{}); apierrors.IsConflict(err) {
		// Another replica wrote first: use what it wrote, at once rather than at the next refresh.
		got, err := secrets.Get(ctx, RootSecretName, metav1.GetOptions{})
		if err != nil {
			return State{}, nil, fmt.Errorf("read root secret %s/%s: %w", namespace, RootSecretName, err)
		}
		st, err := stateFromSecret(got)
		return st, []string{"another replica updated the root; using its state"}, err
	} else if err != nil {
		return State{}, nil, fmt.Errorf("update root secret %s/%s: %w", namespace, RootSecretName, err)
	}
	return next, reasons, nil
}

func create(ctx context.Context, client kubernetes.Interface, namespace string, p Policy, now time.Time) (State, []string, error) {
	root, err := NewRoot(p.normalized().RootTTL, now)
	if err != nil {
		return State{}, nil, err
	}
	st := State{Current: root}
	data, err := secretData(st)
	if err != nil {
		return State{}, nil, err
	}
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: RootSecretName, Namespace: namespace}, Type: corev1.SecretTypeTLS, Data: data}
	_, err = client.CoreV1().Secrets(namespace).Create(ctx, s, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		// Another replica won the create; use its root.
		got, err := client.CoreV1().Secrets(namespace).Get(ctx, RootSecretName, metav1.GetOptions{})
		if err != nil {
			return State{}, nil, fmt.Errorf("read root secret %s/%s: %w", namespace, RootSecretName, err)
		}
		st, err := stateFromSecret(got)
		return st, nil, err
	}
	if err != nil {
		return State{}, nil, fmt.Errorf("create root secret %s/%s: %w", namespace, RootSecretName, err)
	}
	return st, []string{"created the root"}, nil
}
