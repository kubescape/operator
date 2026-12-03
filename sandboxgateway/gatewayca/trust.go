package gatewayca

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Trust ConfigMap, in the operator's namespace, and its keys.
const (
	TrustConfigMapName = "sandbox-gateway-trust"
	TrustBundleKey     = "ca.crt"
	RotationKey        = "rotation.json"
)

// Rotation is the root rotation state node-agent reads from rotation.json.
type Rotation struct {
	CurrentRoot string  `json:"currentRoot"`
	NextRoot    *string `json:"nextRoot"`
	WindowEnds  *string `json:"windowEnds"`
	Emergency   bool    `json:"emergency"`
}

// RotationOf is the published form of a state.
func RotationOf(st State) Rotation {
	r := Rotation{CurrentRoot: Fingerprint(st.Current.Cert), Emergency: st.Emergency}
	if st.Next != nil {
		next, ends := Fingerprint(st.Next.Cert), st.WindowEnds.UTC().Format(time.RFC3339)
		r.NextRoot, r.WindowEnds = &next, &ends
	}
	return r
}

// PublishTrust writes the trusted roots and the rotation state, keeping other keys.
func PublishTrust(ctx context.Context, client kubernetes.Interface, namespace string, st State, now time.Time) error {
	rotation, err := json.Marshal(RotationOf(st))
	if err != nil {
		return fmt.Errorf("encode rotation state: %w", err)
	}
	want := map[string]string{TrustBundleKey: string(st.Bundle(now)), RotationKey: string(rotation)}

	cms := client.CoreV1().ConfigMaps(namespace)
	cm, err := cms.Get(ctx, TrustConfigMapName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		cm = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: TrustConfigMapName, Namespace: namespace}, Data: want}
		_, err = cms.Create(ctx, cm, metav1.CreateOptions{})
		if !apierrors.IsAlreadyExists(err) {
			if err != nil {
				return fmt.Errorf("create %s/%s: %w", namespace, TrustConfigMapName, err)
			}
			return nil
		}
		// Another replica created it first: read it back and update it below.
		cm, err = cms.Get(ctx, TrustConfigMapName, metav1.GetOptions{})
	}
	if err != nil {
		return fmt.Errorf("read %s/%s: %w", namespace, TrustConfigMapName, err)
	}
	changed := false
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	for k, v := range want {
		if cm.Data[k] != v {
			cm.Data[k] = v
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if _, err = cms.Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("update %s/%s: %w", namespace, TrustConfigMapName, err)
	}
	return nil
}

// Store holds the CA's latest state for the issuer and the trust webhook.
type Store struct {
	mu    sync.RWMutex
	state State
	ready bool
	now   func() time.Time
}

// NewStore returns an empty store; now nil means time.Now.
func NewStore(now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{now: now}
}

// Set replaces the state.
func (s *Store) Set(st State) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state, s.ready = st, true
}

// Get returns the state; ok is false before the first Set.
func (s *Store) Get() (State, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state, s.ready
}

// Bundle is the PEM of the roots pods must trust now.
func (s *Store) Bundle() ([]byte, bool) {
	st, ok := s.Get()
	if !ok {
		return nil, false
	}
	return st.Bundle(s.now()), true
}

// RequiredRoots are the fingerprints a newly prepared pod must carry.
func (s *Store) RequiredRoots() ([]string, bool) {
	st, ok := s.Get()
	if !ok {
		return nil, false
	}
	return st.RequiredRoots(), true
}
