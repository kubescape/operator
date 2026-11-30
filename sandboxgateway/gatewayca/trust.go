package gatewayca

import (
	"context"
	"encoding/json"
	"fmt"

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

// PublishTrust writes the root bundle and a no-rotation state, keeping other keys and leaving a rotation in progress untouched.
func PublishTrust(ctx context.Context, client kubernetes.Interface, namespace string, root Root) error {
	rotation, err := json.Marshal(Rotation{CurrentRoot: Fingerprint(root.Cert)})
	if err != nil {
		return fmt.Errorf("encode rotation state: %w", err)
	}
	want := map[string]string{TrustBundleKey: string(encodeCert(root.Cert)), RotationKey: string(rotation)}

	cms := client.CoreV1().ConfigMaps(namespace)
	cm, err := cms.Get(ctx, TrustConfigMapName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		cm = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: TrustConfigMapName, Namespace: namespace}, Data: want}
		if _, err = cms.Create(ctx, cm, metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("create %s/%s: %w", namespace, TrustConfigMapName, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s/%s: %w", namespace, TrustConfigMapName, err)
	}
	if rotationInProgress(cm.Data[RotationKey]) {
		return nil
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

// rotationInProgress reports whether a published rotation.json names a next root.
func rotationInProgress(data string) bool {
	var r Rotation
	return data != "" && json.Unmarshal([]byte(data), &r) == nil && r.NextRoot != nil && *r.NextRoot != ""
}
