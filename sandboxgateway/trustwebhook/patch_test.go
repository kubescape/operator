package trustwebhook

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Every change Prepare makes is expressed as targeted operations, never the whole-field fallback.
func TestJSONPatchTargetsEveryPrepareChange(t *testing.T) {
	t.Parallel()
	bundle, fingerprint := bundleFor(t)
	javaOpts := corev1.EnvVar{Name: "JAVA_TOOL_OPTIONS", Value: "-Xmx1g"}
	cases := map[string]struct {
		pod *corev1.Pod
		sel Selection
	}{
		"plain":     {pod: testPod(corev1.Container{Name: "app"}), sel: allRegular()},
		"copy step": {pod: testPod(corev1.Container{Name: "app", Env: []corev1.EnvVar{{Name: "SSL_CERT_FILE", Value: "/x"}, javaOpts}}), sel: allRegular()},
		"labels, own": {pod: func() *corev1.Pod {
			p := testPod(corev1.Container{Name: "app"})
			p.Labels = map[string]string{"a/b": "c~d"}
			return p
		}(), sel: allRegular()},
		"init selected": {pod: func() *corev1.Pod {
			p := testPod(corev1.Container{Name: "app"})
			p.Spec.InitContainers = []corev1.Container{{Name: "fetch", Env: []corev1.EnvVar{{Name: "SSL_CERT_FILE", Value: "/y"}}}}
			return p
		}(), sel: named("fetch", "app")},
		"chromium": {pod: func() *corev1.Pod {
			p := testPod(corev1.Container{Name: "app", Image: "chrome"})
			p.Annotations = map[string]string{NSSHomeAnnotation: "/home/u"}
			return p
		}(), sel: allRegular()},
		"forged replaced": {pod: forgedPod(fingerprint, func(c *corev1.Container, _ *corev1.Pod) { c.Command = []string{"true"} }), sel: allRegular()},
		"forged annotation rewritten": {pod: forgedPod(fingerprint, func(_ *corev1.Container, p *corev1.Pod) {
			p.Annotations[PreparedAnnotation] = "cafe"
		}), sel: allRegular()},
		"unselected strip": {pod: forgedPod(fingerprint, func(*corev1.Container, *corev1.Pod) {}), sel: Selection{}},
	}
	for name, tc := range cases {
		res := Prepare(tc.pod, tc.sel, bundle, nil, testSettings)
		patch, err := jsonPatch(tc.pod, res.Pod)
		require.NoError(t, err, name)
		require.NotNil(t, patch, name)
		var ops []patchOp
		require.NoError(t, json.Unmarshal(patch, &ops), name)
		existing := map[string]bool{
			"/spec/containers":     len(tc.pod.Spec.Containers) > 0,
			"/spec/volumes":        len(tc.pod.Spec.Volumes) > 0,
			"/spec/initContainers": len(tc.pod.Spec.InitContainers) > 0,
		}
		for _, op := range ops {
			assert.False(t, existing[op.Path], "%s: whole-field %s %s on an existing list", name, op.Op, op.Path)
		}
	}
	// Reinvocation changes nothing, so there is no patch.
	first := Prepare(testPod(corev1.Container{Name: "app"}), allRegular(), bundle, nil, testSettings).Pod
	patch, err := jsonPatch(first, Prepare(first, allRegular(), bundle, nil, testSettings).Pod)
	require.NoError(t, err)
	assert.Nil(t, patch)
}

// Fields this build does not know, on the pod, a container, a volume and a mount, survive the patch.
func TestHandlerPatchKeepsUnknownFields(t *testing.T) {
	t.Parallel()
	bundle, fingerprint := bundleFor(t)
	h := NewHandler(testSettings, fakeSource{synced: true, sel: allRegular(), bundle: bundle, found: true})
	raw := []byte(`{
	  "apiVersion": "v1", "kind": "Pod",
	  "metadata": {"name": "agent", "namespace": "team", "annotations": {"` + PreparedAnnotation + `": "deadbeef", "keep": "me"}},
	  "spec": {
	    "futurePodField": {"x": 1},
	    "volumes": [{"name": "data", "emptyDir": {}, "futureVolumeField": true}],
	    "initContainers": [{"name": "` + InitContainerName + `", "image": "busybox", "command": ["true"]},
	                       {"name": "fetch", "image": "fetch:1", "futureContainerField": "init"}],
	    "containers": [{"name": "app", "image": "agent:1", "futureContainerField": "regular",
	                    "env": [{"name": "KEEP", "value": "me", "futureEnvField": 1}, {"name": "SSL_CERT_FILE", "value": "/etc/own.pem"}],
	                    "volumeMounts": [{"name": "data", "mountPath": "/data", "futureMountField": "m"}]}]
	  }
	}`)
	var pod corev1.Pod
	require.NoError(t, json.Unmarshal(raw, &pod))
	resp := reviewRaw(t, h, raw)
	require.NotNil(t, resp.Patch)
	p, err := jsonpatch.DecodePatch(resp.Patch)
	require.NoError(t, err)
	patched, err := p.Apply(raw)
	require.NoError(t, err)

	var generic map[string]any
	require.NoError(t, json.Unmarshal(patched, &generic))
	spec := generic["spec"].(map[string]any)
	assert.Equal(t, map[string]any{"x": float64(1)}, spec["futurePodField"])
	assert.Equal(t, true, spec["volumes"].([]any)[0].(map[string]any)["futureVolumeField"])
	app := spec["containers"].([]any)[0].(map[string]any)
	assert.Equal(t, "regular", app["futureContainerField"])
	assert.Equal(t, float64(1), app["env"].([]any)[0].(map[string]any)["futureEnvField"])
	assert.Equal(t, "m", app["volumeMounts"].([]any)[0].(map[string]any)["futureMountField"])
	var fetch map[string]any
	for _, c := range spec["initContainers"].([]any) {
		if c.(map[string]any)["name"] == "fetch" {
			fetch = c.(map[string]any)
		}
	}
	require.NotNil(t, fetch)
	assert.Equal(t, "init", fetch["futureContainerField"])

	var got corev1.Pod
	require.NoError(t, json.Unmarshal(patched, &got))
	assert.Equal(t, Prepare(&pod, allRegular(), bundle, nil, testSettings).Pod, &got, "the patch yields exactly the prepared pod")
	assert.Equal(t, fingerprint, got.Annotations[PreparedAnnotation])
	assert.Equal(t, "me", got.Annotations["keep"])
}

func reviewRaw(t *testing.T, h *Handler, raw []byte) *admissionv1.AdmissionResponse {
	t.Helper()
	return h.review(t.Context(), &admissionv1.AdmissionRequest{
		UID: "uid-1", Kind: metav1.GroupVersionKind{Version: "v1", Kind: "Pod"}, Operation: admissionv1.Create, Namespace: "team", Object: runtime.RawExtension{Raw: raw},
	})
}
