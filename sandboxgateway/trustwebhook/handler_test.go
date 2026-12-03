package trustwebhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

type fakeSource struct {
	synced    bool
	sel       Selection
	selErr    error
	nsAnn     map[string]string
	bundle    []byte
	found     bool
	bundleErr error
}

func (f fakeSource) Synced() bool { return f.synced }
func (f fakeSource) Select(context.Context, string, map[string]string) (Selection, map[string]string, error) {
	return f.sel, f.nsAnn, f.selErr
}
func (f fakeSource) Bundle(context.Context, string) ([]byte, bool, error) {
	return f.bundle, f.found, f.bundleErr
}

func review(t *testing.T, h http.Handler, kind string, op admissionv1.Operation, pod *corev1.Pod) *admissionv1.AdmissionResponse {
	t.Helper()
	raw, err := json.Marshal(pod)
	require.NoError(t, err)
	body, err := json.Marshal(admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{Kind: "AdmissionReview", APIVersion: "admission.k8s.io/v1"},
		Request: &admissionv1.AdmissionRequest{
			UID: "uid-1", Kind: metav1.GroupVersionKind{Version: "v1", Kind: kind}, Operation: op,
			Namespace: "team", Object: runtime.RawExtension{Raw: raw},
		},
	})
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, Path, bytes.NewReader(body)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out admissionv1.AdmissionReview
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.NotNil(t, out.Response)
	assert.Equal(t, "uid-1", string(out.Response.UID))
	assert.True(t, out.Response.Allowed, "the webhook never denies")
	return out.Response
}

func applyPatch(t *testing.T, pod *corev1.Pod, patch []byte) *corev1.Pod {
	t.Helper()
	raw, err := json.Marshal(pod)
	require.NoError(t, err)
	p, err := jsonpatch.DecodePatch(patch)
	require.NoError(t, err)
	patched, err := p.Apply(raw)
	require.NoError(t, err)
	var out corev1.Pod
	require.NoError(t, json.Unmarshal(patched, &out))
	return &out
}

func TestHandlerPatchesSelectedPod(t *testing.T) {
	t.Parallel()
	bundle, fingerprint := bundleFor(t)
	h := NewHandler(testSettings, fakeSource{synced: true, sel: allRegular(), bundle: bundle, found: true})
	pod := testPod(corev1.Container{Name: "app", Image: "agent:1"})

	resp := review(t, h, "Pod", admissionv1.Create, pod)
	require.NotNil(t, resp.PatchType)
	assert.Equal(t, admissionv1.PatchTypeJSONPatch, *resp.PatchType)

	got := applyPatch(t, pod, resp.Patch)
	want := Prepare(pod, allRegular(), bundle, nil, testSettings).Pod
	assert.Equal(t, want, got, "the patch yields exactly the prepared pod")
	assert.Equal(t, fingerprint, got.Annotations[PreparedAnnotation])
}

// The report label reaches the pod, with and without labels of its own, so the fallback reporter sees it.
func TestHandlerPatchesTheReportLabel(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	h := NewHandler(testSettings, fakeSource{synced: true, sel: allRegular(), bundle: bundle, found: true})
	for name, podLabels := range map[string]map[string]string{"no labels": nil, "own labels": {"app": "agent"}} {
		pod := testPod(corev1.Container{Name: "app", Image: "agent:1", Env: []corev1.EnvVar{{Name: "SSL_CERT_FILE", Value: "/etc/own.pem"}}})
		pod.Labels = podLabels
		got := applyPatch(t, pod, review(t, h, "Pod", admissionv1.Create, pod).Patch)
		assert.Equal(t, Prepare(pod, allRegular(), bundle, nil, testSettings).Pod, got, name)
		assert.Equal(t, "true", got.Labels[ReportLabel], name)
		if podLabels != nil {
			assert.Equal(t, "agent", got.Labels["app"], name)
		}
	}
}

func TestHandlerPatchesExistingFields(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	h := NewHandler(testSettings, fakeSource{synced: true, sel: allRegular(), bundle: bundle, found: true})
	pod := testPod(corev1.Container{Name: "app"})
	pod.Annotations = map[string]string{"a": "b"}
	pod.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
	pod.Spec.InitContainers = []corev1.Container{{Name: "fetch"}}

	got := applyPatch(t, pod, review(t, h, "Pod", admissionv1.Create, pod).Patch)
	assert.Equal(t, "b", got.Annotations["a"])
	assert.Equal(t, "data", got.Spec.Volumes[0].Name)
	assert.Len(t, got.Spec.Volumes, 3)
	assert.Equal(t, []string{InitContainerName, "fetch"}, []string{got.Spec.InitContainers[0].Name, got.Spec.InitContainers[1].Name})
}

func TestHandlerLeavesPodsAlone(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	pod := testPod(corev1.Container{Name: "app"})
	cases := map[string]struct {
		source       fakeSource
		kind         string
		op           admissionv1.Operation
		wantWarnings bool
	}{
		"not selected":        {source: fakeSource{synced: true, bundle: bundle, found: true}, kind: "Pod", op: admissionv1.Create},
		"not a pod":           {source: fakeSource{synced: true, sel: allRegular(), bundle: bundle, found: true}, kind: "Deployment", op: admissionv1.Create},
		"update":              {source: fakeSource{synced: true, sel: allRegular(), bundle: bundle, found: true}, kind: "Pod", op: admissionv1.Update},
		"cache not synced":    {source: fakeSource{sel: allRegular(), bundle: bundle, found: true}, kind: "Pod", op: admissionv1.Create},
		"namespace unknown":   {source: fakeSource{synced: true, selErr: errors.New("boom")}, kind: "Pod", op: admissionv1.Create},
		"no bundle":           {source: fakeSource{synced: true, sel: allRegular()}, kind: "Pod", op: admissionv1.Create, wantWarnings: true},
		"bundle read failure": {source: fakeSource{synced: true, sel: allRegular(), bundleErr: errors.New("boom")}, kind: "Pod", op: admissionv1.Create, wantWarnings: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resp := review(t, NewHandler(testSettings, tc.source), tc.kind, tc.op, pod)
			assert.Nil(t, resp.Patch)
			assert.Equal(t, tc.wantWarnings, len(resp.Warnings) > 0, "warnings: %v", resp.Warnings)
		})
	}
}

// A pod the webhook could not prepare loses a prepared annotation it brought, so node-agent never binds it.
func TestHandlerStripsForgedAnnotationWhenUnprepared(t *testing.T) {
	t.Parallel()
	for name, source := range map[string]fakeSource{
		"no bundle":        {synced: true, sel: allRegular()},
		"cache not synced": {sel: allRegular()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pod := testPod(corev1.Container{Name: "app"})
			pod.Annotations = map[string]string{PreparedAnnotation: "deadbeef", "other": "kept"}
			resp := review(t, NewHandler(testSettings, source), "Pod", admissionv1.Create, pod)
			require.NotNil(t, resp.Patch)
			got := applyPatch(t, pod, resp.Patch)
			assert.NotContains(t, got.Annotations, PreparedAnnotation)
			assert.Equal(t, "kept", got.Annotations["other"])
		})
	}
}

// On the error paths a forged init container does not keep the annotation, but the webhook's own does.
func TestHandlerStripsAnnotationOfAForgedInitContainer(t *testing.T) {
	t.Parallel()
	h := NewHandler(testSettings, fakeSource{synced: true, sel: allRegular()})
	forged := forgedPod(func(c *corev1.Container, _ *corev1.Pod) {
		*c = corev1.Container{Name: InitContainerName, Image: "busybox", Command: []string{"true"}}
	})
	resp := review(t, h, "Pod", admissionv1.Create, forged)
	require.NotNil(t, resp.Patch)
	assert.NotContains(t, applyPatch(t, forged, resp.Patch).Annotations, PreparedAnnotation)
	assert.Contains(t, resp.Warnings, forgedAnnotationWarning)

	own := forgedPod(func(*corev1.Container, *corev1.Pod) {})
	resp = review(t, h, "Pod", admissionv1.Create, own)
	assert.Nil(t, resp.Patch, "the webhook's own init container keeps the annotation")

	// A pod no policy selects loses a forged annotation too.
	unselected := NewHandler(testSettings, fakeSource{synced: true})
	resp = review(t, unselected, "Pod", admissionv1.Create, forged)
	require.NotNil(t, resp.Patch)
	assert.NotContains(t, applyPatch(t, forged, resp.Patch).Annotations, PreparedAnnotation)
	resp = review(t, unselected, "Pod", admissionv1.Create, own)
	assert.Nil(t, resp.Patch)
}

func TestHandlerRejectsBadBodies(t *testing.T) {
	t.Parallel()
	h := NewHandler(testSettings, fakeSource{})
	for name, body := range map[string]string{"not json": "{", "no request": `{"kind":"AdmissionReview"}`} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, Path, bytes.NewReader([]byte(body))))
			assert.Equal(t, http.StatusBadRequest, rec.Code)
		})
	}
}
