package trustwebhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Path is where the API server sends pod creations.
const Path = "/mutate/sandbox-gateway-trust"

var errNoSelection = errors.New("cannot tell which policies select the pod")

// maxReviewBytes bounds a review body; a pod creation carries one object.
const maxReviewBytes = 16 << 20

// Source answers what the webhook needs about the cluster.
type Source interface {
	// Synced reports whether the policy and namespace caches have loaded.
	Synced() bool
	// Select returns which containers of a pod the active policies with an http section name.
	Select(ctx context.Context, namespace string, podLabels map[string]string) (Selection, map[string]string, error)
	// Bundle returns the trust bundle ConfigMap's key in a namespace; found is false when it is missing.
	Bundle(ctx context.Context, namespace string) (data []byte, found bool, err error)
}

// Handler is the mutating admission handler. It always allows the pod.
type Handler struct {
	settings Settings
	source   Source
	required func() ([]string, bool)
}

// NewHandler returns the webhook handler.
func NewHandler(settings Settings, source Source) *Handler {
	return &Handler{settings: settings, source: source}
}

// RequireRoots makes the handler prepare a pod only when its namespace's bundle holds every root required returns.
func (h *Handler) RequireRoots(required func() (fingerprints []string, ready bool)) *Handler {
	h.required = required
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReviewBytes))
	if err != nil {
		status := http.StatusBadRequest
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "reading review: "+err.Error(), status)
		return
	}
	var review admissionv1.AdmissionReview
	if err := json.Unmarshal(body, &review); err != nil || review.Request == nil {
		http.Error(w, "not an admission review", http.StatusBadRequest)
		return
	}
	resp := h.review(r.Context(), review.Request)
	out, err := json.Marshal(admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{Kind: "AdmissionReview", APIVersion: "admission.k8s.io/v1"},
		Response: resp,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

func (h *Handler) review(ctx context.Context, req *admissionv1.AdmissionRequest) *admissionv1.AdmissionResponse {
	resp := &admissionv1.AdmissionResponse{UID: req.UID, Allowed: true}
	if req.Kind.Group != "" || req.Kind.Kind != "Pod" || req.Operation != admissionv1.Create || req.SubResource != "" {
		return resp
	}
	var pod corev1.Pod
	if err := json.Unmarshal(req.Object.Raw, &pod); err != nil {
		logger.L().Warning("sandbox trust webhook: cannot decode pod", helpers.Error(err))
		return resp
	}
	namespace := req.Namespace
	if namespace == "" {
		namespace = pod.Namespace
	}
	result, err := h.prepare(ctx, namespace, &pod)
	if err != nil {
		logger.L().Warning("sandbox trust webhook: pod left unprepared", helpers.String("namespace", namespace),
			helpers.String("pod", podName(&pod)), helpers.Error(err))
		// Before a policy has selected the pod there is nothing to tell its creator.
		if !errors.Is(err, errNoSelection) {
			resp.Warnings = []string{"sandbox gateway: pod not prepared: " + err.Error()}
		}
		h.stripForged(&pod, resp)
		return resp
	}
	resp.Warnings = result.Warnings
	if len(result.Warnings) > 0 {
		logger.L().Info("sandbox trust webhook: warnings", helpers.String("namespace", namespace), helpers.String("pod", podName(&pod)),
			helpers.String("prepared", strconv.FormatBool(result.Prepared)), helpers.Interface("warnings", result.Warnings))
	}
	patch, err := podPatch(&pod, result.Pod)
	if err != nil {
		logger.L().Error("sandbox trust webhook: building patch", helpers.Error(err))
		return resp
	}
	if patch != nil {
		pt := admissionv1.PatchTypeJSONPatch
		resp.Patch, resp.PatchType = patch, &pt
	}
	return resp
}

// stripForged removes a prepared annotation from a pod the webhook did not prepare, so node-agent never binds it.
func (h *Handler) stripForged(pod *corev1.Pod, resp *admissionv1.AdmissionResponse) {
	// Even next to the webhook's own init container: the annotation is valid only when this review sets it.
	if _, ok := pod.Annotations[PreparedAnnotation]; !ok {
		return
	}
	out := pod.DeepCopy()
	delete(out.Annotations, PreparedAnnotation)
	patch, err := podPatch(pod, out)
	if err != nil || patch == nil {
		logger.L().Error("sandbox trust webhook: building patch", helpers.Error(err))
		return
	}
	pt := admissionv1.PatchTypeJSONPatch
	resp.Patch, resp.PatchType = patch, &pt
	resp.Warnings = append(resp.Warnings, forgedAnnotationWarning)
}

func (h *Handler) prepare(ctx context.Context, namespace string, pod *corev1.Pod) (Result, error) {
	if !h.source.Synced() {
		return Result{}, fmt.Errorf("%w: policy cache has not synced", errNoSelection)
	}
	sel, nsAnnotations, err := h.source.Select(ctx, namespace, pod.Labels)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", errNoSelection, err)
	}
	if sel.Empty() {
		// Unselected: Prepare only drops a forged prepared annotation.
		return Prepare(pod, sel, nil, nsAnnotations, h.settings), nil
	}
	bundle, found, err := h.source.Bundle(ctx, namespace)
	if err != nil {
		return Result{}, err
	}
	if !found {
		return Result{}, fmt.Errorf("no ConfigMap %s with key %s in namespace %s", h.settings.BundleConfigMap, h.settings.BundleKey, namespace)
	}
	if err := h.checkRoots(bundle); err != nil {
		return Result{}, fmt.Errorf("ConfigMap %s in namespace %s: %w", h.settings.BundleConfigMap, namespace, err)
	}
	return Prepare(pod, sel, bundle, nsAnnotations, h.settings), nil
}

// checkRoots refuses a bundle that lacks a root the gateway signs with or will sign with.
func (h *Handler) checkRoots(bundle []byte) error {
	if h.required == nil {
		return nil
	}
	want, ready := h.required()
	if !ready {
		return errors.New("the gateway CA is not ready")
	}
	roots, err := trustbundle.ParseRoots(bundle)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, r := range roots {
		have[trustbundle.Fingerprint(r)] = true
	}
	for _, fp := range want {
		if !have[fp] {
			return fmt.Errorf("bundle lacks the gateway root %s; it is refreshed within a minute", fp[:min(len(fp), 16)])
		}
	}
	return nil
}

func podName(pod *corev1.Pod) string {
	if pod.Name != "" {
		return pod.Name
	}
	return pod.GenerateName
}

type patchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

// podPatch prefers targeted operations and falls back to replacing whole fields.
func podPatch(before, after *corev1.Pod) ([]byte, error) {
	patch, err := jsonPatch(before, after)
	if err == nil {
		return patch, nil
	}
	logger.L().Error("sandbox trust webhook: targeted patch failed; replacing whole fields", helpers.Error(err))
	return fullPatch(before, after)
}

// fullPatch replaces each changed top-level field the webhook touches; nil means no change. It is
// the fallback when jsonPatch cannot express a change, and drops fields this build does not know.
func fullPatch(before, after *corev1.Pod) ([]byte, error) {
	var ops []patchOp
	field := func(path string, absent bool, old, updated any) {
		if equality.Semantic.DeepEqual(old, updated) {
			return
		}
		op := "replace"
		if absent {
			op = "add"
		}
		ops = append(ops, patchOp{Op: op, Path: path, Value: updated})
	}
	field("/metadata/labels", before.Labels == nil, before.Labels, after.Labels)
	field("/metadata/annotations", before.Annotations == nil, before.Annotations, after.Annotations)
	field("/spec/volumes", before.Spec.Volumes == nil, before.Spec.Volumes, after.Spec.Volumes)
	field("/spec/initContainers", before.Spec.InitContainers == nil, before.Spec.InitContainers, after.Spec.InitContainers)
	field("/spec/containers", false, before.Spec.Containers, after.Spec.Containers)
	if len(ops) == 0 {
		return nil, nil
	}
	return json.Marshal(ops)
}

// LogStartup reports the webhook's settings once.
func LogStartup(s Settings) {
	logger.L().Info("sandbox trust webhook enabled", helpers.String("path", Path),
		helpers.String("bundleConfigMap", s.BundleConfigMap), helpers.String("bundleKey", s.BundleKey),
		helpers.String("initImage", s.InitImage), helpers.String("nssInitImage", s.NSSInitImage), helpers.Int("gatewayPort", s.GatewayPort))
}
