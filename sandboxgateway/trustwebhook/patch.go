package trustwebhook

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
)

// jsonPatch returns targeted RFC 6902 operations that turn before into after, so fields this
// build does not know survive; nil means no change. It errors on a change it cannot target.
func jsonPatch(before, after *corev1.Pod) ([]byte, error) {
	var ops []patchOp
	ops = append(ops, mapOps("/metadata/labels", before.Labels, after.Labels)...)
	ops = append(ops, mapOps("/metadata/annotations", before.Annotations, after.Annotations)...)
	ops = append(ops, listOps("/spec/volumes", before.Spec.Volumes, after.Spec.Volumes, volumeEqual, nil)...)
	inits, err := initContainerOps(before.Spec.InitContainers, after.Spec.InitContainers)
	if err != nil {
		return nil, err
	}
	ops = append(ops, inits...)
	if len(before.Spec.Containers) != len(after.Spec.Containers) {
		return nil, errors.New("containers added or removed")
	}
	for i := range before.Spec.Containers {
		c, err := containerOps(fmt.Sprintf("/spec/containers/%d", i), &before.Spec.Containers[i], &after.Spec.Containers[i])
		if err != nil {
			return nil, err
		}
		ops = append(ops, c...)
	}
	if len(ops) == 0 {
		return nil, nil
	}
	patch, err := json.Marshal(ops)
	if err != nil {
		return nil, err
	}
	return patch, verifyPatch(before, after, patch)
}

// verifyPatch applies patch to before and checks that it yields after.
func verifyPatch(before, after *corev1.Pod, patch []byte) error {
	raw, err := json.Marshal(before)
	if err != nil {
		return err
	}
	p, err := jsonpatch.DecodePatch(patch)
	if err != nil {
		return err
	}
	patched, err := p.Apply(raw)
	if err != nil {
		return fmt.Errorf("applying the patch: %w", err)
	}
	var got corev1.Pod
	if err := json.Unmarshal(patched, &got); err != nil {
		return err
	}
	if !equality.Semantic.DeepEqual(&got, after) {
		return errors.New("the patch does not yield the prepared pod")
	}
	return nil
}

// escape encodes a map key as a JSON pointer token.
func escape(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

func mapOps(path string, before, after map[string]string) []patchOp {
	if equality.Semantic.DeepEqual(before, after) {
		return nil
	}
	if len(before) == 0 {
		// The member may be absent, so set it whole; there is nothing in it to lose.
		return []patchOp{{Op: "add", Path: path, Value: after}}
	}
	keys := make([]string, 0, len(before)+len(after))
	for k := range before {
		keys = append(keys, k)
	}
	for k := range after {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var ops []patchOp
	for _, k := range slices.Compact(keys) {
		old, had := before[k]
		updated, has := after[k]
		switch {
		case had && !has:
			ops = append(ops, patchOp{Op: "remove", Path: path + "/" + escape(k)})
		case !had && has:
			ops = append(ops, patchOp{Op: "add", Path: path + "/" + escape(k), Value: updated})
		case old != updated:
			ops = append(ops, patchOp{Op: "replace", Path: path + "/" + escape(k), Value: updated})
		}
	}
	return ops
}

// listOps turns before into after when after keeps before's entries in order, with some removed
// or (when sameKey says so) replaced in place, and new ones appended.
func listOps[T any](path string, before, after []T, equal func(a, b *T) bool, sameKey func(a, b *T) bool) []patchOp {
	if len(before) == 0 {
		if len(after) == 0 {
			return nil
		}
		return []patchOp{{Op: "add", Path: path, Value: after}}
	}
	var ops []patchOp
	j := 0
	for i := range before {
		switch {
		case j < len(after) && equal(&before[i], &after[j]):
			j++
		case j < len(after) && sameKey != nil && sameKey(&before[i], &after[j]):
			ops = append(ops, patchOp{Op: "replace", Path: fmt.Sprintf("%s/%d", path, j), Value: after[j]})
			j++
		default:
			// After the removals so far, this entry sits at index j.
			ops = append(ops, patchOp{Op: "remove", Path: fmt.Sprintf("%s/%d", path, j)})
		}
	}
	for ; j < len(after); j++ {
		ops = append(ops, patchOp{Op: "add", Path: path + "/-", Value: after[j]})
	}
	return ops
}

func volumeEqual(a, b *corev1.Volume) bool { return equality.Semantic.DeepEqual(a, b) }

// initContainerOps handles the webhook's init containers inserted first, its forged ones removed,
// and the pod's own init containers changed in place.
func initContainerOps(before, after []corev1.Container) ([]patchOp, error) {
	if equality.Semantic.DeepEqual(before, after) {
		return nil, nil
	}
	if len(before) == 0 {
		return []patchOp{{Op: "add", Path: "/spec/initContainers", Value: after}}, nil
	}
	ours := func(name string) bool {
		return name == InitContainerName || strings.HasPrefix(name, InitContainerName+"-")
	}
	k := 0
	for k < len(after) && ours(after[k].Name) {
		k++
	}
	rest := after[k:]
	var ops []patchOp
	j := 0
	for i := range before {
		if j < len(rest) && before[i].Name == rest[j].Name {
			c, err := containerOps(fmt.Sprintf("/spec/initContainers/%d", j), &before[i], &rest[j])
			if err != nil {
				return nil, err
			}
			ops = append(ops, c...)
			j++
			continue
		}
		ops = append(ops, patchOp{Op: "remove", Path: fmt.Sprintf("/spec/initContainers/%d", j)})
	}
	if j != len(rest) {
		return nil, errors.New("init containers added after the pod's own")
	}
	for i := range after[:k] {
		ops = append(ops, patchOp{Op: "add", Path: fmt.Sprintf("/spec/initContainers/%d", i), Value: after[i]})
	}
	return ops, nil
}

// containerOps changes a container's env and volume mounts, the only fields the webhook changes on them.
func containerOps(path string, before, after *corev1.Container) ([]patchOp, error) {
	b, a := *before, *after
	b.Env, b.VolumeMounts, a.Env, a.VolumeMounts = nil, nil, nil, nil
	if !equality.Semantic.DeepEqual(b, a) {
		return nil, fmt.Errorf("container %s changed beyond env and volume mounts", before.Name)
	}
	envEqual := func(x, y *corev1.EnvVar) bool { return equality.Semantic.DeepEqual(x, y) }
	sameName := func(x, y *corev1.EnvVar) bool { return x.Name == y.Name }
	mountEqual := func(x, y *corev1.VolumeMount) bool { return equality.Semantic.DeepEqual(x, y) }
	ops := listOps(path+"/env", before.Env, after.Env, envEqual, sameName)
	return append(ops, listOps(path+"/volumeMounts", before.VolumeMounts, after.VolumeMounts, mountEqual, nil)...), nil
}
