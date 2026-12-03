package trustwebhook

import (
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
)

func reportPod(statuses ...corev1.ContainerStatus) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "team", UID: "uid-1"},
		Status: corev1.PodStatus{InitContainerStatuses: statuses}}
}

func terminated(name, msg string) corev1.ContainerStatus {
	return corev1.ContainerStatus{Name: name, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Message: msg}}}
}

func drain(rec *record.FakeRecorder) []string {
	var out []string
	for {
		select {
		case e := <-rec.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

func TestReporterRecordsEachFallbackOnce(t *testing.T) {
	t.Parallel()
	rec := record.NewFakeRecorder(10)
	r := NewReporter(rec)
	pod := reportPod(
		terminated(InitContainerName, ""),
		terminated(InitContainerName+"-0", "fallback: SSL_CERT_FILE=/x: no such file"),
		terminated(InitContainerName+"-nss", "fallback: chromium: certutil not found in the image"),
		terminated("customer-init", "fallback: not ours"),
		terminated(InitContainerName+"-1", "error: disk full"),
		corev1.ContainerStatus{Name: InitContainerName + "-2", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	)
	r.Observe(pod)
	r.Observe(pod)
	assert.Equal(t, []string{
		"Warning " + FallbackReason + " init container " + InitContainerName + "-0: fallback: SSL_CERT_FILE=/x: no such file",
		"Warning " + FallbackReason + " init container " + InitContainerName + "-nss: fallback: chromium: certutil not found in the image",
	}, drain(rec))

	r.Forget(pod)
	r.Observe(pod)
	assert.Len(t, drain(rec), 2, "a pod with the same identity is reported again only after it was forgotten")
}
