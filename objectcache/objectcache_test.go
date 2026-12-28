package objectcache

import (
	"context"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	k8sfake "k8s.io/client-go/kubernetes/fake"
)

func TestObjectCacheReturnsProvidedKubernetesCache(t *testing.T) {
	k8sClient := k8sinterface.NewKubernetesApiMock()
	cache := NewKubernetesCache(k8sClient)
	objectCache := NewObjectCache(cache)

	require.NotNil(t, objectCache)
	assert.Equal(t, cache, objectCache.GetKubernetesCache())

	mockCache := KubernetesCacheMockImpl{}
	assert.Equal(t, mockCache, NewObjectCache(mockCache).GetKubernetesCache())
}

func TestKubernetesCacheReturnsClientset(t *testing.T) {
	client := k8sfake.NewClientset()
	cache := NewKubernetesCache(&k8sinterface.KubernetesApi{KubernetesClient: client})

	require.NotNil(t, cache)
	assert.Equal(t, client, cache.GetClientset())

	empty := NewKubernetesCache(&k8sinterface.KubernetesApi{})
	assert.Nil(t, empty.GetClientset())
}

func TestKubernetesCacheMockImplGetClientset(t *testing.T) {
	ctx := context.Background()
	client := KubernetesCacheMockImpl{}.GetClientset()
	require.NotNil(t, client)

	rs, err := client.AppsV1().ReplicaSets("test-namespace").Get(ctx, "test-workload", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "test-namespace", rs.Namespace)
	assert.Equal(t, types.UID("test-replicaset-uid-12345"), rs.UID)

	pod, err := client.CoreV1().Pods("test-namespace").Get(ctx, "test-pod", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, types.UID("test-pod-uid-12345"), pod.UID)
	assert.Equal(t, map[string]string{
		"app":        "test-app",
		"workload":   "test-workload",
		"controller": "ReplicaSet",
	}, pod.Labels)

	require.Len(t, pod.OwnerReferences, 1)
	owner := pod.OwnerReferences[0]
	assert.Equal(t, "ReplicaSet", owner.Kind)
	assert.Equal(t, "test-workload", owner.Name)
	assert.Equal(t, types.UID("test-replicaset-uid-12345"), owner.UID)

	assert.Equal(t, "test-node", pod.Spec.NodeName)
	require.Len(t, pod.Spec.Containers, 1)
	assert.Equal(t, "test-container", pod.Spec.Containers[0].Name)
	assert.Equal(t, "nginx:1.14.2", pod.Spec.Containers[0].Image)

	assert.Equal(t, corev1.PodRunning, pod.Status.Phase)
	assert.Equal(t, "192.168.1.1", pod.Status.PodIP)
	require.Len(t, pod.Status.ContainerStatuses, 1)
	status := pod.Status.ContainerStatuses[0]
	assert.Equal(t, "test-container", status.Name)
	assert.Equal(t, "containerd://abcdef1234567890", status.ContainerID)
	assert.Equal(t, "nginx:1.14.2", status.Image)
	assert.Equal(t, "docker-pullable://nginx@sha256:abc123def456", status.ImageID)
}

func TestKubernetesCacheMockImplReturnsFreshFixture(t *testing.T) {
	ctx := context.Background()
	first := KubernetesCacheMockImpl{}.GetClientset()
	require.NotNil(t, first)
	require.NoError(t, first.CoreV1().Pods("test-namespace").Delete(ctx, "test-pod", metav1.DeleteOptions{}))

	second := KubernetesCacheMockImpl{}.GetClientset()
	require.NotNil(t, second)
	_, err := second.CoreV1().Pods("test-namespace").Get(ctx, "test-pod", metav1.GetOptions{})
	require.NoError(t, err, "each call to GetClientset must return a fresh fixture")

	_, err = first.CoreV1().Pods("test-namespace").Get(ctx, "test-pod", metav1.GetOptions{})
	assert.Error(t, err, "mutations on one fixture must not leak into another")
}
