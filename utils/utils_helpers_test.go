package utils

import (
	"context"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/apis"
	utilsmetadata "github.com/armosec/utils-k8s-go/armometadata"
	beUtils "github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/operator/config"
	"github.com/panjf2000/ants/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
)

func TestExtractImageID(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "strips docker-pullable prefix",
			input: "docker-pullable://alpine@sha256:abc",
			want:  "alpine@sha256:abc",
		},
		{
			name:  "keeps plain image ID unchanged",
			input: "alpine@sha256:abc",
			want:  "alpine@sha256:abc",
		},
		{
			name:  "keeps other prefix unchanged",
			input: "docker://nginx:latest",
			want:  "docker://nginx:latest",
		},
		{
			name:  "only strips prefix at the start",
			input: "custom-docker-pullable://image",
			want:  "custom-docker-pullable://image",
		},
		{
			name:  "empty string",
			input: "",
			want:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, ExtractImageID(tt.input))
		})
	}
}

func TestMapToString(t *testing.T) {
	assert.Empty(t, MapToString(nil))
	assert.Empty(t, MapToString(map[string]interface{}{}))

	keys := MapToString(map[string]interface{}{
		"a": 1,
		"b": "two",
		"c": nil,
	})
	assert.ElementsMatch(t, []string{"a", "b", "c"}, keys)
}

func TestGetClusterUID(t *testing.T) {
	t.Run("returns kube-system namespace UID", func(t *testing.T) {
		client := k8sfake.NewClientset(&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: "kube-system",
				UID:  types.UID("cluster-uid-123"),
			},
		})

		assert.Equal(t, "cluster-uid-123", GetClusterUID(client))
	})

	t.Run("returns empty string when kube-system cannot be fetched", func(t *testing.T) {
		client := k8sfake.NewClientset()

		assert.Equal(t, "", GetClusterUID(client))
	})
}

func TestAddCommandToChannel(t *testing.T) {
	type ctxKey struct{}

	cfg, err := config.NewOperatorConfig(
		config.CapabilitiesConfig{},
		utilsmetadata.ClusterConfig{AccountID: "acc-123"},
		&beUtils.Credentials{Account: "acc-123"},
		config.Config{},
	)
	require.NoError(t, err)

	ctx := context.WithValue(context.Background(), ctxKey{}, "ctx-value")
	jobs := make(chan Job, 1)
	pool, err := ants.NewPoolWithFunc(1, func(value interface{}) {
		jobs <- value.(Job)
	})
	require.NoError(t, err)
	defer pool.Release()

	cmd := &apis.Command{CommandName: CommandScanContainerProfile}
	before := time.Now()
	require.NoError(t, AddCommandToChannel(ctx, cfg, cmd, pool))

	select {
	case job := <-jobs:
		assert.Equal(t, "ctx-value", job.Context().Value(ctxKey{}))
		session := job.Obj()
		assert.Equal(t, "acc-123", session.CustomerGUID)
		assert.Same(t, cmd, session.Command)
		assert.NotEmpty(t, session.JobID)
		assert.WithinDuration(t, before, session.Timestamp, time.Second)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for job to be sent to worker pool")
	}
}

func TestGetParentIDForPod(t *testing.T) {
	t.Run("standalone pod resolves to pod wlid", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "standalone-pod",
				Namespace: "default",
			},
		}
		k8sAPI := NewK8sInterfaceFake(k8sfake.NewClientset(pod))

		wlid, err := GetParentIDForPod(k8sAPI, pod, "cluster-a")
		require.NoError(t, err)
		assert.Equal(t, "wlid://cluster-cluster-a/namespace-default/pod-standalone-pod", wlid)
	})

	t.Run("pod owned by replicaset resolves to replicaset wlid", func(t *testing.T) {
		ctx := context.Background()
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "api-pod",
				Namespace: "default",
				OwnerReferences: []metav1.OwnerReference{
					{
						APIVersion: "apps/v1",
						Kind:       "ReplicaSet",
						Name:       "api-rs",
						UID:        types.UID("rs-uid"),
					},
				},
			},
		}

		dynamicClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
		replicaSetGVR := schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "replicasets"}
		replicaSet := &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "apps/v1",
				"kind":       "ReplicaSet",
				"metadata": map[string]interface{}{
					"name":      "api-rs",
					"namespace": "default",
				},
			},
		}
		_, err := dynamicClient.Resource(replicaSetGVR).Namespace("default").Create(ctx, replicaSet, metav1.CreateOptions{})
		require.NoError(t, err)

		k8sAPI := &k8sinterface.KubernetesApi{
			KubernetesClient: k8sfake.NewClientset(pod),
			DynamicClient:    dynamicClient,
			Context:          ctx,
		}

		wlid, err := GetParentIDForPod(k8sAPI, pod, "cluster-a")
		require.NoError(t, err)
		assert.Equal(t, "wlid://cluster-cluster-a/namespace-default/replicaset-api-rs", wlid)
	})
}
