package utils

import (
	"context"
	"fmt"
	"testing"

	"github.com/armosec/armoapi-go/apis"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	spdxv1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	kssfake "github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestSkipContainerProfile(t *testing.T) {
	tests := []struct {
		annotations map[string]string
		name        string
		wantSkip    bool
		expectedErr error
	}{
		{
			name: "status is empty",
			annotations: map[string]string{
				helpersv1.CompletionMetadataKey: "complete",
				helpersv1.StatusMetadataKey:     "",
				helpersv1.WlidMetadataKey:       "wlid",
				helpersv1.InstanceIDMetadataKey: "instanceID",
			},
			wantSkip: false,
		},
		{
			name: "status is Ready",
			annotations: map[string]string{
				helpersv1.CompletionMetadataKey: "complete",
				helpersv1.StatusMetadataKey:     helpersv1.Learning,
				helpersv1.WlidMetadataKey:       "wlid",
				helpersv1.InstanceIDMetadataKey: "instanceID",
			},
			wantSkip: false,
		},
		{
			name: "partial AP",
			annotations: map[string]string{
				helpersv1.CompletionMetadataKey: "partial",
				helpersv1.StatusMetadataKey:     helpersv1.Learning,
				helpersv1.WlidMetadataKey:       "wlid",
				helpersv1.InstanceIDMetadataKey: "instanceID",
			},
			wantSkip: false,
		},
		{
			name: "invalid completion status",
			annotations: map[string]string{
				helpersv1.CompletionMetadataKey: "invalid",
				helpersv1.StatusMetadataKey:     helpersv1.Learning,
				helpersv1.WlidMetadataKey:       "wlid",
				helpersv1.InstanceIDMetadataKey: "instanceID",
			},
			wantSkip: false,
		},
		{
			name: "missing completion status",
			annotations: map[string]string{
				helpersv1.StatusMetadataKey:     helpersv1.Learning,
				helpersv1.WlidMetadataKey:       "wlid",
				helpersv1.InstanceIDMetadataKey: "instanceID",
			},
			wantSkip: false,
		},
		{
			name: "status is Completed",
			annotations: map[string]string{
				helpersv1.CompletionMetadataKey: "complete",
				helpersv1.StatusMetadataKey:     helpersv1.Completed,
				helpersv1.WlidMetadataKey:       "wlid",
				helpersv1.InstanceIDMetadataKey: "instanceID",
			},
			wantSkip: false,
		},
		{
			name: "status is not recognized",
			annotations: map[string]string{
				helpersv1.CompletionMetadataKey: "complete",
				helpersv1.StatusMetadataKey:     "NotRecognized",
			},
			wantSkip:    true,
			expectedErr: fmt.Errorf("invalid status"),
		},
		{
			name:        "no annotations",
			annotations: map[string]string{},
			wantSkip:    true,
			expectedErr: fmt.Errorf("no annotations"),
		},
		{
			name: "missing instance WLID annotation",
			annotations: map[string]string{
				helpersv1.CompletionMetadataKey: "complete",
				helpersv1.StatusMetadataKey:     helpersv1.Learning,
				helpersv1.InstanceIDMetadataKey: "instanceID",
			},
			wantSkip:    true,
			expectedErr: fmt.Errorf("missing WLID annotation"),
		},
		{
			name: "missing instance ID annotation",
			annotations: map[string]string{
				helpersv1.CompletionMetadataKey: "complete",
				helpersv1.StatusMetadataKey:     helpersv1.Learning,
				helpersv1.WlidMetadataKey:       "wlid",
			},
			wantSkip:    true,
			expectedErr: fmt.Errorf("missing InstanceID annotation"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotSkip, err := SkipContainerProfile(tt.annotations)
			assert.Equal(t, tt.wantSkip, gotSkip)
			assert.Equal(t, tt.expectedErr, err)
		})
	}
}

func TestHostNodeFromWlid(t *testing.T) {
	tests := []struct {
		name     string
		wlid     string
		wantNode string
		wantOK   bool
	}{
		{name: "host", wlid: "wlid://cluster-unknown/namespace-host/host-worker-1", wantNode: "worker-1", wantOK: true},
		{name: "deployment in a namespace called host", wlid: "wlid://cluster-c/namespace-host/deployment-nginx"},
		{name: "host kind outside the host namespace", wlid: "wlid://cluster-c/namespace-default/host-worker-1"},
		{name: "no node name", wlid: "wlid://cluster-c/namespace-host/host-"},
		{name: "deployment", wlid: "wlid://cluster-c/namespace-default/deployment-nginx"},
		{name: "empty", wlid: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node, ok := HostNodeFromWlid(tt.wlid)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantNode, node)
		})
	}
}

func TestContainerProfileFilterNamespace(t *testing.T) {
	// node-agent stores the host profile in its own namespace; the host is filtered as "host".
	assert.Equal(t, HostNamespace, ContainerProfileFilterNamespace("wlid://cluster-unknown/namespace-host/host-worker-1", "kubescape"))
	assert.Equal(t, "payments", ContainerProfileFilterNamespace("wlid://cluster-c/namespace-payments/deployment-api", "payments"))
	assert.Equal(t, "", ContainerProfileFilterNamespace("wlid://cluster-c/namespace-payments/deployment-api", ""))
}

func TestIsHostContainerProfile(t *testing.T) {
	hostWLID := "wlid://cluster-unknown/namespace-host/host-worker-1"
	node, ok := IsHostContainerProfile(&spdxv1beta1.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{
			Annotations: map[string]string{helpersv1.WlidMetadataKey: hostWLID},
			Labels:      map[string]string{helpersv1.RelatedKindMetadataKey: "Node"},
		},
	})
	assert.True(t, ok)
	assert.Equal(t, "worker-1", node)

	// Host-shaped WLID with non-Node or missing kind must not be treated as a host profile.
	for _, kind := range []string{"", "CronJob", "Deployment", "Pod"} {
		_, ok := IsHostContainerProfile(&spdxv1beta1.ContainerProfile{
			ObjectMeta: metav1.ObjectMeta{
				Annotations: map[string]string{helpersv1.WlidMetadataKey: hostWLID},
				Labels:      map[string]string{helpersv1.RelatedKindMetadataKey: kind},
			},
		})
		assert.False(t, ok, "kind=%q must not match host profile", kind)
	}
	_, ok = IsHostContainerProfile(nil)
	assert.False(t, ok)
}

func TestIsHostContainerProfileArgs(t *testing.T) {
	hostWLID := "wlid://cluster-unknown/namespace-host/host-worker-1"
	assert.True(t, IsHostContainerProfileArgs(hostWLID, map[string]interface{}{ArgsKind: "Node"}, false))
	assert.True(t, IsHostContainerProfileArgs(hostWLID, map[string]interface{}{}, false))
	assert.False(t, IsHostContainerProfileArgs(hostWLID, map[string]interface{}{ArgsKind: ""}, false))
	assert.False(t, IsHostContainerProfileArgs(hostWLID, map[string]interface{}{ArgsKind: "CronJob"}, false))
	assert.False(t, IsHostContainerProfileArgs(hostWLID, map[string]interface{}{ArgsKind: 123}, false))
	assert.False(t, IsHostContainerProfileArgs(hostWLID, map[string]interface{}{ArgsKind: "Node"}, true))
	assert.False(t, IsHostContainerProfileArgs(hostWLID, map[string]interface{}{}, true))
	assert.False(t, IsHostContainerProfileArgs("wlid://cluster-c/namespace-payments/deployment-api", map[string]interface{}{ArgsKind: "Node"}, false))
}

func TestGetContainerProfileForRelevancyScan(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name        string
		profile     *spdxv1beta1.ContainerProfile
		slug        string
		namespace   string
		wantProfile bool
	}{
		{
			name: "returns profile with valid annotations",
			profile: &spdxv1beta1.ContainerProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "profile-1",
					Namespace: "payments",
					Annotations: map[string]string{
						helpersv1.StatusMetadataKey:     helpersv1.Learning,
						helpersv1.InstanceIDMetadataKey: "instance-id",
						helpersv1.WlidMetadataKey:       "wlid://cluster-c/namespace-payments/deployment-api",
					},
				},
			},
			slug:        "profile-1",
			namespace:   "payments",
			wantProfile: true,
		},
		{
			name: "skips profile with report series annotation",
			profile: &spdxv1beta1.ContainerProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "profile-ts",
					Namespace: "payments",
					Annotations: map[string]string{
						helpersv1.StatusMetadataKey:         helpersv1.Learning,
						helpersv1.InstanceIDMetadataKey:     "instance-id",
						helpersv1.WlidMetadataKey:           "wlid://cluster-c/namespace-payments/deployment-api",
						helpersv1.ReportSeriesIdMetadataKey: "series-id",
					},
				},
			},
			slug:      "profile-ts",
			namespace: "payments",
		},
		{
			name: "skips profile with invalid status",
			profile: &spdxv1beta1.ContainerProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "profile-invalid-status",
					Namespace: "payments",
					Annotations: map[string]string{
						helpersv1.StatusMetadataKey:     "unknown",
						helpersv1.InstanceIDMetadataKey: "instance-id",
						helpersv1.WlidMetadataKey:       "wlid://cluster-c/namespace-payments/deployment-api",
					},
				},
			},
			slug:      "profile-invalid-status",
			namespace: "payments",
		},
		{
			name: "skips profile missing InstanceID annotation",
			profile: &spdxv1beta1.ContainerProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "profile-missing-instance-id",
					Namespace: "payments",
					Annotations: map[string]string{
						helpersv1.StatusMetadataKey: helpersv1.Learning,
						helpersv1.WlidMetadataKey:   "wlid://cluster-c/namespace-payments/deployment-api",
					},
				},
			},
			slug:      "profile-missing-instance-id",
			namespace: "payments",
		},
		{
			name: "skips profile missing WLID annotation",
			profile: &spdxv1beta1.ContainerProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "profile-missing-wlid",
					Namespace: "payments",
					Annotations: map[string]string{
						helpersv1.StatusMetadataKey:     helpersv1.Learning,
						helpersv1.InstanceIDMetadataKey: "instance-id",
					},
				},
			},
			slug:      "profile-missing-wlid",
			namespace: "payments",
		},
		{
			name:      "returns nil when profile does not exist",
			slug:      "missing-profile",
			namespace: "payments",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := kssfake.NewSimpleClientset()
			if tt.profile != nil {
				_, err := client.SpdxV1beta1().ContainerProfiles(tt.profile.Namespace).Create(ctx, tt.profile, metav1.CreateOptions{})
				require.NoError(t, err)
			}

			got := GetContainerProfileForRelevancyScan(ctx, client, tt.slug, tt.namespace)
			if !tt.wantProfile {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tt.profile.Name, got.Name)
			assert.Equal(t, tt.profile.Namespace, got.Namespace)
			assert.Equal(t, tt.profile.Annotations, got.Annotations)
		})
	}
}

func TestGetContainerProfileScanCommand(t *testing.T) {
	profile := &spdxv1beta1.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "profile-1",
			Namespace: "payments",
			Annotations: map[string]string{
				helpersv1.WlidMetadataKey: "wlid://cluster-c/namespace-payments/deployment-api",
			},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api-pod",
			Namespace: "payments",
		},
	}

	cmd := GetContainerProfileScanCommand(profile, pod)
	require.NotNil(t, cmd)
	assert.Equal(t, "wlid://cluster-c/namespace-payments/deployment-api", cmd.Wlid)
	assert.Equal(t, apis.NotificationPolicyType(CommandScanContainerProfile), cmd.CommandName)
	assert.Equal(t, "profile-1", cmd.Args[ArgsName])
	assert.Equal(t, "payments", cmd.Args[ArgsNamespace])
	assert.Equal(t, "", cmd.Args[ArgsKind])
	assert.Same(t, pod, cmd.Args[ArgsPod])

	profile.Labels = map[string]string{helpersv1.RelatedKindMetadataKey: "CronJob"}
	assert.Equal(t, "CronJob", GetContainerProfileScanCommand(profile, pod).Args[ArgsKind])
}
