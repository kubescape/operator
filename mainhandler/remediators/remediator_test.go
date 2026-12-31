package remediators

import (
	"testing"

	"github.com/armosec/armoapi-go/apis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8sfake "k8s.io/client-go/kubernetes/fake"
)

func TestTargetString(t *testing.T) {
	tests := []struct {
		name   string
		target Target
		want   string
	}{
		{
			name:   "namespaced",
			target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"},
			want:   "Deployment/payments/api",
		},
		{
			name:   "cluster-scoped",
			target: Target{Kind: "Node", Name: "worker-1"},
			want:   "Node/worker-1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.target.String())
		})
	}
}

func TestNewRegistryRegistersAllRemediators(t *testing.T) {
	registry := NewRegistry(k8sfake.NewClientset())
	require.Len(t, registry, 4)
	assert.IsType(t, &AnnotateRemediator{}, registry[apis.OperatorActionAnnotate])
	assert.IsType(t, &QuarantineRemediator{}, registry[apis.OperatorActionQuarantine])
	assert.IsType(t, &PatchRemediator{}, registry[apis.OperatorActionPatch])
	assert.IsType(t, &CordonRemediator{}, registry[apis.OperatorActionCordon])
}
