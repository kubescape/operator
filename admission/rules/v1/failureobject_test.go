package rules

import (
	"testing"

	apitypes "github.com/armosec/armoapi-go/armotypes"
	"github.com/stretchr/testify/assert"
)

func TestGenericRuleFailureAccessors(t *testing.T) {
	failure := &GenericRuleFailure{RuleID: "R0001"}

	baseAlert := apitypes.BaseRuntimeAlert{
		AlertName: "unexpected-process",
		Severity:  8,
	}
	processTree := apitypes.ProcessTree{
		UniqueID:    42,
		ContainerID: "container-1",
	}
	ruleAlert := apitypes.RuleAlert{
		RuleDescription: "unexpected process",
	}
	admissionAlert := apitypes.AdmissionAlert{
		RequestNamespace: "default",
		ObjectName:       "api-pod",
		Subresource:      "exec",
	}
	k8sDetails := apitypes.RuntimeAlertK8sDetails{
		ClusterName:       "cluster-a",
		WorkloadKind:      "Deployment",
		WorkloadNamespace: "default",
		WorkloadName:      "api",
		PodName:           "api-pod",
		PodNamespace:      "default",
		NodeName:          "worker-1",
	}

	failure.SetBaseRuntimeAlert(baseAlert)
	failure.SetRuntimeProcessDetails(processTree)
	failure.SetRuleAlert(ruleAlert)
	failure.SetAdmissionsAlert(admissionAlert)
	failure.SetRuntimeAlertK8sDetails(k8sDetails)

	assert.Equal(t, baseAlert, failure.GetBaseRuntimeAlert())
	assert.Equal(t, processTree, failure.GetRuntimeProcessDetails())
	assert.Equal(t, ruleAlert, failure.GetRuleAlert())
	assert.Equal(t, admissionAlert, failure.GetAdmissionsAlert())
	assert.Equal(t, k8sDetails, failure.GetRuntimeAlertK8sDetails())
	assert.Equal(t, "R0001", failure.GetRuleId())
}

func TestGenericRuleFailureSetWorkloadDetails(t *testing.T) {
	t.Run("sets workload details from wlid and preserves unrelated fields", func(t *testing.T) {
		failure := &GenericRuleFailure{
			RuntimeAlertK8sDetails: apitypes.RuntimeAlertK8sDetails{
				ClusterUID:   "cluster-uid-1",
				PodName:      "api-pod",
				PodNamespace: "payments",
				NodeName:     "worker-1",
				Image:        "registry.example.com/api:1.0",
			},
		}

		failure.SetWorkloadDetails("wlid://cluster-prod/namespace-payments/deployment-api")

		details := failure.GetRuntimeAlertK8sDetails()
		assert.Equal(t, "prod", details.ClusterName)
		assert.Equal(t, "Deployment", details.WorkloadKind)
		assert.Equal(t, "payments", details.WorkloadNamespace)
		assert.Equal(t, "api", details.WorkloadName)
		assert.Equal(t, "cluster-uid-1", details.ClusterUID)
		assert.Equal(t, "api-pod", details.PodName)
		assert.Equal(t, "payments", details.PodNamespace)
		assert.Equal(t, "worker-1", details.NodeName)
		assert.Equal(t, "registry.example.com/api:1.0", details.Image)
	})

	t.Run("empty wlid leaves existing workload details unchanged", func(t *testing.T) {
		existing := apitypes.RuntimeAlertK8sDetails{
			ClusterName:       "cluster-existing",
			WorkloadKind:      "StatefulSet",
			WorkloadNamespace: "db",
			WorkloadName:      "postgres",
			PodName:           "postgres-0",
			PodNamespace:      "db",
		}
		failure := &GenericRuleFailure{RuntimeAlertK8sDetails: existing}

		failure.SetWorkloadDetails("")

		assert.Equal(t, existing, failure.GetRuntimeAlertK8sDetails())
	})
}
