package remediators

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/apis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

// captureCreateDryRun records the DryRun option of the next create on the given
// resource; the fake tracker ignores server-side dry-run (it always persists),
// so the only reliable assertion is the option actually sent on the wire.
func captureCreateDryRun(client *k8sfake.Clientset, resource string, out *[]string) {
	client.PrependReactor("create", resource, func(action clienttesting.Action) (bool, runtime.Object, error) {
		*out = action.(clienttesting.CreateActionImpl).CreateOptions.DryRun
		return false, nil, nil // not handled: let the default tracker apply
	})
}

func captureDeleteDryRun(client *k8sfake.Clientset, resource string, out *[]string) {
	client.PrependReactor("delete", resource, func(action clienttesting.Action) (bool, runtime.Object, error) {
		*out = action.(clienttesting.DeleteActionImpl).DeleteOptions.DryRun
		return false, nil, nil
	})
}

func deploymentWithSelector(ns, name string, selector map[string]string) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: selector}},
	}
}

func TestQuarantinePlan(t *testing.T) {
	client := k8sfake.NewClientset(deploymentWithSelector("payments", "api", map[string]string{"app": "api"}))
	r := NewQuarantineRemediator(client)
	plan, err := r.Plan(context.Background(), Request{
		Target:     Target{Kind: "Deployment", Namespace: "payments", Name: "api"},
		Reason:     "C-0016",
		FindingRef: "workloadconfigurationscansummaries/payments/api",
	})
	require.NoError(t, err)
	assert.Equal(t, string(apis.OperatorActionQuarantine), plan.Action)
	assert.Equal(t, "Deployment/payments/api", plan.Target.String())

	np := decodeNP(t, plan.Patch)
	assert.Equal(t, "kubescape-quarantine-deployment-api", np.Name)
	assert.Equal(t, "payments", np.Namespace)
	assert.Equal(t, "true", np.Labels[LabelQuarantine])
	assert.Equal(t, "Deployment/payments/api", np.Annotations[AnnotationQuarantineTarget])
	assert.Equal(t, "C-0016", np.Annotations[AnnotationReason])
	assert.Equal(t, map[string]string{"app": "api"}, np.Spec.PodSelector.MatchLabels)
	assert.ElementsMatch(t, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}, np.Spec.PolicyTypes)
	assert.Empty(t, np.Spec.Ingress, "deny-all means no ingress rules")
	assert.Empty(t, np.Spec.Egress, "deny-all means no egress rules")
}

// A workload using set-based selectors (matchExpressions) must have that full
// selector carried into the NetworkPolicy, not silently dropped.
func TestQuarantinePlanPreservesMatchExpressions(t *testing.T) {
	expr := []metav1.LabelSelectorRequirement{{
		Key:      "tier",
		Operator: metav1.LabelSelectorOpIn,
		Values:   []string{"backend", "api"},
	}}
	deploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "api"},
		Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{
			MatchLabels:      map[string]string{"app": "api"},
			MatchExpressions: expr,
		}},
	}
	r := NewQuarantineRemediator(k8sfake.NewClientset(deploy))
	plan, err := r.Plan(context.Background(), Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}})
	require.NoError(t, err)

	np := decodeNP(t, plan.Patch)
	assert.Equal(t, map[string]string{"app": "api"}, np.Spec.PodSelector.MatchLabels)
	assert.Equal(t, expr, np.Spec.PodSelector.MatchExpressions, "set-based selector requirements must be preserved")
}

// NetworkPolicies only add up: a rule of another policy that selects the same pods
// stays in effect next to the deny-all policy, so the plan has to say so.
func TestQuarantinePlanNamesPoliciesThatStillAllowTraffic(t *testing.T) {
	policy := func(name string, podLabels map[string]string, spec networkingv1.NetworkPolicySpec) *networkingv1.NetworkPolicy {
		spec.PodSelector = metav1.LabelSelector{MatchLabels: podLabels}
		return &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: name}, Spec: spec}
	}
	ingress := []networkingv1.NetworkPolicyIngressRule{{}}
	egress := []networkingv1.NetworkPolicyEgressRule{{}}
	otherNamespace := policy("other-namespace", nil, networkingv1.NetworkPolicySpec{Ingress: ingress})
	otherNamespace.Namespace = "web"

	deploy := deploymentWithSelector("payments", "api", map[string]string{"app": "api"})
	deploy.Spec.Template.Labels = map[string]string{"app": "api", "tier": "backend"}
	req := Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}}

	client := k8sfake.NewClientset(deploy, otherNamespace,
		policy("default-deny", nil, networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}}),
		policy("other-pods", map[string]string{"app": "web"}, networkingv1.NetworkPolicySpec{Ingress: ingress}),
		policy("unused-egress", nil, networkingv1.NetworkPolicySpec{Egress: egress, PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}}),
	)
	plan, err := NewQuarantineRemediator(client).Plan(t.Context(), req)
	require.NoError(t, err)
	assert.NotContains(t, plan.Description, "other NetworkPolicies")

	for _, np := range []*networkingv1.NetworkPolicy{
		policy("allow-dns", nil, networkingv1.NetworkPolicySpec{Egress: egress}),
		policy("allow-backend", map[string]string{"tier": "backend"}, networkingv1.NetworkPolicySpec{Ingress: ingress}),
	} {
		_, err := client.NetworkingV1().NetworkPolicies("payments").Create(t.Context(), np, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	plan, err = NewQuarantineRemediator(client).Plan(t.Context(), req)
	require.NoError(t, err)
	assert.Contains(t, plan.Description, "NOT fully isolated: other NetworkPolicies still allow traffic for these pods: allow-backend, allow-dns")
}

// A running pod can have labels that its template does not show.
func TestQuarantinePlanChecksLabelsOfRunningPods(t *testing.T) {
	const podName = "statefulset.kubernetes.io/pod-name"
	selector := map[string]string{"app": "db"}
	client := k8sfake.NewClientset(
		&appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "db"},
			Spec: appsv1.StatefulSetSpec{
				Selector: &metav1.LabelSelector{MatchLabels: selector},
				Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: selector}},
			},
		},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "db-0", Labels: map[string]string{"app": "db", podName: "db-0"}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "web-0", Labels: map[string]string{"app": "web", podName: "web-0"}}},
	)
	for _, pod := range []string{"db-0", "web-0"} {
		_, err := client.NetworkingV1().NetworkPolicies("payments").Create(t.Context(), &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "allow-" + pod},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{podName: pod}},
				Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
			},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
	}

	plan, err := NewQuarantineRemediator(client).Plan(t.Context(), Request{Target: Target{Kind: "StatefulSet", Namespace: "payments", Name: "db"}})
	require.NoError(t, err)
	assert.Contains(t, plan.Description, "still allow traffic for these pods: allow-db-0")
	assert.NotContains(t, plan.Description, "allow-web-0")
}

// Apply replaces an earlier quarantine policy, so a rule somebody added to it does not stay.
func TestQuarantinePlanIgnoresThePolicyItReplaces(t *testing.T) {
	client := k8sfake.NewClientset(
		deploymentWithSelector("payments", "api", map[string]string{"app": "api"}),
		&networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "kubescape-quarantine-deployment-api"},
			Spec:       networkingv1.NetworkPolicySpec{Ingress: []networkingv1.NetworkPolicyIngressRule{{}}},
		},
	)
	plan, err := NewQuarantineRemediator(client).Plan(t.Context(), Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}})
	require.NoError(t, err)
	assert.NotContains(t, plan.Description, "NOT fully isolated")
}

func TestQuarantinePlanWithoutPermissionToListPolicies(t *testing.T) {
	client := k8sfake.NewClientset(deploymentWithSelector("payments", "api", map[string]string{"app": "api"}))
	client.PrependReactor("list", "networkpolicies", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("networkpolicies is forbidden")
	})
	plan, err := NewQuarantineRemediator(client).Plan(t.Context(), Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}})
	require.NoError(t, err, "the workload can still be quarantined")
	assert.Contains(t, plan.Description, "could not check whether other NetworkPolicies allow traffic for these pods: networkpolicies is forbidden")
}

func TestQuarantinePlanRequiresSelectorLabels(t *testing.T) {
	client := k8sfake.NewClientset(deploymentWithSelector("payments", "api", nil))
	r := NewQuarantineRemediator(client)
	_, err := r.Plan(context.Background(), Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no pod selector labels")
}

func TestQuarantinePlanUnsupportedKind(t *testing.T) {
	r := NewQuarantineRemediator(k8sfake.NewClientset())
	_, err := r.Plan(context.Background(), Request{Target: Target{Kind: "Service", Namespace: "payments", Name: "api"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported target kind")
}

func TestQuarantineApplyConfirm(t *testing.T) {
	client := k8sfake.NewClientset(deploymentWithSelector("payments", "api", map[string]string{"app": "api"}))
	var dryRun []string
	captureCreateDryRun(client, "networkpolicies", &dryRun)

	r := NewQuarantineRemediator(client)
	plan, err := r.Plan(context.Background(), Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}})
	require.NoError(t, err)

	res, err := r.Apply(context.Background(), plan, false)
	require.NoError(t, err)
	assert.False(t, res.DryRun)
	assert.True(t, res.Applied)
	assert.Empty(t, dryRun, "a confirmed apply must not request server-side dry-run")

	got, err := client.NetworkingV1().NetworkPolicies("payments").Get(context.Background(), "kubescape-quarantine-deployment-api", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"app": "api"}, got.Spec.PodSelector.MatchLabels)
	assert.ElementsMatch(t, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}, got.Spec.PolicyTypes)
}

func TestQuarantineApplyDryRun(t *testing.T) {
	client := k8sfake.NewClientset(deploymentWithSelector("payments", "api", map[string]string{"app": "api"}))
	var dryRun []string
	captureCreateDryRun(client, "networkpolicies", &dryRun)

	r := NewQuarantineRemediator(client)
	plan, err := r.Plan(context.Background(), Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}})
	require.NoError(t, err)

	res, err := r.Apply(context.Background(), plan, true)
	require.NoError(t, err)
	assert.True(t, res.DryRun)
	assert.False(t, res.Applied)
	assert.Equal(t, []string{metav1.DryRunAll}, dryRun, "a dry-run apply must request server-side dry-run")
}

func TestQuarantineApplyPodUsesPodLabels(t *testing.T) {
	client := k8sfake.NewClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "api-0", Labels: map[string]string{"app": "api", "pod-template-hash": "abc"}},
	})
	r := NewQuarantineRemediator(client)
	plan, err := r.Plan(context.Background(), Request{Target: Target{Kind: "Pod", Namespace: "payments", Name: "api-0"}})
	require.NoError(t, err)
	_, err = r.Apply(context.Background(), plan, false)
	require.NoError(t, err)

	got, err := client.NetworkingV1().NetworkPolicies("payments").Get(context.Background(), "kubescape-quarantine-pod-api-0", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"app": "api", "pod-template-hash": "abc"}, got.Spec.PodSelector.MatchLabels)
}

// A second quarantine on an already-isolated workload must succeed (idempotent).
func TestQuarantineApplyAlreadyExists(t *testing.T) {
	client := k8sfake.NewClientset(deploymentWithSelector("payments", "api", map[string]string{"app": "api"}))
	r := NewQuarantineRemediator(client)
	plan, err := r.Plan(context.Background(), Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}})
	require.NoError(t, err)

	_, err = r.Apply(context.Background(), plan, false)
	require.NoError(t, err)
	res, err := r.Apply(context.Background(), plan, false)
	require.NoError(t, err)
	assert.True(t, res.Applied)
}

// Re-quarantining after the workload's selector changed must reconcile the
// existing policy to the new selector, not leave the stale one in place (which
// would report success while the running pods stay unisolated).
func TestQuarantineApplyReconcilesSelectorDrift(t *testing.T) {
	client := k8sfake.NewClientset(deploymentWithSelector("payments", "api", map[string]string{"app": "api"}))
	r := NewQuarantineRemediator(client)

	plan, err := r.Plan(context.Background(), Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}})
	require.NoError(t, err)
	_, err = r.Apply(context.Background(), plan, false)
	require.NoError(t, err)

	// The workload is edited/redeployed with a new selector.
	_, err = client.AppsV1().Deployments("payments").Update(context.Background(),
		deploymentWithSelector("payments", "api", map[string]string{"app": "api", "track": "blue"}), metav1.UpdateOptions{})
	require.NoError(t, err)

	plan, err = r.Plan(context.Background(), Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}})
	require.NoError(t, err)
	res, err := r.Apply(context.Background(), plan, false)
	require.NoError(t, err)
	assert.True(t, res.Applied)

	got, err := client.NetworkingV1().NetworkPolicies("payments").Get(context.Background(), "kubescape-quarantine-deployment-api", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"app": "api", "track": "blue"}, got.Spec.PodSelector.MatchLabels,
		"an already-existing policy must be reconciled to the current selector")
}

// Reconciling an already-correct policy must issue the update as a server-side
// dry-run when dryRun is set, honoring the safe-by-default contract.
func TestQuarantineApplyReconcileHonorsDryRun(t *testing.T) {
	client := k8sfake.NewClientset(deploymentWithSelector("payments", "api", map[string]string{"app": "api"}))
	r := NewQuarantineRemediator(client)

	plan, err := r.Plan(context.Background(), Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}})
	require.NoError(t, err)
	_, err = r.Apply(context.Background(), plan, false)
	require.NoError(t, err)

	_, err = client.AppsV1().Deployments("payments").Update(context.Background(),
		deploymentWithSelector("payments", "api", map[string]string{"app": "api", "track": "blue"}), metav1.UpdateOptions{})
	require.NoError(t, err)

	var dryRun []string
	client.PrependReactor("update", "networkpolicies", func(action clienttesting.Action) (bool, runtime.Object, error) {
		dryRun = action.(clienttesting.UpdateActionImpl).UpdateOptions.DryRun
		return false, nil, nil
	})

	plan, err = r.Plan(context.Background(), Request{Target: Target{Kind: "Deployment", Namespace: "payments", Name: "api"}})
	require.NoError(t, err)
	res, err := r.Apply(context.Background(), plan, true)
	require.NoError(t, err)
	assert.True(t, res.DryRun)
	assert.False(t, res.Applied)
	assert.Equal(t, []string{metav1.DryRunAll}, dryRun, "a dry-run reconcile must request server-side dry-run")
}

func TestQuarantineRevert(t *testing.T) {
	existing := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "kubescape-quarantine-deployment-api", Labels: map[string]string{LabelQuarantine: "true"}},
	}
	client := k8sfake.NewClientset(existing)
	r := NewQuarantineRemediator(client)

	res, err := r.Revert(context.Background(), Target{Kind: "Deployment", Namespace: "payments", Name: "api"}, false)
	require.NoError(t, err)
	assert.True(t, res.Applied)
	assert.Equal(t, string(apis.OperatorActionRevert), res.Action)

	_, err = client.NetworkingV1().NetworkPolicies("payments").Get(context.Background(), "kubescape-quarantine-deployment-api", metav1.GetOptions{})
	assert.Error(t, err, "the quarantine NetworkPolicy must be deleted")
}

// Reverting a target that was never quarantined is a no-op success.
func TestQuarantineRevertNotFound(t *testing.T) {
	r := NewQuarantineRemediator(k8sfake.NewClientset())
	res, err := r.Revert(context.Background(), Target{Kind: "Deployment", Namespace: "payments", Name: "api"}, false)
	require.NoError(t, err)
	assert.False(t, res.Applied, "nothing to revert")
	assert.Contains(t, res.Description, "nothing to revert")
}

func TestQuarantineRevertDryRun(t *testing.T) {
	existing := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "kubescape-quarantine-deployment-api"},
	}
	client := k8sfake.NewClientset(existing)
	var dryRun []string
	captureDeleteDryRun(client, "networkpolicies", &dryRun)
	r := NewQuarantineRemediator(client)

	res, err := r.Revert(context.Background(), Target{Kind: "Deployment", Namespace: "payments", Name: "api"}, true)
	require.NoError(t, err)
	assert.True(t, res.DryRun)
	assert.False(t, res.Applied)
	assert.Equal(t, []string{metav1.DryRunAll}, dryRun, "a dry-run revert must request server-side dry-run")
}

func TestQuarantineNPNameTruncation(t *testing.T) {
	long := strings.Repeat("a", 300)
	name := quarantineNPName(Target{Kind: "Deployment", Namespace: "payments", Name: long})
	assert.LessOrEqual(t, len(name), maxNameLen)
	assert.True(t, strings.HasPrefix(name, quarantineNPPrefix))
}

// Different kinds sharing a name must not collide on the same NetworkPolicy,
// otherwise reverting one target would delete another's policy.
func TestQuarantineNPNameUniquePerKind(t *testing.T) {
	deploy := quarantineNPName(Target{Kind: "Deployment", Namespace: "payments", Name: "api"})
	sts := quarantineNPName(Target{Kind: "StatefulSet", Namespace: "payments", Name: "api"})
	assert.NotEqual(t, deploy, sts)
	assert.Equal(t, "kubescape-quarantine-deployment-api", deploy)
}

func decodeNP(t *testing.T, body string) *networkingv1.NetworkPolicy {
	t.Helper()
	var np networkingv1.NetworkPolicy
	require.NoError(t, json.Unmarshal([]byte(body), &np))
	return &np
}

func TestQuarantinePlanStatefulSetAndDaemonSet(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name         string
		kind         string
		targetName   string
		client       *k8sfake.Clientset
		wantSelector map[string]string
		wantNPName   string
	}{
		{
			name:       "StatefulSet",
			kind:       "StatefulSet",
			targetName: "db",
			client: k8sfake.NewClientset(&appsv1.StatefulSet{
				ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "db"},
				Spec:       appsv1.StatefulSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}},
			}),
			wantSelector: map[string]string{"app": "db"},
			wantNPName:   "kubescape-quarantine-statefulset-db",
		},
		{
			name:       "DaemonSet",
			kind:       "DaemonSet",
			targetName: "agent",
			client: k8sfake.NewClientset(&appsv1.DaemonSet{
				ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "agent"},
				Spec:       appsv1.DaemonSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "agent"}}},
			}),
			wantSelector: map[string]string{"app": "agent"},
			wantNPName:   "kubescape-quarantine-daemonset-agent",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := NewQuarantineRemediator(tc.client)
			plan, err := r.Plan(ctx, Request{Target: Target{Kind: tc.kind, Namespace: "payments", Name: tc.targetName}})
			require.NoError(t, err)

			np := decodeNP(t, plan.Patch)
			assert.Equal(t, tc.wantNPName, np.Name)
			assert.Equal(t, tc.wantSelector, np.Spec.PodSelector.MatchLabels)
		})
	}
}
