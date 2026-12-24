package mainhandler

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/armosec/armoapi-go/apis"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/k8sinterface"
	utilsapisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	utilsmetav1 "github.com/kubescape/opa-utils/httpserver/meta/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// cronJobSetupFiles hold the scheduled vulnerability scan and posture scan
// setup, which used to have a copy each of the code below.
var cronJobSetupFiles = []string{"cronjobhandler.go", "kubescapehandlerhelper.go"}

// cronJobSetupFacts records, per function in cronJobSetupFiles, which shared
// setup steps it performs and which functions it calls.
type cronJobSetupFacts struct {
	createsConfigMap    map[string]int // ConfigMaps(...).Create(...) calls
	setsVolumeConfigMap map[string]int // assignments to <volume>.ConfigMap.Name
	calls               map[string]map[string]bool
}

func parseCronJobSetup(t *testing.T) cronJobSetupFacts {
	t.Helper()
	facts := cronJobSetupFacts{
		createsConfigMap:    map[string]int{},
		setsVolumeConfigMap: map[string]int{},
		calls:               map[string]map[string]bool{},
	}
	fset := token.NewFileSet()
	for _, name := range cronJobSetupFiles {
		file, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			fnName := fn.Name.Name
			facts.calls[fnName] = map[string]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					switch fun := n.Fun.(type) {
					case *ast.Ident:
						facts.calls[fnName][fun.Name] = true
					case *ast.SelectorExpr:
						if fun.Sel.Name == "Create" && isCallTo(fun.X, "ConfigMaps") {
							facts.createsConfigMap[fnName]++
						}
					}
				case *ast.AssignStmt:
					for _, lhs := range n.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Name" && isField(sel.X, "ConfigMap") {
							facts.setsVolumeConfigMap[fnName]++
						}
					}
				}
				return true
			})
		}
	}
	return facts
}

func isCallTo(expr ast.Expr, method string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == method
}

func isField(expr ast.Expr, field string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == field
}

// TestCronJobSetupHasOneCopy checks that scheduled vulnerability scans and
// posture scans create the request ConfigMap and fill in the CronJob with the
// same code. It looks at the syntax tree, not at the source text, so renaming
// a variable does not break it, and a second copy is caught however it is
// spelled.
func TestCronJobSetupHasOneCopy(t *testing.T) {
	facts := parseCronJobSetup(t)

	assert.Equal(t, map[string]int{"createRequestConfigMap": 1}, facts.createsConfigMap,
		"only createRequestConfigMap may create the request ConfigMap")
	assert.Equal(t, map[string]int{"setCronJobNameAndSchedule": 1}, facts.setsVolumeConfigMap,
		"only setCronJobNameAndSchedule may point the request volume at its ConfigMap")

	for _, caller := range []string{"createConfigMapForTriggerRequest", "createTriggerRequestConfigMap"} {
		assert.True(t, facts.calls[caller]["createRequestConfigMap"], "%s must use createRequestConfigMap", caller)
	}
	for _, caller := range []string{"setCronJobForTriggerRequest", "setCronJobTemplate"} {
		assert.True(t, facts.calls[caller]["setCronJobNameAndSchedule"], "%s must use setCronJobNameAndSchedule", caller)
	}
}

// cronJobWithRequestVolume is a CronJob template with the request volume and
// no pod template annotations or labels.
func cronJobWithRequestVolume() *batchv1.CronJob {
	cronJob := &batchv1.CronJob{}
	cronJob.Spec.Schedule = "0 0 * * *"
	cronJob.Spec.JobTemplate.Spec.Template.Spec.Volumes = []corev1.Volume{
		{Name: "other", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "keep"}}}},
		{Name: requestVolumeName, VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{}}},
	}
	return cronJob
}

func TestScheduledScanCronJobFields(t *testing.T) {
	tests := []struct {
		name            string
		set             func(cronJob *batchv1.CronJob, schedule string)
		wantAnnotations map[string]string
	}{
		{
			name: "vulnerability scan",
			set: func(cronJob *batchv1.CronJob, schedule string) {
				setCronJobForTriggerRequest(cronJob, "vuln-scan", schedule, "job-1")
			},
			wantAnnotations: map[string]string{
				armotypes.CronJobTemplateAnnotationArmoCloudJobIDKeyDeprecated: "job-1",
				armotypes.CronJobTemplateAnnotationJobIDKey:                    "job-1",
			},
		},
		{
			name: "posture scan",
			set: func(cronJob *batchv1.CronJob, schedule string) {
				hostScanner := true
				setCronJobTemplate(cronJob, "vuln-scan", schedule, "job-1", "nsa", utilsapisv1.KindFramework, &hostScanner)
			},
			wantAnnotations: map[string]string{
				armotypes.CronJobTemplateAnnotationArmoJobIDKeyDeprecated: "job-1",
				"armo.framework": "nsa",
				armotypes.CronJobTemplateAnnotationHostScannerKey: "true",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cronJob := cronJobWithRequestVolume()
			tt.set(cronJob, "*/30 * * * *")

			assert.Equal(t, "vuln-scan", cronJob.Name)
			assert.Equal(t, "*/30 * * * *", cronJob.Spec.Schedule)
			assert.Equal(t, map[string]string{"app": "vuln-scan"}, cronJob.Labels)
			volumes := cronJob.Spec.JobTemplate.Spec.Template.Spec.Volumes
			assert.Equal(t, "keep", volumes[0].ConfigMap.Name, "only the request volume is renamed")
			assert.Equal(t, "vuln-scan", volumes[1].ConfigMap.Name)
			assert.Equal(t, tt.wantAnnotations, cronJob.Spec.JobTemplate.Spec.Template.Annotations)

			// An empty schedule keeps the template's.
			cronJob = cronJobWithRequestVolume()
			tt.set(cronJob, "")
			assert.Equal(t, "0 0 * * *", cronJob.Spec.Schedule)
		})
	}
}

func TestScheduledScanRequestConfigMap(t *testing.T) {
	scanRequest := &utilsmetav1.PostScanRequest{TargetType: utilsapisv1.KindFramework, TargetNames: []string{"nsa"}}
	tests := []struct {
		name     string
		create   func(api *k8sinterface.KubernetesApi) error
		wantBody func(t *testing.T, body string)
	}{
		{
			name: "vulnerability scan",
			create: func(api *k8sinterface.KubernetesApi) error {
				return createConfigMapForTriggerRequest(api, "kubescape", "scan-1", &apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeScanImages}}})
			},
			wantBody: func(t *testing.T, body string) {
				var got apis.Commands
				require.NoError(t, json.Unmarshal([]byte(body), &got))
				require.Len(t, got.Commands, 1)
				assert.Equal(t, apis.TypeScanImages, got.Commands[0].CommandName)
			},
		},
		{
			name: "posture scan",
			create: func(api *k8sinterface.KubernetesApi) error {
				return createTriggerRequestConfigMap(api, "kubescape", "scan-1", scanRequest)
			},
			wantBody: func(t *testing.T, body string) {
				want, err := wrapRequestWithCommand(scanRequest)
				require.NoError(t, err)
				assert.JSONEq(t, string(want), body)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := fake.NewSimpleClientset()
			require.NoError(t, tt.create(&k8sinterface.KubernetesApi{KubernetesClient: client}))

			cm, err := client.CoreV1().ConfigMaps("kubescape").Get(context.Background(), "scan-1", metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, map[string]string{"app": "scan-1"}, cm.Labels)
			require.Len(t, cm.Data, 1)
			tt.wantBody(t, cm.Data[requestBodyFile])
		})
	}
}
