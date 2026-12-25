package mainhandler

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"strings"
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

// The rules that problems checks.
const (
	onlyHelperCreates        = "only createRequestConfigMap may create the request ConfigMap"
	onlyHelperSetsVolume     = "only setCronJobNameAndSchedule may point the request volume at its ConfigMap"
	onlyHelpersNameConfigMap = "only the shared helpers may use ConfigMap and ConfigMapVolumeSource"
)

// cronJobSetupFacts records, per function in cronJobSetupFiles, which shared
// setup steps it performs and which functions it calls.
type cronJobSetupFacts struct {
	createsConfigMap    map[string]int // ConfigMaps(...).Create(...) calls
	setsVolumeConfigMap map[string]int // assignments to <volume>.ConfigMap.Name
	namesConfigMap      map[string]int // uses of the names ConfigMap and ConfigMapVolumeSource
	calls               map[string]map[string]bool
}

// parseCronJobSetup reads the files from disk, except those that have their
// content in sources.
func parseCronJobSetup(t *testing.T, sources map[string]string) cronJobSetupFacts {
	t.Helper()
	facts := cronJobSetupFacts{
		createsConfigMap:    map[string]int{},
		setsVolumeConfigMap: map[string]int{},
		namesConfigMap:      map[string]int{},
		calls:               map[string]map[string]bool{},
	}
	fset := token.NewFileSet()
	for _, name := range cronJobSetupFiles {
		var src any
		if content, ok := sources[name]; ok {
			src = content
		}
		file, err := parser.ParseFile(fset, name, src, 0)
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
				case *ast.Ident:
					if n.Name == "ConfigMap" || n.Name == "ConfigMapVolumeSource" {
						facts.namesConfigMap[fnName]++
					}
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

// problems describes the code that does a shared setup step on its own. The
// helpers are the only functions that need to name the ConfigMap type or the
// ConfigMap of a volume. So a copy that stores the client or the volume source
// in a variable is found too, as long as it uses one of these names. A copy in
// another file is not found.
func (f cronJobSetupFacts) problems() []string {
	var problems []string
	expect := func(want, got map[string]int, message string) {
		if !maps.Equal(want, got) {
			problems = append(problems, fmt.Sprintf("%s: want %v, got %v", message, want, got))
		}
	}
	expect(map[string]int{"createRequestConfigMap": 1}, f.createsConfigMap,
		onlyHelperCreates)
	expect(map[string]int{"setCronJobNameAndSchedule": 1}, f.setsVolumeConfigMap,
		onlyHelperSetsVolume)
	expect(map[string]int{"createRequestConfigMap": 1, "setCronJobNameAndSchedule": 1}, f.namesConfigMap,
		onlyHelpersNameConfigMap)

	for _, use := range []struct{ caller, helper string }{
		{"createConfigMapForTriggerRequest", "createRequestConfigMap"},
		{"createTriggerRequestConfigMap", "createRequestConfigMap"},
		{"setCronJobForTriggerRequest", "setCronJobNameAndSchedule"},
		{"setCronJobTemplate", "setCronJobNameAndSchedule"},
	} {
		if !f.calls[use.caller][use.helper] {
			problems = append(problems, use.caller+" must use "+use.helper)
		}
	}
	return problems
}

// TestCronJobSetupHasOneCopy checks that scheduled vulnerability scans and
// posture scans create the request ConfigMap and fill in the CronJob with the
// same code. It looks at the syntax tree, not at the source text, so renaming
// a variable does not break it.
func TestCronJobSetupHasOneCopy(t *testing.T) {
	assert.Empty(t, parseCronJobSetup(t, nil).problems())
}

// TestCronJobSetupFindsCopies adds a second copy next to the call of the shared
// helper and checks that it is found.
func TestCronJobSetupFindsCopies(t *testing.T) {
	const (
		file       = "cronjobhandler.go"
		createCall = "	return createRequestConfigMap(k8sAPI, namespace, name, reqByte)\n"
		setCall    = "	setCronJobNameAndSchedule(jobTemplateObj, name, schedule)\n"
		volumes    = "jobTemplateObj.Spec.JobTemplate.Spec.Template.Spec.Volumes"
	)
	content, err := os.ReadFile(file)
	require.NoError(t, err)

	tests := []struct {
		name string
		call string
		copy string
		rule string // the rule that finds the copy
	}{
		{
			name: "ConfigMap created directly",
			call: createCall,
			copy: "k8sAPI.KubernetesClient.CoreV1().ConfigMaps(namespace).Create(context.Background(), nil, metav1.CreateOptions{})",
			rule: onlyHelperCreates,
		},
		{
			name: "ConfigMap created with a stored client",
			call: createCall,
			copy: "cms := k8sAPI.KubernetesClient.CoreV1().ConfigMaps(namespace); cms.Create(context.Background(), &corev1.ConfigMap{}, metav1.CreateOptions{})",
			rule: onlyHelpersNameConfigMap,
		},
		{
			name: "volume changed directly",
			call: setCall,
			copy: volumes + "[0].ConfigMap.Name = name",
			rule: onlyHelperSetsVolume,
		},
		{
			name: "volume changed through an alias",
			call: setCall,
			copy: "source := " + volumes + "[0].ConfigMap; source.Name = name",
			rule: onlyHelpersNameConfigMap,
		},
		{
			name: "volume source replaced",
			call: setCall,
			copy: volumes + "[0].VolumeSource = corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{}}",
			rule: onlyHelpersNameConfigMap,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, 1, strings.Count(string(content), tt.call))
			mutated := strings.Replace(string(content), tt.call, "	"+tt.copy+"\n"+tt.call, 1)
			problems := parseCronJobSetup(t, map[string]string{file: mutated}).problems()
			assert.Contains(t, strings.Join(problems, "\n"), tt.rule)
		})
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
