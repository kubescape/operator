package nodeagentautoscaler

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

func TestFormatMemory(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "200Mi",
			input:    "200Mi",
			expected: "200Mi",
		},
		{
			name:     "1Gi",
			input:    "1Gi",
			expected: "1Gi",
		},
		{
			name:     "1536Mi stays as Mi (preserves precision)",
			input:    "1536Mi",
			expected: "1536Mi", // Not an exact Gi multiple, so keeps Mi to preserve precision
		},
		{
			name:     "2Gi",
			input:    "2Gi",
			expected: "2Gi",
		},
		{
			name:     "bytes to Mi",
			input:    "661196472", // ~630Mi
			expected: "630Mi",
		},
		{
			name:     "bytes to Mi (preserves precision)",
			input:    "1652991180", // ~1576Mi, not an exact Gi multiple
			expected: "1576Mi",
		},
		{
			name:     "4Gi",
			input:    "4Gi",
			expected: "4Gi",
		},
		{
			name:     "small value in Ki",
			input:    "512Ki",
			expected: "512Ki",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q := resource.MustParse(tt.input)
			result := formatMemory(q)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestTemplateRenderer_RenderDaemonSet(t *testing.T) {
	// Create a test template file
	templateContent := `apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: "{{ .Name }}"
  namespace: kubescape
  labels:
    kubescape.io/managed-by: operator-autoscaler
    kubescape.io/node-group: "{{ .NodeGroupLabel }}"
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: node-agent
      kubescape.io/node-group: "{{ .NodeGroupLabel }}"
  template:
    metadata:
      labels:
        app.kubernetes.io/name: node-agent
        kubescape.io/node-group: "{{ .NodeGroupLabel }}"
    spec:
      containers:
      - name: node-agent
        image: "quay.io/kubescape/node-agent:v0.3.3"
        resources:
          requests:
            cpu: "{{ .Resources.Requests.CPU }}"
            memory: "{{ .Resources.Requests.Memory }}"
          limits:
            cpu: "{{ .Resources.Limits.CPU }}"
            memory: "{{ .Resources.Limits.Memory }}"
{{- if .IsDefaultGroup }}
      affinity:
        nodeAffinity:
          requiredDuringSchedulingIgnoredDuringExecution:
            nodeSelectorTerms:
            - matchExpressions:
              - key: {{ .NodeGroupLabelKey }}
                operator: DoesNotExist
      nodeSelector:
        kubernetes.io/os: linux
{{- else }}
      nodeSelector:
        kubernetes.io/os: linux
        {{ .NodeGroupLabelKey }}: "{{ .NodeGroupLabel }}"
{{- end }}
`

	// Create temp file
	tmpDir := t.TempDir()
	templatePath := filepath.Join(tmpDir, "daemonset-template.yaml")
	err := os.WriteFile(templatePath, []byte(templateContent), 0644)
	require.NoError(t, err)

	// Create renderer
	renderer, err := NewTemplateRenderer(templatePath, 0.8, "node.kubernetes.io/instance-type", "spc_t")
	require.NoError(t, err)

	// Test data
	group := NodeGroup{
		LabelValue:    "m5.large",
		SanitizedName: "m5-large",
	}
	resources := CalculatedResources{
		Requests: ResourcePair{
			CPU:    resource.MustParse("100m"),
			Memory: resource.MustParse("200Mi"),
		},
		Limits: ResourcePair{
			CPU:    resource.MustParse("500m"),
			Memory: resource.MustParse("1Gi"),
		},
	}

	// Render
	ds, err := renderer.RenderDaemonSet(group, resources)
	require.NoError(t, err)

	// Verify
	assert.Equal(t, "node-agent-m5-large", ds.Name)
	assert.Equal(t, "kubescape", ds.Namespace)
	assert.Equal(t, "operator-autoscaler", ds.Labels["kubescape.io/managed-by"])
	assert.Equal(t, "m5.large", ds.Labels["kubescape.io/node-group"])

	// Verify node selector
	assert.Equal(t, "linux", ds.Spec.Template.Spec.NodeSelector["kubernetes.io/os"])
	assert.Equal(t, "m5.large", ds.Spec.Template.Spec.NodeSelector["node.kubernetes.io/instance-type"])

	// Verify container resources
	container := ds.Spec.Template.Spec.Containers[0]
	assert.Equal(t, "node-agent", container.Name)
	assert.Equal(t, "100m", container.Resources.Requests.Cpu().String())
	assert.Equal(t, "200Mi", container.Resources.Requests.Memory().String())
	assert.Equal(t, "500m", container.Resources.Limits.Cpu().String())
	assert.Equal(t, "1Gi", container.Resources.Limits.Memory().String())
}

func TestTemplateRenderer_RenderDaemonSet_DefaultGroup(t *testing.T) {
	// Template branches between a nodeSelector (normal groups) and a
	// DoesNotExist node affinity (the default group of label-less nodes).
	templateContent := `apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: "{{ .Name }}"
  namespace: kubescape
  labels:
    kubescape.io/node-group: "{{ .NodeGroupLabel }}"
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: node-agent
  template:
    metadata:
      labels:
        app.kubernetes.io/name: node-agent
    spec:
      containers:
      - name: node-agent
        image: "quay.io/kubescape/node-agent:v0.3.3"
        resources:
          requests:
            cpu: "{{ .Resources.Requests.CPU }}"
            memory: "{{ .Resources.Requests.Memory }}"
          limits:
            cpu: "{{ .Resources.Limits.CPU }}"
            memory: "{{ .Resources.Limits.Memory }}"
{{- if .IsDefaultGroup }}
      affinity:
        nodeAffinity:
          requiredDuringSchedulingIgnoredDuringExecution:
            nodeSelectorTerms:
            - matchExpressions:
              - key: {{ .NodeGroupLabelKey }}
                operator: DoesNotExist
      nodeSelector:
        kubernetes.io/os: linux
{{- else }}
      nodeSelector:
        kubernetes.io/os: linux
        {{ .NodeGroupLabelKey }}: "{{ .NodeGroupLabel }}"
{{- end }}
`

	tmpDir := t.TempDir()
	templatePath := filepath.Join(tmpDir, "daemonset-template.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(templateContent), 0644))

	renderer, err := NewTemplateRenderer(templatePath, 0.8, "node.kubernetes.io/instance-type", "spc_t")
	require.NoError(t, err)

	group := NodeGroup{
		LabelValue:    "default",
		SanitizedName: "default",
		IsDefault:     true,
	}
	resources := CalculatedResources{
		Requests: ResourcePair{CPU: resource.MustParse("100m"), Memory: resource.MustParse("200Mi")},
		Limits:   ResourcePair{CPU: resource.MustParse("500m"), Memory: resource.MustParse("1Gi")},
	}

	ds, err := renderer.RenderDaemonSet(group, resources)
	require.NoError(t, err)

	assert.Equal(t, "node-agent-default", ds.Name)

	// The default group must NOT pin to an instance-type value (the nodes lack the label).
	assert.Equal(t, "linux", ds.Spec.Template.Spec.NodeSelector["kubernetes.io/os"])
	assert.NotContains(t, ds.Spec.Template.Spec.NodeSelector, "node.kubernetes.io/instance-type")

	// Instead it selects nodes where the grouping label does not exist.
	require.NotNil(t, ds.Spec.Template.Spec.Affinity)
	require.NotNil(t, ds.Spec.Template.Spec.Affinity.NodeAffinity)
	terms := ds.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution
	require.NotNil(t, terms)
	require.Len(t, terms.NodeSelectorTerms, 1)
	require.Len(t, terms.NodeSelectorTerms[0].MatchExpressions, 1)
	expr := terms.NodeSelectorTerms[0].MatchExpressions[0]
	assert.Equal(t, "node.kubernetes.io/instance-type", expr.Key)
	assert.Equal(t, corev1.NodeSelectorOpDoesNotExist, expr.Operator)
}

func TestTemplateRenderer_RenderDaemonSet_InvalidTemplate(t *testing.T) {
	// Create an invalid template
	tmpDir := t.TempDir()
	templatePath := filepath.Join(tmpDir, "invalid-template.yaml")
	err := os.WriteFile(templatePath, []byte("{{ .InvalidField"), 0644)
	require.NoError(t, err)

	// Should fail to create renderer
	_, err = NewTemplateRenderer(templatePath, 0.8, "node.kubernetes.io/instance-type", "spc_t")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse template")
}

func TestTemplateRenderer_NewTemplateRenderer_InvalidPercentage(t *testing.T) {
	tmpDir := t.TempDir()
	templatePath := filepath.Join(tmpDir, "daemonset-template.yaml")
	err := os.WriteFile(templatePath, []byte("apiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n  name: test\nspec:\n  selector:\n    matchLabels:\n      app: test\n  template:\n    metadata:\n      labels:\n        app: test\n    spec:\n      containers:\n      - name: test\n        image: test\n"), 0644)
	require.NoError(t, err)

	tests := []struct {
		name       string
		percentage float64
	}{
		{name: "zero", percentage: 0},
		{name: "negative", percentage: -0.5},
		{name: "greater than 1.0", percentage: 1.5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewTemplateRenderer(templatePath, tt.percentage, "node.kubernetes.io/instance-type", "spc_t")
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "out of valid range")
		})
	}

	// Boundary: exactly 1.0 should be valid
	_, err = NewTemplateRenderer(templatePath, 1.0, "node.kubernetes.io/instance-type", "spc_t")
	assert.NoError(t, err)
}

func TestTemplateRenderer_ReloadTemplate(t *testing.T) {
	templateContent1 := `apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: "{{ .Name }}"
  namespace: kubescape
spec:
  selector:
    matchLabels:
      app: node-agent
  template:
    metadata:
      labels:
        app: node-agent
    spec:
      containers:
      - name: node-agent
        image: "quay.io/kubescape/node-agent:v0.3.3"
        resources:
          requests:
            cpu: "{{ .Resources.Requests.CPU }}"
            memory: "{{ .Resources.Requests.Memory }}"
          limits:
            cpu: "{{ .Resources.Limits.CPU }}"
            memory: "{{ .Resources.Limits.Memory }}"
`

	templateContent2 := `apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: "{{ .Name }}-v2"
  namespace: kubescape
spec:
  selector:
    matchLabels:
      app: node-agent
  template:
    metadata:
      labels:
        app: node-agent
    spec:
      containers:
      - name: node-agent
        image: "quay.io/kubescape/node-agent:v0.3.4"
        resources:
          requests:
            cpu: "{{ .Resources.Requests.CPU }}"
            memory: "{{ .Resources.Requests.Memory }}"
          limits:
            cpu: "{{ .Resources.Limits.CPU }}"
            memory: "{{ .Resources.Limits.Memory }}"
`

	// Create temp file with first template
	tmpDir := t.TempDir()
	templatePath := filepath.Join(tmpDir, "daemonset-template.yaml")
	err := os.WriteFile(templatePath, []byte(templateContent1), 0644)
	require.NoError(t, err)

	// Create renderer
	renderer, err := NewTemplateRenderer(templatePath, 0.8, "node.kubernetes.io/instance-type", "spc_t")
	require.NoError(t, err)

	group := NodeGroup{
		LabelValue:    "test",
		SanitizedName: "test",
	}
	resources := CalculatedResources{
		Requests: ResourcePair{
			CPU:    resource.MustParse("100m"),
			Memory: resource.MustParse("200Mi"),
		},
		Limits: ResourcePair{
			CPU:    resource.MustParse("500m"),
			Memory: resource.MustParse("1Gi"),
		},
	}

	// First render
	ds1, err := renderer.RenderDaemonSet(group, resources)
	require.NoError(t, err)
	assert.Equal(t, "node-agent-test", ds1.Name)

	// Update template file
	err = os.WriteFile(templatePath, []byte(templateContent2), 0644)
	require.NoError(t, err)

	// Reload
	err = renderer.ReloadTemplate()
	require.NoError(t, err)

	// Second render with updated template
	ds2, err := renderer.RenderDaemonSet(group, resources)
	require.NoError(t, err)
	assert.Equal(t, "node-agent-test-v2", ds2.Name)
}

func TestTemplateRenderer_RenderDaemonSet_GoMemLimit(t *testing.T) {
	templateContent := `apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: "{{ .Name }}"
  namespace: kubescape
spec:
  selector:
    matchLabels:
      app: node-agent
  template:
    metadata:
      labels:
        app: node-agent
    spec:
      containers:
      - name: node-agent
        image: "quay.io/kubescape/node-agent:v0.3.3"
        resources:
          requests:
            cpu: "{{ .Resources.Requests.CPU }}"
            memory: "{{ .Resources.Requests.Memory }}"
          limits:
            cpu: "{{ .Resources.Limits.CPU }}"
            memory: "{{ .Resources.Limits.Memory }}"
        env:
        - name: GOMEMLIMIT
          value: "{{ .GoMemLimit }}"
`

	tmpDir := t.TempDir()
	templatePath := filepath.Join(tmpDir, "daemonset-template.yaml")
	err := os.WriteFile(templatePath, []byte(templateContent), 0644)
	require.NoError(t, err)

	tests := []struct {
		name               string
		limitMemory        string
		percentage         float64
		expectedGoMemLimit string
	}{
		{
			name:               "450Mi at 80% = 360MiB",
			limitMemory:        "450Mi",
			percentage:         0.8,
			expectedGoMemLimit: "360MiB",
		},
		{
			name:               "1Gi at 80% = 819MiB",
			limitMemory:        "1Gi",
			percentage:         0.8,
			expectedGoMemLimit: "819MiB",
		},
		{
			name:               "1800Mi at 80% = 1440MiB",
			limitMemory:        "1800Mi",
			percentage:         0.8,
			expectedGoMemLimit: "1440MiB",
		},
		{
			name:               "900Mi at 80% = 720MiB",
			limitMemory:        "900Mi",
			percentage:         0.8,
			expectedGoMemLimit: "720MiB",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			renderer, err := NewTemplateRenderer(templatePath, tt.percentage, "node.kubernetes.io/instance-type", "spc_t")
			require.NoError(t, err)

			group := NodeGroup{LabelValue: "m5.large", SanitizedName: "m5-large"}
			resources := CalculatedResources{
				Requests: ResourcePair{
					CPU:    resource.MustParse("100m"),
					Memory: resource.MustParse("200Mi"),
				},
				Limits: ResourcePair{
					CPU:    resource.MustParse("500m"),
					Memory: resource.MustParse(tt.limitMemory),
				},
			}

			ds, err := renderer.RenderDaemonSet(group, resources)
			require.NoError(t, err)

			var goMemLimitValue string
			for _, env := range ds.Spec.Template.Spec.Containers[0].Env {
				if env.Name == "GOMEMLIMIT" {
					goMemLimitValue = env.Value
					break
				}
			}
			assert.Equal(t, tt.expectedGoMemLimit, goMemLimitValue)
		})
	}
}

func TestTemplateRenderer_RenderDaemonSet_SELinuxType(t *testing.T) {
	templateContent := `apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: "{{ .Name }}"
  namespace: kubescape
spec:
  template:
    spec:
      containers:
      - name: node-agent
        securityContext:
          seLinuxOptions:
            type: {{ .SELinuxType }}
`
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "daemonset-template.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(templateContent), 0644))

	renderer, err := NewTemplateRenderer(templatePath, 0.8, "node.kubernetes.io/instance-type", "spc_t")
	require.NoError(t, err)

	resources := CalculatedResources{
		Requests: ResourcePair{CPU: resource.MustParse("100m"), Memory: resource.MustParse("200Mi")},
		Limits:   ResourcePair{CPU: resource.MustParse("500m"), Memory: resource.MustParse("1Gi")},
	}

	t.Run("bottlerocket group gets super_t", func(t *testing.T) {
		ds, err := renderer.RenderDaemonSet(NodeGroup{LabelValue: "m5.large", SanitizedName: "m5-large", HasBottlerocket: true}, resources)
		require.NoError(t, err)
		assert.Equal(t, "super_t", ds.Spec.Template.Spec.Containers[0].SecurityContext.SELinuxOptions.Type)
	})

	t.Run("non-bottlerocket group gets configured default", func(t *testing.T) {
		ds, err := renderer.RenderDaemonSet(NodeGroup{LabelValue: "m5.large", SanitizedName: "m5-large", HasBottlerocket: false}, resources)
		require.NoError(t, err)
		assert.Equal(t, "spc_t", ds.Spec.Template.Spec.Containers[0].SecurityContext.SELinuxOptions.Type)
	})
}

func TestTemplateRenderer_StartWatching_ContextCancelClosesWatcher(t *testing.T) {
	t.Run("canceling context closes fsnotify watcher without StopWatching", func(t *testing.T) {
		dir := t.TempDir()
		templatePath := filepath.Join(dir, "daemonset-template.yaml")
		require.NoError(t, os.WriteFile(templatePath, []byte("apiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n  name: \"{{ .Name }}\"\n"), 0644))

		renderer, err := NewTemplateRenderer(templatePath, 0.8, "node.kubernetes.io/instance-type", "spc_t")
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		require.NoError(t, renderer.StartWatching(ctx))
		watcher := renderer.watcher
		require.NotNil(t, watcher)

		cancel()
		renderer.watchWG.Wait()

		select {
		case _, ok := <-watcher.Events:
			assert.False(t, ok, "fsnotify watcher.Events should be closed after context cancellation")
		case <-time.After(500 * time.Millisecond):
			_ = watcher.Close()
			t.Fatal("fsnotify watcher remained open after context cancellation")
		}
	})

	t.Run("Add failure leaves watcher and stopCh nil", func(t *testing.T) {
		dir := t.TempDir()
		templatePath := filepath.Join(dir, "daemonset-template.yaml")
		require.NoError(t, os.WriteFile(templatePath, []byte("apiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n  name: \"{{ .Name }}\"\n"), 0644))

		renderer, err := NewTemplateRenderer(templatePath, 0.8, "node.kubernetes.io/instance-type", "spc_t")
		require.NoError(t, err)

		renderer.templatePath = filepath.Join(dir, "nonexistent-subdir", "daemonset-template.yaml")
		err = renderer.StartWatching(context.Background())
		require.Error(t, err)
		assert.Nil(t, renderer.watcher)
		assert.Nil(t, renderer.stopCh)
		assert.NotPanics(t, func() { renderer.StopWatching() })
	})
}
