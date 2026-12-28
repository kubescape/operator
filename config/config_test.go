package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/utils-k8s-go/armometadata"
	"github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/operator/admission/rulesupdate"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRiskAcceptanceEnabled(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"enable", true},
		{"disable", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			cfg, err := NewOperatorConfig(
				CapabilitiesConfig{Capabilities: Capabilities{RiskAcceptance: tt.value}},
				armometadata.ClusterConfig{},
				&utils.Credentials{},
				Config{},
			)
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.RiskAcceptanceEnabled())
		})
	}
}

func TestLoadConfigSkipProfilesOverride(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"skipProfilesWithoutInstances":false}`), 0600))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.False(t, cfg.SkipProfilesWithoutInstances)
}

func TestLoadConfigBindAddress(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"bindAddress":"127.0.0.1"}`), 0600))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1", cfg.RestAPIBindAddress)
	assert.Equal(t, "4002", cfg.RestAPIPort)
}

func TestLoadCapabilities(t *testing.T) {
	type args struct {
		path string
	}
	tests := []struct {
		name    string
		args    args
		want    CapabilitiesConfig
		wantErr bool
	}{
		{
			name: "TestLoadCapabilities",
			args: args{
				path: "../configuration",
			},
			want: CapabilitiesConfig{
				Capabilities: Capabilities{
					ConfigurationScan:   "enable",
					ContinuousScan:      "disable",
					NodeScan:            "enable",
					Relevancy:           "enable",
					VulnerabilityScan:   "enable",
					AdmissionController: "enable",
				},
				Components: Components{
					HostScanner:        Component{Enabled: true},
					Kubescape:          Component{Enabled: true},
					KubescapeScheduler: Component{Enabled: true},
					Kubevuln:           Component{Enabled: true},
					KubevulnScheduler:  Component{Enabled: true},
					NodeAgent:          Component{Enabled: true},
					Operator:           Component{Enabled: true},
					OtelCollector:      Component{Enabled: true},
					ServiceDiscovery:   Component{Enabled: true},
					Storage:            Component{Enabled: true},
				},
				Configurations: Configurations{
					Persistence: "enable",
					Server: Server{
						DiscoveryURL: "foo.com",
					},
				},
				ServiceScanConfig: ServiceScanConfig{
					Interval: 60 * time.Second,
					Enabled:  true,
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := LoadCapabilitiesConfig(tt.args.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("LoadCapabilitiesConfig() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLoadServiceScanInterval(t *testing.T) {
	t.Run("malformed parent", func(t *testing.T) {
		viper.Reset()
		t.Cleanup(viper.Reset)
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "capabilities.json"), []byte(`{"serviceScanConfig":"enabled"}`), 0600))
		_, err := LoadCapabilitiesConfig(dir)
		require.ErrorContains(t, err, "erviceScanConfig")
	})
	for _, tt := range []struct {
		name     string
		interval string
		want     time.Duration
	}{
		{"unitless number", "3600", time.Hour},
		{"short unitless number", "15", time.Hour},
		{"invalid duration", `"hourly"`, time.Hour},
		{"unitless string", `"30"`, time.Hour},
		{"one hour", `"1h"`, time.Hour},
		{"explicit minutes", `"5m"`, 5 * time.Minute},
		{"negative", `"-1s"`, time.Hour},
		{"zero", "0", time.Hour},
	} {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			dir := t.TempDir()
			body := `{"serviceScanConfig":{"enabled":true,"interval":` + tt.interval + `}}`
			require.NoError(t, os.WriteFile(filepath.Join(dir, "capabilities.json"), []byte(body), 0600))
			cfg, err := LoadCapabilitiesConfig(dir)
			require.NoError(t, err)
			assert.True(t, cfg.ServiceScanConfig.Enabled)
			assert.Equal(t, tt.want, cfg.ServiceScanConfig.Interval)
		})
	}
}

// TestLoadConfig loads ../configuration/config.json and compares the result.
func TestLoadConfig(t *testing.T) {
	type args struct {
		path string
	}
	tests := []struct {
		name    string
		args    args
		want    Config
		wantErr bool
	}{
		{
			name: "TestLoadConfig",
			args: args{
				path: "../configuration",
			},
			want: Config{
				Namespace:                    "kubescape",
				RestAPIPort:                  "4002",
				CleanUpRoutineInterval:       10 * time.Minute,
				ConcurrencyWorkers:           3,
				TriggerSecurityFramework:     false,
				MatchingRulesFilename:        "/etc/config/matchingRules.json",
				EventDeduplicationInterval:   2 * time.Minute,
				ExcludeNamespaces:            []string{"kube-system", "kubescape"},
				ExcludeNamespacesRegex:       []string{},
				IncludeNamespaces:            []string{},
				IncludeNamespacesRegex:       []string{},
				PodScanGuardTime:             time.Hour,
				SkipProfilesWithoutInstances: true,
				RulesUpdateConfig: rulesupdate.RulesUpdaterConfig{
					Enabled:   false,
					Interval:  5 * time.Minute,
					Namespace: "default",
				},
				NodeAgentAutoscaler: NodeAgentAutoscalerConfig{
					Enabled:          false,
					NodeGroupLabel:   "node.kubernetes.io/instance-type",
					DefaultNodeGroup: "default",
					ResourcePercentages: NodeAgentAutoscalerResourcePercentages{
						RequestCPU:    2,
						RequestMemory: 2,
						LimitCPU:      5,
						LimitMemory:   5,
					},
					MinResources: NodeAgentAutoscalerResourceBounds{
						CPU:    "100m",
						Memory: "180Mi",
					},
					MaxResources: NodeAgentAutoscalerResourceBounds{
						CPU:    "2000m",
						Memory: "4Gi",
					},
					ReconcileInterval:      5 * time.Minute,
					TemplatePath:           "/etc/templates/daemonset-template.yaml",
					OperatorDeploymentName: "operator",
					GoMemLimitPercentage:   0.8,
					SELinuxType:            "spc_t",
					BottlerocketAutoDetect: true,
				},
				SBOMExport: SBOMExportConfig{
					ResyncInterval: time.Hour,
					MaxSBOMSize:    10 << 20,
					DependencyTrack: DependencyTrackConfig{
						APIKeyFile:  "/etc/sbom-export/api-key",
						RootProject: DTCollectionConfig{Name: "{{ .Cluster }}", Version: "current", Create: true},
						Project: DTProjectConfig{
							Name:    "{{ .Cluster }}/{{ .Namespace }}/{{ .Repository }}",
							Version: "{{ .Tag }}",
							Parent:  DTCollectionConfig{Name: "{{ .Cluster }}/{{ .Namespace }}", Version: "current", Create: true},
						},
					},
				},
				SandboxGateway: SandboxGatewayConfig{
					IssuerPort:       8446,
					ServiceAccount:   "sandbox-gateway",
					DaemonSet:        "sandbox-gateway",
					ServiceName:      "operator",
					IntermediateTTL:  24 * time.Hour,
					RootTTL:          365 * 24 * time.Hour,
					RootRotateBefore: 120 * 24 * time.Hour,
					RootOverlap:      90 * 24 * time.Hour,
					IssuerSourceRate: 1, IssuerSourceBurst: 5, IssuerMaxSources: 4096, RootNextGrace: 2 * time.Minute,
					TrustWebhook: SandboxTrustWebhookConfig{
						BundleConfigMap: "sandbox-gateway-trust",
						BundleKey:       "ca.crt",
						GatewayPort:     18443,
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := LoadConfig(tt.args.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("LoadConfig() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestValidateConfig(t *testing.T) {
	type args struct {
		clusterConfig armometadata.ClusterConfig
		components    CapabilitiesConfig
		credentials   *utils.Credentials
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "no clusterName: error",
			args: args{
				clusterConfig: armometadata.ClusterConfig{},
				components:    CapabilitiesConfig{},
				credentials:   &utils.Credentials{},
			},
			wantErr: true,
		},
		{
			name: "no discovery, no account: error",
			args: args{
				clusterConfig: armometadata.ClusterConfig{
					ClusterName: "foo",
				},
				components:  CapabilitiesConfig{},
				credentials: &utils.Credentials{},
			},
		},
		{
			name: "discovery, no account: error",
			args: args{
				clusterConfig: armometadata.ClusterConfig{
					ClusterName: "foo",
				},
				components: CapabilitiesConfig{
					Components: Components{ServiceDiscovery: Component{Enabled: true}},
				},
				credentials: &utils.Credentials{},
			},
			wantErr: true,
		},
		{
			name: "no discovery, account: no error",
			args: args{
				clusterConfig: armometadata.ClusterConfig{
					ClusterName: "foo",
				},
				credentials: &utils.Credentials{
					Account:   "123",
					AccessKey: "abc",
				},
				components: CapabilitiesConfig{},
			},
		},
		{
			name: "discovery, account: no error",
			args: args{
				clusterConfig: armometadata.ClusterConfig{
					ClusterName: "foo",
				},
				credentials: &utils.Credentials{
					Account:   "123",
					AccessKey: "abc",
				},
				components: CapabilitiesConfig{
					Components: Components{ServiceDiscovery: Component{Enabled: true}},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			operatorConfig, err := NewOperatorConfig(tt.args.components, tt.args.clusterConfig, tt.args.credentials, Config{})
			require.NoError(t, err)
			err = ValidateConfig(operatorConfig)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateConfig() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
		})
	}
}

func TestDefaultFrameworks(t *testing.T) {
	tests := []struct {
		name       string
		frameworks []string
		want       []string
	}{
		{"empty", nil, nil},
		{"empty slice", []string{}, nil},
		{"blanks only", []string{"", "  "}, nil},
		{"custom", []string{"cis-aks-t1.2.0", "nsa"}, []string{"cis-aks-t1.2.0", "nsa"}},
		{"strips blanks", []string{"", "nsa", " "}, []string{"nsa"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := NewOperatorConfig(
				CapabilitiesConfig{},
				armometadata.ClusterConfig{InstallationData: armotypes.InstallationData{DefaultFrameworks: tt.frameworks}},
				&utils.Credentials{},
				Config{},
			)
			require.NoError(t, err)
			got := cfg.DefaultFrameworks()
			assert.Equal(t, tt.want, got)
			// returned slice must be a copy
			if len(got) > 0 {
				got[0] = "mutated"
				assert.Equal(t, tt.want, cfg.DefaultFrameworks())
			}
		})
	}
}

func TestLoadConfig_Regex(t *testing.T) {
	t.Run("valid comma string and json array", func(t *testing.T) {
		viper.Reset()
		defer viper.Reset()
		dir := t.TempDir()
		jsonContent := `{
			"includeNamespacesRegex": ["^team-[a,b]-.*$", "^prod-.*"],
			"excludeNamespacesRegex": "^temp-.*,^test-.*"
		}`
		require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(jsonContent), 0600))
		cfg, err := LoadConfig(dir)
		require.NoError(t, err)
		assert.Equal(t, []string{"^team-[a,b]-.*$", "^prod-.*"}, cfg.IncludeNamespacesRegex)
		assert.Equal(t, []string{"^temp-.*", "^test-.*"}, cfg.ExcludeNamespacesRegex)
	})

	t.Run("invalid include regex fails fast", func(t *testing.T) {
		viper.Reset()
		defer viper.Reset()
		dir := t.TempDir()
		jsonContent := `{"includeNamespacesRegex": "[a-"}`
		require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(jsonContent), 0600))
		_, err := LoadConfig(dir)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid includeNamespacesRegex")
		assert.Contains(t, err.Error(), "invalid regex pattern \"[a-\"")
	})

	t.Run("invalid exclude regex fails fast", func(t *testing.T) {
		viper.Reset()
		defer viper.Reset()
		dir := t.TempDir()
		jsonContent := `{"excludeNamespacesRegex": "(?P<"}`
		require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(jsonContent), 0600))
		_, err := LoadConfig(dir)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid excludeNamespacesRegex")
		assert.Contains(t, err.Error(), "invalid regex pattern \"(?P<\"")
	})
}

func TestOperatorConfig_SkipNamespace(t *testing.T) {
	tests := []struct {
		name      string
		cfg       Config
		namespace string
		wantSkip  bool
	}{
		{
			name:      "default config - nothing skipped",
			cfg:       Config{},
			namespace: "default",
			wantSkip:  false,
		},
		{
			name: "exact include - matching",
			cfg: Config{
				IncludeNamespaces: []string{"production"},
			},
			namespace: "production",
			wantSkip:  false,
		},
		{
			name: "exact include - not matching skipped",
			cfg: Config{
				IncludeNamespaces: []string{"production"},
			},
			namespace: "staging",
			wantSkip:  true,
		},
		{
			name: "regex include - matching",
			cfg: Config{
				IncludeNamespacesRegex: []string{"^team-.*-prod$"},
			},
			namespace: "team-auth-prod",
			wantSkip:  false,
		},
		{
			name: "regex include - not matching skipped",
			cfg: Config{
				IncludeNamespacesRegex: []string{"^team-.*-prod$"},
			},
			namespace: "team-auth-dev",
			wantSkip:  true,
		},
		{
			name: "mixed include - matches exact",
			cfg: Config{
				IncludeNamespaces:      []string{"kube-system"},
				IncludeNamespacesRegex: []string{"^team-.*-prod$"},
			},
			namespace: "kube-system",
			wantSkip:  false,
		},
		{
			name: "mixed include - matches regex",
			cfg: Config{
				IncludeNamespaces:      []string{"kube-system"},
				IncludeNamespacesRegex: []string{"^team-.*-prod$"},
			},
			namespace: "team-billing-prod",
			wantSkip:  false,
		},
		{
			name: "mixed include - matches neither skipped",
			cfg: Config{
				IncludeNamespaces:      []string{"kube-system"},
				IncludeNamespacesRegex: []string{"^team-.*-prod$"},
			},
			namespace: "team-billing-dev",
			wantSkip:  true,
		},
		{
			name: "exact exclude - matching skipped",
			cfg: Config{
				ExcludeNamespaces: []string{"kube-system"},
			},
			namespace: "kube-system",
			wantSkip:  true,
		},
		{
			name: "exact exclude - not matching allowed",
			cfg: Config{
				ExcludeNamespaces: []string{"kube-system"},
			},
			namespace: "default",
			wantSkip:  false,
		},
		{
			name: "regex exclude - matching skipped",
			cfg: Config{
				ExcludeNamespacesRegex: []string{"^dev-.*", "^temp-.*"},
			},
			namespace: "dev-feature-1",
			wantSkip:  true,
		},
		{
			name: "regex exclude - not matching allowed",
			cfg: Config{
				ExcludeNamespacesRegex: []string{"^dev-.*", "^temp-.*"},
			},
			namespace: "prod-service",
			wantSkip:  false,
		},
		{
			name: "mixed exclude - matches exact skipped",
			cfg: Config{
				ExcludeNamespaces:      []string{"kube-system"},
				ExcludeNamespacesRegex: []string{"^temp-.*"},
			},
			namespace: "kube-system",
			wantSkip:  true,
		},
		{
			name: "mixed exclude - matches regex skipped",
			cfg: Config{
				ExcludeNamespaces:      []string{"kube-system"},
				ExcludeNamespacesRegex: []string{"^temp-.*"},
			},
			namespace: "temp-sandbox",
			wantSkip:  true,
		},
		{
			name: "mixed exclude - matches neither allowed",
			cfg: Config{
				ExcludeNamespaces:      []string{"kube-system"},
				ExcludeNamespacesRegex: []string{"^temp-.*"},
			},
			namespace: "default",
			wantSkip:  false,
		},
		{
			name: "include precedence over exclude - matching include is allowed even if in exclude",
			cfg: Config{
				IncludeNamespaces: []string{"payments"},
				ExcludeNamespaces: []string{"payments", "kube-system"},
			},
			namespace: "payments",
			wantSkip:  false,
		},
		{
			name: "include precedence over exclude - non-matching include is skipped",
			cfg: Config{
				IncludeNamespaces:      []string{"payments"},
				ExcludeNamespaces:      []string{"kube-system"},
				ExcludeNamespacesRegex: []string{".*"},
			},
			namespace: "default",
			wantSkip:  true,
		},
		{
			name: "include regex precedence over exclude regex",
			cfg: Config{
				IncludeNamespacesRegex: []string{"^team-.*"},
				ExcludeNamespacesRegex: []string{"^team-.*-staging$"},
			},
			namespace: "team-auth-staging",
			wantSkip:  false,
		},
		{
			name: "unanchored regex matches substring anywhere",
			cfg: Config{
				ExcludeNamespacesRegex: []string{"team-"},
			},
			namespace: "my-team-staging",
			wantSkip:  true,
		},
		{
			name: "anchored regex does not match substring",
			cfg: Config{
				ExcludeNamespacesRegex: []string{"^team-.*$"},
			},
			namespace: "my-team-staging",
			wantSkip:  false,
		},
		{
			name: "empty and whitespace regex patterns are ignored",
			cfg: Config{
				IncludeNamespacesRegex: []string{"", "  ", "\t"},
			},
			namespace: "default",
			wantSkip:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opCfg, err := NewOperatorConfig(
				CapabilitiesConfig{},
				armometadata.ClusterConfig{},
				&utils.Credentials{},
				tt.cfg,
			)
			require.NoError(t, err)
			got := opCfg.SkipNamespace(tt.namespace)
			assert.Equal(t, tt.wantSkip, got)
		})
	}
}

func TestOperatorConfig_Getters(t *testing.T) {
	cfg := Config{
		IncludeNamespaces:      []string{"inc1"},
		ExcludeNamespaces:      []string{"exc1"},
		IncludeNamespacesRegex: []string{"^inc-.*$"},
		ExcludeNamespacesRegex: []string{"^exc-.*$"},
	}
	opCfg, err := NewOperatorConfig(
		CapabilitiesConfig{},
		armometadata.ClusterConfig{},
		&utils.Credentials{},
		cfg,
	)
	require.NoError(t, err)

	assert.Equal(t, []string{"inc1"}, opCfg.IncludeNamespaces())
	assert.Equal(t, []string{"exc1"}, opCfg.ExcludeNamespaces())
	assert.Equal(t, []string{"^inc-.*$"}, opCfg.IncludeNamespacesRegex())
	assert.Equal(t, []string{"^exc-.*$"}, opCfg.ExcludeNamespacesRegex())
}

func TestNewOperatorConfig_RegexValidation(t *testing.T) {
	t.Run("valid include and exclude regexes succeed", func(t *testing.T) {
		cfg := Config{
			IncludeNamespacesRegex: []string{"^team-[a,b]-.*$", "^prod-.*"},
			ExcludeNamespacesRegex: []string{"^temp-.*", "^test-.*"},
		}
		opCfg, err := NewOperatorConfig(CapabilitiesConfig{}, armometadata.ClusterConfig{}, &utils.Credentials{}, cfg)
		require.NoError(t, err)
		require.NotNil(t, opCfg)
		assert.Equal(t, []string{"^team-[a,b]-.*$", "^prod-.*"}, opCfg.IncludeNamespacesRegex())
		assert.Equal(t, []string{"^temp-.*", "^test-.*"}, opCfg.ExcludeNamespacesRegex())
	})

	t.Run("mixed valid and invalid include regex fails fast", func(t *testing.T) {
		cfg := Config{
			IncludeNamespacesRegex: []string{"^prod$", "["},
		}
		opCfg, err := NewOperatorConfig(CapabilitiesConfig{}, armometadata.ClusterConfig{}, &utils.Credentials{}, cfg)
		require.Error(t, err)
		assert.Nil(t, opCfg)
		assert.Contains(t, err.Error(), "invalid includeNamespacesRegex")
		assert.Contains(t, err.Error(), "invalid regex pattern \"[\"")
	})

	t.Run("mixed valid and invalid exclude regex fails fast", func(t *testing.T) {
		cfg := Config{
			ExcludeNamespacesRegex: []string{"^dev-.*", "(?P<"},
		}
		opCfg, err := NewOperatorConfig(CapabilitiesConfig{}, armometadata.ClusterConfig{}, &utils.Credentials{}, cfg)
		require.Error(t, err)
		assert.Nil(t, opCfg)
		assert.Contains(t, err.Error(), "invalid excludeNamespacesRegex")
		assert.Contains(t, err.Error(), "invalid regex pattern \"(?P<\"")
	})

	t.Run("empty and whitespace regexes succeed and are ignored", func(t *testing.T) {
		cfg := Config{
			IncludeNamespacesRegex: []string{"", "  ", "\t"},
			ExcludeNamespacesRegex: []string{" ", ""},
		}
		opCfg, err := NewOperatorConfig(CapabilitiesConfig{}, armometadata.ClusterConfig{}, &utils.Credentials{}, cfg)
		require.NoError(t, err)
		require.NotNil(t, opCfg)
		assert.False(t, opCfg.SkipNamespace("default"))
	})
}

// TestSBOMExportEnabled checks that only "enable" turns the export on.
func TestSBOMExportEnabled(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"enable", true},
		{"disable", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			cfg, err := NewOperatorConfig(
				CapabilitiesConfig{Capabilities: Capabilities{SBOMExport: tt.value}},
				armometadata.ClusterConfig{},
				&utils.Credentials{},
				Config{},
			)
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.SBOMExportEnabled())
		})
	}
}

func TestLoadConfigSBOMExportDefaults(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{}`), 0600))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, time.Hour, cfg.SBOMExport.ResyncInterval)
	assert.Equal(t, int64(10<<20), cfg.SBOMExport.MaxSBOMSize)
	assert.Equal(t, "/etc/sbom-export/api-key", cfg.SBOMExport.DependencyTrack.APIKeyFile)
	assert.Empty(t, cfg.SBOMExport.DependencyTrack.URL)
	assert.Equal(t, DTCollectionConfig{Name: "{{ .Cluster }}", Version: "current", Create: true}, cfg.SBOMExport.DependencyTrack.RootProject)
	assert.Equal(t, DTProjectConfig{
		Name:    "{{ .Cluster }}/{{ .Namespace }}/{{ .Repository }}",
		Version: "{{ .Tag }}",
		Parent:  DTCollectionConfig{Name: "{{ .Cluster }}/{{ .Namespace }}", Version: "current", Create: true},
	}, cfg.SBOMExport.DependencyTrack.Project)
}

func TestLoadConfigSBOMExport(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{
		"sbomExport": {
			"resyncInterval": "30m",
			"maxSBOMSize": 5242880,
			"dependencyTrack": {
				"url": "https://dtrack.example.com",
				"apiKeyFile": "/keys/dtrack",
				"rootProject": {"name": "Finance", "version": "current", "create": false},
				"project": {"name": "{{ .Repository }}", "parent": {"name": "Payments Team", "create": false}}
			}
		}
	}`), 0600))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, SBOMExportConfig{
		ResyncInterval: 30 * time.Minute,
		MaxSBOMSize:    5 << 20,
		DependencyTrack: DependencyTrackConfig{
			URL:         "https://dtrack.example.com",
			APIKeyFile:  "/keys/dtrack",
			RootProject: DTCollectionConfig{Name: "Finance", Version: "current", Create: false},
			Project: DTProjectConfig{
				Name:    "{{ .Repository }}",
				Version: "{{ .Tag }}",
				Parent:  DTCollectionConfig{Name: "Payments Team", Version: "current", Create: false},
			},
		},
	}, cfg.SBOMExport, "unset fields keep their defaults")
}

func TestSandboxGatewayEnabled(t *testing.T) {
	for value, want := range map[string]bool{"enable": true, "disable": false, "": false} {
		cfg, err := NewOperatorConfig(CapabilitiesConfig{Capabilities: Capabilities{SandboxGateway: value}},
			armometadata.ClusterConfig{}, &utils.Credentials{}, Config{})
		require.NoError(t, err)
		assert.Equal(t, want, cfg.SandboxGatewayEnabled(), value)
	}
}

func TestLoadConfigSandboxGatewayOverride(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"),
		[]byte(`{"sandboxGateway":{"issuerPort":9000,"daemonSet":"gw","intermediateTTL":"2h","rootOverlap":"720h","issuerSourceRate":0.5,"issuerSourceBurst":2}}`), 0600))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, 9000, cfg.SandboxGateway.IssuerPort)
	assert.Equal(t, "gw", cfg.SandboxGateway.DaemonSet)
	assert.Equal(t, "sandbox-gateway", cfg.SandboxGateway.ServiceAccount)
	assert.Equal(t, 2*time.Hour, cfg.SandboxGateway.IntermediateTTL)
	assert.Equal(t, 720*time.Hour, cfg.SandboxGateway.RootOverlap)
	assert.Equal(t, 120*24*time.Hour, cfg.SandboxGateway.RootRotateBefore)
	assert.Equal(t, 0.5, cfg.SandboxGateway.IssuerSourceRate)
	assert.Equal(t, 2, cfg.SandboxGateway.IssuerSourceBurst)
	assert.Equal(t, 4096, cfg.SandboxGateway.IssuerMaxSources)
}

// A blank or invalid Service name would build issuer names that do not exclude the issuer itself.
func TestLoadConfigSandboxGatewayServiceName(t *testing.T) {
	for value, wantErr := range map[string]bool{`"operator"`: false, `"kubescape-operator"`: false, `""`: true, `"   "`: true, `"Operator"`: true, `"op.erator"`: true, `"-operator"`: true} {
		t.Run(value, func(t *testing.T) {
			viper.Reset()
			defer viper.Reset()
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"sandboxGateway":{"serviceName":`+value+`}}`), 0600))
			cfg, err := LoadConfig(dir)
			if wantErr {
				assert.ErrorContains(t, err, "sandboxGateway.serviceName")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, strings.Trim(value, `"`), cfg.SandboxGateway.ServiceName)
		})
	}
}

func TestLoadConfigSandboxTrustWebhook(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(
		`{"sandboxGateway":{"trustWebhook":{"bundleConfigMap":"gw-bundle","initImage":"quay.io/kubescape/operator:v1","nssInitImage":"nss:1"}}}`), 0600))
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, SandboxTrustWebhookConfig{BundleConfigMap: "gw-bundle", BundleKey: "ca.crt", InitImage: "quay.io/kubescape/operator:v1", NSSInitImage: "nss:1", GatewayPort: 18443},
		cfg.SandboxGateway.TrustWebhook)
}

func TestVEXSourcesEnabled(t *testing.T) {
	for _, value := range []string{"", "disable", "enable"} {
		dir := t.TempDir()
		body := `{"capabilities":{"vexSources":"` + value + `"}}`
		require.NoError(t, os.WriteFile(filepath.Join(dir, "capabilities.json"), []byte(body), 0600))
		components, err := LoadCapabilitiesConfig(dir)
		require.NoError(t, err)
		cfg, err := NewOperatorConfig(components, armometadata.ClusterConfig{}, &utils.Credentials{}, Config{})
		require.NoError(t, err)
		require.Equal(t, value == "enable", cfg.VEXSourcesEnabled())
	}
}
