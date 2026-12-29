package config

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	utilsmetadata "github.com/armosec/utils-k8s-go/armometadata"
	"github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/go-logger"
	exporters "github.com/kubescape/operator/admission/exporter"
	"github.com/kubescape/operator/admission/rulesupdate"
	"github.com/spf13/viper"
	"k8s.io/apimachinery/pkg/util/validation"
)

type Component struct {
	Enabled bool `json:"enabled"`
}

type Capabilities struct {
	ConfigurationScan    string `json:"configurationScan"`
	ContinuousScan       string `json:"continuousScan"`
	NetworkGenerator     string `json:"networkGenerator"`
	NodeScan             string `json:"nodeScan"`
	Otel                 string `json:"otel"`
	Relevancy            string `json:"relevancy"`
	RuntimeObservability string `json:"runtimeObservability"`
	NodeSbomGeneration   string `json:"nodeSbomGeneration"`
	Seccomp              string `json:"seccomp"`
	VulnerabilityScan    string `json:"vulnerabilityScan"`
	AdmissionController  string `json:"admissionController"`
	RiskAcceptance       string `json:"riskAcceptance"`
	SBOMExport           string `json:"sbomExport"`
	SandboxGateway       string `json:"sandboxGateway"`
}

type Components struct {
	HostScanner        Component `mapstructure:"hostScanner"`
	Kubescape          Component `mapstructure:"kubescape"`
	KubescapeScheduler Component `mapstructure:"kubescapeScheduler"`
	Kubevuln           Component `mapstructure:"kubevuln"`
	KubevulnScheduler  Component `mapstructure:"kubevulnScheduler"`
	NodeAgent          Component `mapstructure:"nodeAgent"`
	Operator           Component `mapstructure:"operator"`
	OtelCollector      Component `mapstructure:"otelCollector"`
	Persistence        Component `mapstructure:"persistence"`
	ServiceDiscovery   Component `mapstructure:"serviceDiscovery"`
	Storage            Component `mapstructure:"storage"`
}

type ServiceScanConfig struct {
	Enabled bool `json:"enabled"`
	// Interval accepts positive Go duration strings (for example "5m" or "1h").
	// Missing, unitless, and invalid values use one hour.
	Interval time.Duration `json:"interval"`
}

// NodeAgentAutoscalerResourcePercentages defines the resource percentages for autoscaling
type NodeAgentAutoscalerResourcePercentages struct {
	RequestCPU    int `json:"requestCPU" mapstructure:"requestCPU"`
	RequestMemory int `json:"requestMemory" mapstructure:"requestMemory"`
	LimitCPU      int `json:"limitCPU" mapstructure:"limitCPU"`
	LimitMemory   int `json:"limitMemory" mapstructure:"limitMemory"`
}

// NodeAgentAutoscalerResourceBounds defines min/max resource bounds
type NodeAgentAutoscalerResourceBounds struct {
	CPU    string `json:"cpu" mapstructure:"cpu"`
	Memory string `json:"memory" mapstructure:"memory"`
}

// NodeAgentAutoscalerConfig defines the configuration for node agent autoscaling
type NodeAgentAutoscalerConfig struct {
	Enabled        bool   `json:"enabled" mapstructure:"enabled"`
	NodeGroupLabel string `json:"nodeGroupLabel" mapstructure:"nodeGroupLabel"`
	// DefaultNodeGroup is the group value assigned to nodes that do not carry the
	// NodeGroupLabel. This ensures a node-agent DaemonSet is still deployed on such
	// nodes (e.g. on-prem or custom clusters that do not populate the label).
	// If set to an empty string, nodes without the label are skipped.
	DefaultNodeGroup       string                                 `json:"defaultNodeGroup" mapstructure:"defaultNodeGroup"`
	ResourcePercentages    NodeAgentAutoscalerResourcePercentages `json:"resourcePercentages" mapstructure:"resourcePercentages"`
	MinResources           NodeAgentAutoscalerResourceBounds      `json:"minResources" mapstructure:"minResources"`
	MaxResources           NodeAgentAutoscalerResourceBounds      `json:"maxResources" mapstructure:"maxResources"`
	ReconcileInterval      time.Duration                          `json:"reconcileInterval" mapstructure:"reconcileInterval"`
	TemplatePath           string                                 `json:"templatePath" mapstructure:"templatePath"`
	OperatorDeploymentName string                                 `json:"operatorDeploymentName" mapstructure:"operatorDeploymentName"`
	GoMemLimitPercentage   float64                                `json:"goMemLimitPercentage" mapstructure:"goMemLimitPercentage"`
	// SELinuxType is the SELinux type applied to node-agent DaemonSets the
	// autoscaler renders for node groups that are NOT Bottlerocket. Sourced from
	// the chart's nodeAgent.seLinuxType (default "spc_t"). Bottlerocket groups
	// always override this with "super_t" when BottlerocketAutoDetect is enabled.
	SELinuxType string `json:"seLinuxType" mapstructure:"seLinuxType"`
	// BottlerocketAutoDetect, when true, makes the autoscaler detect AWS
	// Bottlerocket nodes and render their node group's DaemonSet with the
	// "super_t" SELinux type automatically. Set false to disable detection.
	BottlerocketAutoDetect bool `json:"bottlerocketAutoDetect" mapstructure:"bottlerocketAutoDetect"`
}

type Server struct {
	Account      string `json:"account"`
	DiscoveryURL string `json:"discoveryUrl"`
	OtelURL      string `json:"otelUrl"`
}

type Configurations struct {
	Persistence string `json:"persistence"`
	Server      Server `json:"server"`
}

type CapabilitiesConfig struct {
	Capabilities      Capabilities      `mapstructure:"capabilities"`
	Components        Components        `mapstructure:"components"`
	Configurations    Configurations    `mapstructure:"configurations"`
	ServiceScanConfig ServiceScanConfig `mapstructure:"serviceScanConfig"`
}

func LoadCapabilitiesConfig(path string) (CapabilitiesConfig, error) {
	v := viper.New()
	v.AddConfigPath(path)
	v.SetConfigName("capabilities")
	v.SetConfigType("json")

	v.AutomaticEnv()

	err := v.ReadInConfig()
	if err != nil {
		return CapabilitiesConfig{}, err
	}

	// The chart default is one hour. Require Go duration units so a JSON
	// number cannot be decoded as a nanosecond polling interval.
	const intervalKey = "serviceScanConfig.interval"
	// A nested override would hide a malformed serviceScanConfig block from
	// Unmarshal. Leave the original value in place so its decode error survives.
	block := v.Get("serviceScanConfig")
	if _, valid := block.(map[string]any); valid || block == nil {
		interval, err := time.ParseDuration(v.GetString(intervalKey))
		if err != nil || interval <= 0 {
			if v.IsSet(intervalKey) {
				logger.L().Warning("invalid service discovery interval; using one hour")
			}
			interval = time.Hour
		}
		v.Set(intervalKey, interval)
	}

	var c CapabilitiesConfig
	err = v.Unmarshal(&c)
	return c, err
}

type Config struct {
	ExcludeControls              []string      `mapstructure:"excludeControls"`
	NamespaceFilterConfigMapName string        `mapstructure:"namespaceFilterConfigMapName"`
	Namespace                    string        `mapstructure:"namespace"`
	RestAPIPort                  string        `mapstructure:"port"`
	RestAPIBindAddress           string        `mapstructure:"bindAddress"`
	CleanUpRoutineInterval       time.Duration `mapstructure:"cleanupDelay"`
	ConcurrencyWorkers           int           `mapstructure:"workerConcurrency"`
	TriggerSecurityFramework     bool          `mapstructure:"triggerSecurityFramework"`
	MatchingRulesFilename        string        `mapstructure:"matchingRulesFilename"`
	// EventDeduplicationInterval is the interval during which duplicate events will be silently dropped from processing via continuous scanning
	EventDeduplicationInterval time.Duration                 `mapstructure:"eventDeduplicationInterval"`
	HTTPExporterConfig         *exporters.HTTPExporterConfig `mapstructure:"httpExporterConfig"`
	ExcludeNamespaces          []string                      `mapstructure:"excludeNamespaces"`
	IncludeNamespaces          []string                      `mapstructure:"includeNamespaces"`
	ExcludeNamespacesRegex     []string                      `mapstructure:"excludeNamespacesRegex"`
	IncludeNamespacesRegex     []string                      `mapstructure:"includeNamespacesRegex"`
	// PodScanGuardTime specifies the minimum age a pod without a parent must have before it is scanned
	PodScanGuardTime              time.Duration                  `mapstructure:"podScanGuardTime"`
	RegistryScanningSkipTlsVerify bool                           `mapstructure:"registryScanningSkipTlsVerify"`
	RegistryScanningInsecure      bool                           `mapstructure:"registryScanningInsecure"`
	ExcludeJsonPaths              []string                       `mapstructure:"excludeJsonPaths"`
	RulesUpdateConfig             rulesupdate.RulesUpdaterConfig `mapstructure:"rulesUpdateConfig"`
	SkipProfilesWithoutInstances  bool                           `mapstructure:"skipProfilesWithoutInstances"`
	// ContainerProfileRescanInterval is the minimum time between two relevancy scans of the same
	// ContainerProfile while its status and completion are unchanged; 0 scans on every update
	ContainerProfileRescanInterval time.Duration             `mapstructure:"containerProfileRescanInterval"`
	NodeAgentAutoscaler            NodeAgentAutoscalerConfig `mapstructure:"nodeAgentAutoscaler"`
	SBOMExport                     SBOMExportConfig          `mapstructure:"sbomExport"`
	SandboxGateway                 SandboxGatewayConfig      `mapstructure:"sandboxGateway"`
}

// SandboxGatewayConfig configures the sandbox gateway, turned on by the
// sandboxGateway capability.
type SandboxGatewayConfig struct {
	// IssuerPort is the HTTPS port node controllers request intermediates on.
	IssuerPort int `mapstructure:"issuerPort"`
	// ServiceAccount and DaemonSet name the gateway, in the operator's namespace.
	ServiceAccount string `mapstructure:"serviceAccount"`
	DaemonSet      string `mapstructure:"daemonSet"`
	// ServiceName is the operator Service node controllers reach the issuer through.
	ServiceName     string        `mapstructure:"serviceName"`
	IntermediateTTL time.Duration `mapstructure:"intermediateTTL"`
	RootTTL         time.Duration `mapstructure:"rootTTL"`
	// RootRotateBefore starts a planned rotation this long before the root expires.
	RootRotateBefore time.Duration `mapstructure:"rootRotateBefore"`
	// RootOverlap is how long the next root is trusted before it signs.
	RootOverlap time.Duration `mapstructure:"rootOverlap"`
	// IssuerSourceRate and IssuerSourceBurst bound the signing requests of one source address; IssuerMaxSources caps the addresses tracked.
	IssuerSourceRate  float64 `mapstructure:"issuerSourceRate"`
	IssuerSourceBurst int     `mapstructure:"issuerSourceBurst"`
	IssuerMaxSources  int     `mapstructure:"issuerMaxSources"`
	// RootNextGrace keeps every node on the current root this long after a next root is made.
	RootNextGrace time.Duration             `mapstructure:"rootNextGrace"`
	TrustWebhook  SandboxTrustWebhookConfig `mapstructure:"trustWebhook"`
}

// SandboxTrustWebhookConfig configures the webhook that prepares sandboxed pods
// to trust the gateway.
type SandboxTrustWebhookConfig struct {
	// BundleConfigMap and BundleKey name the trust bundle in each workload namespace.
	BundleConfigMap string `mapstructure:"bundleConfigMap"`
	BundleKey       string `mapstructure:"bundleKey"`
	// InitImage holds sandbox-trust-init and the system root bundle.
	InitImage string `mapstructure:"initImage"`
	// NSSInitImage runs certutil for Chromium; empty uses the workload's image.
	NSSInitImage string `mapstructure:"nssInitImage"`
	// GatewayPort is the gateway listener, excluded from mesh sidecars.
	GatewayPort int `mapstructure:"gatewayPort"`
	// GatewayHandoffPort is the gateway's second listener, used during upgrades, also excluded (0: none).
	GatewayHandoffPort int `mapstructure:"gatewayHandoffPort"`
}

// SBOMExportConfig configures the export of node SBOMs to Dependency-Track,
// turned on by the sbomExport capability.
type SBOMExportConfig struct {
	// ResyncInterval is how often the exporter compares what runs in the
	// cluster with what Dependency-Track holds.
	ResyncInterval time.Duration `mapstructure:"resyncInterval"`
	// MaxSBOMSize is the largest SBOM, in bytes, the exporter converts; larger
	// ones are skipped, which bounds the operator's memory.
	MaxSBOMSize     int64                 `mapstructure:"maxSBOMSize"`
	DependencyTrack DependencyTrackConfig `mapstructure:"dependencyTrack"`
}

// DependencyTrackConfig is where the exporter sends the SBOMs, and where in
// Dependency-Track's project tree they go. Names and versions are Go
// templates over the cluster, the namespace, its labels, and the image's
// repository and tag; Namespace annotations can override them.
type DependencyTrackConfig struct {
	// URL is the base URL of the Dependency-Track API server.
	URL string `mapstructure:"url"`
	// APIKeyFile is the file the API key is read from, on every request, so a
	// rotated Secret needs no restart.
	APIKeyFile string `mapstructure:"apiKeyFile"`
	// RootProject is where the exporter creates the parents it creates.
	RootProject DTCollectionConfig `mapstructure:"rootProject"`
	// Project is the project of one image in one namespace.
	Project DTProjectConfig `mapstructure:"project"`
}

// DTCollectionConfig is a collection project: the root, or an image's parent.
type DTCollectionConfig struct {
	Name    string `mapstructure:"name"`
	Version string `mapstructure:"version"`
	// Create lets the exporter create the project when it is missing. Without
	// it the project must exist, and the exporter never changes it.
	Create bool `mapstructure:"create"`
}

// DTProjectConfig is the project an image is uploaded to, and its parent.
type DTProjectConfig struct {
	Name    string             `mapstructure:"name"`
	Version string             `mapstructure:"version"`
	Parent  DTCollectionConfig `mapstructure:"parent"`
}

// IConfig is an interface for all config types used in the operator
type IConfig interface {
	Namespace() string
	AccountID() string
	AccessKey() string
	ClusterName() string
	ConcurrencyWorkers() int
	Components() Components
	AdmissionControllerEnabled() bool
	ContinuousScanEnabled() bool
	NodeSbomGenerationEnabled() bool
	RiskAcceptanceEnabled() bool
	SBOMExportEnabled() bool
	SBOMExportConfig() SBOMExportConfig
	CleanUpRoutineInterval() time.Duration
	MatchingRulesFilename() string
	TriggerSecurityFramework() bool
	KubescapeURL() string
	KubevulnURL() string
	SkipNamespace(ns string) bool
	GuardTime() time.Duration
	RegistryScanningSkipTlsVerify() bool
	RegistryScanningInsecure() bool
	ExcludeJsonPaths() []string
	SkipProfilesWithoutInstances() bool
	ContainerProfileRescanInterval() time.Duration
	RulesUpdateEnabled() bool
	NodeAgentAutoscalerConfig() NodeAgentAutoscalerConfig
	// DefaultFrameworks returns install-time posture frameworks from clusterData.
	// Empty means callers should keep their legacy fallback (e.g. "all" or the native trio).
	DefaultFrameworks() []string
	ExcludeControls() []string
}

// OperatorConfig implements IConfig
type OperatorConfig struct {
	serviceConfig   Config
	components      CapabilitiesConfig
	clusterConfig   utilsmetadata.ClusterConfig
	accountId       string
	accessKey       string
	namespaceFilter atomic.Pointer[namespaceFilter]
}

var _ IConfig = (*OperatorConfig)(nil)

func compileRegexes(patterns []string) ([]*regexp.Regexp, error) {
	var compiled []*regexp.Regexp
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("invalid regex pattern %q: %w", p, err)
		}
		compiled = append(compiled, re)
	}
	return compiled, nil
}

func NewOperatorConfig(components CapabilitiesConfig, clusterConfig utilsmetadata.ClusterConfig, creds *utils.Credentials, serviceConfig Config) (*OperatorConfig, error) {
	filter, err := newNamespaceFilter(serviceConfig)
	if err != nil {
		return nil, err
	}
	var account, accessKey string
	if creds != nil {
		account = creds.Account
		accessKey = creds.AccessKey
	}
	c := &OperatorConfig{
		components:    components,
		serviceConfig: serviceConfig,
		clusterConfig: clusterConfig,
		accountId:     account,
		accessKey:     accessKey,
	}
	c.namespaceFilter.Store(filter)
	return c, nil
}

func (c *OperatorConfig) ContinuousScanEnabled() bool {
	return c.clusterConfig.ContinuousPostureScan
}

func (c *OperatorConfig) AdmissionControllerEnabled() bool {
	return c.components.Capabilities.AdmissionController == "enable"
}

func (c *OperatorConfig) NodeSbomGenerationEnabled() bool {
	return c.components.Capabilities.NodeSbomGeneration == "enable"
}

// SBOMExportEnabled reports whether the sbomExport capability is on.
func (c *OperatorConfig) SBOMExportEnabled() bool {
	return c.components.Capabilities.SBOMExport == "enable"
}

// SBOMExportConfig returns where and how often to export SBOMs.
func (c *OperatorConfig) SBOMExportConfig() SBOMExportConfig {
	return c.serviceConfig.SBOMExport
}

// SandboxGatewayEnabled reports whether the sandboxGateway capability is on.
func (c *OperatorConfig) SandboxGatewayEnabled() bool {
	return c.components.Capabilities.SandboxGateway == "enable"
}

// SandboxGatewayConfig returns the sandbox gateway settings.
func (c *OperatorConfig) SandboxGatewayConfig() SandboxGatewayConfig {
	return c.serviceConfig.SandboxGateway
}

// RiskAcceptanceEnabled reports whether the riskAcceptance capability is on. The
// SecurityException watcher must gate on this because the operator's RBAC for
// securityexceptions/clustersecurityexceptions is only granted by the Helm chart
// when riskAcceptance is enabled — starting the watcher otherwise yields a
// permission-denied watch loop with no rescans.
func (c *OperatorConfig) RiskAcceptanceEnabled() bool {
	return c.components.Capabilities.RiskAcceptance == "enable"
}

func (c *OperatorConfig) KubevulnURL() string {
	return c.clusterConfig.KubevulnURL
}

func (c *OperatorConfig) KubescapeURL() string {
	return c.clusterConfig.KubescapeURL
}

func (c *OperatorConfig) TriggerSecurityFramework() bool {
	return c.serviceConfig.TriggerSecurityFramework
}

func (c *OperatorConfig) HttpExporterConfig() *exporters.HTTPExporterConfig {
	return c.serviceConfig.HTTPExporterConfig
}

func (c *OperatorConfig) Namespace() string {
	return c.serviceConfig.Namespace
}

func (c *OperatorConfig) CleanUpRoutineInterval() time.Duration {
	return c.serviceConfig.CleanUpRoutineInterval
}

func (c *OperatorConfig) MatchingRulesFilename() string {
	return c.serviceConfig.MatchingRulesFilename
}

func (c *OperatorConfig) ConcurrencyWorkers() int {
	return c.serviceConfig.ConcurrencyWorkers
}

func (c *OperatorConfig) Components() Components {
	return c.components.Components
}

func (c *OperatorConfig) AccountID() string {
	return c.accountId
}

func (c *OperatorConfig) AccessKey() string {
	return c.accessKey
}

func (c *OperatorConfig) ClusterName() string {
	return c.clusterConfig.ClusterName
}

func (c *OperatorConfig) ExcludeControls() []string {
	return slices.Clone(c.serviceConfig.ExcludeControls)
}

func (c *OperatorConfig) DefaultFrameworks() []string {
	out := make([]string, 0, len(c.clusterConfig.DefaultFrameworks))
	for _, f := range c.clusterConfig.DefaultFrameworks {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (c *OperatorConfig) SkipNamespace(ns string) bool {
	filter := c.namespaceFilter.Load()
	hasInclude := len(filter.include) > 0 || len(filter.includeRegex) > 0
	if hasInclude {
		if slices.Contains(filter.include, ns) {
			return false
		}
		for _, r := range filter.includeRegex {
			if r.MatchString(ns) {
				return false
			}
		}
		return true
	}

	if slices.Contains(filter.exclude, ns) {
		return true
	}
	for _, r := range filter.excludeRegex {
		if r.MatchString(ns) {
			return true
		}
	}
	return false
}

func (c *OperatorConfig) IncludeNamespaces() []string {
	return slices.Clone(c.namespaceFilter.Load().include)
}
func (c *OperatorConfig) ExcludeNamespaces() []string {
	return slices.Clone(c.namespaceFilter.Load().exclude)
}
func (c *OperatorConfig) IncludeNamespacesRegex() []string {
	return slices.Clone(c.namespaceFilter.Load().includePatterns)
}
func (c *OperatorConfig) ExcludeNamespacesRegex() []string {
	return slices.Clone(c.namespaceFilter.Load().excludePatterns)
}

func (c *OperatorConfig) GuardTime() time.Duration {
	return c.serviceConfig.PodScanGuardTime
}

func (c *OperatorConfig) RegistryScanningSkipTlsVerify() bool {
	return c.serviceConfig.RegistryScanningSkipTlsVerify
}

func (c *OperatorConfig) RegistryScanningInsecure() bool {
	return c.serviceConfig.RegistryScanningInsecure
}

func (c *OperatorConfig) ExcludeJsonPaths() []string {
	return c.serviceConfig.ExcludeJsonPaths
}

func (c *OperatorConfig) SkipProfilesWithoutInstances() bool {
	return c.serviceConfig.SkipProfilesWithoutInstances
}

func (c *OperatorConfig) ContainerProfileRescanInterval() time.Duration {
	return c.serviceConfig.ContainerProfileRescanInterval
}

func (c *OperatorConfig) RulesUpdateEnabled() bool {
	return c.serviceConfig.RulesUpdateConfig.Enabled
}

func (c *OperatorConfig) NodeAgentAutoscalerConfig() NodeAgentAutoscalerConfig {
	return c.serviceConfig.NodeAgentAutoscaler
}

// LoadConfig reads config.json from path over the defaults set here.
func LoadConfig(path string) (Config, error) {
	viper.AddConfigPath(path)
	viper.SetConfigName("config")
	viper.SetConfigType("json")

	viper.SetDefault("namespace", "kubescape")
	viper.SetDefault("namespaceFilterConfigMapName", "")
	viper.SetDefault("port", "4002")
	viper.SetDefault("bindAddress", "")
	viper.SetDefault("cleanupDelay", 10*time.Minute)
	viper.SetDefault("workerConcurrency", 3)
	viper.SetDefault("triggerSecurityFramework", false)
	viper.SetDefault("matchingRulesFilename", "/etc/config/matchingRules.json")
	viper.SetDefault("eventDeduplicationInterval", 2*time.Minute)
	viper.SetDefault("podScanGuardTime", time.Hour)
	viper.SetDefault("skipProfilesWithoutInstances", true)
	viper.SetDefault("containerProfileRescanInterval", time.Hour)
	viper.SetDefault("registryScanningSkipTlsVerify", false)
	viper.SetDefault("registryScanningInsecure", false)
	viper.SetDefault("rulesUpdateConfig.enabled", false)
	viper.SetDefault("rulesUpdateConfig.interval", 5*time.Minute)
	viper.SetDefault("rulesUpdateConfig.namespace", "default")
	viper.SetDefault("rulesUpdateConfig.excludeClusterObjects", false)

	// Node agent autoscaler defaults
	viper.SetDefault("nodeAgentAutoscaler.enabled", false)
	viper.SetDefault("nodeAgentAutoscaler.nodeGroupLabel", "node.kubernetes.io/instance-type")
	viper.SetDefault("nodeAgentAutoscaler.defaultNodeGroup", "default")
	viper.SetDefault("nodeAgentAutoscaler.resourcePercentages.requestCPU", 2)
	viper.SetDefault("nodeAgentAutoscaler.resourcePercentages.requestMemory", 2)
	viper.SetDefault("nodeAgentAutoscaler.resourcePercentages.limitCPU", 5)
	viper.SetDefault("nodeAgentAutoscaler.resourcePercentages.limitMemory", 5)
	viper.SetDefault("nodeAgentAutoscaler.minResources.cpu", "100m")
	viper.SetDefault("nodeAgentAutoscaler.minResources.memory", "180Mi")
	viper.SetDefault("nodeAgentAutoscaler.maxResources.cpu", "2000m")
	viper.SetDefault("nodeAgentAutoscaler.maxResources.memory", "4Gi")
	viper.SetDefault("nodeAgentAutoscaler.reconcileInterval", 5*time.Minute)
	viper.SetDefault("nodeAgentAutoscaler.templatePath", "/etc/templates/daemonset-template.yaml")
	viper.SetDefault("nodeAgentAutoscaler.operatorDeploymentName", "operator")
	viper.SetDefault("nodeAgentAutoscaler.goMemLimitPercentage", 0.8)
	viper.SetDefault("nodeAgentAutoscaler.seLinuxType", "spc_t")
	viper.SetDefault("nodeAgentAutoscaler.bottlerocketAutoDetect", true)

	// SBOM export defaults: the project tree is <cluster>/<namespace>/<repository>:<tag>
	viper.SetDefault("sbomExport.resyncInterval", time.Hour)
	viper.SetDefault("sbomExport.maxSBOMSize", 10<<20)
	viper.SetDefault("sbomExport.dependencyTrack.apiKeyFile", "/etc/sbom-export/api-key")
	viper.SetDefault("sbomExport.dependencyTrack.rootProject.name", "{{ .Cluster }}")
	viper.SetDefault("sbomExport.dependencyTrack.rootProject.version", "current")
	viper.SetDefault("sbomExport.dependencyTrack.rootProject.create", true)
	viper.SetDefault("sbomExport.dependencyTrack.project.name", "{{ .Cluster }}/{{ .Namespace }}/{{ .Repository }}")
	viper.SetDefault("sbomExport.dependencyTrack.project.version", "{{ .Tag }}")
	viper.SetDefault("sbomExport.dependencyTrack.project.parent.name", "{{ .Cluster }}/{{ .Namespace }}")
	viper.SetDefault("sbomExport.dependencyTrack.project.parent.version", "current")
	viper.SetDefault("sbomExport.dependencyTrack.project.parent.create", true)

	viper.SetDefault("sandboxGateway.issuerPort", 8446)
	viper.SetDefault("sandboxGateway.serviceAccount", "sandbox-gateway")
	viper.SetDefault("sandboxGateway.daemonSet", "sandbox-gateway")
	viper.SetDefault("sandboxGateway.serviceName", "operator")
	viper.SetDefault("sandboxGateway.intermediateTTL", 24*time.Hour)
	viper.SetDefault("sandboxGateway.rootTTL", 365*24*time.Hour)
	viper.SetDefault("sandboxGateway.rootRotateBefore", 120*24*time.Hour)
	viper.SetDefault("sandboxGateway.rootOverlap", 90*24*time.Hour)
	viper.SetDefault("sandboxGateway.issuerSourceRate", 1.0)
	viper.SetDefault("sandboxGateway.issuerSourceBurst", 5)
	viper.SetDefault("sandboxGateway.issuerMaxSources", 4096)
	viper.SetDefault("sandboxGateway.rootNextGrace", 2*time.Minute)
	viper.SetDefault("sandboxGateway.trustWebhook.bundleConfigMap", "sandbox-gateway-trust")
	viper.SetDefault("sandboxGateway.trustWebhook.bundleKey", "ca.crt")
	viper.SetDefault("sandboxGateway.trustWebhook.initImage", "")
	viper.SetDefault("sandboxGateway.trustWebhook.nssInitImage", "")
	viper.SetDefault("sandboxGateway.trustWebhook.gatewayPort", 18443)
	// Omitted: no second port, so an install that already uses 18445 as gatewayPort keeps its webhook.
	viper.SetDefault("sandboxGateway.trustWebhook.gatewayHandoffPort", 0)

	viper.AutomaticEnv()

	err := viper.ReadInConfig()
	if err != nil {
		return Config{}, err
	}

	var c Config
	err = viper.Unmarshal(&c)
	if err != nil {
		return Config{}, err
	}

	// Viper weakly converts scalars and numbers; decode this list strictly.
	if raw := viper.Get("excludeControls"); raw != nil {
		data, err := json.Marshal(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid excludeControls: %w", err)
		}
		if err := json.Unmarshal(data, &c.ExcludeControls); err != nil {
			return Config{}, fmt.Errorf("invalid excludeControls: %w", err)
		}
	}
	for _, control := range c.ExcludeControls {
		if strings.TrimSpace(control) == "" {
			return Config{}, fmt.Errorf("excludeControls contains an empty control identifier")
		}
	}

	// The issuer's DNS names, and so what node intermediates may not sign, are built from this Service name.
	if errs := validation.IsDNS1035Label(c.SandboxGateway.ServiceName); len(errs) > 0 {
		return Config{}, fmt.Errorf("invalid sandboxGateway.serviceName %q: %s", c.SandboxGateway.ServiceName, strings.Join(errs, "; "))
	}

	if _, err := compileRegexes(c.IncludeNamespacesRegex); err != nil {
		return Config{}, fmt.Errorf("invalid includeNamespacesRegex: %w", err)
	}
	if _, err := compileRegexes(c.ExcludeNamespacesRegex); err != nil {
		return Config{}, fmt.Errorf("invalid excludeNamespacesRegex: %w", err)
	}

	return c, nil
}

func LoadClusterConfig() (utilsmetadata.ClusterConfig, error) {
	pathAndFileName, present := os.LookupEnv("CONFIG")
	if !present {
		pathAndFileName = "/etc/config/clusterData.json"
	}

	clusterConfig, err := utilsmetadata.LoadConfig(pathAndFileName)
	if err != nil {
		return utilsmetadata.ClusterConfig{}, err
	}

	return *clusterConfig, err
}

func ValidateConfig(config IConfig) error {
	if config.AccountID() == "" && config.Components().ServiceDiscovery.Enabled {
		return fmt.Errorf("missing account id")
	}

	if config.ClusterName() == "" {
		return fmt.Errorf("missing cluster name in config")
	}
	return nil
}
