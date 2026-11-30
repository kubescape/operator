package trustwebhook

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/utils/ptr"
)

// Names other components read; changing one needs the reader changed too.
const (
	PreparedAnnotation        = "sandbox.kubescape.io/gateway-prepared"
	IstioExcludeOutboundPorts = "traffic.sidecar.istio.io/excludeOutboundPorts"
	LinkerdSkipOutboundPorts  = "config.linkerd.io/skip-outbound-ports"
)

// Paths and names the webhook adds to a pod.
const (
	caDir             = "/etc/kubescape-sandbox-ca"
	InitContainerName = "kubescape-sandbox-trust"
	caVolumeName      = "kubescape-sandbox-ca"
	trustVolumeName   = "kubescape-sandbox-trust"
	initBinary        = "/usr/bin/sandbox-trust-init"
	systemBundle      = "/etc/ssl/certs/ca-certificates.crt"
	initRunAsID       = int64(65532)
)

// Files the init container writes.
const (
	TrustDir           = trustbundle.TrustDir
	CAFile             = trustbundle.CAFile
	BundleFile         = trustbundle.BundleFile
	TrustStoreFile     = trustbundle.TrustStoreFile
	TrustStorePassword = trustbundle.TrustStorePassword
)

// Trust variables a pod may already set. JAVA_TOOL_OPTIONS is handled apart.
var bundleVars = []string{"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "AWS_CA_BUNDLE"}

const javaToolOptions = "JAVA_TOOL_OPTIONS"

// Settings are the webhook's configuration values.
type Settings struct {
	BundleConfigMap string
	BundleKey       string
	InitImage       string
	GatewayPort     int
}

// Selection is which containers of a pod the covering policies name.
type Selection struct {
	// AllRegular: some policy names "*", which matches regular containers only.
	AllRegular bool
	Names      map[string]bool
}

// Empty reports whether no policy selects the pod.
func (s Selection) Empty() bool { return !s.AllRegular && len(s.Names) == 0 }

func (s Selection) regular(name string) bool { return s.AllRegular || s.Names[name] }

// Result is what Prepare decided.
type Result struct {
	Pod      *corev1.Pod
	Prepared bool
	Warnings []string
}

// Prepare returns a prepared copy of pod: the bundle volume and init container, the
// trust variables on each selected container, the prepared annotation and the mesh
// exclusions. A pod it cannot prepare without replacing a value is returned without
// the annotation, so node-agent never binds it.
func Prepare(pod *corev1.Pod, sel Selection, bundle []byte, nsAnnotations map[string]string, s Settings) Result {
	out := pod.DeepCopy()
	if sel.Empty() {
		return Result{Pod: out}
	}
	if hasInitContainer(out) {
		// Already prepared: reinvoked after a later webhook, or a copied pod.
		return Result{Pod: out, Prepared: out.Annotations[PreparedAnnotation] != ""}
	}
	if out.Spec.OS != nil && out.Spec.OS.Name == corev1.Windows {
		return unprepared(out, "the init container runs on Linux only")
	}
	roots, err := trustbundle.ParseRoots(bundle)
	if err != nil {
		return unprepared(out, fmt.Sprintf("trust bundle ConfigMap %s: %v", s.BundleConfigMap, err))
	}
	targets := selectedContainers(out, sel)
	if len(targets) == 0 {
		return unprepared(out, "no container of the pod matches the policies' container names")
	}
	for _, c := range targets {
		if reason := blocker(c); reason != "" {
			return unprepared(out, fmt.Sprintf("container %s %s", c.Name, reason))
		}
	}
	for _, c := range targets {
		addTrustEnv(c)
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: trustVolumeName, MountPath: TrustDir, ReadOnly: true})
	}
	out.Spec.Volumes = append(out.Spec.Volumes, bundleVolumes(s)...)
	out.Spec.InitContainers = append([]corev1.Container{initContainer(s)}, out.Spec.InitContainers...)
	if out.Annotations == nil {
		out.Annotations = map[string]string{}
	}
	out.Annotations[PreparedAnnotation] = trustbundle.PreparedValue(roots)
	port := strconv.Itoa(s.GatewayPort)
	out.Annotations[IstioExcludeOutboundPorts] = mergePorts(out.Annotations[IstioExcludeOutboundPorts], port)
	linkerd, ok := out.Annotations[LinkerdSkipOutboundPorts]
	if !ok {
		// A pod annotation hides the namespace's, so carry the namespace's value over.
		linkerd = nsAnnotations[LinkerdSkipOutboundPorts]
	}
	out.Annotations[LinkerdSkipOutboundPorts] = mergePorts(linkerd, port)
	return Result{Pod: out, Prepared: true}
}

func unprepared(pod *corev1.Pod, reason string) Result {
	warnings := []string{"sandbox gateway: pod not prepared: " + reason}
	if _, ok := pod.Annotations[PreparedAnnotation]; ok {
		delete(pod.Annotations, PreparedAnnotation)
		warnings = append(warnings, "sandbox gateway: removed a "+PreparedAnnotation+" annotation the webhook did not set")
	}
	return Result{Pod: pod, Warnings: warnings}
}

func hasInitContainer(pod *corev1.Pod) bool {
	return slices.ContainsFunc(pod.Spec.InitContainers, func(c corev1.Container) bool { return c.Name == InitContainerName })
}

func selectedContainers(pod *corev1.Pod, sel Selection) []*corev1.Container {
	var out []*corev1.Container
	for i := range pod.Spec.InitContainers {
		if sel.Names[pod.Spec.InitContainers[i].Name] {
			out = append(out, &pod.Spec.InitContainers[i])
		}
	}
	for i := range pod.Spec.Containers {
		if sel.regular(pod.Spec.Containers[i].Name) {
			out = append(out, &pod.Spec.Containers[i])
		}
	}
	return out
}

// blocker says why a container's trust settings cannot be extended here ("" when they can).
func blocker(c *corev1.Container) string {
	if len(c.EnvFrom) > 0 {
		return "uses envFrom, which may set a trust variable the webhook cannot see"
	}
	for _, e := range c.Env {
		if slices.Contains(bundleVars, e.Name) {
			return "already sets " + e.Name
		}
		if e.Name == javaToolOptions {
			if e.ValueFrom != nil {
				return "sets " + javaToolOptions + " from a reference"
			}
			if strings.Contains(e.Value, "javax.net.ssl.trustStore") {
				return "sets its own Java truststore in " + javaToolOptions
			}
		}
	}
	return ""
}

func javaTrustOptions() string {
	return "-Djavax.net.ssl.trustStore=" + TrustStoreFile +
		" -Djavax.net.ssl.trustStoreType=PKCS12" +
		" -Djavax.net.ssl.trustStorePassword=" + TrustStorePassword
}

func addTrustEnv(c *corev1.Container) {
	c.Env = append(c.Env,
		corev1.EnvVar{Name: "NODE_EXTRA_CA_CERTS", Value: CAFile},
		corev1.EnvVar{Name: "SSL_CERT_FILE", Value: BundleFile},
		corev1.EnvVar{Name: "REQUESTS_CA_BUNDLE", Value: BundleFile},
		corev1.EnvVar{Name: "AWS_CA_BUNDLE", Value: BundleFile},
	)
	for i := range c.Env {
		if c.Env[i].Name == javaToolOptions {
			c.Env[i].Value = strings.TrimSpace(c.Env[i].Value + " " + javaTrustOptions())
			return
		}
	}
	c.Env = append(c.Env, corev1.EnvVar{Name: javaToolOptions, Value: javaTrustOptions()})
}

func bundleVolumes(s Settings) []corev1.Volume {
	return []corev1.Volume{
		{Name: caVolumeName, VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: s.BundleConfigMap},
			Items:                []corev1.KeyToPath{{Key: s.BundleKey, Path: "ca.crt"}},
		}}},
		{Name: trustVolumeName, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
			SizeLimit: ptr.To(resource.MustParse("16Mi")),
		}}},
	}
}

func initContainer(s Settings) corev1.Container {
	return corev1.Container{
		Name:  InitContainerName,
		Image: s.InitImage,
		Command: []string{initBinary, "build",
			"--ca", caDir + "/ca.crt", "--system", systemBundle, "--out", TrustDir},
		ImagePullPolicy:          corev1.PullIfNotPresent,
		TerminationMessagePolicy: corev1.TerminationMessageFallbackToLogsOnError,
		VolumeMounts: []corev1.VolumeMount{
			{Name: caVolumeName, MountPath: caDir, ReadOnly: true},
			{Name: trustVolumeName, MountPath: TrustDir},
		},
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("10m"), corev1.ResourceMemory: resource.MustParse("16Mi")},
			Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
		},
		SecurityContext: restrictedSecurityContext(),
	}
}

// restrictedSecurityContext passes the restricted Pod Security Standard.
func restrictedSecurityContext() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		RunAsNonRoot:             ptr.To(true),
		RunAsUser:                ptr.To(initRunAsID),
		RunAsGroup:               ptr.To(initRunAsID),
		AllowPrivilegeEscalation: ptr.To(false),
		ReadOnlyRootFilesystem:   ptr.To(true),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
}

// mergePorts adds port to a comma-separated port list unless a port or range already covers it.
func mergePorts(existing, port string) string {
	p, _ := strconv.Atoi(port)
	var parts []string
	for _, part := range strings.Split(existing, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		if part == "*" || covers(part, p) {
			return existing
		}
		parts = append(parts, part)
	}
	return strings.Join(append(parts, port), ",")
}

func covers(entry string, port int) bool {
	lo, hi, isRange := strings.Cut(entry, "-")
	a, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil {
		return false
	}
	if !isRange {
		return a == port
	}
	b, err := strconv.Atoi(strings.TrimSpace(hi))
	return err == nil && a <= port && port <= b
}
