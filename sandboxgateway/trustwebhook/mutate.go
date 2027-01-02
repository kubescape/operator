package trustwebhook

import (
	"errors"
	"fmt"
	"path"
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
	PreparedAnnotation = "sandbox.kubescape.io/gateway-prepared"
	// NSSHomeAnnotation opts a pod into the Chromium step; its value is the browser user's home.
	NSSHomeAnnotation = "sandbox.kubescape.io/gateway-nss-home"
	// ReportLabel marks pods whose copy or Chromium step may report a fallback.
	ReportLabel               = "sandbox.kubescape.io/gateway-trust-report"
	IstioExcludeOutboundPorts = "traffic.sidecar.istio.io/excludeOutboundPorts"
	LinkerdSkipOutboundPorts  = "config.linkerd.io/skip-outbound-ports"
	// SandboxLabel=SandboxLabelValue on a pod places it in the sandbox; the backend sets it on the pod template.
	SandboxLabel      = "kubescape.io/sandbox"
	SandboxLabelValue = "true"
)

// Paths and names the webhook adds to a pod.
const (
	caDir             = "/etc/kubescape-sandbox-ca"
	InitContainerName = "kubescape-sandbox-trust"
	caVolumeName      = "kubescape-sandbox-ca"
	trustVolumeName   = "kubescape-sandbox-trust"
	initBinary        = "/usr/bin/sandbox-trust-init"
	systemBundle      = "/etc/ssl/certs/ca-certificates.crt"
	nssVolumeName     = "kubescape-sandbox-nssdb"
	nssInitDir        = "/kubescape-sandbox-nssdb"
	nssInitName       = InitContainerName + "-nss"
)

// Files the init container writes.
const (
	TrustDir           = trustbundle.TrustDir
	CAFile             = trustbundle.CAFile
	BundleFile         = trustbundle.BundleFile
	TrustStoreFile     = trustbundle.TrustStoreFile
	TrustStorePassword = trustbundle.TrustStorePassword
)

const javaToolOptions = "JAVA_TOOL_OPTIONS"

// Settings are the webhook's configuration values.
type Settings struct {
	BundleConfigMap string
	BundleKey       string
	InitImage       string
	// NSSInitImage runs the Chromium step; empty means the first selected container's image.
	NSSInitImage string
	GatewayPort  int
	// HandoffPort is the gateway's second listener, for upgrades (0: none).
	HandoffPort int
	// Namespace is the operator's own; its pods are never prepared by the sandbox label.
	Namespace string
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

// Prepare returns a prepared copy of pod: the bundle volume and init containers, the
// trust variables on each selected container, the prepared annotation and the mesh
// exclusions. A container that already names a trust file gets a copy step that runs
// its own image and appends the gateway roots to that file. A pod it cannot prepare
// is returned without the annotation, so node-agent never binds it.
func Prepare(pod *corev1.Pod, sel Selection, bundle []byte, nsAnnotations map[string]string, s Settings) Result {
	out := pod.DeepCopy()
	if sel.Empty() {
		// Unselected pods are never bound, so no annotation survives, even next to the webhook's own init container.
		if _, ok := out.Annotations[PreparedAnnotation]; ok {
			delete(out.Annotations, PreparedAnnotation)
			return Result{Pod: out, Warnings: []string{forgedAnnotationWarning}}
		}
		return Result{Pod: out}
	}
	if out.Spec.OS != nil && out.Spec.OS.Name == corev1.Windows {
		return unprepared(out, "the init container runs on Linux only")
	}
	roots, err := trustbundle.ParseRoots(bundle)
	if err != nil {
		return unprepared(out, fmt.Sprintf("trust bundle ConfigMap %s: %v", s.BundleConfigMap, err))
	}
	prepared := trustbundle.PreparedValue(roots)
	found, own := ownInitContainer(out, s, prepared)
	if own {
		// Reinvoked after a later webhook, or a copied pod; the annotation is always the bundle's, never the pod's.
		var warnings []string
		if out.Annotations[PreparedAnnotation] != prepared {
			if out.Annotations == nil {
				out.Annotations = map[string]string{}
			}
			out.Annotations[PreparedAnnotation] = prepared
			warnings = append(warnings, "sandbox gateway: rewrote a "+PreparedAnnotation+" annotation the webhook did not set")
		}
		// A copy of a pod prepared before a port was added gets it in its annotations; a sidecar already injected into
		// the copied spec keeps its own exclusions, so such a copy is recreated from its owner.
		mergeMeshExclusions(out, nsAnnotations, s)
		return Result{Pod: out, Prepared: true, Warnings: warnings}
	}
	var warnings []string
	if found {
		removeForged(out)
		warnings = append(warnings, "sandbox gateway: replaced a "+InitContainerName+" init container the webhook did not set")
	}
	targets := selectedContainers(out, sel)
	if len(targets) == 0 {
		res := unprepared(out, "no container of the pod matches the policies' container names")
		res.Warnings = append(warnings, res.Warnings...)
		return res
	}
	if conflict := reservedConflict(out, targets); conflict != "" {
		res := unprepared(out, conflict)
		res.Warnings = append(warnings, res.Warnings...)
		return res
	}
	var inits []corev1.Container
	for _, c := range targets {
		dir := ""
		if needsCopy(c) {
			dir = trustbundle.ContainerDir(len(inits))
			inits = append(inits, copyContainer(c, len(inits)))
		}
		if w := setTrustEnv(c, dir); w != "" {
			warnings = append(warnings, fmt.Sprintf("sandbox gateway: container %s: %s", c.Name, w))
		}
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: trustVolumeName, MountPath: TrustDir, ReadOnly: true})
	}
	if home, ok := out.Annotations[NSSHomeAnnotation]; ok {
		if nss, err := nssContainer(home, out, targets, s); err != nil {
			warnings = append(warnings, "sandbox gateway: Chromium step skipped: "+err.Error())
		} else {
			inits = append(inits, nss)
			for _, c := range targets {
				c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: nssVolumeName, MountPath: path.Join(home, ".pki", "nssdb")})
			}
			out.Spec.Volumes = append(out.Spec.Volumes, corev1.Volume{Name: nssVolumeName, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		}
	}
	out.Spec.Volumes = append(out.Spec.Volumes, bundleVolumes(s)...)
	out.Spec.InitContainers = append(append([]corev1.Container{initContainer(s, prepared)}, inits...), out.Spec.InitContainers...)
	// Every prepared pod has a build step that may fall back, so the reporter watches them all.
	if out.Labels == nil {
		out.Labels = map[string]string{}
	}
	out.Labels[ReportLabel] = "true"
	if out.Annotations == nil {
		out.Annotations = map[string]string{}
	}
	out.Annotations[PreparedAnnotation] = prepared
	mergeMeshExclusions(out, nsAnnotations, s)
	return Result{Pod: out, Prepared: true, Warnings: warnings}
}

// mergeMeshExclusions adds the gateway ports to the pod's mesh exclusion annotations.
func mergeMeshExclusions(out *corev1.Pod, nsAnnotations map[string]string, s Settings) {
	if out.Annotations == nil {
		out.Annotations = map[string]string{}
	}
	ports := []string{strconv.Itoa(s.GatewayPort)}
	if s.HandoffPort != 0 {
		ports = append(ports, strconv.Itoa(s.HandoffPort))
	}
	// A pod annotation hides the namespace's and the mesh-wide default, so carry the namespace's value over.
	for _, key := range []string{IstioExcludeOutboundPorts, LinkerdSkipOutboundPorts} {
		value, ok := out.Annotations[key]
		if !ok {
			value = nsAnnotations[key]
		}
		for _, port := range ports {
			value = mergePorts(value, port)
		}
		out.Annotations[key] = value
	}
}

const forgedAnnotationWarning = "sandbox gateway: removed a " + PreparedAnnotation + " annotation the webhook did not set"

func unprepared(pod *corev1.Pod, reason string) Result {
	warnings := []string{"sandbox gateway: pod not prepared: " + reason}
	if _, ok := pod.Annotations[PreparedAnnotation]; ok {
		delete(pod.Annotations, PreparedAnnotation)
		warnings = append(warnings, forgedAnnotationWarning)
	}
	return Result{Pod: pod, Warnings: warnings}
}

// ownInitContainer reports whether the pod has an init container of the webhook's name, and whether it matches the webhook's own.
func ownInitContainer(pod *corev1.Pod, s Settings, prepared string) (found, own bool) {
	i := slices.IndexFunc(pod.Spec.InitContainers, func(c corev1.Container) bool { return c.Name == InitContainerName })
	if i < 0 {
		return false, false
	}
	// The command must expect the current bundle's roots, which a pod creator cannot choose.
	c, want := pod.Spec.InitContainers[i], initContainer(s, prepared)
	if c.Image != want.Image || !slices.Equal(c.Command, want.Command) || len(c.Args) != 0 {
		return true, false
	}
	isOwn := func(m corev1.VolumeMount) bool {
		return slices.ContainsFunc(want.VolumeMounts, func(w corev1.VolumeMount) bool { return sameMount(m, w) })
	}
	for _, w := range want.VolumeMounts {
		if !slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return sameMount(m, w) }) {
			return true, false
		}
	}
	// Another webhook may add mounts (a token, for example), but none may shadow what the helper reads, runs or writes.
	for _, m := range c.VolumeMounts {
		if isOwn(m) {
			continue
		}
		for _, p := range []string{path.Dir(initBinary), caDir, TrustDir} {
			if pathsOverlap(m.MountPath, p) {
				return true, false
			}
		}
	}
	return true, ownVolumes(pod, s)
}

func sameMount(m, w corev1.VolumeMount) bool {
	return m.Name == w.Name && m.MountPath == w.MountPath && m.ReadOnly == w.ReadOnly && m.SubPath == "" && m.SubPathExpr == "" &&
		(m.MountPropagation == nil || *m.MountPropagation == corev1.MountPropagationNone)
}

// ownVolumes reports whether the bundle volumes are the ones the webhook adds.
func ownVolumes(pod *corev1.Pod, s Settings) bool {
	var ca, trust bool
	for _, v := range pod.Spec.Volumes {
		switch v.Name {
		case caVolumeName:
			cm := v.ConfigMap
			ca = cm != nil && cm.Name == s.BundleConfigMap && len(cm.Items) == 1 && cm.Items[0].Key == s.BundleKey && cm.Items[0].Path == "ca.crt"
		case trustVolumeName:
			trust = v.EmptyDir != nil
		}
	}
	return ca && trust
}

func pathsOverlap(a, b string) bool {
	a, b = path.Clean("/"+a), path.Clean("/"+b)
	under := func(x, y string) bool { return x == y || y == "/" || strings.HasPrefix(x, y+"/") }
	return under(a, b) || under(b, a)
}

// reservedConflict names a volume, container or mount path of the pod that the webhook would add again ("" when none).
func reservedConflict(pod *corev1.Pod, targets []*corev1.Container) string {
	for _, v := range pod.Spec.Volumes {
		if v.Name == caVolumeName || v.Name == trustVolumeName || v.Name == nssVolumeName {
			return fmt.Sprintf("the pod already has a volume named %s", v.Name)
		}
	}
	for _, cs := range [][]corev1.Container{pod.Spec.InitContainers, pod.Spec.Containers} {
		for _, c := range cs {
			if c.Name == InitContainerName || strings.HasPrefix(c.Name, InitContainerName+"-") {
				return fmt.Sprintf("the pod already has a container named %s", c.Name)
			}
		}
	}
	for _, c := range targets {
		for _, m := range c.VolumeMounts {
			if p := path.Clean(m.MountPath); underDir(p, TrustDir) || underDir(p, caDir) {
				return fmt.Sprintf("container %s already mounts a volume at %s", c.Name, p)
			}
		}
	}
	return ""
}

// underDir reports whether p is dir or inside it.
func underDir(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// removeForged drops the init containers, volumes and mounts that use the webhook's names, so it can add its own.
func removeForged(pod *corev1.Pod) {
	ours := func(name string) bool {
		return name == InitContainerName || strings.HasPrefix(name, InitContainerName+"-")
	}
	pod.Spec.InitContainers = slices.DeleteFunc(pod.Spec.InitContainers, func(c corev1.Container) bool { return ours(c.Name) })
	volume := func(name string) bool {
		return name == caVolumeName || name == trustVolumeName || name == nssVolumeName
	}
	pod.Spec.Volumes = slices.DeleteFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return volume(v.Name) })
	for _, cs := range [][]corev1.Container{pod.Spec.InitContainers, pod.Spec.Containers} {
		for i := range cs {
			cs[i].VolumeMounts = slices.DeleteFunc(cs[i].VolumeMounts, func(m corev1.VolumeMount) bool { return volume(m.Name) })
		}
	}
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

// needsCopy reports whether a container may name a trust file the webhook cannot read:
// set in its env, through envFrom, or a Java trust store in JAVA_TOOL_OPTIONS.
func needsCopy(c *corev1.Container) bool {
	if len(c.EnvFrom) > 0 {
		return true
	}
	for _, e := range c.Env {
		if slices.Contains(trustbundle.BundleVars, e.Name) {
			return true
		}
		if e.Name == javaToolOptions && (e.ValueFrom != nil || strings.Contains(e.Value, "javax.net.ssl.trustStore")) {
			return true
		}
	}
	return false
}

func javaTrustOptions(store string) string {
	return "-Djavax.net.ssl.trustStore=" + store +
		" -Djavax.net.ssl.trustStoreType=PKCS12" +
		" -Djavax.net.ssl.trustStorePassword=" + TrustStorePassword
}

// setTrustEnv points the trust variables at the shared files, or at the container's
// own directory when it has a copy step, and returns a warning for what it left unset.
func setTrustEnv(c *corev1.Container, dir string) string {
	store := TrustStoreFile
	for _, name := range trustbundle.BundleVars {
		value := BundleFile
		switch {
		case dir != "":
			value = trustbundle.VarFile(dir, name)
		case name == "NODE_EXTRA_CA_CERTS":
			value = CAFile
		}
		// The copy step keeps any original definition and appends the roots to its file.
		c.Env = slices.DeleteFunc(c.Env, func(e corev1.EnvVar) bool { return e.Name == name })
		c.Env = append(c.Env, corev1.EnvVar{Name: name, Value: value})
	}
	if dir != "" {
		store = dir + "/" + trustbundle.TrustStoreName
	}
	opts := javaTrustOptions(store)
	// Kubernetes uses the last definition of a duplicated variable.
	i := lastIndex(c.Env, javaToolOptions)
	switch {
	case i < 0 && len(c.EnvFrom) > 0:
		// A new variable would hide a value envFrom may set, and an undefined self-reference stops the JVM.
		return javaToolOptions + " may come from envFrom, so the Java trust store was not set"
	case i < 0:
		c.Env = append(c.Env, corev1.EnvVar{Name: javaToolOptions, Value: opts})
	case c.Env[i].ValueFrom != nil:
		// A later definition can expand the earlier one.
		c.Env = append(c.Env, corev1.EnvVar{Name: javaToolOptions, Value: "$(" + javaToolOptions + ") " + opts})
	default:
		c.Env[i].Value = strings.TrimSpace(c.Env[i].Value + " " + opts)
	}
	return ""
}

func lastIndex(env []corev1.EnvVar, name string) int {
	for i := len(env) - 1; i >= 0; i-- {
		if env[i].Name == name {
			return i
		}
	}
	return -1
}

// copyContainer runs the workload's own image with its own environment, so the helper
// reads the trust files the workload would read and appends the gateway roots.
func copyContainer(c *corev1.Container, n int) corev1.Container {
	var env []corev1.EnvVar
	for _, e := range c.Env {
		e := *e.DeepCopy()
		if f := e.ValueFrom; f != nil && f.ResourceFieldRef != nil && f.ResourceFieldRef.ContainerName == "" {
			f.ResourceFieldRef.ContainerName = c.Name
		}
		env = append(env, e)
	}
	init := helperContainer(fmt.Sprintf("%s-%d", InitContainerName, n), c.Image, c.ImagePullPolicy, c.SecurityContext,
		trustbundle.HelperFile, "extend", "--trust", TrustDir, "--out", trustbundle.ContainerDir(n))
	init.Env = env
	init.EnvFrom = slices.Clone(c.EnvFrom)
	// The workload's own mounts, read-only, so a trust file from a ConfigMap or Secret is readable.
	for _, m := range c.VolumeMounts {
		if underDir(path.Clean(m.MountPath), TrustDir) {
			continue
		}
		m.ReadOnly, m.MountPropagation = true, nil
		init.VolumeMounts = append(init.VolumeMounts, m)
	}
	init.VolumeMounts = append(init.VolumeMounts, corev1.VolumeMount{Name: trustVolumeName, MountPath: TrustDir})
	return init
}

// nssContainer imports the roots into a copy of the image's NSS store, for Chromium.
func nssContainer(home string, pod *corev1.Pod, targets []*corev1.Container, s Settings) (corev1.Container, error) {
	if !path.IsAbs(home) || path.Clean(home) != home || home == "/" {
		return corev1.Container{}, fmt.Errorf("%s must be a clean absolute path, got %q", NSSHomeAnnotation, home)
	}
	// The browser is a regular container; a selected init container is not it.
	i := slices.IndexFunc(targets, func(c *corev1.Container) bool {
		return slices.ContainsFunc(pod.Spec.Containers, func(r corev1.Container) bool { return r.Name == c.Name })
	})
	if i < 0 {
		return corev1.Container{}, errors.New("no regular container of the pod is selected")
	}
	browser := targets[i]
	command := []string{trustbundle.HelperFile, "nss", "--home", home, "--db", nssInitDir, "--ca", CAFile}
	image, pull := s.NSSInitImage, corev1.PullIfNotPresent
	if image == "" {
		image, pull = browser.Image, browser.ImagePullPolicy
	} else if !hasRunAsUser(pod, browser) {
		// Another image may run as another user than the browser's, so the store must stay readable to it.
		command = append(command, "--readable")
	}
	init := helperContainer(nssInitName, image, pull, browser.SecurityContext, command...)
	init.VolumeMounts = []corev1.VolumeMount{
		{Name: trustVolumeName, MountPath: TrustDir, ReadOnly: true},
		{Name: nssVolumeName, MountPath: nssInitDir},
	}
	return init, nil
}

func hasRunAsUser(pod *corev1.Pod, c *corev1.Container) bool {
	return (c.SecurityContext != nil && c.SecurityContext.RunAsUser != nil) ||
		(pod.Spec.SecurityContext != nil && pod.Spec.SecurityContext.RunAsUser != nil)
}

// helperContainer runs the copied helper as the workload's user, with nothing else.
func helperContainer(name, image string, pull corev1.PullPolicy, workload *corev1.SecurityContext, command ...string) corev1.Container {
	sc := restrictedSecurityContext()
	sc.RunAsUser, sc.RunAsGroup, sc.RunAsNonRoot = nil, nil, nil
	if workload != nil {
		sc.RunAsUser, sc.RunAsGroup, sc.RunAsNonRoot = workload.RunAsUser, workload.RunAsGroup, workload.RunAsNonRoot
	}
	return corev1.Container{
		Name: name, Image: image, ImagePullPolicy: pull, Command: command,
		TerminationMessagePolicy: corev1.TerminationMessageFallbackToLogsOnError,
		Resources:                initResources(),
		SecurityContext:          sc,
	}
}

func bundleVolumes(s Settings) []corev1.Volume {
	return []corev1.Volume{
		{Name: caVolumeName, VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: s.BundleConfigMap},
			Items:                []corev1.KeyToPath{{Key: s.BundleKey, Path: "ca.crt"}},
		}}},
		// In memory, so the copied helper runs even where the node's disk is mounted noexec.
		{Name: trustVolumeName, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
			Medium: corev1.StorageMediumMemory, SizeLimit: ptr.To(resource.MustParse("32Mi")),
		}}},
	}
}

// initContainer builds the trust files and fails if the mounted bundle lacks a root of prepared.
func initContainer(s Settings, prepared string) corev1.Container {
	return corev1.Container{
		Name:  InitContainerName,
		Image: s.InitImage,
		Command: []string{initBinary, "build",
			"--ca", caDir + "/ca.crt", "--system", systemBundle, "--out", TrustDir, "--helper", trustbundle.HelperFile,
			"--expect-roots", prepared},
		ImagePullPolicy:          corev1.PullIfNotPresent,
		TerminationMessagePolicy: corev1.TerminationMessageFallbackToLogsOnError,
		VolumeMounts: []corev1.VolumeMount{
			{Name: caVolumeName, MountPath: caDir, ReadOnly: true},
			{Name: trustVolumeName, MountPath: TrustDir},
		},
		Resources:       initResources(),
		SecurityContext: restrictedSecurityContext(),
	}
}

func initResources() corev1.ResourceRequirements {
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("10m"), corev1.ResourceMemory: resource.MustParse("16Mi")},
		Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
	}
}

// restrictedSecurityContext passes the restricted Pod Security Standard. The image's numeric
// user applies, so OpenShift's restricted-v2 SCC can assign one from the namespace's range.
func restrictedSecurityContext() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		RunAsNonRoot:             ptr.To(true),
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
