package trustwebhook

import (
	"slices"
	"testing"

	"github.com/kubescape/operator/sandboxgateway/internal/testca"
	"github.com/kubescape/operator/sandboxgateway/trustbundle"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
)

var testSettings = Settings{BundleConfigMap: "sandbox-gateway-trust", BundleKey: "ca.crt", InitImage: "quay.io/kubescape/operator:test", GatewayPort: 18443}

func allRegular() Selection { return Selection{AllRegular: true} }

func named(names ...string) Selection {
	s := Selection{Names: map[string]bool{}}
	for _, n := range names {
		s.Names[n] = true
	}
	return s
}

func testPod(containers ...corev1.Container) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "team"},
		Spec:       corev1.PodSpec{Containers: containers},
	}
}

func envMap(c corev1.Container) map[string]string {
	m := map[string]string{}
	for _, e := range c.Env {
		m[e.Name] = e.Value
	}
	return m
}

func bundleFor(t *testing.T) ([]byte, string) {
	t.Helper()
	ca := testca.New(t, "gateway-root")
	roots, err := trustbundle.ParseRoots([]byte(ca.PEM))
	require.NoError(t, err)
	return []byte(ca.PEM), trustbundle.PreparedValue(roots)
}

func TestPrepareSetsEachRuntime(t *testing.T) {
	t.Parallel()
	bundle, fingerprint := bundleFor(t)
	pod := testPod(corev1.Container{Name: "app", Image: "agent:1", Env: []corev1.EnvVar{{Name: "KEEP", Value: "me"}}})

	res := Prepare(pod, allRegular(), bundle, nil, testSettings)
	require.True(t, res.Prepared)
	require.Empty(t, res.Warnings)

	app := res.Pod.Spec.Containers[0]
	assert.Equal(t, map[string]string{
		"KEEP":                             "me",
		"NODE_EXTRA_CA_CERTS":              TrustDir + "/ca.crt",
		"SSL_CERT_FILE":                    TrustDir + "/bundle.pem",
		"REQUESTS_CA_BUNDLE":               TrustDir + "/bundle.pem",
		"AWS_CA_BUNDLE":                    TrustDir + "/bundle.pem",
		"GIT_SSL_CAINFO":                   TrustDir + "/bundle.pem",
		"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH": TrustDir + "/bundle.pem",
		"JAVA_TOOL_OPTIONS":                "-Djavax.net.ssl.trustStore=" + TrustDir + "/truststore.p12 -Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=changeit",
	}, envMap(app))
	assert.Contains(t, app.VolumeMounts, corev1.VolumeMount{Name: trustVolumeName, MountPath: TrustDir, ReadOnly: true})

	assert.Equal(t, fingerprint, res.Pod.Annotations[PreparedAnnotation])
	require.Len(t, res.Pod.Spec.InitContainers, 1)
	init := res.Pod.Spec.InitContainers[0]
	assert.Equal(t, InitContainerName, init.Name)
	assert.Equal(t, testSettings.InitImage, init.Image)
	assert.Equal(t, []string{initBinary, "build", "--ca", caDir + "/ca.crt", "--system", systemBundle, "--out", TrustDir,
		"--helper", TrustDir + "/bin/sandbox-trust-init", "--expect-roots", fingerprint}, init.Command)
	assert.Equal(t, "true", res.Pod.Labels[ReportLabel], "the build step alone may fall back, so it is reported too")

	require.Len(t, res.Pod.Spec.Volumes, 2)
	cm := res.Pod.Spec.Volumes[0].ConfigMap
	require.NotNil(t, cm)
	assert.Equal(t, "sandbox-gateway-trust", cm.Name)
	assert.Equal(t, []corev1.KeyToPath{{Key: "ca.crt", Path: "ca.crt"}}, cm.Items)
	require.NotNil(t, res.Pod.Spec.Volumes[1].EmptyDir)
	assert.Equal(t, corev1.StorageMediumMemory, res.Pod.Spec.Volumes[1].EmptyDir.Medium)

	assert.Empty(t, pod.Spec.InitContainers, "the input pod is not modified")
}

func TestPrepareExtendsJavaToolOptions(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	pod := testPod(corev1.Container{Name: "app", Env: []corev1.EnvVar{{Name: "JAVA_TOOL_OPTIONS", Value: "-Xmx1g -Dfoo=bar"}}})

	res := Prepare(pod, allRegular(), bundle, nil, testSettings)
	require.True(t, res.Prepared)
	env := res.Pod.Spec.Containers[0].Env
	idx := slices.IndexFunc(env, func(e corev1.EnvVar) bool { return e.Name == "JAVA_TOOL_OPTIONS" })
	assert.Equal(t, "-Xmx1g -Dfoo=bar "+javaTrustOptions(TrustStoreFile), env[idx].Value)
	assert.Equal(t, 1, countEnv(env, "JAVA_TOOL_OPTIONS"), "extended in place, not duplicated")

	// With duplicates Kubernetes uses the last definition, so that one is extended.
	dup := testPod(corev1.Container{Name: "app", Env: []corev1.EnvVar{{Name: "JAVA_TOOL_OPTIONS", Value: "-Xmx1g"}, {Name: "JAVA_TOOL_OPTIONS", Value: "-Xmx2g"}}})
	env = Prepare(dup, allRegular(), bundle, nil, testSettings).Pod.Spec.Containers[0].Env
	assert.Equal(t, "-Xmx1g", env[0].Value)
	assert.Equal(t, "-Xmx2g "+javaTrustOptions(TrustStoreFile), env[1].Value)
}

func countEnv(env []corev1.EnvVar, name string) int {
	n := 0
	for _, e := range env {
		if e.Name == name {
			n++
		}
	}
	return n
}

// The copy step sees the workload's mounts read-only, so a trust file from a ConfigMap volume is readable.
func TestPrepareCopyStepMountsWorkloadVolumes(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	bidi := corev1.MountPropagationBidirectional
	pod := testPod(corev1.Container{Name: "app", Image: "agent:2",
		Env:          []corev1.EnvVar{{Name: "SSL_CERT_FILE", Value: "/etc/custom/ca.pem"}},
		VolumeMounts: []corev1.VolumeMount{{Name: "custom-ca", MountPath: "/etc/custom", MountPropagation: &bidi}}})

	res := Prepare(pod, allRegular(), bundle, nil, testSettings)
	require.True(t, res.Prepared)
	assert.Equal(t, []corev1.VolumeMount{
		{Name: "custom-ca", MountPath: "/etc/custom", ReadOnly: true},
		{Name: trustVolumeName, MountPath: TrustDir},
	}, res.Pod.Spec.InitContainers[1].VolumeMounts)
}

func TestPrepareCopyStepExtendsExistingValues(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	ref := &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{Key: "k"}}
	dir := TrustDir + "/c0"
	cases := map[string]struct {
		container corev1.Container
		wantJava  []string // the JAVA_TOOL_OPTIONS entries, in order
		warns     bool
	}{
		"SSL_CERT_FILE":                    {container: corev1.Container{Env: []corev1.EnvVar{{Name: "SSL_CERT_FILE", Value: "/etc/custom.pem"}}}, wantJava: []string{javaTrustOptions(dir + "/truststore.p12")}},
		"REQUESTS_CA_BUNDLE":               {container: corev1.Container{Env: []corev1.EnvVar{{Name: "REQUESTS_CA_BUNDLE", Value: "/etc/custom.pem"}}}, wantJava: []string{javaTrustOptions(dir + "/truststore.p12")}},
		"NODE_EXTRA_CA_CERTS":              {container: corev1.Container{Env: []corev1.EnvVar{{Name: "NODE_EXTRA_CA_CERTS", Value: "/etc/custom.pem"}}}, wantJava: []string{javaTrustOptions(dir + "/truststore.p12")}},
		"GIT_SSL_CAINFO":                   {container: corev1.Container{Env: []corev1.EnvVar{{Name: "GIT_SSL_CAINFO", Value: "/etc/custom.pem"}}}, wantJava: []string{javaTrustOptions(dir + "/truststore.p12")}},
		"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH": {container: corev1.Container{Env: []corev1.EnvVar{{Name: "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", Value: "/etc/custom.pem"}}}, wantJava: []string{javaTrustOptions(dir + "/truststore.p12")}},
		"AWS_CA_BUNDLE from a reference": {container: corev1.Container{Env: []corev1.EnvVar{{Name: "AWS_CA_BUNDLE", ValueFrom: ref}}},
			wantJava: []string{javaTrustOptions(dir + "/truststore.p12")}},
		"java trust store": {container: corev1.Container{Env: []corev1.EnvVar{{Name: "JAVA_TOOL_OPTIONS", Value: "-Djavax.net.ssl.trustStore=/etc/own.jks"}}},
			wantJava: []string{"-Djavax.net.ssl.trustStore=/etc/own.jks " + javaTrustOptions(dir+"/truststore.p12")}},
		"JAVA_TOOL_OPTIONS from a reference": {container: corev1.Container{Env: []corev1.EnvVar{{Name: "JAVA_TOOL_OPTIONS", ValueFrom: ref}}},
			wantJava: []string{"", "$(JAVA_TOOL_OPTIONS) " + javaTrustOptions(dir+"/truststore.p12")}},
		"envFrom": {container: corev1.Container{EnvFrom: []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{}}}}, warns: true},
		"envFrom and JAVA_TOOL_OPTIONS": {container: corev1.Container{EnvFrom: []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{}}},
			Env: []corev1.EnvVar{{Name: "JAVA_TOOL_OPTIONS", Value: "-Xmx1g"}}}, wantJava: []string{"-Xmx1g " + javaTrustOptions(dir+"/truststore.p12")}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := tc.container
			c.Name, c.Image, c.ImagePullPolicy = "app", "agent:2", corev1.PullAlways
			c.SecurityContext = &corev1.SecurityContext{RunAsUser: ptr.To(int64(1000)), RunAsNonRoot: ptr.To(true), Privileged: ptr.To(true)}
			pod := testPod(c)
			res := Prepare(pod, allRegular(), bundle, nil, testSettings)
			require.True(t, res.Prepared)
			assert.Equal(t, tc.warns, len(res.Warnings) > 0, "warnings: %v", res.Warnings)
			assert.Equal(t, "true", res.Pod.Labels[ReportLabel])

			require.Len(t, res.Pod.Spec.InitContainers, 2)
			cp := res.Pod.Spec.InitContainers[1]
			assert.Equal(t, InitContainerName+"-0", cp.Name)
			assert.Equal(t, "agent:2", cp.Image, "runs the workload's own image")
			assert.Equal(t, corev1.PullAlways, cp.ImagePullPolicy)
			assert.Equal(t, []string{TrustDir + "/bin/sandbox-trust-init", "extend", "--trust", TrustDir, "--out", dir}, cp.Command, "needs no shell")
			assert.Equal(t, pod.Spec.Containers[0].Env, cp.Env, "sees the workload's original environment")
			assert.Equal(t, pod.Spec.Containers[0].EnvFrom, cp.EnvFrom)
			assert.Equal(t, ptr.To(int64(1000)), cp.SecurityContext.RunAsUser, "reads files as the workload's user")
			assert.Nil(t, cp.SecurityContext.Privileged, "and nothing more")
			assert.Equal(t, []corev1.VolumeMount{{Name: trustVolumeName, MountPath: TrustDir}}, cp.VolumeMounts)

			app := res.Pod.Spec.Containers[0]
			for _, v := range []string{"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH"} {
				assert.Equal(t, 1, countEnv(app.Env, v), v)
				assert.Equal(t, dir+"/"+v+".pem", envMap(app)[v])
			}
			var java []string
			for _, e := range app.Env {
				if e.Name == "JAVA_TOOL_OPTIONS" {
					java = append(java, e.Value)
				}
			}
			assert.Equal(t, tc.wantJava, java)
		})
	}
}

func TestPrepareCopyStepPerContainer(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	pod := testPod(
		corev1.Container{Name: "plain", Image: "a"},
		corev1.Container{Name: "custom", Image: "b", Env: []corev1.EnvVar{{Name: "SSL_CERT_FILE", Value: "/x"}}},
		corev1.Container{Name: "limits", Image: "c", EnvFrom: []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{}}},
			Env: []corev1.EnvVar{{Name: "MEM", ValueFrom: &corev1.EnvVarSource{ResourceFieldRef: &corev1.ResourceFieldSelector{Resource: "limits.memory"}}}}},
	)
	res := Prepare(pod, allRegular(), bundle, nil, testSettings)
	require.True(t, res.Prepared)
	names := []string{}
	for _, c := range res.Pod.Spec.InitContainers {
		names = append(names, c.Name+"="+c.Image)
	}
	assert.Equal(t, []string{InitContainerName + "=" + testSettings.InitImage, InitContainerName + "-0=b", InitContainerName + "-1=c"}, names)
	assert.Equal(t, BundleFile, envMap(res.Pod.Spec.Containers[0])["SSL_CERT_FILE"])
	assert.Equal(t, TrustDir+"/c0/SSL_CERT_FILE.pem", envMap(res.Pod.Spec.Containers[1])["SSL_CERT_FILE"])
	assert.Equal(t, TrustDir+"/c1/SSL_CERT_FILE.pem", envMap(res.Pod.Spec.Containers[2])["SSL_CERT_FILE"])
	assert.Equal(t, "limits", res.Pod.Spec.InitContainers[2].Env[0].ValueFrom.ResourceFieldRef.ContainerName, "resource references still name the workload")
	assert.Empty(t, pod.Spec.Containers[2].Env[0].ValueFrom.ResourceFieldRef.ContainerName, "the input pod is not modified")
}

func TestPrepareChromium(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	newPod := func(home string) *corev1.Pod {
		p := testPod(corev1.Container{Name: "browser", Image: "chromium:1", SecurityContext: &corev1.SecurityContext{RunAsUser: ptr.To(int64(999))}})
		p.Annotations = map[string]string{NSSHomeAnnotation: home}
		return p
	}
	t.Run("imports into a copy of the image's store", func(t *testing.T) {
		res := Prepare(newPod("/home/pptruser"), allRegular(), bundle, nil, testSettings)
		require.True(t, res.Prepared)
		assert.Empty(t, res.Warnings)
		assert.Equal(t, "true", res.Pod.Labels[ReportLabel])
		require.Len(t, res.Pod.Spec.InitContainers, 2)
		nss := res.Pod.Spec.InitContainers[1]
		assert.Equal(t, InitContainerName+"-nss", nss.Name)
		assert.Equal(t, "chromium:1", nss.Image, "certutil comes from the workload's image by default")
		assert.Equal(t, []string{TrustDir + "/bin/sandbox-trust-init", "nss", "--home", "/home/pptruser", "--db", nssInitDir, "--ca", CAFile}, nss.Command)
		assert.Equal(t, ptr.To(int64(999)), nss.SecurityContext.RunAsUser, "the browser's user owns the store")
		assert.NotContains(t, nss.Command, "--readable")
		assert.Contains(t, res.Pod.Spec.Containers[0].VolumeMounts, corev1.VolumeMount{Name: nssVolumeName, MountPath: "/home/pptruser/.pki/nssdb"})
	})
	t.Run("a configured image", func(t *testing.T) {
		s := testSettings
		s.NSSInitImage = "nss-tools:1"
		res := Prepare(newPod("/root"), allRegular(), bundle, nil, s)
		assert.Equal(t, "nss-tools:1", res.Pod.Spec.InitContainers[1].Image)
		assert.NotContains(t, res.Pod.Spec.InitContainers[1].Command, "--readable", "the browser's user is known")

		unknown := newPod("/root")
		unknown.Spec.Containers[0].SecurityContext = nil
		res = Prepare(unknown, allRegular(), bundle, nil, s)
		assert.Contains(t, res.Pod.Spec.InitContainers[1].Command, "--readable", "another image's user may not be the browser's")
		unknown.Spec.SecurityContext = &corev1.PodSecurityContext{RunAsUser: ptr.To(int64(1000))}
		res = Prepare(unknown, allRegular(), bundle, nil, s)
		assert.NotContains(t, res.Pod.Spec.InitContainers[1].Command, "--readable", "a pod-level user applies to both")
	})
	t.Run("the browser is a regular container", func(t *testing.T) {
		p := newPod("/home/pptruser")
		p.Spec.InitContainers = []corev1.Container{{Name: "setup", Image: "setup:1"}}
		res := Prepare(p, named("setup", "browser"), bundle, nil, testSettings)
		nss := res.Pod.Spec.InitContainers[slices.IndexFunc(res.Pod.Spec.InitContainers, func(c corev1.Container) bool { return c.Name == InitContainerName+"-nss" })]
		assert.Equal(t, "chromium:1", nss.Image, "not the selected init container's image")

		res = Prepare(p, named("setup"), bundle, nil, testSettings)
		assert.True(t, res.Prepared)
		assert.Contains(t, res.Warnings, "sandbox gateway: Chromium step skipped: no regular container of the pod is selected")
	})
	for _, home := range []string{"relative", "/home/../etc", "/", "/home/x/"} {
		t.Run("bad home "+home, func(t *testing.T) {
			res := Prepare(newPod(home), allRegular(), bundle, nil, testSettings)
			assert.True(t, res.Prepared, "the other runtimes are still prepared")
			assert.Len(t, res.Warnings, 1)
			assert.Len(t, res.Pod.Spec.InitContainers, 1)
		})
	}
}

func TestPrepareUnpreparedStripsAForgedAnnotation(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	pod := testPod(corev1.Container{Name: "app"})
	pod.Annotations = map[string]string{PreparedAnnotation: "deadbeef", "other": "kept"}

	res := Prepare(pod, named("other-container"), bundle, nil, testSettings)
	assert.False(t, res.Prepared)
	assert.Equal(t, map[string]string{"other": "kept"}, res.Pod.Annotations)
}

// forgedPod has the webhook's own init container for the bundle with fingerprint, then mutate changes it.
func forgedPod(fingerprint string, mutate func(init *corev1.Container, pod *corev1.Pod)) *corev1.Pod {
	pod := testPod(corev1.Container{Name: "app", Image: "agent:1",
		VolumeMounts: []corev1.VolumeMount{{Name: trustVolumeName, MountPath: TrustDir, ReadOnly: true}}})
	pod.Annotations = map[string]string{PreparedAnnotation: fingerprint}
	pod.Spec.Volumes = bundleVolumes(testSettings)
	init := initContainer(testSettings, fingerprint)
	mutate(&init, pod)
	pod.Spec.InitContainers = []corev1.Container{init}
	return pod
}

func TestPrepareReplacesAForgedInitContainer(t *testing.T) {
	t.Parallel()
	bundle, fingerprint := bundleFor(t)
	cases := map[string]func(*corev1.Container, *corev1.Pod){
		"a no-op of that name": func(c *corev1.Container, _ *corev1.Pod) {
			*c = corev1.Container{Name: InitContainerName, Image: "busybox", Command: []string{"true"}}
		},
		"another image":   func(c *corev1.Container, _ *corev1.Pod) { c.Image = "attacker/init:1" },
		"another command": func(c *corev1.Container, _ *corev1.Pod) { c.Command = []string{"/bin/true"} },
		"roots of another bundle": func(c *corev1.Container, _ *corev1.Pod) {
			c.Command[len(c.Command)-1] = "deadbeef"
		},
		"extra arguments":         func(c *corev1.Container, _ *corev1.Pod) { c.Args = []string{"--help"} },
		"no trust mount":          func(c *corev1.Container, _ *corev1.Pod) { c.VolumeMounts = c.VolumeMounts[:1] },
		"a read-only trust mount": func(c *corev1.Container, _ *corev1.Pod) { c.VolumeMounts[1].ReadOnly = true },
		"a sub-path trust mount":  func(c *corev1.Container, _ *corev1.Pod) { c.VolumeMounts[1].SubPath = "x" },
		"a mount over the helper": func(c *corev1.Container, p *corev1.Pod) {
			c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "fake", MountPath: "/usr/bin"})
			p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: "fake", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		},
		"a mount over the root": func(c *corev1.Container, p *corev1.Pod) {
			c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "fake", MountPath: "/"})
			p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: "fake", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		},
		"another bundle ConfigMap": func(_ *corev1.Container, p *corev1.Pod) { p.Spec.Volumes[0].ConfigMap.Name = "mine" },
		"a host trust volume": func(_ *corev1.Container, p *corev1.Pod) {
			p.Spec.Volumes[1].VolumeSource = corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/tmp"}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pod := forgedPod(fingerprint, mutate)
			res := Prepare(pod, allRegular(), bundle, nil, testSettings)
			require.True(t, res.Prepared)
			assert.Contains(t, res.Warnings, "sandbox gateway: replaced a "+InitContainerName+" init container the webhook did not set")
			assert.Equal(t, fingerprint, res.Pod.Annotations[PreparedAnnotation])
			require.Len(t, res.Pod.Spec.InitContainers, 1)
			assert.Equal(t, initContainer(testSettings, fingerprint), res.Pod.Spec.InitContainers[0])
			found, own := ownInitContainer(res.Pod, testSettings, fingerprint)
			assert.True(t, found && own, "the replacement is the webhook's own")
			// No duplicate names, which the API server would reject.
			volumes := map[string]int{}
			for _, v := range res.Pod.Spec.Volumes {
				volumes[v.Name]++
			}
			assert.Equal(t, 1, volumes[caVolumeName])
			assert.Equal(t, 1, volumes[trustVolumeName])
			mounts := map[string]int{}
			for _, m := range res.Pod.Spec.Containers[0].VolumeMounts {
				mounts[m.MountPath]++
			}
			assert.Equal(t, 1, mounts[TrustDir])
			// Reinvoked on its own result, the webhook changes nothing.
			again := Prepare(res.Pod, allRegular(), bundle, nil, testSettings)
			assert.Empty(t, again.Warnings)
			assert.Equal(t, res.Pod, again.Pod)
		})
	}
}

// Reinvocation keeps the webhook's own init container, also after the API server's defaults and another webhook's mount.
func TestPrepareKeepsItsOwnInitContainer(t *testing.T) {
	t.Parallel()
	bundle, fingerprint := bundleFor(t)
	first := Prepare(testPod(corev1.Container{Name: "app"}), allRegular(), bundle, nil, testSettings)
	require.True(t, first.Prepared)
	again := first.Pod.DeepCopy()
	init := &again.Spec.InitContainers[0]
	init.TerminationMessagePath = corev1.TerminationMessagePathDefault
	none := corev1.MountPropagationNone
	init.VolumeMounts[0].MountPropagation = &none
	init.VolumeMounts = append(init.VolumeMounts, corev1.VolumeMount{Name: "aws-iam-token", MountPath: "/var/run/secrets/eks.amazonaws.com/serviceaccount", ReadOnly: true})
	init.Env = append(init.Env, corev1.EnvVar{Name: "AWS_REGION", Value: "eu-west-1"})
	again.Spec.Volumes[0].ConfigMap.DefaultMode = ptr.To(int32(0o644))
	again.Spec.Containers = append(again.Spec.Containers, corev1.Container{Name: "istio-proxy"})

	second := Prepare(again, allRegular(), bundle, nil, testSettings)
	assert.True(t, second.Prepared)
	assert.Empty(t, second.Warnings)
	assert.Equal(t, again, second.Pod)
	assert.Equal(t, fingerprint, second.Pod.Annotations[PreparedAnnotation])
}

func TestPrepareUnselectedPodLosesAForgedAnnotation(t *testing.T) {
	t.Parallel()
	bundle, fingerprint := bundleFor(t)
	forged := forgedPod(fingerprint, func(c *corev1.Container, _ *corev1.Pod) { c.Command = []string{"true"} })
	res := Prepare(forged, Selection{}, bundle, nil, testSettings)
	assert.False(t, res.Prepared)
	assert.NotContains(t, res.Pod.Annotations, PreparedAnnotation)
	assert.Equal(t, []string{forgedAnnotationWarning}, res.Warnings)
	assert.Equal(t, forged.Spec, res.Pod.Spec, "the pod's own containers are left alone")

	// Unselected, even the webhook's own init container keeps no annotation: such a pod could pin a node's rotation.
	own := Prepare(testPod(corev1.Container{Name: "app"}), allRegular(), bundle, nil, testSettings).Pod
	res = Prepare(own, Selection{}, bundle, nil, testSettings)
	assert.False(t, res.Prepared)
	assert.NotContains(t, res.Pod.Annotations, PreparedAnnotation)
	assert.Equal(t, own.Spec, res.Pod.Spec)
}

// With the webhook's own init container the annotation is rewritten from the bundle, never taken from the pod.
func TestPrepareRewritesTheAnnotationOfItsOwnInitContainer(t *testing.T) {
	t.Parallel()
	bundle, fingerprint := bundleFor(t)
	pod := forgedPod(fingerprint, func(_ *corev1.Container, p *corev1.Pod) { p.Annotations[PreparedAnnotation] = "cafe" })
	res := Prepare(pod, allRegular(), bundle, nil, testSettings)
	assert.True(t, res.Prepared)
	assert.Equal(t, fingerprint, res.Pod.Annotations[PreparedAnnotation])
	assert.Equal(t, []string{"sandbox gateway: rewrote a " + PreparedAnnotation + " annotation the webhook did not set"}, res.Warnings)
	assert.Equal(t, pod.Spec, res.Pod.Spec, "the init container is the webhook's own, so it is kept")

	// Without any annotation, it is added.
	delete(pod.Annotations, PreparedAnnotation)
	res = Prepare(pod, allRegular(), bundle, nil, testSettings)
	assert.Equal(t, fingerprint, res.Pod.Annotations[PreparedAnnotation])

	// With no annotations map at all, it is created rather than panicking.
	pod.Annotations = nil
	res = Prepare(pod, allRegular(), bundle, nil, testSettings)
	assert.True(t, res.Prepared)
	assert.Equal(t, fingerprint, res.Pod.Annotations[PreparedAnnotation])
}

// A pod that already uses a reserved name or mount path is left unprepared, never patched into one the API server rejects.
func TestPrepareRefusesReservedNameConflicts(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	emptyDir := corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}
	cases := map[string]func(*corev1.Pod){
		"trust volume name": func(p *corev1.Pod) { p.Spec.Volumes = []corev1.Volume{{Name: trustVolumeName, VolumeSource: emptyDir}} },
		"CA volume name":    func(p *corev1.Pod) { p.Spec.Volumes = []corev1.Volume{{Name: caVolumeName, VolumeSource: emptyDir}} },
		"mount at the trust dir": func(p *corev1.Pod) {
			p.Spec.Volumes = []corev1.Volume{{Name: "mine", VolumeSource: emptyDir}}
			p.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "mine", MountPath: TrustDir + "/"}}
		},
		"mount at the CA dir": func(p *corev1.Pod) {
			p.Spec.Volumes = []corev1.Volume{{Name: "mine", VolumeSource: emptyDir}}
			p.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "mine", MountPath: caDir}}
		},
		"copy step container name": func(p *corev1.Pod) {
			p.Spec.InitContainers = []corev1.Container{{Name: InitContainerName + "-0", Image: "x"}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pod := testPod(corev1.Container{Name: "app"})
			pod.Annotations = map[string]string{PreparedAnnotation: "deadbeef"}
			mutate(pod)
			res := Prepare(pod, allRegular(), bundle, nil, testSettings)
			assert.False(t, res.Prepared)
			assert.NotContains(t, res.Pod.Annotations, PreparedAnnotation)
			assert.Contains(t, res.Warnings, forgedAnnotationWarning)
			want := pod.DeepCopy()
			delete(want.Annotations, PreparedAnnotation)
			assert.Equal(t, want.Spec, res.Pod.Spec, "nothing is injected")
		})
	}
	// A mount elsewhere, or on a container the policies do not select, is no conflict.
	pod := testPod(corev1.Container{Name: "app", VolumeMounts: []corev1.VolumeMount{{Name: "data", MountPath: "/data"}}},
		corev1.Container{Name: "other", VolumeMounts: []corev1.VolumeMount{{Name: "data", MountPath: TrustDir}}})
	pod.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: emptyDir}}
	res := Prepare(pod, named("app"), bundle, nil, testSettings)
	assert.True(t, res.Prepared)
}

func TestPrepareSkipsWindowsPods(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	pod := testPod(corev1.Container{Name: "app"})
	pod.Spec.OS = &corev1.PodOS{Name: corev1.Windows}
	res := Prepare(pod, allRegular(), bundle, nil, testSettings)
	assert.False(t, res.Prepared)
	assert.Equal(t, pod, res.Pod)
}

func TestPrepareBadBundle(t *testing.T) {
	t.Parallel()
	ca := testca.New(t, "root")
	for name, bundle := range map[string][]byte{"empty": nil, "leaf only": []byte(testca.Leaf(t, ca, "leaf").PEM)} {
		t.Run(name, func(t *testing.T) {
			res := Prepare(testPod(corev1.Container{Name: "app"}), allRegular(), bundle, nil, testSettings)
			assert.False(t, res.Prepared)
			assert.Empty(t, res.Pod.Spec.InitContainers)
		})
	}
}

func TestPrepareSelection(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	pod := testPod(corev1.Container{Name: "app"}, corev1.Container{Name: "sidecar"})
	pod.Spec.InitContainers = []corev1.Container{{Name: "fetch"}}

	t.Run("star covers regular containers only", func(t *testing.T) {
		res := Prepare(pod, allRegular(), bundle, nil, testSettings)
		require.True(t, res.Prepared)
		assert.NotEmpty(t, envMap(res.Pod.Spec.Containers[0])["SSL_CERT_FILE"])
		assert.NotEmpty(t, envMap(res.Pod.Spec.Containers[1])["SSL_CERT_FILE"])
		require.Len(t, res.Pod.Spec.InitContainers, 2)
		assert.Equal(t, InitContainerName, res.Pod.Spec.InitContainers[0].Name, "runs before the pod's own init containers")
		assert.Empty(t, res.Pod.Spec.InitContainers[1].Env)
	})
	t.Run("named containers only", func(t *testing.T) {
		res := Prepare(pod, named("sidecar", "fetch"), bundle, nil, testSettings)
		require.True(t, res.Prepared)
		assert.Empty(t, res.Pod.Spec.Containers[0].Env)
		assert.NotEmpty(t, envMap(res.Pod.Spec.Containers[1])["SSL_CERT_FILE"])
		assert.NotEmpty(t, envMap(res.Pod.Spec.InitContainers[1])["SSL_CERT_FILE"])
	})
	t.Run("an unselected container gets no copy step", func(t *testing.T) {
		p := pod.DeepCopy()
		p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "SSL_CERT_FILE", Value: "/x"}}
		res := Prepare(p, named("sidecar"), bundle, nil, testSettings)
		assert.True(t, res.Prepared)
		assert.Len(t, res.Pod.Spec.InitContainers, 2)
		assert.Equal(t, "/x", envMap(res.Pod.Spec.Containers[0])["SSL_CERT_FILE"])
	})
	t.Run("no name matches", func(t *testing.T) {
		res := Prepare(pod, named("other"), bundle, nil, testSettings)
		assert.False(t, res.Prepared)
		assert.Empty(t, res.Pod.Annotations)
	})
	t.Run("not selected", func(t *testing.T) {
		res := Prepare(pod, Selection{}, bundle, nil, testSettings)
		assert.False(t, res.Prepared)
		assert.Empty(t, res.Warnings)
		assert.Equal(t, pod, res.Pod)
	})
}

func TestPrepareIsIdempotent(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	first := Prepare(testPod(corev1.Container{Name: "app"}), allRegular(), bundle, nil, testSettings)
	require.True(t, first.Prepared)
	// A later injector added a container, then the webhook is invoked again.
	again := first.Pod.DeepCopy()
	again.Spec.Containers = append(again.Spec.Containers, corev1.Container{Name: "istio-proxy"})
	second := Prepare(again, allRegular(), bundle, nil, testSettings)
	assert.True(t, second.Prepared)
	assert.Equal(t, again, second.Pod)
}

func TestPrepareMeshAnnotations(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	cases := map[string]struct {
		pod, ns             map[string]string
		wantIstio, wantLink string
	}{
		"none":                   {wantIstio: "18443", wantLink: "18443"},
		"pod values extended":    {pod: map[string]string{IstioExcludeOutboundPorts: "15020", LinkerdSkipOutboundPorts: "25,587"}, wantIstio: "15020,18443", wantLink: "25,587,18443"},
		"already listed":         {pod: map[string]string{IstioExcludeOutboundPorts: "18443", LinkerdSkipOutboundPorts: "18000-19000"}, wantIstio: "18443", wantLink: "18000-19000"},
		"namespace value kept":   {ns: map[string]string{LinkerdSkipOutboundPorts: "4222"}, wantIstio: "18443", wantLink: "4222,18443"},
		"pod value hides the ns": {pod: map[string]string{LinkerdSkipOutboundPorts: "3306"}, ns: map[string]string{LinkerdSkipOutboundPorts: "4222"}, wantIstio: "18443", wantLink: "3306,18443"},
		"istio namespace value":  {ns: map[string]string{IstioExcludeOutboundPorts: "5432"}, wantIstio: "5432,18443", wantLink: "18443"},
		"istio pod value wins":   {pod: map[string]string{IstioExcludeOutboundPorts: "6379"}, ns: map[string]string{IstioExcludeOutboundPorts: "5432"}, wantIstio: "6379,18443", wantLink: "18443"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			pod := testPod(corev1.Container{Name: "app"})
			pod.Annotations = tc.pod
			res := Prepare(pod, allRegular(), bundle, tc.ns, testSettings)
			require.True(t, res.Prepared)
			assert.Equal(t, tc.wantIstio, res.Pod.Annotations[IstioExcludeOutboundPorts])
			assert.Equal(t, tc.wantLink, res.Pod.Annotations[LinkerdSkipOutboundPorts])
		})
	}
}

func TestPrepareMeshAnnotationsWithHandoffPort(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	settings := testSettings
	settings.HandoffPort = 18445
	cases := map[string]struct {
		pod                 map[string]string
		wantIstio, wantLink string
	}{
		"none":              {wantIstio: "18443,18445", wantLink: "18443,18445"},
		"one already":       {pod: map[string]string{IstioExcludeOutboundPorts: "18443", LinkerdSkipOutboundPorts: "25"}, wantIstio: "18443,18445", wantLink: "25,18443,18445"},
		"range covers both": {pod: map[string]string{IstioExcludeOutboundPorts: "18000-19000", LinkerdSkipOutboundPorts: "*"}, wantIstio: "18000-19000", wantLink: "*"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			pod := testPod(corev1.Container{Name: "app"})
			pod.Annotations = tc.pod
			res := Prepare(pod, allRegular(), bundle, nil, settings)
			require.True(t, res.Prepared)
			assert.Equal(t, tc.wantIstio, res.Pod.Annotations[IstioExcludeOutboundPorts])
			assert.Equal(t, tc.wantLink, res.Pod.Annotations[LinkerdSkipOutboundPorts])
		})
	}
}

// A copy of a pod prepared before the handoff port existed keeps its own init container and gets the port too.
func TestPrepareAddsTheHandoffPortToACopiedPreparedPod(t *testing.T) {
	t.Parallel()
	bundle, fingerprint := bundleFor(t)
	old := Prepare(testPod(corev1.Container{Name: "app"}), allRegular(), bundle, nil, testSettings)
	require.True(t, old.Prepared)
	require.Equal(t, "18443", old.Pod.Annotations[IstioExcludeOutboundPorts])
	settings := testSettings
	settings.HandoffPort = 18445
	copied := old.Pod.DeepCopy()
	res := Prepare(copied, allRegular(), bundle, nil, settings)
	require.True(t, res.Prepared)
	assert.Empty(t, res.Warnings)
	assert.Equal(t, copied.Spec, res.Pod.Spec, "the own init container is kept as it is")
	assert.Equal(t, fingerprint, res.Pod.Annotations[PreparedAnnotation])
	assert.Equal(t, "18443,18445", res.Pod.Annotations[IstioExcludeOutboundPorts])
	assert.Equal(t, "18443,18445", res.Pod.Annotations[LinkerdSkipOutboundPorts])
	// Invoked again: nothing changes.
	again := Prepare(res.Pod, allRegular(), bundle, nil, settings)
	assert.Equal(t, res.Pod, again.Pod)
}

func TestMergePorts(t *testing.T) {
	t.Parallel()
	for existing, want := range map[string]string{
		"":              "18443",
		"80":            "80,18443",
		" 80, 443 ":     "80,443,18443",
		"18443":         "18443",
		"80,18443,9090": "80,18443,9090",
		"18000-18999":   "18000-18999",
		"1-100":         "1-100,18443",
		"*":             "*",
		"80,,":          "80,18443",
		"184430":        "184430,18443",
	} {
		assert.Equal(t, want, mergePorts(existing, "18443"), "existing %q", existing)
	}
}

// The init containers pass the restricted standard without a fixed user, which OpenShift's restricted-v2 SCC assigns.
func TestPrepareLeavesTheUserToTheImage(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	res := Prepare(testPod(corev1.Container{Name: "app"}), allRegular(), bundle, nil, testSettings)
	sc := res.Pod.Spec.InitContainers[0].SecurityContext
	assert.Nil(t, sc.RunAsUser)
	assert.Nil(t, sc.RunAsGroup)
	assert.Equal(t, ptr.To(true), sc.RunAsNonRoot)
}

// A mount inside the trust or CA directory is a conflict too; one above it is not.
func TestPrepareRefusesMountsInsideReservedDirs(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	for path, conflict := range map[string]bool{TrustDir + "/c0": true, caDir + "/x": true, "/etc": false, TrustDir + "-other": false} {
		pod := testPod(corev1.Container{Name: "app", VolumeMounts: []corev1.VolumeMount{{Name: "v", MountPath: path}}})
		pod.Spec.Volumes = []corev1.Volume{{Name: "v", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
		assert.Equal(t, !conflict, Prepare(pod, allRegular(), bundle, nil, testSettings).Prepared, path)
	}
}
