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
		"KEEP":                "me",
		"NODE_EXTRA_CA_CERTS": TrustDir + "/ca.crt",
		"SSL_CERT_FILE":       TrustDir + "/bundle.pem",
		"REQUESTS_CA_BUNDLE":  TrustDir + "/bundle.pem",
		"AWS_CA_BUNDLE":       TrustDir + "/bundle.pem",
		"JAVA_TOOL_OPTIONS":   "-Djavax.net.ssl.trustStore=" + TrustDir + "/truststore.p12 -Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=changeit",
	}, envMap(app))
	assert.Contains(t, app.VolumeMounts, corev1.VolumeMount{Name: trustVolumeName, MountPath: TrustDir, ReadOnly: true})

	assert.Equal(t, fingerprint, res.Pod.Annotations[PreparedAnnotation])
	require.Len(t, res.Pod.Spec.InitContainers, 1)
	init := res.Pod.Spec.InitContainers[0]
	assert.Equal(t, InitContainerName, init.Name)
	assert.Equal(t, testSettings.InitImage, init.Image)
	assert.Equal(t, []string{initBinary, "build", "--ca", caDir + "/ca.crt", "--system", systemBundle, "--out", TrustDir}, init.Command)

	require.Len(t, res.Pod.Spec.Volumes, 2)
	cm := res.Pod.Spec.Volumes[0].ConfigMap
	require.NotNil(t, cm)
	assert.Equal(t, "sandbox-gateway-trust", cm.Name)
	assert.Equal(t, []corev1.KeyToPath{{Key: "ca.crt", Path: "ca.crt"}}, cm.Items)
	assert.NotNil(t, res.Pod.Spec.Volumes[1].EmptyDir)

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
	assert.Equal(t, "-Xmx1g -Dfoo=bar "+javaTrustOptions(), env[idx].Value)
	assert.Equal(t, 1, countEnv(env, "JAVA_TOOL_OPTIONS"), "extended in place, not duplicated")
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

func TestPrepareNeverReplacesAValue(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	cases := map[string]corev1.Container{
		"SSL_CERT_FILE":                {Name: "app", Env: []corev1.EnvVar{{Name: "SSL_CERT_FILE", Value: "/etc/custom.pem"}}},
		"REQUESTS_CA_BUNDLE":           {Name: "app", Env: []corev1.EnvVar{{Name: "REQUESTS_CA_BUNDLE", Value: "/etc/custom.pem"}}},
		"NODE_EXTRA_CA_CERTS":          {Name: "app", Env: []corev1.EnvVar{{Name: "NODE_EXTRA_CA_CERTS", Value: "/etc/custom.pem"}}},
		"AWS_CA_BUNDLE":                {Name: "app", Env: []corev1.EnvVar{{Name: "AWS_CA_BUNDLE", Value: "/etc/custom.pem"}}},
		"empty SSL_CERT_FILE":          {Name: "app", Env: []corev1.EnvVar{{Name: "SSL_CERT_FILE"}}},
		"java truststore":              {Name: "app", Env: []corev1.EnvVar{{Name: "JAVA_TOOL_OPTIONS", Value: "-Djavax.net.ssl.trustStore=/etc/own.jks"}}},
		"JAVA_TOOL_OPTIONS from a ref": {Name: "app", Env: []corev1.EnvVar{{Name: "JAVA_TOOL_OPTIONS", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{Key: "k"}}}}},
		"envFrom":                      {Name: "app", EnvFrom: []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{}}}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pod := testPod(c)
			res := Prepare(pod, allRegular(), bundle, nil, testSettings)
			assert.False(t, res.Prepared)
			assert.Len(t, res.Warnings, 1)
			assert.Equal(t, pod, res.Pod, "the pod is left exactly as it was")
		})
	}
}

func TestPrepareUnpreparedStripsAForgedAnnotation(t *testing.T) {
	t.Parallel()
	bundle, _ := bundleFor(t)
	pod := testPod(corev1.Container{Name: "app", Env: []corev1.EnvVar{{Name: "SSL_CERT_FILE", Value: "/x"}}})
	pod.Annotations = map[string]string{PreparedAnnotation: "deadbeef", "other": "kept"}

	res := Prepare(pod, allRegular(), bundle, nil, testSettings)
	assert.False(t, res.Prepared)
	assert.Equal(t, map[string]string{"other": "kept"}, res.Pod.Annotations)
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
	t.Run("an unselected container's settings do not block", func(t *testing.T) {
		p := pod.DeepCopy()
		p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "SSL_CERT_FILE", Value: "/x"}}
		res := Prepare(p, named("sidecar"), bundle, nil, testSettings)
		assert.True(t, res.Prepared)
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
