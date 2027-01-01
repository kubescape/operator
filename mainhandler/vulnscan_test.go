package mainhandler

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/apis"
	apitypes "github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/armosec/utils-k8s-go/armometadata"
	"github.com/kubescape/backend/pkg/command/types/v1alpha1"
	"github.com/kubescape/k8s-interface/k8sinterface"
	exporters "github.com/kubescape/operator/admission/exporter"
	"github.com/kubescape/operator/admission/rules"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/utils"
	dockerregistry "github.com/moby/moby/api/types/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
)

func fileToPod(filePath string) *corev1.Pod {
	b, err := os.ReadFile(filePath)
	if err != nil {
		return nil
	}
	var pod *corev1.Pod
	err = json.Unmarshal(b, &pod)
	if err != nil {
		return nil
	}
	return pod
}

func fileToSecret(filePath string) *corev1.Secret {
	b, err := os.ReadFile(filePath)
	if err != nil {
		return nil
	}
	var secret *corev1.Secret
	err = json.Unmarshal(b, &secret)
	if err != nil {
		return nil
	}
	return secret
}

func Test_ActionHandler_getImageScanConfig(t *testing.T) {
	type args struct {
		namespace string
		pod       *corev1.Pod
		imageTag  string
	}
	tests := []struct {
		name    string
		args    args
		objects []runtime.Object
		want    *ImageScanConfig
		wantErr assert.ErrorAssertionFunc
	}{
		{
			name: "no registry treated as docker.io",
			args: args{
				imageTag: "nginx:latest",
			},
			objects: []runtime.Object{fileToSecret("testdata/vulnscan/registry-secret.json")},
			want: &ImageScanConfig{
				insecure: ptr.To(true),
				authConfigs: []dockerregistry.AuthConfig{
					{Username: "test-user", Password: "test-pass", ServerAddress: "docker.io"},
					{Username: "test-user-quay", Password: "test-pass-quay", ServerAddress: "quay.io"},
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "quay.IO",
			args: args{
				imageTag: "quay.IO/kubescape/nginx:latest",
			},
			objects: []runtime.Object{fileToSecret("testdata/vulnscan/registry-secret.json")},
			want: &ImageScanConfig{
				skipTLSVerify: ptr.To(true),
				authConfigs: []dockerregistry.AuthConfig{
					{Username: "test-user", Password: "test-pass", ServerAddress: "docker.io"},
					{Username: "test-user-quay", Password: "test-pass-quay", ServerAddress: "quay.io"},
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "pod with registry secret",
			args: args{
				pod: fileToPod("testdata/vulnscan/pod.json"),
			},
			objects: []runtime.Object{fileToSecret("testdata/vulnscan/regcreds.json")},
			want: &ImageScanConfig{
				authConfigs: []dockerregistry.AuthConfig{
					{Username: "matthyx", Password: "toto", Auth: "bWF0dGh5eDp0b3Rv", ServerAddress: "https://index.docker.io/v1/"},
					{Username: "YWRtaW4=", Password: "SGFyYm9yMTIzNDU=", Auth: "YWRtaW46SGFyYm9yMTIzNDU=", ServerAddress: "private.docker.io"},
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "pod with registry secret with httpheaders",
			args: args{
				pod: fileToPod("testdata/vulnscan/pod.json"),
			},
			objects: []runtime.Object{fileToSecret("testdata/vulnscan/regcreds-with-httpheaders.json")},
			want: &ImageScanConfig{
				authConfigs: []dockerregistry.AuthConfig{
					{Username: "", Password: "", Auth: "<REDACTED>", ServerAddress: "https://index.docker.io/v1/"},
					{Username: "", Password: "", Auth: "<REDACTED>", ServerAddress: "registry.horizons.sh"},
				},
			},
			wantErr: assert.NoError,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k8sApiMock := &k8sinterface.KubernetesApi{
				Context:          context.TODO(),
				KubernetesClient: k8sfake.NewClientset(tt.objects...),
			}
			got, err := getImageScanConfig(k8sApiMock, tt.args.namespace, tt.args.pod, tt.args.imageTag)
			if !tt.wantErr(t, err, fmt.Sprintf("getImageScanConfig(%v, %v, %v, %v)", k8sApiMock, tt.args.namespace, tt.args.pod, tt.args.imageTag)) {
				return
			}
			// sort for stable comparison
			sort.Slice(got.authConfigs, func(i, j int) bool {
				return got.authConfigs[i].ServerAddress < got.authConfigs[j].ServerAddress
			})
			assert.Equalf(t, tt.want, got, "getImageScanConfig(%v, %v, %v, %v)", k8sApiMock, tt.args.namespace, tt.args.pod, tt.args.imageTag)
		})
	}
}

// The skipTLSVerify and http settings of a registry scan secret entry belong to the
// registry that entry names. An entry for a different registry, whose name only contains
// the image's registry, must not hand them to the image's scan.
func Test_getImageScanConfig_tlsSettingsFollowTheExactRegistry(t *testing.T) {
	tests := []struct {
		name         string
		registry     string
		imageTag     string
		wantSkipTLS  *bool
		wantInsecure *bool
	}{
		{
			name:     "another registry whose name contains the image's registry",
			registry: "harbor.example.com",
			imageTag: "example.com/team/app:1.0",
		},
		{
			name:     "a Docker Hub mirror named after Docker Hub",
			registry: "mirror.docker.io.internal",
			imageTag: "nginx:latest",
		},
		{
			name:     "the same host on another port",
			registry: "registry.local:5000",
			imageTag: "registry.local/app:1.0",
		},
		{
			name:         "the image's own registry",
			registry:     "harbor.example.com",
			imageTag:     "harbor.example.com/team/app:1.0",
			wantSkipTLS:  ptr.To(true),
			wantInsecure: ptr.To(true),
		},
		{
			name:         "the image's own registry written with a scheme and a path",
			registry:     "https://harbor.example.com/team",
			imageTag:     "harbor.example.com/team/app:1.0",
			wantSkipTLS:  ptr.To(true),
			wantInsecure: ptr.To(true),
		},
		{
			name:         "Docker Hub under its index address",
			registry:     "https://index.docker.io/v1/",
			imageTag:     "nginx:latest",
			wantSkipTLS:  ptr.To(true),
			wantInsecure: ptr.To(true),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, err := json.Marshal([]registryAuth{{
				Registry:      tt.registry,
				AuthMethod:    "credentials",
				Username:      "user",
				Password:      "pass",
				SkipTLSVerify: ptr.To(true),
				Insecure:      ptr.To(true),
			}})
			assert.NoError(t, err)
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "kubescape-registry-scan-test", Namespace: "kubescape"},
				Data:       map[string][]byte{registriesAuthFieldInSecret: auth},
			}
			k8sApiMock := &k8sinterface.KubernetesApi{
				Context:          context.TODO(),
				KubernetesClient: k8sfake.NewClientset(secret),
			}

			got, err := getImageScanConfig(k8sApiMock, "", nil, tt.imageTag)

			assert.NoError(t, err)
			assert.Equal(t, tt.wantSkipTLS, got.skipTLSVerify, "skipTLSVerify")
			assert.Equal(t, tt.wantInsecure, got.insecure, "http")
		})
	}
}

// kubevuln pulls the image of a profile scan when it has no SBOM of it, so the command must
// carry the credentials of the registry scan secrets, as the command of an image scan does.
func TestScanContainerProfile_sendsRegistryCredentials(t *testing.T) {
	// every registry has its own login, made here so that the file holds no credentials
	login := func(user, registry string) dockerregistry.AuthConfig {
		return dockerregistry.AuthConfig{Username: user, Password: t.Name() + user, ServerAddress: registry}
	}
	registrySecret := []dockerregistry.AuthConfig{login("scan-docker", "docker.io"), login("scan-quay", "quay.io")}
	pullSecret := []dockerregistry.AuthConfig{login("pull-docker", "https://index.docker.io/v1/"), login("pull-private", "private.docker.io")}
	registriesAuth := []map[string]string{}
	for _, c := range registrySecret {
		registriesAuth = append(registriesAuth, map[string]string{"registry": c.ServerAddress, "username": c.Username, "password": c.Password, "auth_method": "credentials"})
	}
	auths := map[string]map[string]string{}
	for i, c := range pullSecret {
		pullSecret[i].Auth = base64.StdEncoding.EncodeToString([]byte(c.Username + ":" + c.Password))
		auths[c.ServerAddress] = map[string]string{"username": c.Username, "password": c.Password, "auth": pullSecret[i].Auth}
	}
	secret := func(namespace, name string, secretType corev1.SecretType, key string, content any) *corev1.Secret {
		data, err := json.Marshal(content)
		require.NoError(t, err)
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}, Type: secretType, Data: map[string][]byte{key: data}}
	}
	registryScanSecret := secret("kubescape", "kubescape-registry-scan-test", corev1.SecretTypeOpaque, registriesAuthFieldInSecret, registriesAuth)
	imagePullSecret := secret("default", "regcreds", corev1.SecretTypeDockerConfigJson, corev1.DockerConfigJsonKey, map[string]any{"auths": auths})
	for _, tt := range []struct {
		name          string
		wlid          string
		pod           *corev1.Pod
		secrets       []runtime.Object
		secretsDenied bool
		want          []dockerregistry.AuthConfig
	}{
		{name: "registry scan secret only", pod: fileToPod("testdata/vulnscan/pod.json"), secrets: []runtime.Object{registryScanSecret}, want: registrySecret},
		{name: "image pull secret only", pod: fileToPod("testdata/vulnscan/pod.json"), secrets: []runtime.Object{imagePullSecret}, want: pullSecret},
		{name: "both", pod: fileToPod("testdata/vulnscan/pod.json"), secrets: []runtime.Object{registryScanSecret, imagePullSecret}, want: append(append([]dockerregistry.AuthConfig{}, pullSecret...), registrySecret...)},
		{name: "workload without a pod", secrets: []runtime.Object{registryScanSecret}, want: registrySecret},
		{name: "secrets cannot be listed", pod: fileToPod("testdata/vulnscan/pod.json"), secrets: []runtime.Object{registryScanSecret, imagePullSecret}, secretsDenied: true, want: pullSecret},
		{name: "no secrets", pod: fileToPod("testdata/vulnscan/pod.json")},
		{name: "host", wlid: "wlid://cluster-unknown/namespace-host/host-worker-1", secrets: []runtime.Object{registryScanSecret}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var received []apis.WebsocketScanCommand
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var cmd apis.WebsocketScanCommand
				assert.NoError(t, json.NewDecoder(r.Body).Decode(&cmd))
				received = append(received, cmd)
				_, _ = w.Write([]byte(`{}`))
			}))
			defer server.Close()
			previous := VulnScanHttpClient
			VulnScanHttpClient = server.Client()
			defer func() { VulnScanHttpClient = previous }()

			cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{Components: config.Components{Kubevuln: config.Component{Enabled: true}}},
				armometadata.ClusterConfig{KubevulnURL: strings.TrimPrefix(server.URL, "http://")}, nil, config.Config{Namespace: "kubescape"})
			require.NoError(t, err)
			client := k8sfake.NewClientset(tt.secrets...)
			if tt.secretsDenied {
				client.PrependReactor("list", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, fmt.Errorf("secrets is forbidden")
				})
			}
			args := map[string]interface{}{utils.ArgsName: "replicaset-nginx", utils.ArgsNamespace: "default"}
			if tt.pod != nil {
				args[utils.ArgsPod] = tt.pod
			}
			wlid := tt.wlid
			if wlid == "" {
				wlid = "wlid://cluster-test/namespace-default/deployment-nginx"
			}
			handler := &ActionHandler{
				config:     cfg,
				k8sAPI:     &k8sinterface.KubernetesApi{Context: context.Background(), KubernetesClient: client},
				wlid:       wlid,
				sessionObj: &utils.SessionObj{Command: &apis.Command{CommandName: utils.CommandScanContainerProfile, Wlid: wlid, Args: args}},
			}

			require.NoError(t, handler.scanContainerProfile(context.Background()))

			require.Len(t, received, 1)
			got := received[0].Credentialslist
			assert.ElementsMatch(t, tt.want, got)
			// kubevuln takes the first entry for a registry, so the pull secrets come first
			if len(got) == len(pullSecret)+len(registrySecret) {
				assert.ElementsMatch(t, pullSecret, got[:len(pullSecret)])
			}
			assert.Equal(t, map[string]interface{}{"name": "replicaset-nginx", "namespace": "default"}, received[0].Args)
		})
	}
}

func newTestRegistryScanCommands(count int) []*apis.RegistryScanCommand {
	cmds := make([]*apis.RegistryScanCommand, 0, count)
	for i := range count {
		cmds = append(cmds, &apis.RegistryScanCommand{
			ImageScanParams: apis.ImageScanParams{
				ImageTag: fmt.Sprintf("registry.example.com/repo/img-%d:v1", i),
				JobID:    fmt.Sprintf("job-%d", i),
			},
		})
	}
	return cmds
}

func TestSendAllImagesToRegistryScan_BoundedConcurrency(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var totalCalls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		totalCalls.Add(1)
		time.Sleep(80 * time.Millisecond)
		inFlight.Add(-1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	oldClient := VulnScanHttpClient
	t.Cleanup(func() { VulnScanHttpClient = oldClient })
	VulnScanHttpClient = server.Client()

	host := strings.TrimPrefix(server.URL, "http://")
	cfg, err := config.NewOperatorConfig(
		config.CapabilitiesConfig{},
		armometadata.ClusterConfig{KubevulnURL: host},
		nil,
		config.Config{Namespace: "kubescape", ConcurrencyWorkers: 3},
	)
	require.NoError(t, err)

	err = sendAllImagesToRegistryScan(context.Background(), cfg, newTestRegistryScanCommands(6))
	require.NoError(t, err)

	assert.Equal(t, int32(6), totalCalls.Load())
	assert.GreaterOrEqual(t, maxInFlight.Load(), int32(2), "expected concurrent dispatch")
	assert.LessOrEqual(t, maxInFlight.Load(), int32(3), "expected concurrency bounded by ConcurrencyWorkers")
}

func TestSendAllImagesToRegistryScan_AggregatesAllErrors(t *testing.T) {
	var totalCalls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		totalCalls.Add(1)
		s := string(body)
		if strings.Contains(s, "img-1:v1") || strings.Contains(s, "img-3:v1") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	oldClient := VulnScanHttpClient
	t.Cleanup(func() { VulnScanHttpClient = oldClient })
	VulnScanHttpClient = server.Client()

	host := strings.TrimPrefix(server.URL, "http://")
	cfg, err := config.NewOperatorConfig(
		config.CapabilitiesConfig{},
		armometadata.ClusterConfig{KubevulnURL: host},
		nil,
		config.Config{Namespace: "kubescape", ConcurrencyWorkers: 2},
	)
	require.NoError(t, err)

	err = sendAllImagesToRegistryScan(context.Background(), cfg, newTestRegistryScanCommands(4))
	require.Error(t, err)
	assert.Equal(t, int32(4), totalCalls.Load())
	assert.Contains(t, err.Error(), "img-1:v1")
	assert.Contains(t, err.Error(), "img-3:v1")
}

func TestSendAllImagesToRegistryScan_RespectsContextCancellation(t *testing.T) {
	var totalCalls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		totalCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	oldClient := VulnScanHttpClient
	t.Cleanup(func() { VulnScanHttpClient = oldClient })
	VulnScanHttpClient = server.Client()

	host := strings.TrimPrefix(server.URL, "http://")
	cfg, err := config.NewOperatorConfig(
		config.CapabilitiesConfig{},
		armometadata.ClusterConfig{KubevulnURL: host},
		nil,
		config.Config{Namespace: "kubescape", ConcurrencyWorkers: 2},
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err = sendAllImagesToRegistryScan(ctx, cfg, newTestRegistryScanCommands(3))
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, int32(0), totalCalls.Load())
}

func TestSendAllImagesToRegistryScan_EmptyAndNilCommands(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	oldClient := VulnScanHttpClient
	t.Cleanup(func() { VulnScanHttpClient = oldClient })
	VulnScanHttpClient = server.Client()

	host := strings.TrimPrefix(server.URL, "http://")
	cfg, err := config.NewOperatorConfig(
		config.CapabilitiesConfig{},
		armometadata.ClusterConfig{KubevulnURL: host},
		nil,
		config.Config{Namespace: "kubescape"},
	)
	require.NoError(t, err)

	assert.NoError(t, sendAllImagesToRegistryScan(context.Background(), cfg, nil))
	assert.NoError(t, sendAllImagesToRegistryScan(context.Background(), cfg, []*apis.RegistryScanCommand{
		nil,
		{ImageScanParams: apis.ImageScanParams{ImageTag: "registry.example.com/repo/img:v1", JobID: "job-1"}},
	}))
}

func TestLoadRegistryFromSessionObj_InvalidArgs(t *testing.T) {
	tests := []struct {
		name       string
		sessionObj *utils.SessionObj
	}{
		{
			name:       "nil sessionObj",
			sessionObj: nil,
		},
		{
			name:       "nil command",
			sessionObj: &utils.SessionObj{Command: nil},
		},
		{
			name:       "nil args",
			sessionObj: &utils.SessionObj{Command: &apis.Command{Args: nil}},
		},
		{
			name:       "missing registryInfo key",
			sessionObj: &utils.SessionObj{Command: &apis.Command{Args: map[string]interface{}{}}},
		},
		{
			name: "wrong type for registryInfo",
			sessionObj: &utils.SessionObj{
				Command: &apis.Command{
					Args: map[string]interface{}{apitypes.RegistryInfoArgKey: "not-a-map"},
				},
			},
		},
		{
			name: "nil map for registryInfo",
			sessionObj: &utils.SessionObj{
				Command: &apis.Command{
					Args: map[string]interface{}{apitypes.RegistryInfoArgKey: (map[string]interface{})(nil)},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &ActionHandler{sessionObj: tt.sessionObj}
			var got apitypes.ContainerImageRegistry
			var err error
			require.NotPanics(t, func() {
				got, err = h.loadRegistryFromSessionObj()
			})
			assert.Nil(t, got)
			assert.Error(t, err)
		})
	}
}

func TestLoadRegistrySecret_InvalidArgs(t *testing.T) {
	tests := []struct {
		name       string
		sessionObj *utils.SessionObj
	}{
		{
			name:       "nil sessionObj",
			sessionObj: nil,
		},
		{
			name:       "nil command",
			sessionObj: &utils.SessionObj{Command: nil},
		},
		{
			name:       "nil args",
			sessionObj: &utils.SessionObj{Command: &apis.Command{Args: nil}},
		},
		{
			name:       "missing registrySecretName key",
			sessionObj: &utils.SessionObj{Command: &apis.Command{Args: map[string]interface{}{}}},
		},
		{
			name: "wrong type for registrySecretName",
			sessionObj: &utils.SessionObj{
				Command: &apis.Command{
					Args: map[string]interface{}{apitypes.RegistrySecretNameArgKey: 12345},
				},
			},
		},
		{
			name: "empty registrySecretName",
			sessionObj: &utils.SessionObj{
				Command: &apis.Command{
					Args: map[string]interface{}{apitypes.RegistrySecretNameArgKey: ""},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &ActionHandler{sessionObj: tt.sessionObj}
			var err error
			require.NotPanics(t, func() {
				err = h.loadRegistrySecret(context.Background(), &apitypes.AWSImageRegistry{})
			})
			assert.Error(t, err)
		})
	}
}

type recordedRegistryStatus struct {
	guid          string
	status        apitypes.RegistryScanStatus
	statusMessage string
}

type recordingExporter struct {
	statuses []recordedRegistryStatus
}

var _ exporters.Exporter = (*recordingExporter)(nil)

func (r *recordingExporter) SendAdmissionAlert(_ context.Context, _ rules.RuleFailure) {}

func (r *recordingExporter) SendRegistryStatus(_ context.Context, guid string, status apitypes.RegistryScanStatus, statusMessage string, _ time.Time) {
	r.statuses = append(r.statuses, recordedRegistryStatus{
		guid:          guid,
		status:        status,
		statusMessage: statusMessage,
	})
}

func validRegistryInfoMap(guid string) map[string]interface{} {
	return map[string]interface{}{
		"guid":     guid,
		"provider": string(apitypes.Quay),
	}
}

func TestScanRegistriesV2AndUpdateStatus_InvalidArgs(t *testing.T) {
	cfg, err := config.NewOperatorConfig(
		config.CapabilitiesConfig{
			Components: config.Components{
				Kubevuln: config.Component{Enabled: true},
			},
		},
		armometadata.ClusterConfig{},
		nil,
		config.Config{Namespace: "kubescape"},
	)
	require.NoError(t, err)

	t.Run("missing registryInfo with verified ConfigMap annotation sends Failed registry status", func(t *testing.T) {
		exp := &recordingExporter{}
		kubeClient := k8sfake.NewSimpleClientset(&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "reg-standalone",
				Namespace:   "kubescape",
				Annotations: map[string]string{utils.RegistryGUIDAnnotation: "reg-guid-standalone"},
			},
		})
		h := &ActionHandler{
			config:   cfg,
			exporter: exp,
			k8sAPI:   &k8sinterface.KubernetesApi{KubernetesClient: kubeClient},
			sessionObj: &utils.SessionObj{
				Command: &apis.Command{
					CommandName: apis.TypeScanRegistryV2,
					Args: map[string]interface{}{
						apitypes.RegistrySecretNameArgKey: "reg-standalone",
						identifiers.AttributeRegistryID:   "reg-guid-standalone",
					},
				},
			},
		}

		var scanErr error
		require.NotPanics(t, func() {
			scanErr = h.scanRegistriesV2AndUpdateStatus(context.Background())
		})
		require.Error(t, scanErr)
		require.Len(t, exp.statuses, 1)
		assert.Equal(t, "reg-guid-standalone", exp.statuses[0].guid)
		assert.Equal(t, apitypes.Failed, exp.statuses[0].status)
		assert.Contains(t, exp.statuses[0].statusMessage, apitypes.RegistryInfoArgKey)
	})

	t.Run("missing registryInfo with unverified bare registry ID sends no registry status", func(t *testing.T) {
		exp := &recordingExporter{}
		h := &ActionHandler{
			config:   cfg,
			exporter: exp,
			sessionObj: &utils.SessionObj{
				Command: &apis.Command{
					CommandName: apis.TypeScanRegistryV2,
					Args: map[string]interface{}{
						identifiers.AttributeRegistryID: "reg-guid-unverified",
					},
				},
			},
		}

		var scanErr error
		require.NotPanics(t, func() {
			scanErr = h.scanRegistriesV2AndUpdateStatus(context.Background())
		})
		require.Error(t, scanErr)
		assert.Empty(t, exp.statuses)
	})

	t.Run("missing registryInfo with invalid trusted registry ID sends no registry status", func(t *testing.T) {
		exp := &recordingExporter{}
		h := &ActionHandler{
			config:   cfg,
			exporter: exp,
			sessionObj: &utils.SessionObj{
				Command: &apis.Command{
					CommandName: apis.TypeScanRegistryV2,
					Args: map[string]interface{}{
						identifiers.AttributeRegistryID: "  ",
					},
				},
			},
		}

		var scanErr error
		require.NotPanics(t, func() {
			scanErr = h.scanRegistriesV2AndUpdateStatus(context.Background())
		})
		require.Error(t, scanErr)
		assert.Empty(t, exp.statuses)
	})

	t.Run("valid registryInfo with missing registrySecretName sends Failed registry status", func(t *testing.T) {
		exp := &recordingExporter{}
		h := &ActionHandler{
			config:   cfg,
			exporter: exp,
			sessionObj: &utils.SessionObj{
				Command: &apis.Command{
					CommandName: apis.TypeScanRegistryV2,
					Args: map[string]interface{}{
						apitypes.RegistryInfoArgKey: validRegistryInfoMap("reg-guid-123"),
					},
				},
			},
		}

		var scanErr error
		require.NotPanics(t, func() {
			scanErr = h.scanRegistriesV2AndUpdateStatus(context.Background())
		})
		require.Error(t, scanErr)
		require.Len(t, exp.statuses, 1)
		assert.Equal(t, "reg-guid-123", exp.statuses[0].guid)
		assert.Equal(t, apitypes.Failed, exp.statuses[0].status)
		assert.Contains(t, exp.statuses[0].statusMessage, apitypes.RegistrySecretNameArgKey)
	})
}

func TestHandleRequest_ScanRegistryV2_InvalidArgs(t *testing.T) {
	cfg, err := config.NewOperatorConfig(
		config.CapabilitiesConfig{
			Components: config.Components{
				Kubevuln: config.Component{Enabled: true},
			},
		},
		armometadata.ClusterConfig{},
		nil,
		config.Config{Namespace: "kubescape"},
	)
	require.NoError(t, err)

	tests := []struct {
		name               string
		args               map[string]interface{}
		configMaps         []runtime.Object
		withParentCommand  bool
		wantRegistryStatus bool
		wantRegistryGUID   string
		wantOperatorPatch  bool
		wantErrSubstring   string
	}{
		{
			name: "scheduled command without registryInfo with matching ConfigMap annotation and registryID sends Failed status",
			args: map[string]interface{}{
				apitypes.RegistrySecretNameArgKey: "reg-a",
				identifiers.AttributeRegistryID:   "reg-guid-scheduled",
			},
			configMaps: []runtime.Object{
				&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:        "reg-a",
						Namespace:   "kubescape",
						Annotations: map[string]string{utils.RegistryGUIDAnnotation: "reg-guid-scheduled"},
					},
				},
			},
			withParentCommand:  false,
			wantRegistryStatus: true,
			wantRegistryGUID:   "reg-guid-scheduled",
			wantOperatorPatch:  false,
			wantErrSubstring:   apitypes.RegistryInfoArgKey,
		},
		{
			name: "scheduled command without registryInfo rejects unbound legacy request lacking standalone registryID",
			args: map[string]interface{}{
				apitypes.RegistrySecretNameArgKey: "reg-old-writer-update",
			},
			configMaps: []runtime.Object{
				&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:        "reg-old-writer-update",
						Namespace:   "kubescape",
						Annotations: map[string]string{utils.RegistryGUIDAnnotation: "reg-guid-stale-a"},
					},
				},
			},
			withParentCommand:  false,
			wantRegistryStatus: false,
			wantOperatorPatch:  false,
		},
		{
			name: "scheduled command without registryInfo rejects wrong-but-nonblank registryID",
			args: map[string]interface{}{
				apitypes.RegistrySecretNameArgKey: "reg-a",
				identifiers.AttributeRegistryID:   "wrong-registry-guid",
			},
			configMaps: []runtime.Object{
				&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:        "reg-a",
						Namespace:   "kubescape",
						Annotations: map[string]string{utils.RegistryGUIDAnnotation: "reg-guid-scheduled"},
					},
				},
			},
			withParentCommand:  false,
			wantRegistryStatus: false,
			wantOperatorPatch:  false,
		},
		{
			name: "scheduled command without registryInfo rejects caller-supplied registryID without ConfigMap",
			args: map[string]interface{}{
				apitypes.RegistrySecretNameArgKey: "missing-cm",
				identifiers.AttributeRegistryID:   "reg-guid-caller",
			},
			withParentCommand:  false,
			wantRegistryStatus: false,
			wantOperatorPatch:  false,
		},
		{
			name: "scheduled command without registryInfo rejects ConfigMap missing verified GUID annotation",
			args: map[string]interface{}{
				apitypes.RegistrySecretNameArgKey: "unannotated-cm",
				identifiers.AttributeRegistryID:   "reg-guid-caller",
			},
			configMaps: []runtime.Object{
				&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "unannotated-cm",
						Namespace: "kubescape",
					},
				},
			},
			withParentCommand:  false,
			wantRegistryStatus: false,
			wantOperatorPatch:  false,
		},
		{
			name: "scheduled command without registryInfo and invalid trusted registry ID reports no failure status",
			args: map[string]interface{}{
				apitypes.RegistrySecretNameArgKey: "reg-a",
				identifiers.AttributeRegistryID:   42,
			},
			configMaps: []runtime.Object{
				&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:        "reg-a",
						Namespace:   "kubescape",
						Annotations: map[string]string{utils.RegistryGUIDAnnotation: "reg-guid-scheduled"},
					},
				},
			},
			withParentCommand:  false,
			wantRegistryStatus: false,
			wantOperatorPatch:  false,
		},
		{
			name: "scheduled command with missing provider in registryInfo sends Failed status via verified ConfigMap annotation",
			args: map[string]interface{}{
				apitypes.RegistryInfoArgKey:       map[string]interface{}{},
				apitypes.RegistrySecretNameArgKey: "reg-missing-provider",
				identifiers.AttributeRegistryID:   "reg-guid-missing-provider",
			},
			configMaps: []runtime.Object{
				&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:        "reg-missing-provider",
						Namespace:   "kubescape",
						Annotations: map[string]string{utils.RegistryGUIDAnnotation: "reg-guid-missing-provider"},
					},
				},
			},
			withParentCommand:  false,
			wantRegistryStatus: true,
			wantRegistryGUID:   "reg-guid-missing-provider",
			wantOperatorPatch:  false,
			wantErrSubstring:   "missing registry provider",
		},
		{
			name: "scheduled command with unsupported provider in registryInfo sends Failed status via verified ConfigMap annotation",
			args: map[string]interface{}{
				apitypes.RegistryInfoArgKey: map[string]interface{}{
					"provider": "bogus",
					"guid":     "reg-guid-bad-provider",
				},
				apitypes.RegistrySecretNameArgKey: "reg-bad-provider",
				identifiers.AttributeRegistryID:   "reg-guid-bad-provider",
			},
			configMaps: []runtime.Object{
				&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:        "reg-bad-provider",
						Namespace:   "kubescape",
						Annotations: map[string]string{utils.RegistryGUIDAnnotation: "reg-guid-bad-provider"},
					},
				},
			},
			withParentCommand:  false,
			wantRegistryStatus: true,
			wantRegistryGUID:   "reg-guid-bad-provider",
			wantOperatorPatch:  false,
			wantErrSubstring:   "unsupported registry provider",
		},
		{
			name: "scheduled command with whitespace-padded provider in registryInfo sends Failed status via verified ConfigMap annotation",
			args: map[string]interface{}{
				apitypes.RegistryInfoArgKey: map[string]interface{}{
					"provider": " aws ",
					"guid":     "reg-guid-ws-provider",
				},
				apitypes.RegistrySecretNameArgKey: "reg-ws-provider",
				identifiers.AttributeRegistryID:   "reg-guid-ws-provider",
			},
			configMaps: []runtime.Object{
				&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:        "reg-ws-provider",
						Namespace:   "kubescape",
						Annotations: map[string]string{utils.RegistryGUIDAnnotation: "reg-guid-ws-provider"},
					},
				},
			},
			withParentCommand:  false,
			wantRegistryStatus: true,
			wantRegistryGUID:   "reg-guid-ws-provider",
			wantOperatorPatch:  false,
			wantErrSubstring:   "unsupported registry provider",
		},
		{
			name:               "OperatorCommand without registryInfo patches OperatorCommand error only",
			args:               map[string]interface{}{},
			withParentCommand:  true,
			wantRegistryStatus: false,
			wantOperatorPatch:  true,
			wantErrSubstring:   apitypes.RegistryInfoArgKey,
		},
		{
			name: "scheduled command with valid registryInfo and missing secretName sends Failed registry status",
			args: map[string]interface{}{
				apitypes.RegistryInfoArgKey: validRegistryInfoMap("reg-guid-456"),
			},
			withParentCommand:  false,
			wantRegistryStatus: true,
			wantRegistryGUID:   "reg-guid-456",
			wantOperatorPatch:  false,
			wantErrSubstring:   apitypes.RegistrySecretNameArgKey,
		},
		{
			name: "OperatorCommand with valid registryInfo and missing secretName reports both registry and OperatorCommand failure",
			args: map[string]interface{}{
				apitypes.RegistryInfoArgKey: validRegistryInfoMap("reg-guid-789"),
			},
			withParentCommand:  true,
			wantRegistryStatus: true,
			wantRegistryGUID:   "reg-guid-789",
			wantOperatorPatch:  true,
			wantErrSubstring:   apitypes.RegistrySecretNameArgKey,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exp := &recordingExporter{}
			dynamic := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
			kubeClient := k8sfake.NewSimpleClientset(tt.configMaps...)
			var patches []v1alpha1.OperatorCommandStatus
			dynamic.PrependReactor("patch", v1alpha1.SchemaGroupVersionResource.Resource, func(action ktesting.Action) (bool, runtime.Object, error) {
				var body struct {
					Status v1alpha1.OperatorCommandStatus `json:"status"`
				}
				if err := json.Unmarshal(action.(ktesting.PatchAction).GetPatch(), &body); err != nil {
					return true, nil, err
				}
				patches = append(patches, body.Status)
				return true, &unstructured.Unstructured{}, nil
			})

			session := utils.SessionObj{
				Command: &apis.Command{
					CommandName: apis.TypeScanRegistryV2,
					Args:        tt.args,
				},
			}
			if tt.withParentCommand {
				session.ParentCommandDetails = &utils.OperatorCommandDetails{
					Command:   &v1alpha1.OperatorCommand{ObjectMeta: metav1.ObjectMeta{Namespace: "kubescape", Name: "registry-scan-cmd"}},
					StartedAt: time.Now(),
					Client:    &k8sinterface.KubernetesApi{DynamicClient: dynamic},
				}
			}

			h := &MainHandler{
				config:   cfg,
				exporter: exp,
				k8sAPI:   &k8sinterface.KubernetesApi{DynamicClient: dynamic, KubernetesClient: kubeClient},
			}
			job := utils.Job{}
			job.SetContext(context.Background())
			job.SetObj(session)

			require.NotPanics(t, func() {
				h.handleRequest(job)
			})

			if tt.wantRegistryStatus {
				require.Len(t, exp.statuses, 1)
				assert.Equal(t, tt.wantRegistryGUID, exp.statuses[0].guid)
				assert.Equal(t, apitypes.Failed, exp.statuses[0].status)
				assert.Contains(t, exp.statuses[0].statusMessage, tt.wantErrSubstring)
			} else {
				assert.Empty(t, exp.statuses)
			}

			if tt.wantOperatorPatch {
				require.Len(t, patches, 1)
				assert.True(t, patches[0].Completed)
				require.NotNil(t, patches[0].Error)
				assert.Contains(t, patches[0].Error.Message, tt.wantErrSubstring)
			} else {
				assert.Empty(t, patches)
			}
		})
	}
}

type callbackHTTPClient struct {
	do func(req *http.Request) (*http.Response, error)
}

func (c *callbackHTTPClient) Do(req *http.Request) (*http.Response, error) {
	return c.do(req)
}

func TestSendWorkloadWithCredentials_RespectsContextCancellation(t *testing.T) {
	origClient := VulnScanHttpClient
	defer func() { VulnScanHttpClient = origClient }()

	scanURL, err := url.Parse("http://127.0.0.1:8080/v1/scan")
	require.NoError(t, err)

	cmd := &apis.RegistryScanCommand{
		ImageScanParams: apis.ImageScanParams{
			ImageTag: "registry.example.com/repo/img:v1",
			JobID:    "job-ctx-cancel",
		},
	}

	t.Run("pre-canceled context aborts immediately", func(t *testing.T) {
		VulnScanHttpClient = &callbackHTTPClient{
			do: func(_ *http.Request) (*http.Response, error) {
				t.Fatal("HTTP client should not be called when context is already canceled")
				return nil, nil
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		done := make(chan error, 1)
		go func() {
			done <- sendWorkloadWithCredentials(ctx, scanURL, cmd)
		}()

		select {
		case gotErr := <-done:
			require.ErrorIs(t, gotErr, context.Canceled)
		case <-time.After(200 * time.Millisecond):
			t.Fatal("sendWorkloadWithCredentials did not abort promptly on pre-canceled context")
		}
	})

	t.Run("canceling during in-flight request aborts promptly", func(t *testing.T) {
		started := make(chan struct{})
		VulnScanHttpClient = &callbackHTTPClient{
			do: func(req *http.Request) (*http.Response, error) {
				close(started)
				<-req.Context().Done()
				return nil, req.Context().Err()
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan error, 1)
		go func() {
			done <- sendWorkloadWithCredentials(ctx, scanURL, cmd)
		}()

		<-started
		cancel()

		select {
		case gotErr := <-done:
			require.ErrorIs(t, gotErr, context.Canceled)
		case <-time.After(200 * time.Millisecond):
			t.Fatal("sendWorkloadWithCredentials did not abort promptly when canceled mid-request")
		}
	})

	t.Run("canceling during connection-refused retry wait aborts promptly", func(t *testing.T) {
		attempted := make(chan struct{})
		var calls atomic.Int32
		VulnScanHttpClient = &callbackHTTPClient{
			do: func(_ *http.Request) (*http.Response, error) {
				if calls.Add(1) == 1 {
					close(attempted)
				}
				return nil, errors.New("dial tcp 127.0.0.1:8080: connect: connection refused")
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan error, 1)
		go func() {
			done <- sendWorkloadWithCredentials(ctx, scanURL, cmd)
		}()

		<-attempted
		cancel()

		select {
		case gotErr := <-done:
			require.ErrorIs(t, gotErr, context.Canceled)
		case <-time.After(200 * time.Millisecond):
			t.Fatal("sendWorkloadWithCredentials did not abort promptly during retry wait")
		}
	})
}
