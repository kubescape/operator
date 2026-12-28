package mainhandler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/armosec/armoapi-go/apis"
	"github.com/armosec/utils-k8s-go/armometadata"
	pkgwlid "github.com/armosec/utils-k8s-go/wlid"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/utils"
	spdxv1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"
)

func TestNamespaceFilteredScanDispatch(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	oldVuln, oldKubescape := VulnScanHttpClient, KubescapeHttpClient
	t.Cleanup(func() { VulnScanHttpClient, KubescapeHttpClient = oldVuln, oldKubescape })
	host := strings.TrimPrefix(server.URL, "http://")
	VulnScanHttpClient, KubescapeHttpClient = server.Client(), server.Client()
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{Components: config.Components{
		Kubevuln: config.Component{Enabled: true}, Kubescape: config.Component{Enabled: true},
	}}, armometadata.ClusterConfig{KubevulnURL: host, KubescapeURL: host}, nil, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)
	wlid := pkgwlid.GetWLID("cluster", "payments", "deployment", "api")
	commands := []*apis.Command{
		{CommandName: apis.TypeScanImages, Wlid: wlid, Args: map[string]interface{}{
			utils.ArgsContainerData: &utils.ContainerData{Wlid: wlid, ImageTag: "docker.io/library/nginx:latest"},
		}},
		{CommandName: utils.CommandScanContainerProfile, Args: map[string]interface{}{
			utils.ArgsNamespace: "payments", utils.ArgsName: "profile",
		}},
		{CommandName: utils.CommandScanContainerProfile, Wlid: pkgwlid.GetWLID("cluster", "other", "deployment", "api"), Args: map[string]interface{}{
			utils.ArgsNamespace: "payments", utils.ArgsName: "profile",
		}},
		{CommandName: apis.TypeRunKubescape, Wlid: wlid, Args: map[string]interface{}{
			utils.KubescapeScanV1: map[string]interface{}{},
		}},
	}
	for _, cmd := range commands {
		t.Run(string(cmd.CommandName), func(t *testing.T) {
			handler := &ActionHandler{config: cfg, k8sAPI: utils.NewK8sInterfaceFake(k8sfake.NewSimpleClientset()), sessionObj: &utils.SessionObj{Command: cmd}}
			// The command was built while allowed; filters change before execution.
			_, err := cfg.UpdateNamespaceFilters([]byte(`{"includeNamespaces":[],"excludeNamespaces":["payments"]}`))
			require.NoError(t, err)
			before := calls.Load()
			require.NoError(t, handler.runCommand(context.Background()))
			require.Equal(t, before, calls.Load())
			_, err = cfg.UpdateNamespaceFilters([]byte(`{"includeNamespaces":[],"excludeNamespaces":[]}`))
			require.NoError(t, err)
			require.NoError(t, handler.runCommand(context.Background()))
			require.Equal(t, before+1, calls.Load())
		})
	}

	// SBOM scan commands carry their resolved workload in Wlid. Their storage
	// namespace must not suppress scans of an otherwise allowed workload.
	_, err = cfg.UpdateNamespaceFilters([]byte(`{"includeNamespaces":[],"excludeNamespaces":["kubescape"]}`))
	require.NoError(t, err)
	cmd := &apis.WebsocketScanCommand{Wlid: wlid, ImageScanParams: apis.ImageScanParams{Args: map[string]interface{}{utils.ArgsNamespace: "kubescape"}}}
	before := calls.Load()
	sent, err := sendCommandToScanner(context.Background(), cfg, cmd, apis.TypeScanImages)
	require.NoError(t, err)
	require.True(t, sent)
	require.Equal(t, before+1, calls.Load())
	_, err = cfg.UpdateNamespaceFilters([]byte(`{"includeNamespaces":[],"excludeNamespaces":["payments"]}`))
	require.NoError(t, err)
	sent, err = sendCommandToScanner(context.Background(), cfg, cmd, apis.TypeScanImages)
	require.NoError(t, err)
	require.False(t, sent)
	require.Equal(t, before+1, calls.Load())

	// A cluster-wide posture request has no workload namespace to filter here.
	clusterCommand := &apis.Command{CommandName: apis.TypeRunKubescape, Args: map[string]interface{}{utils.KubescapeScanV1: map[string]interface{}{}}}
	handler := &ActionHandler{config: cfg, sessionObj: &utils.SessionObj{Command: clusterCommand}}
	require.NoError(t, handler.runCommand(context.Background()))
	require.Equal(t, before+2, calls.Load())
	require.NoError(t, sendWorkloadToRegistryScan(context.Background(), cfg, &apis.RegistryScanCommand{}))
	require.Equal(t, before+3, calls.Load())
}

// node-agent stores the host profile in its own namespace, which the default filters
// exclude; the host is filtered as namespace "host" instead.
func TestHostContainerProfileScanDispatch(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	oldVuln := VulnScanHttpClient
	t.Cleanup(func() { VulnScanHttpClient = oldVuln })
	VulnScanHttpClient = server.Client()
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{Components: config.Components{
		Kubevuln: config.Component{Enabled: true},
	}}, armometadata.ClusterConfig{KubevulnURL: strings.TrimPrefix(server.URL, "http://")}, nil, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)
	cmd := &apis.Command{CommandName: utils.CommandScanContainerProfile, Wlid: "wlid://cluster-unknown/namespace-host/host-worker-1", Args: map[string]interface{}{
		utils.ArgsNamespace: "kubescape", utils.ArgsName: "node-worker-1-host",
	}}
	handler := &ActionHandler{config: cfg, k8sAPI: utils.NewK8sInterfaceFake(k8sfake.NewSimpleClientset()), sessionObj: &utils.SessionObj{Command: cmd}}

	_, err = cfg.UpdateNamespaceFilters([]byte(`{"includeNamespaces":[],"excludeNamespaces":["kubescape"]}`))
	require.NoError(t, err)
	require.NoError(t, handler.runCommand(context.Background()))
	require.Equal(t, int32(1), calls.Load())

	_, err = cfg.UpdateNamespaceFilters([]byte(`{"includeNamespaces":[],"excludeNamespaces":["host"]}`))
	require.NoError(t, err)
	require.NoError(t, handler.runCommand(context.Background()))
	require.Equal(t, int32(1), calls.Load())

	// Non-host metadata (an attached Pod or non-Node kind) must not receive the host exemption.
	_, err = cfg.UpdateNamespaceFilters([]byte(`{"includeNamespaces":[],"excludeNamespaces":["kubescape"]}`))
	require.NoError(t, err)
	spoofedWithPod := &apis.Command{
		CommandName: utils.CommandScanContainerProfile,
		Wlid:        "wlid://cluster-unknown/namespace-host/host-worker-1",
		Args: map[string]interface{}{
			utils.ArgsNamespace: "kubescape",
			utils.ArgsName:      "cronjob-nightly",
			utils.ArgsPod:       &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "nightly-pod", Namespace: "kubescape"}},
		},
	}
	spoofedHandler := &ActionHandler{config: cfg, k8sAPI: utils.NewK8sInterfaceFake(k8sfake.NewSimpleClientset()), sessionObj: &utils.SessionObj{Command: spoofedWithPod}}
	require.NoError(t, spoofedHandler.runCommand(context.Background()))
	require.NoError(t, spoofedHandler.scanContainerProfile(context.Background()))
	require.Equal(t, int32(1), calls.Load())

	spoofedWithKind := &apis.Command{
		CommandName: utils.CommandScanContainerProfile,
		Wlid:        "wlid://cluster-unknown/namespace-host/host-worker-1",
		Args: map[string]interface{}{
			utils.ArgsNamespace: "kubescape",
			utils.ArgsName:      "cronjob-nightly",
			utils.ArgsKind:      "CronJob",
		},
	}
	spoofedKindHandler := &ActionHandler{config: cfg, k8sAPI: utils.NewK8sInterfaceFake(k8sfake.NewSimpleClientset()), sessionObj: &utils.SessionObj{Command: spoofedWithKind}}
	require.NoError(t, spoofedKindHandler.runCommand(context.Background()))
	require.NoError(t, spoofedKindHandler.scanContainerProfile(context.Background()))
	require.Equal(t, int32(1), calls.Load())

	// An explicit empty ArgsKind (producer saw no workload-kind label) must also fail closed.
	spoofedEmptyKind := &apis.Command{
		CommandName: utils.CommandScanContainerProfile,
		Wlid:        "wlid://cluster-unknown/namespace-host/host-worker-1",
		Args: map[string]interface{}{
			utils.ArgsNamespace: "kubescape",
			utils.ArgsName:      "unlabeled-profile",
			utils.ArgsKind:      "",
		},
	}
	spoofedEmptyKindHandler := &ActionHandler{config: cfg, k8sAPI: utils.NewK8sInterfaceFake(k8sfake.NewSimpleClientset()), sessionObj: &utils.SessionObj{Command: spoofedEmptyKind}}
	require.NoError(t, spoofedEmptyKindHandler.runCommand(context.Background()))
	require.NoError(t, spoofedEmptyKindHandler.scanContainerProfile(context.Background()))
	require.Equal(t, int32(1), calls.Load())
}

// Commands constructed while their namespace is allowed must preserve workload kind so a
// later namespace filter update still applies host scope only to real Node profiles.
func TestQueuedScanContainerProfileFilterChange(t *testing.T) {
	const hostWLID = "wlid://cluster-unknown/namespace-host/host-worker-1"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	oldVuln := VulnScanHttpClient
	t.Cleanup(func() { VulnScanHttpClient = oldVuln })
	VulnScanHttpClient = server.Client()

	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{Components: config.Components{
		Kubevuln: config.Component{Enabled: true},
	}}, armometadata.ClusterConfig{KubevulnURL: strings.TrimPrefix(server.URL, "http://")}, nil, config.Config{Namespace: "kubescape"})
	require.NoError(t, err)
	_, err = cfg.UpdateNamespaceFilters([]byte(`{"includeNamespaces":[],"excludeNamespaces":[]}`))
	require.NoError(t, err)

	makeProfile := func(name, kind string) *spdxv1beta1.ContainerProfile {
		p := &spdxv1beta1.ContainerProfile{
			ObjectMeta: metav1.ObjectMeta{
				Name:        name,
				Namespace:   "kubescape",
				Annotations: map[string]string{helpersv1.WlidMetadataKey: hostWLID},
			},
		}
		if kind != "" {
			p.Labels = map[string]string{helpersv1.RelatedKindMetadataKey: kind}
		}
		return p
	}

	// Build all commands while "kubescape" is still allowed (simulating queueing before filter change).
	hostCmd := utils.GetContainerProfileScanCommand(makeProfile("node-worker-1-host", "Node"), nil)
	cronCmd := utils.GetContainerProfileScanCommand(makeProfile("cronjob-nightly", "CronJob"), nil)
	unlabeledCmd := utils.GetContainerProfileScanCommand(makeProfile("unlabeled-profile", ""), nil)
	legacyHostCmd := &apis.Command{
		CommandName: utils.CommandScanContainerProfile,
		Wlid:        hostWLID,
		Args: map[string]interface{}{
			utils.ArgsNamespace: "kubescape",
			utils.ArgsName:      "legacy-host-profile",
		},
	}

	newHandler := func(cmd *apis.Command) *ActionHandler {
		return &ActionHandler{
			config:     cfg,
			k8sAPI:     utils.NewK8sInterfaceFake(k8sfake.NewSimpleClientset()),
			sessionObj: &utils.SessionObj{Command: cmd},
		}
	}

	// Filters change between queueing and dispatch: exclude "kubescape".
	_, err = cfg.UpdateNamespaceFilters([]byte(`{"includeNamespaces":[],"excludeNamespaces":["kubescape"]}`))
	require.NoError(t, err)

	require.NoError(t, newHandler(hostCmd).runCommand(context.Background()))
	require.Equal(t, int32(1), calls.Load(), "real Node host profile must remain allowed under host scope")

	require.NoError(t, newHandler(legacyHostCmd).runCommand(context.Background()))
	require.Equal(t, int32(2), calls.Load(), "legacy queued command without ArgsKind must remain compatible")

	require.NoError(t, newHandler(cronCmd).runCommand(context.Background()))
	require.NoError(t, newHandler(cronCmd).scanContainerProfile(context.Background()))
	require.Equal(t, int32(2), calls.Load(), "non-Node profile must be skipped when its namespace is excluded after queueing")

	require.NoError(t, newHandler(unlabeledCmd).runCommand(context.Background()))
	require.NoError(t, newHandler(unlabeledCmd).scanContainerProfile(context.Background()))
	require.Equal(t, int32(2), calls.Load(), "unlabeled profile must fail closed when its namespace is excluded after queueing")

	// Filters change to exclude "host": both Node and legacy host commands are now skipped.
	_, err = cfg.UpdateNamespaceFilters([]byte(`{"includeNamespaces":[],"excludeNamespaces":["host"]}`))
	require.NoError(t, err)
	require.NoError(t, newHandler(hostCmd).runCommand(context.Background()))
	require.NoError(t, newHandler(legacyHostCmd).runCommand(context.Background()))
	require.Equal(t, int32(2), calls.Load(), "host profiles must be skipped when host namespace is excluded")
}
