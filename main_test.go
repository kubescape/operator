package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/armosec/utils-k8s-go/armometadata"
	beUtils "github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/sandboxgateway/gatewayca"
	"github.com/spf13/viper"
	"k8s.io/client-go/kubernetes/fake"
)

func TestHandleAdmissionExit(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		stop bool
	}{
		{"canceled", canceled, context.Canceled, false},
		{"http closed", context.Background(), http.ErrServerClosed, false},
		{"runtime failure", context.Background(), errors.New("listen failed"), true},
		{"unexpected nil exit", context.Background(), nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stopped := false
			handleServerExit(tc.ctx, "admission server", tc.err, func() { stopped = true })
			if stopped != tc.stop {
				t.Fatalf("stop=%v want %v", stopped, tc.stop)
			}
		})
	}
}

// A sandbox gateway CA whose listener cannot start stops the operator instead of leaving issuance dead.
func TestSandboxGatewayCAListenFailureStops(t *testing.T) {
	busy, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	opCfg, err := config.NewOperatorConfig(
		config.CapabilitiesConfig{Capabilities: config.Capabilities{SandboxGateway: "enable"}},
		armometadata.ClusterConfig{}, &beUtils.Credentials{},
		config.Config{Namespace: "kubescape", SandboxGateway: config.SandboxGatewayConfig{
			IssuerPort: busy.Addr().(*net.TCPAddr).Port, ServiceAccount: "sandbox-gateway", DaemonSet: "sandbox-gateway",
			ServiceName: "operator", IntermediateTTL: time.Hour, RootTTL: 24 * time.Hour,
		}})
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go runSandboxGatewayCA(ctx, fake.NewClientset(), opCfg, gatewayca.NewStore(nil), func() { close(stopped) })
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("listen failure did not stop the operator")
	}
}

// An install from before the handoff port, with gatewayPort 18445 and no gatewayHandoffPort, keeps its webhook.
func TestTrustSettingsUpgradeKeepsAGatewayPortOf18445(t *testing.T) {
	load := func(trustWebhook string) config.SandboxTrustWebhookConfig {
		t.Helper()
		viper.Reset()
		t.Cleanup(viper.Reset)
		dir := t.TempDir()
		body := `{"sandboxGateway":{"trustWebhook":{"initImage":"quay.io/kubescape/operator:v1",` + trustWebhook + `}}}`
		if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.LoadConfig(dir)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.SandboxGateway.TrustWebhook
	}
	s, err := trustSettings(load(`"gatewayPort":18445`))
	if err != nil || s.GatewayPort != 18445 || s.HandoffPort != 0 {
		t.Fatalf("omitted handoff port: settings %+v, err %v; want the webhook on 18445 alone", s, err)
	}
	s, err = trustSettings(load(`"gatewayPort":18443,"gatewayHandoffPort":18445`))
	if err != nil || s.GatewayPort != 18443 || s.HandoffPort != 18445 {
		t.Fatalf("both ports: settings %+v, err %v", s, err)
	}
	// An explicit conflict is reported, and the webhook still serves on gatewayPort.
	for _, bad := range []string{`"gatewayPort":18445,"gatewayHandoffPort":18445`, `"gatewayPort":18443,"gatewayHandoffPort":70000`} {
		s, err = trustSettings(load(bad))
		if err == nil || errors.Is(err, errTrustWebhookOff) || s.GatewayPort == 0 || s.HandoffPort != 0 {
			t.Errorf("%s: settings %+v, err %v; want the webhook without the handoff port, and an error", bad, s, err)
		}
	}
	if _, err := trustSettings(load(`"gatewayPort":0`)); !errors.Is(err, errTrustWebhookOff) {
		t.Errorf("no gateway port: %v, want the webhook off", err)
	}
}
