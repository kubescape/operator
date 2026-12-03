package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/armosec/utils-k8s-go/armometadata"
	beUtils "github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/sandboxgateway/gatewayca"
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
