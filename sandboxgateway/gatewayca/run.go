package gatewayca

import (
	"context"
	"fmt"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"k8s.io/client-go/kubernetes"
)

// Config configures Run.
type Config struct {
	Namespace       string
	Gateway         GatewayIdentity
	Addr            string
	ServiceNames    []string
	IntermediateTTL time.Duration
	RootTTL         time.Duration
	MinInterval     time.Duration
}

// Run ensures the root, publishes the trust ConfigMap and serves the signing
// endpoint until ctx ends. It retries every retry while the root or the
// ConfigMap cannot be written, for example before the chart grants the RBAC.
func Run(ctx context.Context, client kubernetes.Interface, cfg Config, retry time.Duration) error {
	var root Root
	for {
		var err error
		if root, err = setup(ctx, client, cfg); err == nil {
			break
		}
		logger.L().Ctx(ctx).Error("sandbox gateway CA not ready, retrying", helpers.Error(err), helpers.String("retry", retry.String()))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(retry):
		}
	}
	logger.L().Info("sandbox gateway CA ready", helpers.String("rootFingerprint", Fingerprint(root.Cert)),
		helpers.String("rootNotAfter", root.Cert.NotAfter.Format(time.RFC3339)), helpers.String("addr", cfg.Addr))
	if rootExpiring(root.Cert, time.Now()) {
		logger.L().Warning("sandbox gateway root CA expires soon", helpers.String("notAfter", root.Cert.NotAfter.Format(time.RFC3339)))
	}
	issuer := NewIssuer(root, cfg.IntermediateTTL, nil)
	h := NewHandler(NewAuthenticator(client, cfg.Gateway), issuer, cfg.MinInterval)
	return Serve(ctx, cfg.Addr, h, cfg.ServiceNames)
}

func setup(ctx context.Context, client kubernetes.Interface, cfg Config) (Root, error) {
	root, err := EnsureRoot(ctx, client, cfg.Namespace, cfg.RootTTL, time.Now())
	if err != nil {
		return Root{}, err
	}
	if err := PublishTrust(ctx, client, cfg.Namespace, root); err != nil {
		return Root{}, fmt.Errorf("publish trust: %w", err)
	}
	return root, nil
}
