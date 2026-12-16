package gatewayca

import (
	"context"
	"fmt"
	"slices"
	"sync"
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
	ServiceNames    []string // the serving certificate's names, which intermediates may not sign
	IntermediateTTL time.Duration
	Policy          Policy
	MinInterval     time.Duration
	SourceLimit     SourceLimit
	// NextRootGrace keeps every node on the current root this long after the next root is made, so all replicas have read it.
	NextRootGrace time.Duration
	Refresh       time.Duration // how often the root Secret is re-read and the schedule applied
}

const defaultRefresh = time.Minute

// Run sets up the roots, retrying every retry until RBAC allows it, then serves and refreshes until ctx ends.
func Run(ctx context.Context, client kubernetes.Interface, cfg Config, store *Store, retry time.Duration) error {
	if cfg.Refresh <= 0 {
		cfg.Refresh = defaultRefresh
	}
	h, sc, err := newEndpoint(client, cfg, store)
	if err != nil {
		return err
	}
	for {
		err := refresh(ctx, client, cfg, store)
		if err == nil {
			break
		}
		logger.L().Ctx(ctx).Error("sandbox gateway CA not ready, retrying", helpers.Error(err), helpers.String("retry", retry.String()))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(retry):
		}
	}
	st, _ := store.Get()
	logger.L().Info("sandbox gateway CA ready", helpers.String("rootFingerprint", Fingerprint(st.Current.Cert)),
		helpers.String("rootNotAfter", st.Current.Cert.NotAfter.Format(time.RFC3339)), helpers.String("addr", cfg.Addr))
	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(cfg.Refresh)
		defer t.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-t.C:
				if err := refresh(runCtx, client, cfg, store); err != nil {
					logger.L().Ctx(runCtx).Warning("sandbox gateway CA: refresh failed; keeping the last roots", helpers.Error(err))
				}
			}
		}
	}()
	err = serve(runCtx, cfg.Addr, h, sc)
	cancel()
	wg.Wait()
	return err
}

// newEndpoint builds the signing handler and its serving certificate from the same service names.
func newEndpoint(client kubernetes.Interface, cfg Config, store *Store) (*Handler, *servingCert, error) {
	names := slices.Clone(cfg.ServiceNames)
	issuer, err := NewIssuer(cfg.IntermediateTTL, names, nil)
	if err != nil {
		return nil, nil, err
	}
	h := NewHandler(NewAuthenticator(client, cfg.Gateway), issuer, store, PodsCarry(client), cfg.MinInterval).LimitSources(cfg.SourceLimit)
	h.nextGrace = cfg.NextRootGrace
	return h, &servingCert{store: store, names: names, ttl: 24 * time.Hour, now: h.now}, nil
}

// refresh applies the rotation schedule to the root Secret, publishes the trust ConfigMap and updates store.
func refresh(ctx context.Context, client kubernetes.Interface, cfg Config, store *Store) error {
	now := time.Now()
	st, reasons, err := Reconcile(ctx, client, cfg.Namespace, cfg.Policy, now)
	if err != nil {
		return err
	}
	for _, r := range reasons {
		fields := []helpers.IDetails{helpers.String("currentRoot", Fingerprint(st.Current.Cert)), helpers.String("emergency", fmt.Sprint(st.Emergency))}
		if st.Next != nil {
			fields = append(fields, helpers.String("nextRoot", Fingerprint(st.Next.Cert)), helpers.String("windowEnds", st.WindowEnds.Format(time.RFC3339)))
		}
		logger.L().Info("sandbox gateway CA: "+r, fields...)
	}
	if st.Next == nil && rootExpiring(st.Current.Cert, now) {
		logger.L().Warning("sandbox gateway root CA expires soon", helpers.String("notAfter", st.Current.Cert.NotAfter.Format(time.RFC3339)))
	}
	if err := PublishTrust(ctx, client, cfg.Namespace, st, now); err != nil {
		return fmt.Errorf("publish trust: %w", err)
	}
	store.Set(st)
	return nil
}
