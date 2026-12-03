package gatewayca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"golang.org/x/time/rate"
)

// IntermediatesPath is where the node controller posts its signing request.
const IntermediatesPath = "/v1/sandbox-gateway/intermediates"

const (
	maxRequestBody = 16 << 10
	maxHeaderBytes = 16 << 10
	// Global limits checked before any TokenReview is sent, after the per-source one.
	requestsPerSecond = 5
	requestBurst      = 20
	maxInFlight       = 16
)

// IssueRequest is the node controller's request body.
type IssueRequest struct {
	CSR string `json:"csr"`
	// Node is the caller's own node (downward API spec.nodeName); it must be the token's pod's node.
	Node string `json:"node"`
}

// IssueResponse carries the intermediate and the root that signed it.
type IssueResponse struct {
	Certificate     string    `json:"certificate"`
	Root            string    `json:"root"`
	RootFingerprint string    `json:"rootFingerprint"`
	NotAfter        time.Time `json:"notAfter"`
}

// issuance is the live intermediate of one node.
type issuance struct {
	pod, serial string
	at, until   time.Time
}

// Handler serves IntermediatesPath.
type Handler struct {
	auth        *Authenticator
	issuer      *Issuer
	store       *Store
	ready       NodeReadiness
	minInterval time.Duration
	now         func() time.Time

	nextGrace time.Duration

	sources  *sourceLimiter
	limiter  *rate.Limiter
	inFlight chan struct{}

	mu   sync.Mutex
	live map[string]issuance // by node, this replica only
}

// NewHandler returns the signing handler; each node gets at most one intermediate per minInterval, per replica.
func NewHandler(auth *Authenticator, issuer *Issuer, store *Store, ready NodeReadiness, minInterval time.Duration) *Handler {
	return &Handler{
		auth: auth, issuer: issuer, store: store, ready: ready, minInterval: minInterval, now: issuer.now, live: map[string]issuance{},
		sources: newSourceLimiter(DefaultSourceLimit), limiter: rate.NewLimiter(requestsPerSecond, requestBurst), inFlight: make(chan struct{}, maxInFlight),
	}
}

// LimitSources replaces the per-source limit; call it before serving.
func (h *Handler) LimitSources(l SourceLimit) *Handler {
	h.sources = newSourceLimiter(l)
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != IntermediatesPath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// One source flooding must not use up the global budget the gateway pods share.
	if !h.sources.allow(r.RemoteAddr) {
		tooBusy(w)
		return
	}
	select {
	case h.inFlight <- struct{}{}:
		defer func() { <-h.inFlight }()
	default:
		tooBusy(w)
		return
	}
	if !h.limiter.Allow() {
		tooBusy(w)
		return
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		http.Error(w, "bearer token required", http.StatusUnauthorized)
		return
	}
	caller, err := h.auth.Authenticate(r.Context(), strings.TrimSpace(token))
	switch {
	case errors.Is(err, ErrUnauthenticated):
		logger.L().Info("sandbox gateway intermediate refused", helpers.Error(err))
		http.Error(w, "token not valid", http.StatusUnauthorized)
		return
	case errors.Is(err, ErrForbidden):
		logger.L().Warning("sandbox gateway intermediate refused", helpers.Error(err))
		http.Error(w, "not a sandbox gateway pod", http.StatusForbidden)
		return
	case err != nil:
		logger.L().Ctx(r.Context()).Error("sandbox gateway intermediate: cannot authenticate", helpers.Error(err))
		http.Error(w, "cannot authenticate now", http.StatusServiceUnavailable)
		return
	}

	var req IssueRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxRequestBody)).Decode(&req); err != nil {
		http.Error(w, "body must be JSON with a csr and a node", http.StatusBadRequest)
		return
	}
	if req.Node != caller.Node {
		logger.L().Warning("sandbox gateway intermediate refused: wrong node", helpers.String("pod", caller.Pod),
			helpers.String("podNode", caller.Node), helpers.String("requestedNode", req.Node))
		http.Error(w, "a node may only request its own intermediate", http.StatusForbidden)
		return
	}
	state, ok := h.store.Get()
	if !ok {
		http.Error(w, "the CA is not ready", http.StatusServiceUnavailable)
		return
	}
	// Before signingRoot, which may list pods: a throttled retry costs the API server nothing.
	if retry, limited := h.throttled(caller.Node); limited {
		recentlyIssued(w, retry)
		return
	}
	root := h.signingRoot(r.Context(), state, caller.Node)

	h.mu.Lock()
	now := h.now()
	if retry, limited := h.throttledLocked(caller.Node, now); limited {
		h.mu.Unlock()
		recentlyIssued(w, retry)
		return
	}
	cert, err := h.issuer.Issue([]byte(req.CSR), caller.Node, root)
	if err != nil {
		h.mu.Unlock()
		switch {
		case errors.Is(err, ErrBadRequest):
			http.Error(w, err.Error(), http.StatusBadRequest)
		case errors.Is(err, ErrRootExpired):
			logger.L().Ctx(r.Context()).Error("sandbox gateway intermediate refused", helpers.Error(err))
			http.Error(w, "root CA has expired", http.StatusServiceUnavailable)
		default:
			logger.L().Ctx(r.Context()).Error("sandbox gateway intermediate: sign", helpers.Error(err))
			http.Error(w, "cannot sign now", http.StatusInternalServerError)
		}
		return
	}
	for node, is := range h.live {
		if !now.Before(is.until) {
			delete(h.live, node)
		}
	}
	prev, replaced := h.live[caller.Node]
	h.live[caller.Node] = issuance{pod: caller.Pod, serial: cert.SerialNumber.Text(16), at: now, until: cert.NotAfter}
	// Unlocked before the response is written, so a slow client holds up no other node.
	h.mu.Unlock()

	fields := []helpers.IDetails{
		helpers.String("node", caller.Node), helpers.String("pod", caller.Pod),
		helpers.String("serial", cert.SerialNumber.Text(16)), helpers.String("notAfter", cert.NotAfter.Format(time.RFC3339)),
		helpers.String("root", Fingerprint(root.Cert)),
	}
	if replaced {
		fields = append(fields, helpers.String("previousOnThisReplica", prev.serial), helpers.String("previousPodOnThisReplica", prev.pod))
	}
	logger.L().Info("sandbox gateway intermediate issued", fields...)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(IssueResponse{
		Certificate:     string(encodeCert(cert)),
		Root:            string(encodeCert(root.Cert)),
		RootFingerprint: Fingerprint(root.Cert),
		NotAfter:        cert.NotAfter,
	})
}

func (h *Handler) throttled(node string) (time.Duration, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.throttledLocked(node, h.now())
}

// throttledLocked reports how long until node may get another intermediate; h.mu must be held.
func (h *Handler) throttledLocked(node string, now time.Time) (time.Duration, bool) {
	prev, ok := h.live[node]
	if !ok || now.Sub(prev.at) >= h.minInterval {
		return 0, false
	}
	return h.minInterval - now.Sub(prev.at), true
}

func recentlyIssued(w http.ResponseWriter, retry time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
	http.Error(w, "an intermediate was issued for this node moments ago", http.StatusTooManyRequests)
}

// signingRoot is the next root once every prepared pod on the node trusts it, else the current one.
// No node moves to a next root younger than nextGrace, so a replica that has not read it yet signs alike.
func (h *Handler) signingRoot(ctx context.Context, st State, node string) Root {
	if st.Next == nil || h.ready == nil {
		return st.Current
	}
	if h.now().Before(st.Next.Cert.NotBefore.Add(clockSkew + h.nextGrace)) {
		return st.Current
	}
	ready, err := h.ready(ctx, node, Fingerprint(st.Next.Cert))
	if err != nil {
		logger.L().Ctx(ctx).Warning("sandbox gateway: cannot tell whether the node's pods trust the next root; signing with the current one",
			helpers.String("node", node), helpers.Error(err))
		return st.Current
	}
	if ready {
		return *st.Next
	}
	return st.Current
}

func tooBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, "too many requests", http.StatusTooManyRequests)
}

// servingCert keeps a serving leaf signed by the current root for names, replaced at half its life or when the root changes.
type servingCert struct {
	store *Store
	names []string
	ttl   time.Duration
	now   func() time.Time

	mu      sync.Mutex
	cert    *tls.Certificate
	signer  string
	renewAt time.Time
}

func (s *servingCert) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.store.Get()
	if !ok {
		return nil, errors.New("the CA is not ready")
	}
	root := st.Current
	now := s.now()
	if !now.Before(root.Cert.NotAfter) {
		return nil, ErrRootExpired
	}
	fp := Fingerprint(root.Cert)
	if s.cert != nil && s.signer == fp && now.Before(s.renewAt) {
		return s.cert, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("serving key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(s.ttl)
	if notAfter.After(root.Cert.NotAfter) {
		notAfter = root.Cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: s.names[0], Organization: []string{organization}},
		DNSNames:     s.names,
		NotBefore:    now.Add(-clockSkew),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.Cert, key.Public(), root.Key)
	if err != nil {
		return nil, fmt.Errorf("serving certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("serving certificate: %w", err)
	}
	// Half of the actual life, which a near-expiry root cuts short, so a short leaf is not re-made on every handshake.
	s.cert, s.signer, s.renewAt = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, fp, now.Add(notAfter.Sub(now)/2)
	return s.cert, nil
}

// Serve runs the signing endpoint over TLS on addr, with a root-signed certificate for serviceNames, until ctx ends.
func Serve(ctx context.Context, addr string, h *Handler, serviceNames []string) error {
	if len(serviceNames) == 0 {
		return errors.New("no service names for the serving certificate")
	}
	srv := newServer(addr, h, &servingCert{store: h.store, names: serviceNames, ttl: 24 * time.Hour, now: h.now})
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServeTLS("", "") }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return nil
	case err := <-errc:
		return err
	}
}

func newServer(addr string, h http.Handler, sc *servingCert) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: sc.get},
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
}
