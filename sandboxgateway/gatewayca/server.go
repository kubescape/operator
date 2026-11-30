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
	// Global limits checked before any TokenReview is sent.
	requestsPerSecond = 5
	requestBurst      = 20
	maxInFlight       = 16
)

// IssueRequest is the node controller's request body.
type IssueRequest struct {
	CSR string `json:"csr"`
}

// IssueResponse carries the intermediate and the root it chains to.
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
	minInterval time.Duration
	now         func() time.Time

	limiter  *rate.Limiter
	inFlight chan struct{}

	mu   sync.Mutex
	live map[string]issuance // by node, this replica only
}

// NewHandler returns the signing handler. A node gets at most one
// intermediate per minInterval.
func NewHandler(auth *Authenticator, issuer *Issuer, minInterval time.Duration) *Handler {
	return &Handler{
		auth: auth, issuer: issuer, minInterval: minInterval, now: issuer.now, live: map[string]issuance{},
		limiter: rate.NewLimiter(requestsPerSecond, requestBurst), inFlight: make(chan struct{}, maxInFlight),
	}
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
		http.Error(w, "body must be JSON with a csr", http.StatusBadRequest)
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if prev, ok := h.live[caller.Node]; ok && now.Sub(prev.at) < h.minInterval {
		retry := h.minInterval - now.Sub(prev.at)
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		http.Error(w, "an intermediate was issued for this node moments ago", http.StatusTooManyRequests)
		return
	}
	cert, err := h.issuer.Issue([]byte(req.CSR), caller.Node)
	if errors.Is(err, ErrBadRequest) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if errors.Is(err, ErrRootExpired) {
		logger.L().Ctx(r.Context()).Error("sandbox gateway intermediate refused", helpers.Error(err))
		http.Error(w, "root CA has expired", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		logger.L().Ctx(r.Context()).Error("sandbox gateway intermediate: sign", helpers.Error(err))
		http.Error(w, "cannot sign now", http.StatusInternalServerError)
		return
	}
	prev, replaced := h.live[caller.Node]
	h.live[caller.Node] = issuance{pod: caller.Pod, serial: cert.SerialNumber.Text(16), at: now, until: cert.NotAfter}
	fields := []helpers.IDetails{
		helpers.String("node", caller.Node), helpers.String("pod", caller.Pod),
		helpers.String("serial", cert.SerialNumber.Text(16)), helpers.String("notAfter", cert.NotAfter.Format(time.RFC3339)),
	}
	if replaced {
		fields = append(fields, helpers.String("replaces", prev.serial), helpers.String("replacesPod", prev.pod))
	}
	logger.L().Info("sandbox gateway intermediate issued", fields...)

	root := h.issuer.Root().Cert
	if rootExpiring(root, now) {
		logger.L().Warning("sandbox gateway root CA expires soon", helpers.String("notAfter", root.NotAfter.Format(time.RFC3339)))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(IssueResponse{
		Certificate:     string(encodeCert(cert)),
		Root:            string(encodeCert(root)),
		RootFingerprint: Fingerprint(root),
		NotAfter:        cert.NotAfter,
	})
}

func tooBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, "too many requests", http.StatusTooManyRequests)
}

// servingCert keeps a serving leaf signed by the root for the given names and
// replaces it at half its life.
type servingCert struct {
	root  Root
	names []string
	ttl   time.Duration
	now   func() time.Time

	mu   sync.Mutex
	cert *tls.Certificate
}

func (s *servingCert) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if !now.Before(s.root.Cert.NotAfter) {
		return nil, ErrRootExpired
	}
	if s.cert != nil && now.Before(s.cert.Leaf.NotAfter.Add(-s.ttl/2)) {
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
	if notAfter.After(s.root.Cert.NotAfter) {
		notAfter = s.root.Cert.NotAfter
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.root.Cert, key.Public(), s.root.Key)
	if err != nil {
		return nil, fmt.Errorf("serving certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("serving certificate: %w", err)
	}
	s.cert = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	return s.cert, nil
}

// Serve runs the signing endpoint over TLS on addr until ctx ends. Its
// certificate is signed by the issuer's root for serviceNames.
func Serve(ctx context.Context, addr string, h *Handler, serviceNames []string) error {
	if len(serviceNames) == 0 {
		return errors.New("no service names for the serving certificate")
	}
	srv := newServer(addr, h, &servingCert{root: h.issuer.Root(), names: serviceNames, ttl: 24 * time.Hour, now: h.now})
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
