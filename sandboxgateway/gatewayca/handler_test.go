package gatewayca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
)

func issued(t *testing.T, body []byte) (*x509.Certificate, IssueResponse) {
	t.Helper()
	var resp IssueResponse
	require.NoError(t, json.Unmarshal(body, &resp))
	block, _ := pem.Decode([]byte(resp.Certificate))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert, resp
}

// During a rotation a node gets an intermediate under the next root only once its pods trust it.
func TestHandlerPicksTheRootPerNode(t *testing.T) {
	current, next := newTestRoot(t, 365*24*time.Hour), newTestRoot(t, 365*24*time.Hour)
	st := State{Current: current, Next: &next, WindowEnds: time.Now().Add(90 * 24 * time.Hour)}
	readyNodes := map[string]bool{"node-b": true}
	var asked []string
	ready := func(_ context.Context, node, fp string) (bool, error) {
		asked = append(asked, fp)
		if node == "node-c" {
			return false, errors.New("api down")
		}
		return readyNodes[node], nil
	}
	client := fakeCluster(map[string]authenticationv1.TokenReviewStatus{
		"a": ok(boundUser("gw-a", "pa")), "b": ok(boundUser("gw-b", "pb")), "c": ok(boundUser("gw-c", "pc")),
	}, gatewayPod("gw-a", "pa", "node-a"), gatewayPod("gw-b", "pb", "node-b"), gatewayPod("gw-c", "pc", "node-c"))
	h := newRotatingHandler(client, st, ready, nil)
	csr, key := newCSR(t, nil)

	for token, want := range map[string]Root{"a": current, "b": next, "c": current} {
		w := post(t, h, token, map[string]string{"csr": string(csr), "node": "node-" + token})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		inter, resp := issued(t, w.Body.Bytes())
		assert.Equal(t, Fingerprint(want.Cert), resp.RootFingerprint, token)
		require.NoError(t, inter.CheckSignatureFrom(want.Cert), token)
		require.NoError(t, verifyLeaf(mintLeaf(t, inter, key, "api.openai.com", time.Hour), inter, want.Cert, time.Now()), token)
	}
	for _, fp := range asked {
		assert.Equal(t, Fingerprint(next.Cert), fp, "readiness is asked about the next root")
	}
}

// Outside a rotation readiness is never asked.
func TestHandlerSkipsReadinessOutsideARotation(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	client := fakeCluster(map[string]authenticationv1.TokenReviewStatus{"a": ok(boundUser("gw-a", "pa"))}, gatewayPod("gw-a", "pa", "node-a"))
	h := newHandler(client, root, func(context.Context, string, string) (bool, error) {
		t.Fatal("readiness asked outside a rotation")
		return false, nil
	}, nil)
	csr, _ := newCSR(t, nil)
	assert.Equal(t, http.StatusOK, post(t, h, "a", map[string]string{"csr": string(csr), "node": "node-a"}).Code)
}

func TestHandlerUnavailableBeforeTheCAIsReady(t *testing.T) {
	client := fakeCluster(map[string]authenticationv1.TokenReviewStatus{"a": ok(boundUser("gw-a", "pa"))}, gatewayPod("gw-a", "pa", "node-a"))
	h := NewHandler(NewAuthenticator(client, gateway), NewIssuer(time.Hour, testServiceNames, nil), NewStore(nil), nil, time.Minute)
	csr, _ := newCSR(t, nil)
	assert.Equal(t, http.StatusServiceUnavailable, post(t, h, "a", map[string]string{"csr": string(csr), "node": "node-a"}).Code)
}

// A request with no node is refused, not issued for the pod's node.
func TestHandlerRequiresTheNode(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	client := fakeCluster(map[string]authenticationv1.TokenReviewStatus{"a": ok(boundUser("gw-a", "pa"))}, gatewayPod("gw-a", "pa", "node-a"))
	h := newHandler(client, root, nil, nil)
	csr, _ := newCSR(t, nil)
	assert.Equal(t, http.StatusForbidden, post(t, h, "a", map[string]string{"csr": string(csr)}).Code)
}

// No node moves to a next root until the grace after it was made has passed.
func TestHandlerWaitsTheGraceBeforeTheNextRoot(t *testing.T) {
	current, next := newTestRoot(t, 365*24*time.Hour), newTestRoot(t, 365*24*time.Hour)
	made := next.Cert.NotBefore.Add(clockSkew)
	now := made.Add(time.Minute)
	st := State{Current: current, Next: &next, WindowEnds: made.Add(90 * 24 * time.Hour)}
	client := fakeCluster(map[string]authenticationv1.TokenReviewStatus{"a": ok(boundUser("gw-a", "pa"))}, gatewayPod("gw-a", "pa", "node-a"))
	h := newRotatingHandler(client, st, func(context.Context, string, string) (bool, error) { return true, nil }, func() time.Time { return now })
	h.nextGrace = 2 * time.Minute
	csr, _ := newCSR(t, nil)

	w := post(t, h, "a", map[string]string{"csr": string(csr), "node": "node-a"})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	_, resp := issued(t, w.Body.Bytes())
	assert.Equal(t, Fingerprint(current.Cert), resp.RootFingerprint, "within the grace")

	now = made.Add(3 * time.Minute)
	w = post(t, h, "a", map[string]string{"csr": string(csr), "node": "node-a"})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	_, resp = issued(t, w.Body.Bytes())
	assert.Equal(t, Fingerprint(next.Cert), resp.RootFingerprint, "after the grace")
}

// A retry inside the per-node interval is refused before readiness, which lists pods, is asked.
func TestHandlerThrottlesBeforeAskingReadiness(t *testing.T) {
	current, next := newTestRoot(t, 365*24*time.Hour), newTestRoot(t, 365*24*time.Hour)
	st := State{Current: current, Next: &next, WindowEnds: time.Now().Add(time.Hour)}
	asked := 0
	ready := func(context.Context, string, string) (bool, error) { asked++; return false, nil }
	client := fakeCluster(map[string]authenticationv1.TokenReviewStatus{"a": ok(boundUser("gw-a", "pa"))}, gatewayPod("gw-a", "pa", "node-a"))
	h := newRotatingHandler(client, st, ready, nil)
	csr, _ := newCSR(t, nil)
	require.Equal(t, http.StatusOK, post(t, h, "a", map[string]string{"csr": string(csr), "node": "node-a"}).Code)
	require.Equal(t, 1, asked)
	assert.Equal(t, http.StatusTooManyRequests, post(t, h, "a", map[string]string{"csr": string(csr), "node": "node-a"}).Code)
	assert.Equal(t, 1, asked, "the throttled retry did not ask")
}

// blockingWriter stalls the response body, like a client that stops reading.
type blockingWriter struct {
	*httptest.ResponseRecorder
	entered, release chan struct{}
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	close(b.entered)
	<-b.release
	return b.ResponseRecorder.Write(p)
}

// A client stalled while reading its response holds up no other node.
func TestHandlerDoesNotHoldTheLockWhileWriting(t *testing.T) {
	client := fakeCluster(map[string]authenticationv1.TokenReviewStatus{
		"a": ok(boundUser("gw-a", "pa")), "b": ok(boundUser("gw-b", "pb")),
	}, gatewayPod("gw-a", "pa", "node-a"), gatewayPod("gw-b", "pb", "node-b"))
	h := newHandler(client, newTestRoot(t, 365*24*time.Hour), nil, nil)
	csr, _ := newCSR(t, nil)
	body, err := json.Marshal(map[string]string{"csr": string(csr), "node": "node-a"})
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPost, IntermediatesPath, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer a")
	slow := &blockingWriter{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() { h.ServeHTTP(slow, r); close(done) }()
	<-slow.entered

	other := make(chan int, 1)
	go func() { other <- post(t, h, "b", map[string]string{"csr": string(csr), "node": "node-b"}).Code }()
	select {
	case code := <-other:
		assert.Equal(t, http.StatusOK, code)
	case <-time.After(5 * time.Second):
		t.Error("node-b waited for node-a's stalled response")
	}
	close(slow.release)
	<-done
}

// Entries of expired intermediates are dropped on the next issue, so churned nodes do not accumulate.
func TestHandlerPrunesExpiredIssuances(t *testing.T) {
	now := time.Now()
	client := fakeCluster(map[string]authenticationv1.TokenReviewStatus{
		"a": ok(boundUser("gw-a", "pa")), "b": ok(boundUser("gw-b", "pb")),
	}, gatewayPod("gw-a", "pa", "node-a"), gatewayPod("gw-b", "pb", "node-b"))
	h := newHandler(client, newTestRoot(t, 365*24*time.Hour), nil, func() time.Time { return now })
	csr, _ := newCSR(t, nil)
	require.Equal(t, http.StatusOK, post(t, h, "a", map[string]string{"csr": string(csr), "node": "node-a"}).Code)
	now = now.Add(25 * time.Hour)
	require.Equal(t, http.StatusOK, post(t, h, "b", map[string]string{"csr": string(csr), "node": "node-b"}).Code)
	h.mu.Lock()
	defer h.mu.Unlock()
	assert.NotContains(t, h.live, "node-a")
	assert.Contains(t, h.live, "node-b")
}
