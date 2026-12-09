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
	"golang.org/x/time/rate"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var gateway = GatewayIdentity{Namespace: ns, ServiceAccount: "sandbox-gateway", DaemonSet: "sandbox-gateway"}

const gatewayUser = "system:serviceaccount:" + ns + ":sandbox-gateway"

func gatewayPod(name, uid, node string) *corev1.Pod {
	yes := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: ns, UID: types.UID(uid),
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", Name: "sandbox-gateway", UID: "ds-uid", Controller: &yes}},
		},
		Spec:   corev1.PodSpec{ServiceAccountName: "sandbox-gateway", NodeName: node},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func boundUser(pod, uid string) authenticationv1.UserInfo {
	return authenticationv1.UserInfo{Username: gatewayUser, Extra: map[string]authenticationv1.ExtraValue{
		extraPodName: {pod}, extraPodUID: {uid},
	}}
}

// fakeCluster returns a clientset whose TokenReviews answer from reviews, by token.
func fakeCluster(reviews map[string]authenticationv1.TokenReviewStatus, objs ...runtime.Object) *fake.Clientset {
	ds := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "sandbox-gateway", Namespace: ns, UID: "ds-uid"}}
	client := fake.NewClientset(append([]runtime.Object{ds}, objs...)...)
	client.PrependReactor("create", "tokenreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		tr := a.(k8stesting.CreateAction).GetObject().(*authenticationv1.TokenReview).DeepCopy()
		st, ok := reviews[tr.Spec.Token]
		if !ok {
			st = authenticationv1.TokenReviewStatus{Error: "invalid token"}
		}
		tr.Status = st
		return true, tr, nil
	})
	return client
}

func ok(u authenticationv1.UserInfo) authenticationv1.TokenReviewStatus {
	return authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{Audience}, User: u}
}

func TestAuthenticate(t *testing.T) {
	ctx := context.Background()
	terminating := gatewayPod("gw-term", "pt", "node-a")
	terminating.DeletionTimestamp = &metav1.Time{Time: time.Now()}
	finished := gatewayPod("gw-done", "pd", "node-a")
	finished.Status.Phase = corev1.PodSucceeded
	unscheduled := gatewayPod("gw-pending", "pp", "")
	otherSA := gatewayPod("gw-sa", "ps", "node-a")
	otherSA.Spec.ServiceAccountName = "default"
	notOwned := gatewayPod("gw-free", "pf", "node-a")
	notOwned.OwnerReferences = nil
	otherDS := gatewayPod("gw-ds", "po", "node-a")
	otherDS.OwnerReferences[0].UID = "stale-ds-uid"

	nodeMismatch := boundUser("gw-a", "pa")
	nodeMismatch.Extra[extraNodeName] = authenticationv1.ExtraValue{"node-b"}
	nodeMatch := boundUser("gw-a", "pa")
	nodeMatch.Extra[extraNodeName] = authenticationv1.ExtraValue{"node-a"}
	otherUser := boundUser("gw-a", "pa")
	otherUser.Username = "system:serviceaccount:" + ns + ":default"

	reviews := map[string]authenticationv1.TokenReviewStatus{
		"a":             ok(boundUser("gw-a", "pa")),
		"a-node":        ok(nodeMatch),
		"b":             ok(boundUser("gw-b", "pb")),
		"wrong-aud":     {Authenticated: true, Audiences: []string{"https://kubernetes.default.svc"}, User: boundUser("gw-a", "pa")},
		"other-user":    ok(otherUser),
		"unbound":       ok(authenticationv1.UserInfo{Username: gatewayUser}),
		"replaced":      ok(boundUser("gw-a", "old-uid")),
		"missing":       ok(boundUser("gw-gone", "pg")),
		"terminating":   ok(boundUser("gw-term", "pt")),
		"finished":      ok(boundUser("gw-done", "pd")),
		"unscheduled":   ok(boundUser("gw-pending", "pp")),
		"pod-sa":        ok(boundUser("gw-sa", "ps")),
		"not-owned":     ok(boundUser("gw-free", "pf")),
		"other-ds":      ok(boundUser("gw-ds", "po")),
		"node-mismatch": ok(nodeMismatch),
		"expired":       {Authenticated: false, Error: "service account token has expired"},
		// Not authenticated, even though the status names the audience and the gateway's pod.
		"unauthenticated": {Authenticated: false, Audiences: []string{Audience}, User: boundUser("gw-a", "pa"), Error: "token has expired"},
	}
	client := fakeCluster(reviews, gatewayPod("gw-a", "pa", "node-a"), gatewayPod("gw-b", "pb", "node-b"),
		terminating, finished, unscheduled, otherSA, notOwned, otherDS)
	auth := NewAuthenticator(client, gateway)

	for token, want := range map[string]string{"a": "node-a", "a-node": "node-a", "b": "node-b"} {
		c, err := auth.Authenticate(ctx, token)
		require.NoError(t, err, token)
		assert.Equal(t, want, c.Node, token)
	}
	for token, want := range map[string]error{
		"":                ErrUnauthenticated,
		"bogus":           ErrUnauthenticated,
		"wrong-aud":       ErrUnauthenticated,
		"other-user":      ErrForbidden,
		"unbound":         ErrForbidden,
		"replaced":        ErrForbidden,
		"missing":         ErrForbidden,
		"terminating":     ErrForbidden,
		"finished":        ErrForbidden,
		"unscheduled":     ErrForbidden,
		"pod-sa":          ErrForbidden,
		"not-owned":       ErrForbidden,
		"other-ds":        ErrForbidden,
		"node-mismatch":   ErrForbidden,
		"expired":         ErrUnauthenticated,
		"unauthenticated": ErrUnauthenticated,
	} {
		_, err := auth.Authenticate(ctx, token)
		assert.ErrorIs(t, err, want, "token %q", token)
	}
	_, err := auth.Authenticate(ctx, "unbound")
	assert.ErrorContains(t, err, "not bound to a pod", "a token without pod claims is refused for that reason")
}

func TestAuthenticateSendsAudience(t *testing.T) {
	client := fakeCluster(nil)
	_, _ = NewAuthenticator(client, gateway).Authenticate(context.Background(), "x")
	var got []string
	for _, a := range client.Actions() {
		if a.GetVerb() == "create" && a.GetResource().Resource == "tokenreviews" {
			got = a.(k8stesting.CreateAction).GetObject().(*authenticationv1.TokenReview).Spec.Audiences
		}
	}
	assert.Equal(t, []string{Audience}, got)
}

func TestAuthenticateAPIErrorIsNotARefusal(t *testing.T) {
	client := fake.NewClientset()
	client.PrependReactor("create", "tokenreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})
	_, err := NewAuthenticator(client, gateway).Authenticate(context.Background(), "a")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrUnauthenticated)
	assert.NotErrorIs(t, err, ErrForbidden)
}

// newHandler serves with root as the only root; ready nil means no rotation check.
func newHandler(client *fake.Clientset, root Root, ready NodeReadiness, now func() time.Time) *Handler {
	return newRotatingHandler(client, State{Current: root}, ready, now)
}

func newRotatingHandler(client *fake.Clientset, st State, ready NodeReadiness, now func() time.Time) *Handler {
	store := NewStore(now)
	store.Set(st)
	// Every test request comes from one address; the per-source limit has its own test.
	return NewHandler(NewAuthenticator(client, gateway), NewIssuer(24*time.Hour, testServiceNames, now), store, ready, time.Minute).
		LimitSources(SourceLimit{PerSecond: 1000, Burst: 1000})
}

func post(t *testing.T, h http.Handler, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPost, IntermediatesPath, bytes.NewReader(b))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The node in the intermediate is the authenticated pod's; a request naming another node is refused.
func TestHandlerIssuesForTheCallersNode(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	client := fakeCluster(map[string]authenticationv1.TokenReviewStatus{
		"a": ok(boundUser("gw-a", "pa")), "b": ok(boundUser("gw-b", "pb")),
	}, gatewayPod("gw-a", "pa", "node-a"), gatewayPod("gw-b", "pb", "node-b"))
	h := newHandler(client, root, nil, nil)

	csr, key := newCSR(t, nil)
	w := post(t, h, "b", map[string]string{"csr": string(csr), "node": "node-a"})
	require.Equal(t, http.StatusForbidden, w.Code, "node-b's pod may not ask for node-a's intermediate")
	w = post(t, h, "b", map[string]string{"csr": string(csr), "node": "node-b"})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp IssueResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	block, _ := pem.Decode([]byte(resp.Certificate))
	require.NotNil(t, block)
	inter, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, "node-b", inter.Subject.CommonName)
	assert.Equal(t, Fingerprint(root.Cert), resp.RootFingerprint)
	assert.Equal(t, string(encodeCert(root.Cert)), resp.Root)
	assert.True(t, inter.NotAfter.Equal(resp.NotAfter))

	leaf := mintLeaf(t, inter, key, "api.openai.com", time.Hour)
	require.NoError(t, verifyLeaf(leaf, inter, root.Cert, time.Now()))
}

func TestHandlerStatuses(t *testing.T) {
	root := newTestRoot(t, 365*24*time.Hour)
	client := fakeCluster(map[string]authenticationv1.TokenReviewStatus{
		"a": ok(boundUser("gw-a", "pa")), "b": ok(boundUser("gw-b", "pb")), "x": ok(boundUser("gw-x", "px")),
	}, gatewayPod("gw-a", "pa", "node-a"), gatewayPod("gw-b", "pb", "node-b"))
	h := newHandler(client, root, nil, nil)
	csr, _ := newCSR(t, nil)

	assert.Equal(t, http.StatusUnauthorized, post(t, h, "", map[string]string{"csr": string(csr), "node": "node-a"}).Code)
	assert.Equal(t, http.StatusUnauthorized, post(t, h, "bogus", map[string]string{"csr": string(csr), "node": "node-a"}).Code)
	assert.Equal(t, http.StatusForbidden, post(t, h, "x", map[string]string{"csr": string(csr), "node": "node-x"}).Code)
	assert.Equal(t, http.StatusBadRequest, post(t, h, "a", map[string]string{"csr": "nope", "node": "node-a"}).Code)
	assert.Equal(t, http.StatusOK, post(t, h, "a", map[string]string{"csr": string(csr), "node": "node-a"}).Code)
	tooSoon := post(t, h, "a", map[string]string{"csr": string(csr), "node": "node-a"})
	assert.Equal(t, http.StatusTooManyRequests, tooSoon.Code)
	assert.NotEmpty(t, tooSoon.Header().Get("Retry-After"))
	assert.Equal(t, http.StatusOK, post(t, h, "b", map[string]string{"csr": string(csr), "node": "node-b"}).Code, "another node is not held back")

	r := httptest.NewRequest(http.MethodGet, IntermediatesPath, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
}

func TestHandlerUnavailableWhenAPIServerIsDown(t *testing.T) {
	root := newTestRoot(t, time.Hour)
	client := fake.NewClientset()
	client.PrependReactor("create", "tokenreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})
	h := newHandler(client, root, nil, nil)
	assert.Equal(t, http.StatusServiceUnavailable, post(t, h, "a", map[string]string{"csr": "x", "node": "node-a"}).Code)
}

func TestHandlerUnavailableWhenRootExpired(t *testing.T) {
	root := newTestRoot(t, time.Hour)
	client := fakeCluster(map[string]authenticationv1.TokenReviewStatus{"a": ok(boundUser("gw-a", "pa"))}, gatewayPod("gw-a", "pa", "node-a"))
	h := newHandler(client, root, nil, func() time.Time { return root.Cert.NotAfter.Add(time.Second) })
	csr, _ := newCSR(t, nil)
	w := post(t, h, "a", map[string]string{"csr": string(csr), "node": "node-a"})
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Contains(t, w.Body.String(), "expired")
}

func tokenReviews(client *fake.Clientset) int {
	n := 0
	for _, a := range client.Actions() {
		if a.GetVerb() == "create" && a.GetResource().Resource == "tokenreviews" {
			n++
		}
	}
	return n
}

// Requests over the global rate get 429 before any TokenReview is sent.
func TestHandlerRateLimitsBeforeAuthentication(t *testing.T) {
	client := fakeCluster(nil)
	h := newHandler(client, newTestRoot(t, time.Hour), nil, nil)
	h.limiter = rate.NewLimiter(rate.Every(time.Hour), 3)
	for range 3 {
		assert.Equal(t, http.StatusUnauthorized, post(t, h, "bogus", map[string]string{}).Code)
	}
	w := post(t, h, "bogus", map[string]string{})
	assert.Equal(t, http.StatusTooManyRequests, w.Code)
	assert.Equal(t, 3, tokenReviews(client), "the limited request must not reach the API server")
}

func postFrom(t *testing.T, h http.Handler, source string) int {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, IntermediatesPath, bytes.NewReader([]byte("{}")))
	r.RemoteAddr = source
	r.Header.Set("Authorization", "Bearer bogus")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// One source flooding is stopped by its own bucket, before the global one and any TokenReview, and leaves other sources their budget.
func TestHandlerLimitsEachSource(t *testing.T) {
	client := fakeCluster(nil)
	h := newHandler(client, newTestRoot(t, time.Hour), nil, nil).LimitSources(SourceLimit{PerSecond: 0.001, Burst: 2, MaxSources: 8})
	h.limiter = rate.NewLimiter(rate.Every(time.Hour), requestBurst)
	for range 2 {
		assert.Equal(t, http.StatusUnauthorized, postFrom(t, h, "10.0.0.1:4000"))
	}
	for range 50 {
		assert.Equal(t, http.StatusTooManyRequests, postFrom(t, h, "10.0.0.1:4001"), "another port of the same address shares its bucket")
	}
	assert.Equal(t, 2, tokenReviews(client))
	assert.Equal(t, http.StatusUnauthorized, postFrom(t, h, "10.0.0.2:4000"), "the flood left the other source its budget")
	assert.Equal(t, http.StatusUnauthorized, postFrom(t, h, "[fd00::2]:4000"))
	assert.Equal(t, requestBurst-4, int(h.limiter.Tokens()), "the flood's refused requests took nothing from the global budget")
}

// The source buckets are capped; the least recently seen source is forgotten first.
func TestSourceLimiterIsBounded(t *testing.T) {
	s := newSourceLimiter(SourceLimit{PerSecond: 0.001, Burst: 1, MaxSources: 2})
	assert.True(t, s.allow("10.0.0.1:1"))
	assert.False(t, s.allow("10.0.0.1:2"))
	assert.True(t, s.allow("10.0.0.2:1"))
	assert.True(t, s.allow("10.0.0.3:1"))
	assert.Equal(t, 2, s.buckets.Len())
	assert.True(t, s.allow("10.0.0.1:3"), "the oldest source was forgotten")

	d := newSourceLimiter(SourceLimit{})
	assert.Equal(t, rate.Limit(DefaultSourceLimit.PerSecond), d.limit)
	assert.Equal(t, DefaultSourceLimit.Burst, d.burst)
}

// With every in-flight slot taken, a new request gets 429 before any TokenReview.
func TestHandlerConcurrencyLimitBeforeAuthentication(t *testing.T) {
	client := fakeCluster(nil)
	h := newHandler(client, newTestRoot(t, time.Hour), nil, nil)
	for range cap(h.inFlight) {
		h.inFlight <- struct{}{}
	}
	assert.Equal(t, http.StatusTooManyRequests, post(t, h, "bogus", map[string]string{}).Code)
	assert.Zero(t, tokenReviews(client))
}
