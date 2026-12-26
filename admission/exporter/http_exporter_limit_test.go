package exporters

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	apitypes "github.com/armosec/armoapi-go/armotypes"
	rulesv1 "github.com/kubescape/operator/admission/rules/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Once MaxAlertsPerMinute alerts have been sent, the next alert is replaced by
// a single AlertLimitReached notice and every later one in the window is
// dropped.
func TestSendAdmissionAlert_EnforcesMaxAlertsPerMinute(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		var list HTTPAlertsList
		assert.NoError(t, json.Unmarshal(body, &list))
		mu.Lock()
		for _, alert := range list.Spec.Alerts {
			sent = append(sent, alert.AlertName)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{
		URL:                srv.URL,
		Method:             "POST",
		MaxAlertsPerMinute: 2,
	}, "test-cluster", nil, "uid")
	require.NoError(t, err)

	for i := 0; i < 10; i++ {
		exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
			BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "exec"},
			RuleID:           "R2000",
		})
	}

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"exec", "exec", "AlertLimitReached"}, sent)
}

// Concurrent alerts over the limit must still produce a single
// AlertLimitReached notice. The server holds the notice request open until
// every other caller has returned, so all of them run checkAlertLimit while
// the notice is in flight.
func TestSendAdmissionAlert_ConcurrentAlertsSendOneLimitNotice(t *testing.T) {
	const callers = 20
	var mu sync.Mutex
	counts := map[string]int{}
	noticeArrived := make(chan struct{}, callers)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseNotice := func() { releaseOnce.Do(func() { close(release) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		var list HTTPAlertsList
		assert.NoError(t, json.Unmarshal(body, &list))
		for _, alert := range list.Spec.Alerts {
			mu.Lock()
			counts[alert.AlertName]++
			mu.Unlock()
			if alert.AlertName == "AlertLimitReached" {
				noticeArrived <- struct{}{}
				<-release
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	// Deferred calls run last in, first out: a held notice is released before
	// srv.Close waits for it, also when the test fails early.
	defer srv.Close()
	defer releaseNotice()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{
		URL:                srv.URL,
		Method:             "POST",
		MaxAlertsPerMinute: 2,
	}, "test-cluster", nil, "uid")
	require.NoError(t, err)

	start := make(chan struct{})
	returned := make(chan struct{}, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
				BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "exec"},
				RuleID:           "R2000",
			})
			returned <- struct{}{}
		}()
	}
	close(start)

	timeout := time.After(10 * time.Second)
	select {
	case <-noticeArrived:
	case <-timeout:
		t.Fatal("no AlertLimitReached notice was sent")
	}
	// Every caller except the one sending the notice must return while the
	// notice is held. A second notice would block its caller here as well.
wait:
	for i := 0; i < callers-1; i++ {
		select {
		case <-returned:
		case <-timeout:
			t.Errorf("only %d of %d other callers returned while the notice was in flight", i, callers-1)
			break wait
		}
	}
	releaseNotice()
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, map[string]int{"exec": 2, "AlertLimitReached": 1}, counts)
}

// Canceled calls to SendAdmissionAlert must not consume MaxAlertsPerMinute
// quota or claim the AlertLimitReached notice before a live call runs.
func TestSendAdmissionAlert_CanceledContextDoesNotConsumeQuota(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		var list HTTPAlertsList
		assert.NoError(t, json.Unmarshal(body, &list))
		mu.Lock()
		for _, alert := range list.Spec.Alerts {
			sent = append(sent, alert.AlertName)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{
		URL:                srv.URL,
		Method:             "POST",
		MaxAlertsPerMinute: 1,
	}, "test-cluster", nil, "uid")
	require.NoError(t, err)

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	alert := &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "exec"},
		RuleID:           "R2000",
	}

	// Two already-canceled calls must not exhaust the quota or trigger AlertLimitReached.
	exporter.SendAdmissionAlert(canceledCtx, alert)
	exporter.SendAdmissionAlert(canceledCtx, alert)

	// A subsequent live call must still be sent normally.
	exporter.SendAdmissionAlert(context.Background(), alert)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"exec"}, sent)
}

// A call canceled while waiting on alertCountLock must not consume quota or
// claim the AlertLimitReached notice once it acquires the lock.
func TestSendAdmissionAlert_CanceledWhileWaitingForAlertCountLock(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		var list HTTPAlertsList
		assert.NoError(t, json.Unmarshal(body, &list))
		mu.Lock()
		for _, alert := range list.Spec.Alerts {
			sent = append(sent, alert.AlertName)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{
		URL:                srv.URL,
		Method:             "POST",
		MaxAlertsPerMinute: 1,
	}, "test-cluster", nil, "uid")
	require.NoError(t, err)

	alert := &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "exec"},
		RuleID:           "R2000",
	}

	// Exhaust the per-minute quota with one live alert so the next live call
	// is expected to send AlertLimitReached.
	exporter.SendAdmissionAlert(context.Background(), alert)

	waitingForLock := make(chan struct{})
	var notifyOnce sync.Once
	exporter.beforeAlertCountLock = func() {
		notifyOnce.Do(func() { close(waitingForLock) })
	}

	waitCtx, cancelWait := context.WithCancel(context.Background())
	defer cancelWait()

	// Hold alertCountLock so the waiter passes the entry check and blocks on
	// acquiring the lock.
	exporter.alertCountLock.Lock()
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		exporter.SendAdmissionAlert(waitCtx, alert)
	}()

	select {
	case <-waitingForLock:
	case <-time.After(5 * time.Second):
		exporter.alertCountLock.Unlock()
		t.Fatal("timed out waiting for caller to reach alertCountLock")
	}

	cancelWait()
	exporter.alertCountLock.Unlock()

	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for canceled caller to return")
	}

	// Clear the test hook and verify a live caller still claims and sends AlertLimitReached.
	exporter.beforeAlertCountLock = nil
	exporter.SendAdmissionAlert(context.Background(), alert)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"exec", "AlertLimitReached"}, sent)
}

// If a caller claims the AlertLimitReached notice but its context is canceled
// before delivery succeeds, a subsequent live call in the same window must
// still be able to deliver the notice.
func TestSendAdmissionAlert_CanceledAfterClaimingLimitNotice(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	noticeInFlight := make(chan struct{})
	var noticeOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		var list HTTPAlertsList
		assert.NoError(t, json.Unmarshal(body, &list))

		isNotice := false
		for _, alert := range list.Spec.Alerts {
			if alert.AlertName == "AlertLimitReached" {
				isNotice = true
			}
		}

		if isNotice {
			firstNotice := false
			noticeOnce.Do(func() {
				firstNotice = true
				close(noticeInFlight)
			})
			if firstNotice {
				// Hold the first notice request until the client cancels it.
				<-r.Context().Done()
				return
			}
		}

		mu.Lock()
		for _, alert := range list.Spec.Alerts {
			sent = append(sent, alert.AlertName)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{
		URL:                srv.URL,
		Method:             "POST",
		MaxAlertsPerMinute: 1,
	}, "test-cluster", nil, "uid")
	require.NoError(t, err)

	alert := &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "exec"},
		RuleID:           "R2000",
	}

	// Exhaust the quota with one live alert.
	exporter.SendAdmissionAlert(context.Background(), alert)

	noticeCtx, cancelNotice := context.WithCancel(context.Background())
	defer cancelNotice()

	noticeDone := make(chan struct{})
	go func() {
		defer close(noticeDone)
		exporter.SendAdmissionAlert(noticeCtx, alert)
	}()

	select {
	case <-noticeInFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for AlertLimitReached request to start")
	}

	// Cancel after checkAlertLimit has claimed the notice and while export is in flight.
	cancelNotice()

	select {
	case <-noticeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for canceled notice export to return")
	}

	// A subsequent live call in the same window must still deliver AlertLimitReached.
	exporter.SendAdmissionAlert(context.Background(), alert)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"exec", "AlertLimitReached"}, sent)
}
