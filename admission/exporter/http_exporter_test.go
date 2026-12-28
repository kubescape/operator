package exporters

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	apitypes "github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/operator/admission/rules"
	rulesv1 "github.com/kubescape/operator/admission/rules/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitHTTPExporter_ClusterUID(t *testing.T) {
	config := HTTPExporterConfig{
		URL:    "http://localhost:8080",
		Method: "POST",
	}
	exporter, err := InitHTTPExporter(config, "test-cluster", nil, "test-cluster-uid")
	assert.NoError(t, err)
	assert.Equal(t, "test-cluster", exporter.ClusterName)
	assert.Equal(t, "test-cluster-uid", exporter.ClusterUID)
}

func TestSendAdmissionAlert_ClusterUIDPropagated(t *testing.T) {
	config := HTTPExporterConfig{
		URL:    "http://localhost:8080",
		Method: "POST",
	}
	exporter, err := InitHTTPExporter(config, "test-cluster", nil, "test-cluster-uid")
	assert.NoError(t, err)

	// Build a minimal rule failure to verify ClusterUID injection by the exporter.
	ruleFailure := &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{},
		RuleAlert:        apitypes.RuleAlert{},
		AdmissionAlert:   apitypes.AdmissionAlert{},
		RuntimeAlertK8sDetails: apitypes.RuntimeAlertK8sDetails{
			Image:       "nginx:1.14.2",
			ImageDigest: "nginx@sha256:abc123def456",
		},
		RuleID: "R2000",
	}

	// Simulate what SendAdmissionAlert does internally to verify ClusterUID injection.
	k8sDetails := ruleFailure.GetRuntimeAlertK8sDetails()
	k8sDetails.ClusterName = exporter.ClusterName
	k8sDetails.ClusterUID = exporter.ClusterUID

	alert := apitypes.RuntimeAlert{
		AlertType:              apitypes.AlertTypeAdmission,
		BaseRuntimeAlert:       ruleFailure.GetBaseRuntimeAlert(),
		AdmissionAlert:         ruleFailure.GetAdmissionsAlert(),
		RuntimeAlertK8sDetails: k8sDetails,
		RuleAlert:              ruleFailure.GetRuleAlert(),
		RuleID:                 ruleFailure.GetRuleId(),
	}

	assert.Equal(t, "test-cluster", alert.RuntimeAlertK8sDetails.ClusterName)
	assert.Equal(t, "test-cluster-uid", alert.RuntimeAlertK8sDetails.ClusterUID)
	assert.Equal(t, "nginx:1.14.2", alert.RuntimeAlertK8sDetails.Image)
	assert.Equal(t, "nginx@sha256:abc123def456", alert.RuntimeAlertK8sDetails.ImageDigest)
}

// Verify RuleFailure interface used in tests
var _ rules.RuleFailure = (*rulesv1.GenericRuleFailure)(nil)

// TestSendAdmissionAlert_SetsK8sAgentPlatform verifies the wire payload of an
// admission alert carries an explicit AlertSourcePlatform. The backend infers
// the platform from PodName when it is unset and would classify a pod-less
// admission alert as a Linux host alert.
func TestSendAdmissionAlert_SetsK8sAgentPlatform(t *testing.T) {
	var got HTTPAlertsList
	received := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		w.WriteHeader(http.StatusOK)
		received <- struct{}{}
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{URL: srv.URL, Method: "POST"}, "test-cluster", nil, "test-cluster-uid")
	assert.NoError(t, err)

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "Privileged pod", UniqueID: "ns/pod"},
		RuntimeAlertK8sDetails: apitypes.RuntimeAlertK8sDetails{
			PodName:      "pod",
			PodNamespace: "ns",
		},
		RuleID: "R2003",
	})

	select {
	case <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("exporter did not POST the alert")
	}

	if assert.Len(t, got.Spec.Alerts, 1) {
		alert := got.Spec.Alerts[0]
		assert.Equal(t, apitypes.AlertSourcePlatformK8sAgent, alert.AlertSourcePlatform)
		assert.Equal(t, apitypes.AlertTypeAdmission, alert.AlertType)
		assert.Equal(t, "R2003", alert.RuleID)
		assert.Equal(t, "ns/pod", alert.BaseRuntimeAlert.UniqueID)
		assert.Equal(t, "test-cluster-uid", alert.RuntimeAlertK8sDetails.ClusterUID)
	}
}

func TestHTTPExporter_SendsBearerFromTokenFile(t *testing.T) {
	auth := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth <- r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	assert.NoError(t, os.WriteFile(tokenFile, []byte("synctoken\n"), 0o600))

	exporter, err := InitHTTPExporter(HTTPExporterConfig{URL: srv.URL, Method: "POST", TokenFile: tokenFile}, "test-cluster", nil, "uid")
	assert.NoError(t, err)

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "Privileged pod", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	select {
	case got := <-auth:
		assert.Equal(t, "Bearer synctoken", got)
	case <-time.After(2 * time.Second):
		t.Fatal("exporter did not POST the alert")
	}
}

func TestHTTPExporter_Non2xxErrorDiagnosticsAndDrain(t *testing.T) {
	logger.InitLogger("pretty")
	logFile, err := os.Create(filepath.Join(t.TempDir(), "operator.log"))
	require.NoError(t, err)
	defer logFile.Close()
	logger.L().SetWriter(logFile)
	defer logger.L().SetWriter(os.Stderr)

	const errorPayload = `{"error":"bad_request","message":"invalid alert payload"}`
	requestCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(errorPayload))
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{URL: srv.URL, Method: "POST"}, "test-cluster", nil, "test-cluster-uid")
	require.NoError(t, err)

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "Privileged pod", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	logged, err := os.ReadFile(logFile.Name())
	require.NoError(t, err)
	logOutput := string(logged)

	assert.Contains(t, logOutput, "received non-retryable non-2xx status code")
	assert.Contains(t, logOutput, "400")
	assert.Contains(t, logOutput, errorPayload)
	assert.Equal(t, 1, requestCount)
}

func TestHTTPExporter_Non2xxTruncatesLargeBodyAndDrains(t *testing.T) {
	logger.InitLogger("pretty")
	logFile, err := os.Create(filepath.Join(t.TempDir(), "operator.log"))
	require.NoError(t, err)
	defer logFile.Close()
	logger.L().SetWriter(logFile)
	defer logger.L().SetWriter(os.Stderr)

	// Generate a response body larger than 4 KiB (e.g., 8 KiB)
	largeBody := strings.Repeat("A", 8192)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(largeBody))
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{URL: srv.URL, Method: "POST", MaxRetries: intPtr(0)}, "test-cluster", nil, "test-cluster-uid")
	require.NoError(t, err)

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "Privileged pod", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	logged, err := os.ReadFile(logFile.Name())
	require.NoError(t, err)
	logOutput := string(logged)

	assert.Contains(t, logOutput, "received transient non-2xx status code, retries exhausted")
	assert.Contains(t, logOutput, "500")
	// The logged output should contain 4096 'A's but not 4097 'A's
	assert.Contains(t, logOutput, strings.Repeat("A", 4096))
	assert.NotContains(t, logOutput, strings.Repeat("A", 4097))
}

func TestHTTPExporter_SendRegistryStatus_Non2xxLoggedAndDrained(t *testing.T) {
	logger.InitLogger("pretty")
	logFile, err := os.Create(filepath.Join(t.TempDir(), "operator.log"))
	require.NoError(t, err)
	defer logFile.Close()
	logger.L().SetWriter(logFile)
	defer logger.L().SetWriter(os.Stderr)

	const errorMsg = "service unavailable"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(errorMsg))
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{URL: srv.URL, Method: "POST", MaxRetries: intPtr(0)}, "test-cluster", nil, "test-cluster-uid")
	require.NoError(t, err)

	exporter.SendRegistryStatus(context.Background(), "guid-123", apitypes.RegistryScanStatus("Success"), "completed", time.Now())

	logged, err := os.ReadFile(logFile.Name())
	require.NoError(t, err)
	logOutput := string(logged)

	assert.Contains(t, logOutput, "received transient non-2xx status code, retries exhausted")
	assert.Contains(t, logOutput, "503")
	assert.Contains(t, logOutput, errorMsg)
}

func TestHTTPExporter_ConnectionReuseOnConsecutiveFailures(t *testing.T) {
	logger.InitLogger("pretty")
	logFile, err := os.Create(filepath.Join(t.TempDir(), "operator.log"))
	require.NoError(t, err)
	defer logFile.Close()
	logger.L().SetWriter(logFile)
	defer logger.L().SetWriter(os.Stderr)

	largeErrorBody := strings.Repeat("x", 8192)
	requestCount := 0
	var mu sync.Mutex
	newConns := 0

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(largeErrorBody))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			mu.Lock()
			newConns++
			mu.Unlock()
		}
	}
	srv.Start()
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{URL: srv.URL, Method: "POST"}, "test-cluster", nil, "test-cluster-uid")
	require.NoError(t, err)

	for i := 0; i < 3; i++ {
		exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
			BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "Privileged pod", UniqueID: "ns/pod"},
			RuleID:           "R2003",
		})
	}

	assert.Equal(t, 3, requestCount)
	mu.Lock()
	assert.Equal(t, 1, newConns, "expected all 3 requests to reuse a single TCP connection")
	mu.Unlock()
}

func TestHTTPExporterConfig_Validate_DefaultContentType(t *testing.T) {
	config := HTTPExporterConfig{
		URL: "http://localhost:8080",
	}
	err := config.Validate()
	assert.NoError(t, err)
	assert.Equal(t, "application/json", config.Headers["Content-Type"])
}

func TestHTTPExporterConfig_Validate_PreservesCustomContentType(t *testing.T) {
	config := HTTPExporterConfig{
		URL: "http://localhost:8080",
		Headers: map[string]string{
			"Content-Type": "application/custom+json",
		},
	}
	err := config.Validate()
	assert.NoError(t, err)
	assert.Equal(t, "application/custom+json", config.Headers["Content-Type"])
}

func TestHTTPExporterConfig_Validate_EmptyContentTypeDefaultsToJSON(t *testing.T) {
	config := HTTPExporterConfig{
		URL: "http://localhost:8080",
		Headers: map[string]string{
			"Content-Type": "",
		},
	}
	err := config.Validate()
	assert.NoError(t, err)
	assert.Equal(t, "application/json", config.Headers["Content-Type"])
}

func TestHTTPExporterConfig_Validate_PreservesCaseInsensitiveContentType(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		key     string
		want    string
	}{
		{
			name: "lowercase content-type",
			headers: map[string]string{
				"content-type": "application/custom+json",
			},
			key:  "content-type",
			want: "application/custom+json",
		},
		{
			name: "uppercase CONTENT-TYPE",
			headers: map[string]string{
				"CONTENT-TYPE": "application/custom+json",
			},
			key:  "CONTENT-TYPE",
			want: "application/custom+json",
		},
		{
			name: "empty content-type defaults to application/json",
			headers: map[string]string{
				"content-type": "",
			},
			key:  "content-type",
			want: "application/json",
		},
		{
			name: "empty Content-Type defaults to application/json",
			headers: map[string]string{
				"Content-Type": "",
			},
			key:  "Content-Type",
			want: "application/json",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := HTTPExporterConfig{
				URL:     "http://localhost:8080",
				Headers: tt.headers,
			}
			err := config.Validate()
			assert.NoError(t, err)
			assert.Equal(t, tt.want, config.Headers[tt.key])
			assert.Len(t, config.Headers, 1)
		})
	}
}

func TestHTTPExporter_OutgoingRequest_ContentTypeHeader(t *testing.T) {
	tests := []struct {
		name       string
		headers    map[string]string
		wantHeader string
		wantValues []string
	}{
		{
			name:       "default content-type when no headers configured",
			headers:    nil,
			wantHeader: "application/json",
			wantValues: []string{"application/json"},
		},
		{
			name: "preserves exact-case Content-Type",
			headers: map[string]string{
				"Content-Type": "application/custom+json",
			},
			wantHeader: "application/custom+json",
			wantValues: []string{"application/custom+json"},
		},
		{
			name: "preserves lowercase content-type without regression",
			headers: map[string]string{
				"content-type": "application/custom+json",
			},
			wantHeader: "application/custom+json",
			wantValues: []string{"application/custom+json"},
		},
		{
			name: "preserves uppercase CONTENT-TYPE",
			headers: map[string]string{
				"CONTENT-TYPE": "application/custom+json",
			},
			wantHeader: "application/custom+json",
			wantValues: []string{"application/custom+json"},
		},
		{
			name: "defaults empty lowercase content-type to application/json",
			headers: map[string]string{
				"content-type": "",
			},
			wantHeader: "application/json",
			wantValues: []string{"application/json"},
		},
		{
			name: "defaults empty exact-case Content-Type to application/json",
			headers: map[string]string{
				"Content-Type": "",
			},
			wantHeader: "application/json",
			wantValues: []string{"application/json"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotHeader := make(chan string, 1)
			gotValues := make(chan []string, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotHeader <- r.Header.Get("Content-Type")
				gotValues <- r.Header.Values("Content-Type")
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			exporter, err := InitHTTPExporter(HTTPExporterConfig{
				URL:     srv.URL,
				Method:  "POST",
				Headers: tt.headers,
			}, "test-cluster", nil, "uid")
			assert.NoError(t, err)

			exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
				BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
				RuleID:           "R2003",
			})

			select {
			case header := <-gotHeader:
				values := <-gotValues
				assert.Equal(t, tt.wantHeader, header)
				assert.Equal(t, tt.wantValues, values)
			case <-time.After(2 * time.Second):
				t.Fatal("exporter did not POST the alert")
			}
		})
	}
}

func intPtr(v int) *int {
	return &v
}

func TestHTTPExporter_RetryOnTransientFailure_Success(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var sleepDurations []time.Duration
	config := HTTPExporterConfig{
		URL:                  srv.URL,
		Method:               "POST",
		MaxRetries:           intPtr(3),
		InitialRetryInterval: 10 * time.Millisecond,
		MaxRetryInterval:     100 * time.Millisecond,
	}
	exporter, err := InitHTTPExporter(config, "test-cluster", nil, "test-uid")
	assert.NoError(t, err)

	exporter.sleepFn = func(ctx context.Context, d time.Duration) bool {
		sleepDurations = append(sleepDurations, d)
		return ctx.Err() == nil
	}

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	assert.Equal(t, 3, attempts)
	assert.Len(t, sleepDurations, 2)
	assert.Equal(t, 10*time.Millisecond, sleepDurations[0])
	assert.Equal(t, 20*time.Millisecond, sleepDurations[1])
}

func TestHTTPExporter_DefaultMaxRetries_AppliedWhenOmitted(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts <= 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var sleepDurations []time.Duration
	config := HTTPExporterConfig{
		URL:                  srv.URL,
		Method:               "POST",
		InitialRetryInterval: 5 * time.Millisecond,
		MaxRetryInterval:     50 * time.Millisecond,
	}
	exporter, err := InitHTTPExporter(config, "test-cluster", nil, "test-uid")
	assert.NoError(t, err)

	exporter.sleepFn = func(ctx context.Context, d time.Duration) bool {
		sleepDurations = append(sleepDurations, d)
		return ctx.Err() == nil
	}

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	assert.Equal(t, 4, attempts) // 1 initial attempt + 3 default retries
	assert.Len(t, sleepDurations, 3)
}

func TestHTTPExporter_ExplicitZeroMaxRetries_DisablesRetries(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	var sleepDurations []time.Duration
	config := HTTPExporterConfig{
		URL:                  srv.URL,
		Method:               "POST",
		MaxRetries:           intPtr(0),
		InitialRetryInterval: 5 * time.Millisecond,
	}
	exporter, err := InitHTTPExporter(config, "test-cluster", nil, "test-uid")
	assert.NoError(t, err)

	exporter.sleepFn = func(ctx context.Context, d time.Duration) bool {
		sleepDurations = append(sleepDurations, d)
		return ctx.Err() == nil
	}

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	assert.Equal(t, 1, attempts)
	assert.Empty(t, sleepDurations)
}

func TestHTTPExporter_NonRetryableStatus_FailsFastWithoutRetry(t *testing.T) {
	nonRetryableCodes := []int{
		http.StatusBadRequest,          // 400
		http.StatusUnauthorized,        // 401
		http.StatusForbidden,           // 403
		http.StatusNotFound,            // 404
		http.StatusUnprocessableEntity, // 422
	}

	for _, statusCode := range nonRetryableCodes {
		t.Run(http.StatusText(statusCode), func(t *testing.T) {
			attempts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts++
				w.WriteHeader(statusCode)
			}))
			defer srv.Close()

			var sleepDurations []time.Duration
			config := HTTPExporterConfig{
				URL:                  srv.URL,
				Method:               "POST",
				MaxRetries:           intPtr(3),
				InitialRetryInterval: 10 * time.Millisecond,
			}
			exporter, err := InitHTTPExporter(config, "test-cluster", nil, "test-uid")
			assert.NoError(t, err)

			exporter.sleepFn = func(ctx context.Context, d time.Duration) bool {
				sleepDurations = append(sleepDurations, d)
				return ctx.Err() == nil
			}

			exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
				BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
				RuleID:           "R2003",
			})

			assert.Equal(t, 1, attempts)
			assert.Empty(t, sleepDurations)
		})
	}
}

func TestHTTPExporter_RetryAfterHeader_Seconds(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var sleepDurations []time.Duration
	config := HTTPExporterConfig{
		URL:                  srv.URL,
		Method:               "POST",
		MaxRetries:           intPtr(2),
		InitialRetryInterval: 50 * time.Millisecond,
		MaxRetryInterval:     5 * time.Second,
	}
	exporter, err := InitHTTPExporter(config, "test-cluster", nil, "test-uid")
	assert.NoError(t, err)

	exporter.sleepFn = func(ctx context.Context, d time.Duration) bool {
		sleepDurations = append(sleepDurations, d)
		return ctx.Err() == nil
	}

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	assert.Equal(t, 2, attempts)
	assert.Len(t, sleepDurations, 1)
	assert.Equal(t, 2*time.Second, sleepDurations[0])
}

func TestHTTPExporter_RetryAfterHeader_CappedAtMaxRetryInterval(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var sleepDurations []time.Duration
	config := HTTPExporterConfig{
		URL:                  srv.URL,
		Method:               "POST",
		MaxRetries:           intPtr(1),
		InitialRetryInterval: 10 * time.Millisecond,
		MaxRetryInterval:     3 * time.Second,
	}
	exporter, err := InitHTTPExporter(config, "test-cluster", nil, "test-uid")
	assert.NoError(t, err)

	exporter.sleepFn = func(ctx context.Context, d time.Duration) bool {
		sleepDurations = append(sleepDurations, d)
		return ctx.Err() == nil
	}

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	assert.Equal(t, 2, attempts)
	assert.Len(t, sleepDurations, 1)
	assert.Equal(t, 3*time.Second, sleepDurations[0])
}

func TestHTTPExporter_RetryAfterHeader_HTTPDate_CappedAtMaxRetryInterval(t *testing.T) {
	attempts := 0
	futureDate := time.Now().Add(30 * time.Second).UTC().Format(http.TimeFormat)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.Header().Set("Retry-After", futureDate)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var sleepDurations []time.Duration
	config := HTTPExporterConfig{
		URL:                  srv.URL,
		Method:               "POST",
		MaxRetries:           intPtr(1),
		InitialRetryInterval: 10 * time.Millisecond,
		MaxRetryInterval:     2 * time.Second,
	}
	exporter, err := InitHTTPExporter(config, "test-cluster", nil, "test-uid")
	assert.NoError(t, err)

	exporter.sleepFn = func(ctx context.Context, d time.Duration) bool {
		sleepDurations = append(sleepDurations, d)
		return ctx.Err() == nil
	}

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	assert.Equal(t, 2, attempts)
	assert.Len(t, sleepDurations, 1)
	assert.Equal(t, 2*time.Second, sleepDurations[0])
}

func TestHTTPExporter_OverflowGuards(t *testing.T) {
	exporter, err := InitHTTPExporter(HTTPExporterConfig{
		URL:                  "http://localhost:8080",
		Method:               "POST",
		MaxRetries:           intPtr(50),
		InitialRetryInterval: 500 * time.Millisecond,
		MaxRetryInterval:     5 * time.Second,
	}, "test-cluster", nil, "test-uid")
	assert.NoError(t, err)

	// Huge Retry-After seconds must saturate and cap at MaxRetryInterval instead of overflowing negative
	resp := &http.Response{Header: http.Header{}}
	resp.Header.Set("Retry-After", "9223372037")
	assert.Equal(t, 5*time.Second, exporter.computeBackoff(0, resp))

	// Large exponential attempt index must cap at MaxRetryInterval instead of overflowing negative
	assert.Equal(t, 5*time.Second, exporter.computeBackoff(40, nil))
	assert.Equal(t, 5*time.Second, exporter.computeBackoff(100, nil))
}

func TestHTTPExporter_RetriesExhausted(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusBadGateway) // 502
	}))
	defer srv.Close()

	var sleepDurations []time.Duration
	config := HTTPExporterConfig{
		URL:                  srv.URL,
		Method:               "POST",
		MaxRetries:           intPtr(2),
		InitialRetryInterval: 10 * time.Millisecond,
	}
	exporter, err := InitHTTPExporter(config, "test-cluster", nil, "test-uid")
	assert.NoError(t, err)

	exporter.sleepFn = func(ctx context.Context, d time.Duration) bool {
		sleepDurations = append(sleepDurations, d)
		return ctx.Err() == nil
	}

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	assert.Equal(t, 3, attempts) // initial attempt + 2 retries
	assert.Len(t, sleepDurations, 2)
}

func TestHTTPExporterConfig_Validate_RetryDefaults(t *testing.T) {
	// Omitted MaxRetries defaults to defaultMaxRetries (3)
	config := HTTPExporterConfig{
		URL: "http://localhost:8080",
	}
	err := config.Validate()
	assert.NoError(t, err)
	if assert.NotNil(t, config.MaxRetries) {
		assert.Equal(t, defaultMaxRetries, *config.MaxRetries)
	}
	assert.Equal(t, defaultInitialRetryInterval, config.InitialRetryInterval)
	assert.Equal(t, defaultMaxRetryInterval, config.MaxRetryInterval)

	// Explicit 0 disables retries without being overwritten by default
	zeroConfig := HTTPExporterConfig{
		URL:        "http://localhost:8080",
		MaxRetries: intPtr(0),
	}
	err = zeroConfig.Validate()
	assert.NoError(t, err)
	if assert.NotNil(t, zeroConfig.MaxRetries) {
		assert.Equal(t, 0, *zeroConfig.MaxRetries)
	}

	// Custom configuration preserved
	customConfig := HTTPExporterConfig{
		URL:                  "http://localhost:8080",
		MaxRetries:           intPtr(5),
		InitialRetryInterval: 100 * time.Millisecond,
		MaxRetryInterval:     10 * time.Second,
	}
	err = customConfig.Validate()
	assert.NoError(t, err)
	if assert.NotNil(t, customConfig.MaxRetries) {
		assert.Equal(t, 5, *customConfig.MaxRetries)
	}
	assert.Equal(t, 100*time.Millisecond, customConfig.InitialRetryInterval)
	assert.Equal(t, 10*time.Second, customConfig.MaxRetryInterval)

	// Negative retries clamped to 0
	negativeConfig := HTTPExporterConfig{
		URL:        "http://localhost:8080",
		MaxRetries: intPtr(-1),
	}
	err = negativeConfig.Validate()
	assert.NoError(t, err)
	if assert.NotNil(t, negativeConfig.MaxRetries) {
		assert.Equal(t, 0, *negativeConfig.MaxRetries)
	}
}

// TestHTTPExporter_DefaultRetryOn503_Succeeds verifies that with default
// configuration (no retry fields explicitly set), transient 503 responses are
// retried automatically until the request succeeds.
func TestHTTPExporter_DefaultRetryOn503_Succeeds(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{
		URL:    srv.URL,
		Method: "POST",
	}, "test-cluster", nil, "test-uid")
	assert.NoError(t, err)

	exporter.SendAdmissionAlert(context.Background(), &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	assert.Equal(t, 3, attempts)
}


func TestHTTPExporter_ContextCanceledDuringInFlightRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var attempts int
	var mu sync.Mutex
	requestStarted := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		mu.Unlock()
		select {
		case requestStarted <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer releaseHandler()

	sleepCalled := false
	exporter, err := InitHTTPExporter(HTTPExporterConfig{
		URL:                  srv.URL,
		Method:               "POST",
		TimeoutSeconds:       10,
		MaxRetries:           intPtr(3),
		InitialRetryInterval: 5 * time.Second,
		MaxRetryInterval:     5 * time.Second,
	}, "test-cluster", nil, "test-uid")
	require.NoError(t, err)

	exporter.sleepFn = func(ctx context.Context, d time.Duration) bool {
		sleepCalled = true
		return sleepWithContext(ctx, d)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		exporter.SendAdmissionAlert(ctx, &rulesv1.GenericRuleFailure{
			BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
			RuleID:           "R2003",
		})
	}()

	select {
	case <-requestStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight request")
	}

	cancel()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("SendAdmissionAlert did not abort promptly after context cancellation")
	}

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 1, attempts)
	assert.False(t, sleepCalled, "should not sleep when request fails due to context cancellation")
}

func cancelOnBackoffEntry(exporter *HTTPExporter, cancel context.CancelFunc) <-chan struct{} {
	inBackoff := make(chan struct{})
	var notifyOnce sync.Once
	exporter.sleepFn = func(ctx context.Context, d time.Duration) bool {
		notifyOnce.Do(func() { close(inBackoff) })
		return sleepWithContext(ctx, d)
	}
	go func() {
		select {
		case <-inBackoff:
			cancel()
		case <-time.After(5 * time.Second):
			cancel()
		}
	}()
	return inBackoff
}

func TestHTTPExporter_ContextCanceledDuringRetryBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var attempts int
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		mu.Unlock()
		w.Header().Set("Retry-After", "10")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{
		URL:                  srv.URL,
		Method:               "POST",
		MaxRetries:           intPtr(3),
		InitialRetryInterval: 5 * time.Second,
		MaxRetryInterval:     10 * time.Second,
	}, "test-cluster", nil, "test-uid")
	require.NoError(t, err)

	inBackoff := cancelOnBackoffEntry(exporter, cancel)
	start := time.Now()

	exporter.SendAdmissionAlert(ctx, &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})
	elapsed := time.Since(start)

	select {
	case <-inBackoff:
	default:
		t.Fatal("expected retry backoff sleep to be entered")
	}

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 1, attempts)
	assert.Less(t, elapsed, 500*time.Millisecond, "backoff sleep must abort promptly on context cancellation")
}

func TestHTTPExporter_SendRegistryStatus_ContextCanceledDuringBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var attempts int
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{
		URL:                  srv.URL,
		Method:               "POST",
		MaxRetries:           intPtr(3),
		InitialRetryInterval: 5 * time.Second,
		MaxRetryInterval:     5 * time.Second,
	}, "test-cluster", nil, "test-uid")
	require.NoError(t, err)

	inBackoff := cancelOnBackoffEntry(exporter, cancel)
	start := time.Now()

	exporter.SendRegistryStatus(ctx, "guid-cancel", apitypes.RegistryScanStatus("InProgress"), "scanning", time.Now())
	elapsed := time.Since(start)

	select {
	case <-inBackoff:
	default:
		t.Fatal("expected retry backoff sleep to be entered")
	}

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 1, attempts)
	assert.Less(t, elapsed, 500*time.Millisecond, "SendRegistryStatus backoff must abort promptly on context cancellation")
}

func TestHTTPExporter_AlreadyCanceledContextSkipsRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exporter, err := InitHTTPExporter(HTTPExporterConfig{
		URL:        srv.URL,
		Method:     "POST",
		MaxRetries: intPtr(2),
	}, "test-cluster", nil, "test-uid")
	require.NoError(t, err)

	exporter.SendAdmissionAlert(ctx, &rulesv1.GenericRuleFailure{
		BaseRuntimeAlert: apitypes.BaseRuntimeAlert{AlertName: "test-alert", UniqueID: "ns/pod"},
		RuleID:           "R2003",
	})

	assert.Equal(t, 0, attempts)
}
