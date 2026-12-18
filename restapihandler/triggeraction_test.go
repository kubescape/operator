package restapihandler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/armosec/armoapi-go/apis"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/operator/utils"
	"github.com/panjf2000/ants/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestActionRequest_InvalidJSONReturnsInternalServerError(t *testing.T) {
	handler := NewHTTPHandler(nil, telemetryConfig{})
	req := httptest.NewRequest(http.MethodPost, "/v1/triggerAction", strings.NewReader(`{invalid-json`))
	w := httptest.NewRecorder()

	handler.ActionRequest(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.NotEmpty(t, w.Body.String())
}

func TestHandleActionRequest_SkipsEmptyCommandNameAndDispatchesValidCommands(t *testing.T) {
	jobs := make(chan utils.Job, 4)
	pool, err := ants.NewPoolWithFunc(2, func(value interface{}) {
		jobs <- value.(utils.Job)
	})
	require.NoError(t, err)
	defer pool.Release()

	handler := NewHTTPHandler(pool, telemetryConfig{})
	payload, err := json.Marshal(apis.Commands{
		Commands: []apis.Command{
			{CommandName: ""},
			{
				CommandName: apis.TypeRunKubescape,
				JobTracking: apis.JobTracking{JobID: "job-1", ParentID: "parent-1"},
				Args:        map[string]interface{}{"secret": "should-be-redacted-in-logs"},
			},
			{
				CommandName: apis.TypeScanImages,
				JobTracking: apis.JobTracking{JobID: "job-2"},
			},
		},
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/v1/triggerAction", bytes.NewReader(payload))
	w := httptest.NewRecorder()
	handler.ActionRequest(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "ok", w.Body.String())

	received := make(map[string]utils.SessionObj, 2)
	for i := 0; i < 2; i++ {
		select {
		case job := <-jobs:
			obj := job.Obj()
			received[obj.JobID] = obj
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for dispatched job")
		}
	}

	require.Contains(t, received, "job-1")
	assert.Equal(t, apis.TypeRunKubescape, received["job-1"].Command.CommandName)
	assert.Equal(t, "parent-1", received["job-1"].ParentJobID)
	assert.Equal(t, "test-account", received["job-1"].CustomerGUID)
	assert.Equal(t, "should-be-redacted-in-logs", received["job-1"].Command.Args["secret"])

	require.Contains(t, received, "job-2")
	assert.Equal(t, apis.TypeScanImages, received["job-2"].Command.CommandName)
}

func TestHandleActionRequest_PoolErrors(t *testing.T) {
	t.Run("nil pool returns error instead of panicking", func(t *testing.T) {
		handler := NewHTTPHandler(nil, telemetryConfig{})
		req := httptest.NewRequest(http.MethodPost, "/v1/triggerAction", strings.NewReader(`{"commands":[{"commandName":"kubescapeScan"}]}`))
		w := httptest.NewRecorder()

		assert.NotPanics(t, func() {
			handler.ActionRequest(w, req)
		})
		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.Contains(t, w.Body.String(), "worker pool is not initialized")
	})

	t.Run("released pool returns error", func(t *testing.T) {
		pool, err := ants.NewPoolWithFunc(1, func(_ interface{}) {})
		require.NoError(t, err)
		pool.Release()

		handler := NewHTTPHandler(pool, telemetryConfig{})
		err = handler.HandleActionRequest(context.Background(), []byte(`{"commands":[{"commandName":"kubescapeScan"}]}`))
		require.Error(t, err)
	})
}

func TestDisplayReceivedCommand(t *testing.T) {
	t.Run("invalid JSON does not panic", func(t *testing.T) {
		assert.NotPanics(t, func() {
			displayReceivedCommand([]byte(`invalid json`))
		})
	})

	t.Run("redacts command args from log output", func(t *testing.T) {
		logger.InitLogger("pretty")
		require.NoError(t, logger.L().SetLevel("info"))
		logPath := filepath.Join(t.TempDir(), "operator.log")
		logFile, err := os.Create(logPath)
		require.NoError(t, err)
		defer logFile.Close()
		logger.L().SetWriter(logFile)
		defer logger.L().SetWriter(os.Stderr)

		displayReceivedCommand([]byte(`{"commands":[{"commandName":"kubescapeScan","args":{"token":"secret-token-value"}}]}`))

		logged, err := os.ReadFile(logPath)
		require.NoError(t, err)
		assert.Contains(t, string(logged), "kubescapeScan")
		assert.NotContains(t, string(logged), "secret-token-value")
	})
}

func TestActionRequestSaturatedPool(t *testing.T) {
	for _, tc := range []string{"capacity returns", "request canceled"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				busy, release := context.WithCancel(t.Context())
				defer release()
				jobs := make(chan utils.Job, 1)
				pool, err := ants.NewPoolWithFunc(1, func(v any) {
					if v == "busy" {
						<-busy.Done()
						return
					}
					jobs <- v.(utils.Job)
				}, ants.WithNonblocking(true))
				require.NoError(t, err)
				defer pool.Release()
				require.NoError(t, pool.Invoke("busy"))

				handler := NewHTTPHandler(pool, telemetryConfig{})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/triggerAction", strings.NewReader(`{"commands":[{"commandName":"kubescapeScan"}]}`))
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					handler.ActionRequest(w, req)
				}()
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("submission returned while the only worker was busy")
				default:
				}
				if tc == "request canceled" {
					cancel()
				} else {
					release()
				}
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("request did not return")
				}
				synctest.Wait()
				if tc == "request canceled" {
					assert.Contains(t, w.Body.String(), context.Canceled.Error())
					assert.Empty(t, jobs)
				} else {
					assert.Equal(t, http.StatusOK, w.Code)
					require.Len(t, jobs, 1)
					job := <-jobs
					assert.Equal(t, apis.TypeRunKubescape, job.Obj().Command.CommandName)
				}
			})
		})
	}
}
