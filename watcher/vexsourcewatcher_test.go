package watcher

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/armosec/armoapi-go/apis"
	pkgwlid "github.com/armosec/utils-k8s-go/wlid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/tools/cache"
)

func readyVEXSource(now time.Time) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": "vendor", "namespace": "scanner", "uid": "first", "generation": int64(1)},
		"status":   map[string]any{"ready": true, "digest": "abc", "observedGeneration": int64(1), "validUntil": now.Add(time.Hour).Format(time.RFC3339)},
	}}
}

func TestActiveVEXRevisions(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	source := readyVEXSource(now)
	before := activeVEXRevisions([]any{source}, now)
	require.Len(t, before, 1)
	status := source.Object["status"].(map[string]any)
	status["lastAttempt"] = now.Format(time.RFC3339)
	status["validUntil"] = now.Add(2 * time.Hour).Format(time.RFC3339)
	require.Equal(t, before, activeVEXRevisions([]any{source}, now))
	require.Empty(t, activeVEXRevisions([]any{source}, now.Add(2*time.Hour)))
	source.SetGeneration(2)
	require.Empty(t, activeVEXRevisions([]any{source}, now))
	status["observedGeneration"] = int64(2)
	require.NotEqual(t, before, activeVEXRevisions([]any{source}, now))
	status["ready"] = false
	require.Empty(t, activeVEXRevisions([]any{source}, now))
}

func TestVEXSourceImageRescan(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	store := cache.NewStore(cache.MetaNamespaceKeyFunc)
	source := readyVEXSource(time.Now())
	require.NoError(t, store.Add(source))
	calls := 0
	watchVEXRevisions(ctx, store, testClusterName, time.Millisecond, func(_ context.Context, cmd *apis.Command) error {
		assert.Equal(t, apis.TypeScanImages, cmd.CommandName)
		assert.Equal(t, pkgwlid.GetK8sWLID(testClusterName, "", "", ""), cmd.WildWlid)
		calls++
		switch calls {
		case 1:
			return errors.New("worker queue full")
		case 2:
			changed := source.DeepCopy()
			assert.NoError(t, unstructured.SetNestedField(changed.Object, "new", "status", "digest"))
			assert.NoError(t, store.Update(changed))
		case 3:
			assert.NoError(t, store.Delete(source))
		case 4:
			cancel()
		}
		return nil
	})
	require.Equal(t, 4, calls)
}

func TestVEXRescanBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		store := cache.NewStore(cache.MetaNamespaceKeyFunc)
		start := time.Now()
		var calls []time.Duration
		watchVEXRevisions(ctx, store, testClusterName, time.Second, func(context.Context, *apis.Command) error {
			calls = append(calls, time.Since(start))
			if len(calls) == 3 {
				// New revisions must not wait for a previous failure's backoff.
				assert.NoError(t, store.Add(readyVEXSource(time.Now())))
			}
			if len(calls) == 5 {
				cancel()
			}
			return errors.New("workload temporarily unavailable")
		})
		require.Equal(t, []time.Duration{0, time.Second, 3 * time.Second, 4 * time.Second, 5 * time.Second}, calls)
	})
}

func TestVEXSourceCacheMetadata(t *testing.T) {
	now := time.Now()
	source := readyVEXSource(now)
	source.Object["spec"] = map[string]any{"url": "https://example.invalid/source"}
	source.SetAnnotations(map[string]string{corev1.LastAppliedConfigAnnotation: `{"spec":{"url":"https://example.invalid/source"}}`})
	require.NoError(t, unstructured.SetNestedField(source.Object, "payload", "status", "document"))
	before := activeVEXRevisions([]any{source}, now)
	cached, err := transformVEXSource(source)
	require.NoError(t, err)
	require.NotContains(t, source.GetAnnotations(), corev1.LastAppliedConfigAnnotation)
	require.NotContains(t, source.Object, "spec")
	require.NotContains(t, source.Object["status"], "document")
	require.Equal(t, before, activeVEXRevisions([]any{cached}, now))
}

func TestVEXSamplingDuringScan(t *testing.T) {
	testVEXSamplingDuringScan(t, false)
}

func TestVEXRenewalDuringScan(t *testing.T) {
	testVEXSamplingDuringScan(t, true)
}

func testVEXSamplingDuringScan(t *testing.T, renew bool) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		store := cache.NewStore(cache.MetaNamespaceKeyFunc)
		source := readyVEXSource(time.Now())
		require.NoError(t, store.Add(source))
		start := time.Now()
		calls := make(chan time.Duration, 4)
		release := make(chan struct{})
		go watchVEXRevisions(ctx, store, testClusterName, time.Second, func(context.Context, *apis.Command) error {
			calls <- time.Since(start)
			<-release
			return nil
		})
		synctest.Wait()
		require.Len(t, calls, 1)
		if renew {
			expiring := source.DeepCopy()
			require.NoError(t, unstructured.SetNestedField(expiring.Object, start.Add(time.Second).Format(time.RFC3339), "status", "validUntil"))
			require.NoError(t, store.Update(expiring))
		} else {
			require.NoError(t, store.Delete(source))
		}
		time.Sleep(1500 * time.Millisecond)
		if renew {
			require.NoError(t, store.Update(source))
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		close(release)
		synctest.Wait()
		cancel()
		require.Len(t, calls, 2)
		require.Zero(t, <-calls)
		require.Equal(t, 3500*time.Millisecond, <-calls, "a change sampled in flight should be dispatched on completion")
	})
}
