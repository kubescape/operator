package watcher

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/armosec/armoapi-go/apis"
	pkgwlid "github.com/armosec/utils-k8s-go/wlid"
	"github.com/stretchr/testify/require"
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
		require.Equal(t, apis.TypeScanImages, cmd.CommandName)
		require.Equal(t, pkgwlid.GetK8sWLID(testClusterName, "", "", ""), cmd.WildWlid)
		calls++
		switch calls {
		case 1:
			return errors.New("worker queue full")
		case 2:
			changed := source.DeepCopy()
			require.NoError(t, unstructured.SetNestedField(changed.Object, "new", "status", "digest"))
			require.NoError(t, store.Update(changed))
		case 3:
			require.NoError(t, store.Delete(source))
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
				require.NoError(t, store.Add(readyVEXSource(time.Now())))
			}
			if len(calls) == 5 {
				cancel()
			}
			return errors.New("workload temporarily unavailable")
		})
		require.Equal(t, []time.Duration{0, time.Second, 3 * time.Second, 4 * time.Second, 5 * time.Second}, calls)
	})
}
