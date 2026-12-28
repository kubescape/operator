//go:build integration

package mainhandler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/utils"
	"github.com/kubescape/operator/watcher"
	kssfake "github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	"github.com/panjf2000/ants/v2"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

type vexWatchConfig struct{ config.IConfig }

func (vexWatchConfig) Namespace() string   { return "kubescape" }
func (vexWatchConfig) ClusterName() string { return "cluster" }

// The worker accepts both jobs. The first pod list fails, and there is no
// source update to trigger a second scan. Use the real watcher throttle.
func TestVEXRescanRetriesAcceptedJob(t *testing.T) {
	pod := nakedRunningPodForHandler("default", "api", []string{"nginx"})
	client := k8sfake.NewClientset(namespaceForHandler("default"), pod)
	first := true
	client.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		if first {
			first = false
			return true, nil, errors.New("temporary pod list failure")
		}
		return false, nil, nil
	})
	scanner := newScannerStub(t)
	handler := newMainHandlerForTest(client, kssfake.NewClientset(), scanner)
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	pool, err := ants.NewPoolWithFunc(1, func(i any) {
		handler.handleRequest(i.(utils.Job))
		if scanner.requestCount() > 0 {
			cancel()
		}
	})
	require.NoError(t, err)
	defer pool.Release()
	gvr := schema.GroupVersionResource{Group: "kubescape.io", Version: "v1beta1", Resource: "vexsources"}
	dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{gvr: "VEXSourceList"})
	watcher.WatchVEXSources(ctx, vexWatchConfig{handler.config}, dynamicClient, pool)
	require.Equal(t, 1, scanner.requestCount(), "an unchanged revision must retry a failed scoped scan")
}
