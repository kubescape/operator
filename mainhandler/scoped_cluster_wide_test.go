package mainhandler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/armosec/armoapi-go/apis"
	pkgwlid "github.com/armosec/utils-k8s-go/wlid"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/utils"
	kssc "github.com/kubescape/storage/pkg/generated/clientset/versioned"
	kssfake "github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	clienttesting "k8s.io/client-go/testing"
)

// clusterWideImageScan is a cluster-wide image scan request, as the SecurityException
// watcher sends for its image rescans: a WildWlid that names the cluster and no namespace.
func clusterWideImageScan() *utils.SessionObj {
	return &utils.SessionObj{Command: &apis.Command{
		CommandName: apis.TypeScanImages,
		WildWlid:    pkgwlid.GetK8sWLID("cluster", "", "", ""),
	}}
}

func namespaceForHandler(name string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

// TestHandleImageScanningScopedRequest_ClusterWideLooksUpProfilesInPodNamespace checks that a
// cluster-wide request looks each pod's ContainerProfile up in the pod's own namespace. With
// the empty namespace of the request, a real client refuses the Get ("an empty namespace may
// not be set when a resource name is provided"), so no relevancy scan was ever started.
func TestHandleImageScanningScopedRequest_ClusterWideLooksUpProfilesInPodNamespace(t *testing.T) {
	ns := "default"
	pod := nakedRunningPodForHandler(ns, "my-pod", []string{"nginx"})
	slugs := withContainerSlugsForHandler(t, pod)
	require.Len(t, slugs, 1)

	k8sClient := k8sfake.NewClientset(namespaceForHandler(ns), pod)
	storageClient := kssfake.NewClientset(containerProfileForHandler(ns, slugs[0]))
	scanner := newScannerStub(t)
	mainHandler := newMainHandlerForTest(k8sClient, storageClient, scanner)

	mainHandler.HandleImageScanningScopedRequest(context.Background(), clusterWideImageScan())

	var lookedUpIn []string
	for _, action := range storageClient.Actions() {
		if action.Matches("get", "containerprofiles") {
			lookedUpIn = append(lookedUpIn, action.(clienttesting.GetAction).GetNamespace())
		}
	}
	assert.Equal(t, []string{ns}, lookedUpIn, "the ContainerProfile must be looked up in the pod's namespace")
	assert.Equal(t, 1, scanner.requestCount())
}

// TestHandleImageScanningScopedRequest_ClusterWideHonoursIncludedNamespaces checks that the
// namespace filter applies to the namespaces a cluster-wide request covers, not to the
// request's own empty namespace, which no include list contains.
func TestHandleImageScanningScopedRequest_ClusterWideHonoursIncludedNamespaces(t *testing.T) {
	included := nakedRunningPodForHandler("payments", "api", []string{"nginx"})
	other := nakedRunningPodForHandler("other", "worker", []string{"nginx"})

	k8sClient := k8sfake.NewClientset(namespaceForHandler("payments"), namespaceForHandler("other"), included, other)
	scanner := newScannerStub(t)
	mainHandler := newMainHandlerForTest(k8sClient, kssfake.NewClientset(), scanner)
	cfg, ok := mainHandler.config.(*config.OperatorConfig)
	require.True(t, ok)
	_, err := cfg.UpdateNamespaceFilters([]byte(`{"includeNamespaces":["payments"],"excludeNamespaces":[]}`))
	require.NoError(t, err)

	mainHandler.HandleImageScanningScopedRequest(context.Background(), clusterWideImageScan())

	assert.Equal(t, 1, scanner.requestCount(), "only the pod in the included namespace is scanned")
}

func runScopedScan(ctx context.Context, handler *MainHandler) error {
	result := errors.New("worker did not report scan completion")
	job := utils.Job{OnScopedScanComplete: func(err error) { result = err }}
	job.SetContext(ctx)
	job.SetObj(*clusterWideImageScan())
	handler.handleRequest(job)
	return result
}

func TestScopedScanReportsScannerFailureToWorker(t *testing.T) {
	pod := nakedRunningPodForHandler("default", "api", []string{"nginx"})
	client := k8sfake.NewClientset(namespaceForHandler("default"), pod)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	handler := newMainHandlerForTest(client, kssfake.NewClientset(), &scannerStub{server: server})
	result := runScopedScan(t.Context(), handler)
	require.ErrorContains(t, result, "503")
}

func TestScopedScanRetriesOwnerLookupFailure(t *testing.T) {
	pod := nakedRunningPodForHandler("default", "api", []string{"nginx"})
	pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "api-rs", UID: "rs-uid"}}
	client := k8sfake.NewClientset(namespaceForHandler("default"), pod)
	scanner := newScannerStub(t)
	handler := newMainHandlerForTest(client, kssfake.NewClientset(), scanner)
	owners := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	attempts := 0
	owners.PrependReactor("get", "replicasets", func(clienttesting.Action) (bool, runtime.Object, error) {
		attempts++
		if attempts == 1 {
			return true, nil, errors.New("temporary owner lookup failure")
		}
		return true, &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "apps/v1", "kind": "ReplicaSet",
			"metadata": map[string]any{"name": "api-rs", "namespace": "default"},
		}}, nil
	})
	handler.k8sAPI.DynamicClient = owners
	err := runScopedScan(t.Context(), handler)
	require.ErrorContains(t, err, "temporary owner lookup failure")
	require.Zero(t, scanner.requestCount())
	require.NoError(t, runScopedScan(t.Context(), handler))
	require.Equal(t, 1, scanner.requestCount())
}

func TestScopedScanSkipsMissingImage(t *testing.T) {
	pod := nakedRunningPodForHandler("default", "api", []string{"nginx"})
	pod.Status.ContainerStatuses[0].ImageID = ""
	client := k8sfake.NewClientset(namespaceForHandler("default"), pod)
	scanner := newScannerStub(t)
	handler := newMainHandlerForTest(client, kssfake.NewClientset(), scanner)
	require.NoError(t, runScopedScan(t.Context(), handler))
	require.Zero(t, scanner.requestCount())
}

func TestScopedScanCancelsStalledPost(t *testing.T) {
	pod := nakedRunningPodForHandler("default", "api", []string{"nginx"})
	client := k8sfake.NewClientset(namespaceForHandler("default"), pod)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		cancel()
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			t.Error("scanner POST outlived the canceled worker")
		}
	}))
	defer server.Close()
	handler := newMainHandlerForTest(client, kssfake.NewClientset(), &scannerStub{server: server})
	result := runScopedScan(ctx, handler)
	require.ErrorIs(t, result, context.Canceled)
}

type stalledTransport struct{}

func (stalledTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	select {
	case <-req.Context().Done():
		return nil, req.Context().Err()
	case <-time.After(time.Minute):
		return nil, errors.New("request was never canceled")
	}
}

func TestScannerSubmissionDeadline(t *testing.T) {
	previous := VulnScanHttpClient
	t.Cleanup(func() { VulnScanHttpClient = previous })
	scanner := newScannerStub(t)
	synctest.Test(t, func(t *testing.T) {
		pod := nakedRunningPodForHandler("default", "api", []string{"nginx"})
		client := k8sfake.NewClientset(namespaceForHandler("default"), pod)
		handler := newMainHandlerForTest(client, kssfake.NewClientset(), scanner)
		VulnScanHttpClient = &http.Client{Transport: stalledTransport{}}
		start := time.Now()
		result := runScopedScan(t.Context(), handler)
		require.ErrorIs(t, result, context.DeadlineExceeded)
		require.Equal(t, 30*time.Second, time.Since(start))
	})
}

func TestScopedOwnerDeadline(t *testing.T) {
	previous := VulnScanHttpClient
	t.Cleanup(func() { VulnScanHttpClient = previous })
	scanner := newScannerStub(t)
	for _, limit := range []time.Duration{5 * time.Second, 30 * time.Second} {
		t.Run(limit.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pod := nakedRunningPodForHandler("default", "api", []string{"nginx"})
				pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "api-rs", UID: "rs-uid"}}
				client := k8sfake.NewClientset(namespaceForHandler("default"), pod)
				handler := newMainHandlerForTest(client, kssfake.NewClientset(), scanner)
				api, err := dynamic.NewForConfig(&rest.Config{Host: "http://kubernetes", Transport: stalledTransport{}})
				require.NoError(t, err)
				handler.k8sAPI.DynamicClient = api
				original := handler.k8sAPI.Context
				ctx := t.Context()
				if limit < 30*time.Second {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, limit)
					defer cancel()
				}
				start := time.Now()
				require.ErrorIs(t, runScopedScan(ctx, handler), context.DeadlineExceeded)
				require.Equal(t, limit, time.Since(start))
				require.Equal(t, original, handler.k8sAPI.Context)
				require.Zero(t, scanner.requestCount())
			})
		})
	}
}

// Exercise the real client-go request contexts without an API server.
type scopedReadTransport struct {
	stall string
}

func (rt scopedReadTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, rt.stall) {
		return stalledTransport{}.RoundTrip(req)
	}
	var result any
	switch {
	case strings.HasSuffix(req.URL.Path, "/namespaces"):
		result = &corev1.NamespaceList{Items: []corev1.Namespace{*namespaceForHandler("default")}}
	case strings.HasSuffix(req.URL.Path, "/pods"):
		pod := nakedRunningPodForHandler("default", "api", []string{"nginx"})
		pod.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "fixture"}}
		result = &corev1.PodList{Items: []corev1.Pod{*pod}}
	case strings.HasSuffix(req.URL.Path, "/secrets"):
		result = &corev1.SecretList{}
	default:
		return nil, errors.New("unexpected Kubernetes request")
	}
	body, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(body))}, nil
}

func TestScopedReadDeadlines(t *testing.T) {
	previous := VulnScanHttpClient
	t.Cleanup(func() { VulnScanHttpClient = previous })
	scanner := &scannerStub{server: &httptest.Server{URL: "http://scanner"}}
	for _, stall := range []string{"/namespaces", "/pods", "/profile", "/secrets", "/secrets/fixture"} {
		t.Run(strings.TrimPrefix(stall, "/"), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				handler := newMainHandlerForTest(k8sfake.NewClientset(), kssfake.NewClientset(), scanner)
				// No request should reach the scanner on a read timeout.
				VulnScanHttpClient = &http.Client{Transport: scopedReadTransport{stall}}
				client, err := kubernetes.NewForConfig(&rest.Config{Host: "http://kubernetes", Transport: scopedReadTransport{stall}})
				require.NoError(t, err)
				handler.k8sAPI.KubernetesClient = client
				if stall == "/profile" {
					handler.ksStorageClient, err = kssc.NewForConfig(&rest.Config{Host: "http://storage", Transport: stalledTransport{}})
					require.NoError(t, err)
				}
				start := time.Now()
				err = runScopedScan(t.Context(), handler)
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.Equal(t, 30*time.Second, time.Since(start))
				require.Same(t, client, handler.k8sAPI.KubernetesClient)
			})
		})
	}
}

func TestScopedRegistryLookupDeadline(t *testing.T) {
	previous := VulnScanHttpClient
	t.Cleanup(func() { VulnScanHttpClient = previous })
	scanner := &scannerStub{server: &httptest.Server{URL: "http://scanner"}}
	for _, path := range []string{"image", "profile"} {
		t.Run(path, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pod := nakedRunningPodForHandler("default", "api", []string{"nginx"})
				pod.Spec.ServiceAccountName = "fixture"
				client := k8sfake.NewClientset(namespaceForHandler("default"), pod)
				// Simulate a non-cancelable call inside the shared registry
				// helper without reaching an external provider.
				client.PrependReactor("get", "serviceaccounts", func(clienttesting.Action) (bool, runtime.Object, error) {
					time.Sleep(time.Minute)
					return true, &corev1.ServiceAccount{}, nil
				})
				storage := kssfake.NewClientset()
				if path == "profile" {
					slug := withContainerSlugsForHandler(t, pod)[0]
					storage = kssfake.NewClientset(containerProfileForHandler("default", slug))
				}
				handler := newMainHandlerForTest(client, storage, scanner)
				start := time.Now()
				err := runScopedScan(t.Context(), handler)
				elapsed := time.Since(start)
				// Let the uncancelable call return after the worker is gone.
				// A blocked handoff would leave the test bubble deadlocked.
				time.Sleep(time.Minute)
				synctest.Wait()
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.Equal(t, 30*time.Second, elapsed)
			})
		})
	}
}

type slowRegistryScanner struct{}

func (slowRegistryScanner) Do(req *http.Request) (*http.Response, error) {
	select {
	case <-req.Context().Done():
		return nil, req.Context().Err()
	case <-time.After(31 * time.Second):
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	}
}

func TestRegistrySubmissionUsesCallerDeadline(t *testing.T) {
	previous := VulnScanHttpClient
	t.Cleanup(func() { VulnScanHttpClient = previous })
	handler := newMainHandlerForTest(k8sfake.NewClientset(), kssfake.NewClientset(), newScannerStub(t))
	VulnScanHttpClient = slowRegistryScanner{}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		require.NoError(t, sendWorkloadToRegistryScan(ctx, handler.config, &apis.RegistryScanCommand{}))
	})
}
