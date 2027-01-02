package watcher

import (
	"context"
	_ "embed"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/apis"
	utilsmetadata "github.com/armosec/utils-k8s-go/armometadata"
	beUtils "github.com/kubescape/backend/pkg/utils"
	instanceidhandlerv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/operator/config"
	"github.com/kubescape/operator/utils"
	spdxv1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	kssfake "github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	"github.com/panjf2000/ants/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/kubernetes/scheme"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	k8stesting "k8s.io/client-go/testing"
)

func TestHandleContainerProfileEvents(t *testing.T) {
	sampleEvents := []watch.Event{
		{
			Type: watch.Added,
			Object: &spdxv1beta1.ContainerProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "replicaset-nginx-6ccd565b7d",
					Namespace: "systest-ns-rarz",
					Annotations: map[string]string{
						helpersv1.InstanceIDMetadataKey: "apiVersion-apps/v1/namespace-systest-ns-rarz/kind-ReplicaSet/name-nginx-6ccd565b7d",
						helpersv1.WlidMetadataKey:       "wlid://cluster-gke_armo-test-clusters_us-central1-c_dwertent-syft/namespace-systest-ns-rarz/deployment-nginx",
						helpersv1.CompletionMetadataKey: helpersv1.Full,
						helpersv1.StatusMetadataKey:     helpersv1.Learning,
					},
				},
				Spec: spdxv1beta1.ContainerProfileSpec{
					ImageID:  "docker.io/library/nginx@sha256:aa0afebbb3cfa473099a62c4b32e9b3fb73ed23f2a75a65ce1d4b4f55a5c2ef2",
					ImageTag: "nginx:1.14.0",
				},
			},
		},
		{
			Type: watch.Modified,
			Object: &spdxv1beta1.ContainerProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "replicaset-nginx-7584b6f84c",
					Namespace: "systest-ns-rarz",
					Annotations: map[string]string{
						helpersv1.InstanceIDMetadataKey: "apiVersion-apps/v1/namespace-systest-ns-rarz/kind-ReplicaSet/name-nginx-7584b6f84c",
						helpersv1.WlidMetadataKey:       "wlid://cluster-gke_armo-test-clusters_us-central1-c_dwertent-syft/namespace-systest-ns-rarz/deployment-nginx",
						helpersv1.CompletionMetadataKey: helpersv1.Full,
						helpersv1.StatusMetadataKey:     helpersv1.Learning,
					},
				},
				Spec: spdxv1beta1.ContainerProfileSpec{
					ImageID:  "docker.io/library/nginx@sha256:04ba374043ccd2fc5c593885c0eacddebabd5ca375f9323666f28dfd5a9710e3",
					ImageTag: "nginx:latest",
				},
			},
		},
		{
			Type: watch.Added,
			Object: &spdxv1beta1.ContainerProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "workflow-foo-1747274700",
					Namespace: "systest-ns-rarz",
					Annotations: map[string]string{
						helpersv1.InstanceIDMetadataKey: "apiVersion-aroproj.io/v1alpha/namespace-systest-ns-rarz/kind-Workflow/name-foo-1747274700",
						helpersv1.WlidMetadataKey:       "wlid://cluster-gke_armo-test-clusters_us-central1-c_dwertent-syft/namespace-systest-ns-rarz/pod-foo-1747274700",
						helpersv1.CompletionMetadataKey: helpersv1.Full,
						helpersv1.StatusMetadataKey:     helpersv1.Learning,
					},
					Labels: map[string]string{
						helpersv1.RelatedKindMetadataKey: "Pod",
						helpersv1.RelatedNameMetadataKey: "foo-1747274700",
					},
				},
				Spec: spdxv1beta1.ContainerProfileSpec{
					ImageID:  "docker.io/library/nginx@sha256:91ec405acd96b4645695911d675f71897c6f57531265c7302c7e16088b9f37ab",
					ImageTag: "nginx:1.28-otel",
				},
			},
		},
		{
			Type: watch.Added,
			Object: &spdxv1beta1.ContainerProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "workflow-foo2-2747274700",
					Namespace: "systest-ns-rarz",
					Annotations: map[string]string{
						helpersv1.InstanceIDMetadataKey: "apiVersion-aroproj.io/v1alpha/namespace-systest-ns-rarz/kind-Workflow/name-foo2-2747274700",
						helpersv1.WlidMetadataKey:       "wlid://cluster-gke_armo-test-clusters_us-central1-c_dwertent-syft/namespace-systest-ns-rarz/pod-foo2-2747274700",
						helpersv1.CompletionMetadataKey: helpersv1.Full,
						helpersv1.StatusMetadataKey:     helpersv1.Learning,
					},
					Labels: map[string]string{
						helpersv1.RelatedKindMetadataKey: "Pod",
						helpersv1.RelatedNameMetadataKey: "foo2-2747274700",
					},
				},
				Spec: spdxv1beta1.ContainerProfileSpec{
					ImageID:  "docker.io/library/nginx@sha256:391f518c1133681a00217e77976665c056bcdbe185a22efbcd6e4ae67c450d1a",
					ImageTag: "nginx:1.28-perl",
				},
			},
		},
	}
	sampleObjects := []runtime.Object{
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "foo2-2747274700",
				Namespace: "systest-ns-rarz",
			},
		},
	}
	sampleCommands := []*apis.Command{
		{
			CommandName: utils.CommandScanContainerProfile,
			Wlid:        "wlid://cluster-gke_armo-test-clusters_us-central1-c_dwertent-syft/namespace-systest-ns-rarz/deployment-nginx",
			Args: map[string]interface{}{
				utils.ArgsName:      "replicaset-nginx-6ccd565b7d",
				utils.ArgsNamespace: "systest-ns-rarz",
				utils.ArgsKind:      "",
			},
		},
		{
			CommandName: utils.CommandScanContainerProfile,
			Wlid:        "wlid://cluster-gke_armo-test-clusters_us-central1-c_dwertent-syft/namespace-systest-ns-rarz/deployment-nginx",
			Args: map[string]interface{}{
				utils.ArgsName:      "replicaset-nginx-7584b6f84c",
				utils.ArgsNamespace: "systest-ns-rarz",
				utils.ArgsKind:      "",
			},
		},
		{
			CommandName: utils.CommandScanContainerProfile,
			Wlid:        "wlid://cluster-gke_armo-test-clusters_us-central1-c_dwertent-syft/namespace-systest-ns-rarz/pod-foo2-2747274700",
			Args: map[string]interface{}{
				utils.ArgsName:      "workflow-foo2-2747274700",
				utils.ArgsNamespace: "systest-ns-rarz",
				utils.ArgsKind:      "Pod",
				utils.ArgsPod: &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "foo2-2747274700",
						Namespace: "systest-ns-rarz",
					},
				},
			},
		},
	}
	sampleObjectNames := []string{
		"replicaset-nginx-6ccd565b7d",
		"replicaset-nginx-7584b6f84c",
		"workflow-foo-1747274700",
		"workflow-foo2-2747274700",
	}
	sampleSlugToImageIDMap := map[string]string{
		"replicaset-nginx-6ccd565b7d-nginx-49d3-1861": "docker.io/library/nginx@sha256:aa0afebbb3cfa473099a62c4b32e9b3fb73ed23f2a75a65ce1d4b4f55a5c2ef2",
		"replicaset-nginx-7584b6f84c-nginx-d01e-79cc": "docker.io/library/nginx@sha256:04ba374043ccd2fc5c593885c0eacddebabd5ca375f9323666f28dfd5a9710e3",
	}
	sampleWlidAndImageIDMap := []string{
		"wlid://cluster-gke_armo-test-clusters_us-central1-c_dwertent-syft/namespace-systest-ns-rarz/deployment-nginxnginxdocker.io/library/nginx@sha256:aa0afebbb3cfa473099a62c4b32e9b3fb73ed23f2a75a65ce1d4b4f55a5c2ef2",
		"wlid://cluster-gke_armo-test-clusters_us-central1-c_dwertent-syft/namespace-systest-ns-rarz/deployment-nginxnginxdocker.io/library/nginx@sha256:04ba374043ccd2fc5c593885c0eacddebabd5ca375f9323666f28dfd5a9710e3",
	}

	tt := []struct {
		name                      string
		inputEvents               []watch.Event
		objects                   []runtime.Object
		expectedObjectNames       []string
		expectedCommands          []*apis.Command
		expectedErrors            []error
		expectedSlugToImageIDMap  map[string]string
		expectedWlidAndImageIDMap []string
		cfgModifier               func(*config.Config)
	}{
		{
			name:                      "Adding a new container profile should produce a matching scan command",
			inputEvents:               sampleEvents,
			objects:                   sampleObjects,
			expectedCommands:          sampleCommands,
			expectedObjectNames:       sampleObjectNames,
			expectedSlugToImageIDMap:  sampleSlugToImageIDMap,
			expectedWlidAndImageIDMap: sampleWlidAndImageIDMap,
		},
		{
			name: "Delete event",
			inputEvents: []watch.Event{
				{
					Type:   watch.Deleted,
					Object: &spdxv1beta1.ContainerProfile{},
				},
			},
			expectedCommands:          []*apis.Command{},
			expectedObjectNames:       []string{""},
			expectedSlugToImageIDMap:  map[string]string{},
			expectedWlidAndImageIDMap: []string{},
		},
		{
			name:                      "ContainerProfile in namespace matching excludeNamespacesRegex is skipped",
			inputEvents:               sampleEvents,
			objects:                   sampleObjects,
			expectedCommands:          []*apis.Command{},
			expectedObjectNames:       sampleObjectNames,
			expectedSlugToImageIDMap:  sampleSlugToImageIDMap,
			expectedWlidAndImageIDMap: sampleWlidAndImageIDMap,
			cfgModifier: func(cfg *config.Config) {
				cfg.ExcludeNamespacesRegex = []string{"^systest-ns-rarz$"}
			},
		},
		{
			name:                      "ContainerProfile in namespace not matching includeNamespacesRegex is skipped",
			inputEvents:               sampleEvents,
			objects:                   sampleObjects,
			expectedCommands:          []*apis.Command{},
			expectedObjectNames:       sampleObjectNames,
			expectedSlugToImageIDMap:  sampleSlugToImageIDMap,
			expectedWlidAndImageIDMap: sampleWlidAndImageIDMap,
			cfgModifier: func(cfg *config.Config) {
				cfg.IncludeNamespacesRegex = []string{"^prod-.*$"}
			},
		},
		{
			name:                      "Allowed control case - ContainerProfile in namespace matching includeNamespacesRegex is scanned",
			inputEvents:               sampleEvents,
			objects:                   sampleObjects,
			expectedCommands:          sampleCommands,
			expectedObjectNames:       sampleObjectNames,
			expectedSlugToImageIDMap:  sampleSlugToImageIDMap,
			expectedWlidAndImageIDMap: sampleWlidAndImageIDMap,
			cfgModifier: func(cfg *config.Config) {
				cfg.IncludeNamespacesRegex = []string{"^systest-.*$"}
			},
		},
		{
			name:                      "Allowed control case - ContainerProfile in namespace not matching excludeNamespacesRegex is scanned",
			inputEvents:               sampleEvents,
			objects:                   sampleObjects,
			expectedCommands:          sampleCommands,
			expectedObjectNames:       sampleObjectNames,
			expectedSlugToImageIDMap:  sampleSlugToImageIDMap,
			expectedWlidAndImageIDMap: sampleWlidAndImageIDMap,
			cfgModifier: func(cfg *config.Config) {
				cfg.ExcludeNamespacesRegex = []string{"^dev-.*$", "^temp-.*$"}
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			// Prepare starting startingObjects for storage
			var startingObjects []runtime.Object
			for _, e := range tc.inputEvents {
				startingObjects = append(startingObjects, e.Object)
			}

			ctx := context.Background()
			clusterConfig := utilsmetadata.ClusterConfig{}
			cfg, err := config.LoadConfig("../configuration")
			assert.NoError(t, err)
			// This fixture exercises the legacy opt-out behavior.
			cfg.SkipProfilesWithoutInstances = false
			if tc.cfgModifier != nil {
				tc.cfgModifier(&cfg)
			}
			operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, clusterConfig, &beUtils.Credentials{}, cfg)
			assert.NoError(t, err)

			k8sClient := k8sfake.NewClientset(tc.objects...)
			k8sAPI := utils.NewK8sInterfaceFake(k8sClient)
			storageClient := kssfake.NewSimpleClientset(startingObjects...)

			eventQueue := NewCooldownQueueWithParams(0, 0)
			cmdCh := make(chan *apis.Command)
			errorCh := make(chan error)

			wh := NewWatchHandler(operatorConfig, k8sAPI, storageClient, nil)

			go wh.HandleContainerProfileEvents(eventQueue, cmdCh, errorCh)

			go func() {
				for _, e := range tc.inputEvents {
					eventQueue.Enqueue(e)
				}
				// Deliver the coalesced batch before closing the queue.
				eventQueue.seenEvents.EvictExpired()
				eventQueue.Stop()
			}()

			done := false
			var actualErrors []error
			var actualCommands []*apis.Command
			for !done {
				select {
				case err, ok := <-errorCh:
					if !ok {
						done = true
						break
					}
					actualErrors = append(actualErrors, err)
				case cmd, ok := <-cmdCh:
					if !ok {
						done = true
						break
					}
					actualCommands = append(actualCommands, cmd)
				}
			}

			actualObjects, _ := storageClient.SpdxV1beta1().ContainerProfiles("").List(ctx, metav1.ListOptions{})

			var actualObjectNames []string
			for _, obj := range actualObjects.Items {
				actualObjectNames = append(actualObjectNames, obj.ObjectMeta.Name)
			}

			assert.Equal(t, tc.expectedObjectNames, actualObjectNames, "Objects in the storage don’t match")
			assert.Equal(t, tc.expectedErrors, actualErrors, "Errors don’t match")
			assert.ElementsMatch(t, tc.expectedCommands, actualCommands, "Commands don’t match")
		})

	}
}

func TestWatchHandler_hasMatchingPod(t *testing.T) {
	objects := []runtime.Object{
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "nginx-pod-1",
				Namespace: "web",
				Labels: map[string]string{
					"app": "nginx",
				},
				OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "nginx-deployment-abc", UID: "nginx-rs-uid"}},
			},
		},
		&appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "nginx-deployment-abc",
				Namespace:       "web",
				UID:             "nginx-rs-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "nginx-deployment", UID: "nginx-uid"}},
			},
			Spec: appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "nginx"}}},
		},
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "nginx-deployment",
				Namespace: "web",
				UID:       "nginx-uid",
				Labels: map[string]string{
					"app": "nginx",
				},
			},
			Spec: appsv1.DeploymentSpec{
				Selector: &metav1.LabelSelector{
					MatchLabels: map[string]string{
						"app": "nginx",
					},
				},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{
						Labels: map[string]string{
							"app": "nginx",
						},
					},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{
							{
								Name:  "nginx",
								Image: "nginx:1.14.0",
							},
						},
					},
				},
			},
		},
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "empty-deployment",
				Namespace: "web",
				Labels: map[string]string{
					"app": "empty",
				},
			},
			Spec: appsv1.DeploymentSpec{
				Selector: &metav1.LabelSelector{
					MatchLabels: map[string]string{
						"app": "empty",
					},
				},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{
						Labels: map[string]string{
							"app": "empty",
						},
					},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{},
					},
				},
			},
		},
	}
	sch := runtime.NewScheme()
	err := scheme.AddToScheme(sch) // Registers core types like v1.Pod
	require.NoError(t, err)
	wh := &WatchHandler{
		k8sAPI: &k8sinterface.KubernetesApi{
			KubernetesClient: k8sfake.NewClientset(objects...),
			DynamicClient:    dynamicfake.NewSimpleDynamicClient(sch, objects...),
		},
	}
	tests := []struct {
		name   string
		labels map[string]string
		want   bool
	}{
		{
			name:   "No labels",
			labels: map[string]string{},
			want:   false,
		},
		{
			name: "Matching labels",
			labels: map[string]string{
				helpersv1.ApiGroupMetadataKey:         "apps",
				helpersv1.ApiVersionMetadataKey:       "v1",
				helpersv1.RelatedKindMetadataKey:      "Deployment",
				helpersv1.RelatedNameMetadataKey:      "nginx-deployment",
				helpersv1.RelatedNamespaceMetadataKey: "web",
			},
			want: true,
		},
		{
			name: "Non-matching labels",
			labels: map[string]string{
				helpersv1.ApiGroupMetadataKey:         "apps",
				helpersv1.ApiVersionMetadataKey:       "v1",
				helpersv1.RelatedKindMetadataKey:      "Deployment",
				helpersv1.RelatedNameMetadataKey:      "nginx-deployment",
				helpersv1.RelatedNamespaceMetadataKey: "other",
			},
			want: false,
		},
		{
			name: "No pods",
			labels: map[string]string{
				helpersv1.ApiGroupMetadataKey:         "apps",
				helpersv1.ApiVersionMetadataKey:       "v1",
				helpersv1.RelatedKindMetadataKey:      "Deployment",
				helpersv1.RelatedNameMetadataKey:      "empty-deployment",
				helpersv1.RelatedNamespaceMetadataKey: "web",
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{Namespace: tt.labels[helpersv1.RelatedNamespaceMetadataKey], Labels: tt.labels}}
			assert.Equalf(t, tt.want, hasMatchingPod(wh, profile), "hasMatchingPod(%v)", tt.labels)
		})
	}
}

func TestContainerProfileRelistSkipsOrphanedInstances(t *testing.T) {
	const namespace = "web"
	current := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "app-new", Namespace: namespace, UID: "new-uid"}, Spec: appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}}
	wrongOwner := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "app-old", Namespace: namespace, UID: "old-uid"}, Spec: appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}}
	statefulSet := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "database", Namespace: namespace, UID: "stateful-uid"}, Spec: appsv1.StatefulSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "database"}}}}
	daemonSet := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "node-agent", Namespace: namespace, UID: "daemon-uid"}, Spec: appsv1.DaemonSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "node-agent"}}}}
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "batch-job", Namespace: namespace, UID: "job-uid", OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: "scheduled-job", UID: "cron-uid"}}}, Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"job-name": "batch-job"}}}}
	failedJob := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "failed-job", Namespace: namespace, UID: "failed-job-uid"}, Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"job-name": "failed-job"}}}}
	expressionWorkload := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "expression-workload", Namespace: namespace, UID: "expression-uid"}, Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"backend"}}}}}}
	expressionReplicaSet := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "expression-workload-abc", Namespace: namespace, UID: "expression-rs-uid", OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: expressionWorkload.Name, UID: expressionWorkload.UID}}}}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app-new-pod", Namespace: namespace, Labels: map[string]string{"app": "web"}, OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: current.Name, UID: current.UID}}}}
	statefulPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "database-0", Namespace: namespace, Labels: map[string]string{"app": "database", appsv1.StatefulSetRevisionLabel: "database-new"}, OwnerReferences: []metav1.OwnerReference{{Kind: "StatefulSet", Name: statefulSet.Name, UID: statefulSet.UID}}}}
	daemonPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "node-agent-xyz", Namespace: namespace, Labels: map[string]string{"app": "node-agent", appsv1.StatefulSetRevisionLabel: "f9dd7596f"}, OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Name: daemonSet.Name, UID: daemonSet.UID}}}}
	jobPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "batch-job-pod", Namespace: namespace, Labels: map[string]string{"job-name": "batch-job"}, OwnerReferences: []metav1.OwnerReference{{Kind: "Job", Name: job.Name, UID: job.UID}}}, Status: corev1.PodStatus{Phase: corev1.PodSucceeded}}
	failedJobPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "failed-job-pod", Namespace: namespace, Labels: map[string]string{"job-name": "failed-job"}, OwnerReferences: []metav1.OwnerReference{{Kind: "Job", Name: failedJob.Name, UID: failedJob.UID}}}, Status: corev1.PodStatus{Phase: corev1.PodFailed}}
	expressionPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "expression-pod", Namespace: namespace, Labels: map[string]string{"tier": "backend", appsv1.DefaultDeploymentUniqueLabelKey: "abc"}, OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: expressionReplicaSet.Name, UID: expressionReplicaSet.UID}}}}
	directPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "direct-pod", Namespace: namespace}}
	completedPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "completed-pod", Namespace: namespace}, Status: corev1.PodStatus{Phase: corev1.PodSucceeded}}
	failedPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "failed-pod", Namespace: namespace}, Status: corev1.PodStatus{Phase: corev1.PodFailed}}

	sch := runtime.NewScheme()
	require.NoError(t, scheme.AddToScheme(sch))
	k8sClient := k8sfake.NewClientset(pod, statefulPod, daemonPod, jobPod, failedJobPod, expressionPod, directPod, completedPod, failedPod)
	k8sAPI := &k8sinterface.KubernetesApi{KubernetesClient: k8sClient, DynamicClient: dynamicfake.NewSimpleDynamicClient(sch, current, wrongOwner, statefulSet, daemonSet, job, failedJob, expressionWorkload, expressionReplicaSet)}
	cfg, err := config.LoadConfig("../configuration")
	require.NoError(t, err)
	require.True(t, cfg.SkipProfilesWithoutInstances)
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
	require.NoError(t, err)
	wh := NewWatchHandler(operatorConfig, k8sAPI, nil, nil)

	replicaSetProfile := func(name, workload string) *spdxv1beta1.ContainerProfile {
		return &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Annotations: map[string]string{helpersv1.InstanceIDMetadataKey: "instance", helpersv1.WlidMetadataKey: "wlid"}, Labels: map[string]string{
			helpersv1.ApiGroupMetadataKey: "apps", helpersv1.ApiVersionMetadataKey: "v1", helpersv1.RelatedKindMetadataKey: "ReplicaSet", helpersv1.RelatedNameMetadataKey: workload, helpersv1.RelatedNamespaceMetadataKey: namespace,
		}}}
	}
	statefulSetProfile := func(name, revision string) *spdxv1beta1.ContainerProfile {
		return &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Annotations: map[string]string{helpersv1.InstanceIDMetadataKey: "apiVersion-apps/v1/namespace-" + namespace + "/kind-StatefulSet/name-" + revision, helpersv1.WlidMetadataKey: "wlid"}, Labels: map[string]string{
			helpersv1.ApiGroupMetadataKey: "apps", helpersv1.ApiVersionMetadataKey: "v1", helpersv1.RelatedKindMetadataKey: "StatefulSet", helpersv1.RelatedNameMetadataKey: statefulSet.Name, helpersv1.RelatedNamespaceMetadataKey: namespace,
		}}}
	}
	// DaemonSet AlternateName is <daemonset-name>-<controller-revision-hash>
	daemonSetProfile := func(name, revisionHash string) *spdxv1beta1.ContainerProfile {
		return &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Annotations: map[string]string{helpersv1.InstanceIDMetadataKey: "apiVersion-apps/v1/namespace-" + namespace + "/kind-DaemonSet/name-" + daemonSet.Name + "-" + revisionHash, helpersv1.WlidMetadataKey: "wlid"}, Labels: map[string]string{
			helpersv1.ApiGroupMetadataKey: "apps", helpersv1.ApiVersionMetadataKey: "v1", helpersv1.RelatedKindMetadataKey: "DaemonSet", helpersv1.RelatedNameMetadataKey: daemonSet.Name, helpersv1.RelatedNamespaceMetadataKey: namespace,
		}}}
	}
	jobProfile := &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{Name: "completed-cronjob-run", Namespace: namespace, Annotations: map[string]string{helpersv1.InstanceIDMetadataKey: "instance", helpersv1.WlidMetadataKey: "wlid"}, Labels: map[string]string{
		helpersv1.ApiGroupMetadataKey: "batch", helpersv1.ApiVersionMetadataKey: "v1", helpersv1.RelatedKindMetadataKey: "Job", helpersv1.RelatedNameMetadataKey: job.Name, helpersv1.RelatedNamespaceMetadataKey: namespace,
	}}}
	podProfile := func(name, podName string) *spdxv1beta1.ContainerProfile {
		return &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Annotations: map[string]string{helpersv1.InstanceIDMetadataKey: "instance", helpersv1.WlidMetadataKey: "wlid"}, Labels: map[string]string{
			helpersv1.RelatedKindMetadataKey: "Pod", helpersv1.RelatedNameMetadataKey: podName,
		}}}
	}
	deploymentRevision := func(hash string) *spdxv1beta1.ContainerProfile {
		return &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{
			Name: "deployment-" + hash, Namespace: namespace,
			Labels: map[string]string{
				helpersv1.ApiGroupMetadataKey: "apps", helpersv1.ApiVersionMetadataKey: "v1",
				helpersv1.RelatedKindMetadataKey: "Deployment", helpersv1.RelatedNameMetadataKey: expressionWorkload.Name,
				helpersv1.RelatedNamespaceMetadataKey: namespace, helpersv1.TemplateHashKey: hash,
			},
			Annotations: map[string]string{
				helpersv1.InstanceIDMetadataKey: "apiVersion-apps/v1/namespace-web/kind-ReplicaSet/name-expression-workload-" + hash + "/containerName-app",
				helpersv1.WlidMetadataKey:       "wlid://cluster-test/namespace-web/deployment-expression-workload",
			},
		}}
	}
	profiles := []*spdxv1beta1.ContainerProfile{
		replicaSetProfile("deleted-generation", "app-deleted"),
		replicaSetProfile("wrong-generation", wrongOwner.Name),
		replicaSetProfile("current-generation", current.Name),
		statefulSetProfile("old-stateful-generation", "database-old"),
		statefulSetProfile("current-stateful-generation", "database-new"),
		jobProfile,
		{ObjectMeta: metav1.ObjectMeta{Name: "expression-generation", Namespace: namespace, Annotations: map[string]string{helpersv1.InstanceIDMetadataKey: "instance", helpersv1.WlidMetadataKey: "wlid"}, Labels: map[string]string{
			helpersv1.ApiGroupMetadataKey: "apps", helpersv1.ApiVersionMetadataKey: "v1", helpersv1.RelatedKindMetadataKey: "Deployment", helpersv1.RelatedNameMetadataKey: expressionWorkload.Name, helpersv1.RelatedNamespaceMetadataKey: namespace,
		}}},
		podProfile("deleted-pod", "gone"),
		podProfile("completed-pod", completedPod.Name),
		podProfile("current-pod", directPod.Name),
		podProfile("failed-pod", failedPod.Name),
		statefulSetProfile("missing-stateful-revision", ""),
		{ObjectMeta: metav1.ObjectMeta{Name: "failed-job-run", Namespace: namespace, Annotations: map[string]string{helpersv1.InstanceIDMetadataKey: "instance", helpersv1.WlidMetadataKey: "wlid"}, Labels: map[string]string{
			helpersv1.ApiGroupMetadataKey: "batch", helpersv1.ApiVersionMetadataKey: "v1", helpersv1.RelatedKindMetadataKey: "Job", helpersv1.RelatedNameMetadataKey: failedJob.Name, helpersv1.RelatedNamespaceMetadataKey: namespace,
		}}},
		daemonSetProfile("old-daemon-generation", "abc123old"),
		daemonSetProfile("current-daemon-generation", "f9dd7596f"),
		deploymentRevision("old"), deploymentRevision("abc"),
	}
	require.True(t, hasMatchingPod(wh, profiles[2]), "current ReplicaSet must have a matching Pod")
	require.False(t, hasMatchingPod(wh, profiles[3]), "old StatefulSet revision must not match the current Pod")
	require.True(t, hasMatchingPod(wh, profiles[4]), "current StatefulSet revision must match")
	require.True(t, hasMatchingPod(wh, profiles[5]), "completed CronJob Pod must still match its Job")
	require.True(t, hasMatchingPod(wh, profiles[6]), "matchExpressions-only workload must have a matching Pod")
	require.True(t, hasMatchingPod(wh, profiles[9]), "current Pod must exist")
	require.False(t, hasMatchingPod(wh, profiles[11]), "StatefulSet profile without a revision must not match")
	require.True(t, hasMatchingPod(wh, profiles[12]), "failed Job Pod must still match its Job")
	require.False(t, hasMatchingPod(wh, profiles[13]), "old DaemonSet revision must not match the current Pod")
	require.True(t, hasMatchingPod(wh, profiles[14]), "current DaemonSet revision must match")
	for _, tc := range []struct {
		profile *spdxv1beta1.ContainerProfile
		pod     string
	}{
		{profiles[2], pod.Name}, {profiles[4], statefulPod.Name}, {profiles[14], daemonPod.Name}, {profiles[5], jobPod.Name}, {profiles[6], expressionPod.Name}, {profiles[9], directPod.Name},
	} {
		got, err := wh.podForProfile(context.Background(), tc.profile)
		require.NoError(t, err, tc.profile.Name)
		require.NotNil(t, got, "%s must resolve to its pod", tc.profile.Name)
		assert.Equal(t, tc.pod, got.Name, tc.profile.Name)
	}
	events := make(chan watch.Event, len(profiles))
	queue := &CooldownQueue{ResultChan: events}
	commands := make(chan *apis.Command)
	errors := make(chan error)
	go wh.HandleContainerProfileEvents(queue, commands, errors)
	for _, profile := range profiles {
		events <- watch.Event{Type: watch.Added, Object: profile}
	}
	close(events)
	var names []string
	for {
		select {
		case cmd := <-commands:
			names = append(names, cmd.Args[utils.ArgsName].(string))
		case err, ok := <-errors:
			if !ok {
				assert.ElementsMatch(t, []string{"current-generation", "current-stateful-generation", "current-daemon-generation", "completed-cronjob-run", "failed-job-run", "expression-generation", "deployment-abc", "completed-pod", "current-pod", "failed-pod"}, names)
				return
			}
			t.Errorf("unexpected event error: %v", err)
		case <-time.After(8 * time.Second):
			t.Fatal("timed out waiting for profile events")
		}
	}
}

// A profile of a ReplicaSet (or any other workload kind) must carry the pod the workload
// runs as, like a bare Pod's profile does: kubevuln takes the registry credentials from it.
func TestHandleContainerProfileEvents_WorkloadPodCarriesPullSecrets(t *testing.T) {
	const namespace = "web"
	replicaSet := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "app-new", Namespace: namespace, UID: "new-uid"}, Spec: appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "app-new-pod", Namespace: namespace, Labels: map[string]string{"app": "web"}, OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: replicaSet.Name, UID: replicaSet.UID}}},
		Spec:       corev1.PodSpec{ImagePullSecrets: []corev1.LocalObjectReference{{Name: "regcred"}}},
	}
	profile := &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{Name: "replicaset-app-new", Namespace: namespace, Annotations: map[string]string{helpersv1.InstanceIDMetadataKey: "instance", helpersv1.WlidMetadataKey: "wlid://cluster-test/namespace-web/deployment-app"}, Labels: map[string]string{
		helpersv1.ApiGroupMetadataKey: "apps", helpersv1.ApiVersionMetadataKey: "v1", helpersv1.RelatedKindMetadataKey: "ReplicaSet", helpersv1.RelatedNameMetadataKey: replicaSet.Name, helpersv1.RelatedNamespaceMetadataKey: namespace,
	}}}

	sch := runtime.NewScheme()
	require.NoError(t, scheme.AddToScheme(sch))
	k8sAPI := &k8sinterface.KubernetesApi{KubernetesClient: k8sfake.NewClientset(pod), DynamicClient: dynamicfake.NewSimpleDynamicClient(sch, replicaSet)}
	cfg, err := config.LoadConfig("../configuration")
	require.NoError(t, err)
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
	require.NoError(t, err)
	wh := NewWatchHandler(operatorConfig, k8sAPI, kssfake.NewSimpleClientset(profile), nil)

	eventQueue := NewCooldownQueueWithParams(100*time.Millisecond, 50*time.Millisecond)
	cmdCh := make(chan *apis.Command, 1)
	errorCh := make(chan error, 1)
	go wh.HandleContainerProfileEvents(eventQueue, cmdCh, errorCh)
	eventQueue.Enqueue(watch.Event{Type: watch.Added, Object: profile})

	select {
	case cmd := <-cmdCh:
		eventQueue.Stop()
		got, _ := cmd.Args[utils.ArgsPod].(*corev1.Pod)
		require.NotNil(t, got, "the command of a ReplicaSet profile must carry the workload's pod")
		assert.Equal(t, pod.Name, got.Name)
		assert.Equal(t, []corev1.LocalObjectReference{{Name: "regcred"}}, got.Spec.ImagePullSecrets)
	case err := <-errorCh:
		t.Fatalf("unexpected error: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no command was produced")
	}
}

// hasMatchingPod is what the handler's no-instance filter decides from podForProfile.
func hasMatchingPod(wh *WatchHandler, obj *spdxv1beta1.ContainerProfile) bool {
	pod, err := wh.podForProfile(context.Background(), obj)
	return err == nil && podIsPresent(pod)
}

// A Job with a manual selector, or a Deployment whose labels other pods share, is only
// given a pod it controls: the scan takes the registry credentials from that pod.
func TestPodForProfile_OnlyReturnsAPodTheWorkloadOwns(t *testing.T) {
	const namespace = "web"
	deployment := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: namespace, UID: "deploy-uid"}, Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}}
	replicaSet := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "web-abc", Namespace: namespace, UID: "rs-uid", OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: deployment.Name, UID: deployment.UID}}}}
	otherReplicaSet := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "other-xyz", Namespace: namespace, UID: "other-rs-uid", OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "other", UID: "other-uid"}}}}
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "manual-job", Namespace: namespace, UID: "job-uid"}, Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}}
	labels := map[string]string{"app": "web"}
	webPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-abc-pod", Namespace: namespace, Labels: labels, OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: replicaSet.Name, UID: replicaSet.UID}}}, Spec: corev1.PodSpec{ImagePullSecrets: []corev1.LocalObjectReference{{Name: "webcred"}}}}
	otherPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "other-xyz-pod", Namespace: namespace, Labels: labels, OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: otherReplicaSet.Name, UID: otherReplicaSet.UID}}}, Spec: corev1.PodSpec{ImagePullSecrets: []corev1.LocalObjectReference{{Name: "othercred"}}}}
	strayPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "stray-pod", Namespace: namespace, Labels: labels}, Spec: corev1.PodSpec{ImagePullSecrets: []corev1.LocalObjectReference{{Name: "straycred"}}}}
	jobPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "manual-job-pod", Namespace: namespace, Labels: labels, OwnerReferences: []metav1.OwnerReference{{Kind: "Job", Name: job.Name, UID: job.UID}}}, Spec: corev1.PodSpec{ImagePullSecrets: []corev1.LocalObjectReference{{Name: "jobcred"}}}}

	sch := runtime.NewScheme()
	require.NoError(t, scheme.AddToScheme(sch))
	k8sClient := k8sfake.NewClientset(strayPod, otherPod, webPod, jobPod)
	wh := &WatchHandler{k8sAPI: &k8sinterface.KubernetesApi{KubernetesClient: k8sClient, DynamicClient: dynamicfake.NewSimpleDynamicClient(sch, deployment, replicaSet, otherReplicaSet, job)}}
	profileFor := func(group, kind, name string) *spdxv1beta1.ContainerProfile {
		return &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{Name: strings.ToLower(kind) + "-" + name, Namespace: namespace, Labels: map[string]string{
			helpersv1.ApiGroupMetadataKey: group, helpersv1.ApiVersionMetadataKey: "v1", helpersv1.RelatedKindMetadataKey: kind, helpersv1.RelatedNameMetadataKey: name, helpersv1.RelatedNamespaceMetadataKey: namespace,
		}}}
	}

	got, err := wh.podForProfile(context.Background(), profileFor("batch", "Job", job.Name))
	require.NoError(t, err)
	require.NotNil(t, got, "the Job's own pod must be found among the pods its selector overlaps")
	assert.Equal(t, jobPod.Name, got.Name)
	assert.Equal(t, []corev1.LocalObjectReference{{Name: "jobcred"}}, got.Spec.ImagePullSecrets)

	got, err = wh.podForProfile(context.Background(), profileFor("apps", "Deployment", deployment.Name))
	require.NoError(t, err)
	require.NotNil(t, got, "the Deployment's pod must be found through its ReplicaSet")
	assert.Equal(t, webPod.Name, got.Name)
	assert.Equal(t, []corev1.LocalObjectReference{{Name: "webcred"}}, got.Spec.ImagePullSecrets)

	// with the Job's own pod gone, the pods its selector overlaps are no substitute
	require.NoError(t, k8sClient.CoreV1().Pods(namespace).Delete(context.Background(), jobPod.Name, metav1.DeleteOptions{}))
	got, err = wh.podForProfile(context.Background(), profileFor("batch", "Job", job.Name))
	require.NoError(t, err)
	assert.Nil(t, got, "another workload's pod must not lend its credentials to the Job")
}

func TestPodForProfile_CronJob(t *testing.T) {
	const namespace = "batch-ns"
	cronJobProfile := func(name string) *spdxv1beta1.ContainerProfile {
		return &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{
			Name:      "cronjob-" + name,
			Namespace: namespace,
			Annotations: map[string]string{
				helpersv1.InstanceIDMetadataKey: "apiVersion-batch/v1/namespace-" + namespace + "/kind-CronJob/name-" + name + "/containerName-app",
				helpersv1.WlidMetadataKey:       "wlid://cluster-test/namespace-" + namespace + "/cronjob-" + name,
			},
			Labels: map[string]string{
				helpersv1.ApiGroupMetadataKey:         "batch",
				helpersv1.ApiVersionMetadataKey:       "v1",
				helpersv1.RelatedKindMetadataKey:      "CronJob",
				helpersv1.RelatedNameMetadataKey:      name,
				helpersv1.RelatedNamespaceMetadataKey: namespace,
			},
		}}
	}
	generatedCronJobProfile := func(t *testing.T, cronJobName string, pod *corev1.Pod, excludeJsonPaths []string) *spdxv1beta1.ContainerProfile {
		t.Helper()
		ids, err := instanceidhandlerv1.GenerateInstanceIDFromRuntimeObj(pod, excludeJsonPaths)
		require.NoError(t, err)
		require.NotEmpty(t, ids)
		require.NotEmpty(t, ids[0].GetTemplateHash(), "fixture pod must produce a CronJob template hash")
		labels := ids[0].GetLabels()
		labels[helpersv1.ApiGroupMetadataKey] = "batch"
		labels[helpersv1.ApiVersionMetadataKey] = "v1"
		labels[helpersv1.RelatedKindMetadataKey] = "CronJob"
		labels[helpersv1.RelatedNameMetadataKey] = cronJobName
		labels[helpersv1.RelatedNamespaceMetadataKey] = namespace
		return &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{
			Name:      "cronjob-" + cronJobName + "-" + ids[0].GetTemplateHash(),
			Namespace: namespace,
			Annotations: map[string]string{
				helpersv1.InstanceIDMetadataKey: ids[0].GetStringFormatted(),
				helpersv1.WlidMetadataKey:       "wlid://cluster-test/namespace-" + namespace + "/cronjob-" + cronJobName,
			},
			Labels: labels,
		}}
	}
	newCronJobPod := func(name, jobName string, jobUID types.UID, image, pullSecret string, labels map[string]string, env ...corev1.EnvVar) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:            name,
				Namespace:       namespace,
				Labels:          labels,
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: jobName, UID: jobUID}},
			},
			Spec: corev1.PodSpec{
				ImagePullSecrets: []corev1.LocalObjectReference{{Name: pullSecret}},
				Containers:       []corev1.Container{{Name: "app", Image: image, Env: env}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
		}
	}
	newHandler := func(t *testing.T, k8sObjs []runtime.Object, dynObjs []runtime.Object, excludeJsonPaths ...string) *WatchHandler {
		t.Helper()
		sch := runtime.NewScheme()
		require.NoError(t, scheme.AddToScheme(sch))
		cfg, err := config.LoadConfig("../configuration")
		require.NoError(t, err)
		require.True(t, cfg.SkipProfilesWithoutInstances)
		cfg.ExcludeJsonPaths = excludeJsonPaths
		operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
		require.NoError(t, err)
		k8sAPI := &k8sinterface.KubernetesApi{
			KubernetesClient: k8sfake.NewClientset(k8sObjs...),
			DynamicClient:    dynamicfake.NewSimpleDynamicClient(sch, dynObjs...),
		}
		return NewWatchHandler(operatorConfig, k8sAPI, nil, nil)
	}

	// Names are chosen so rejected candidates sort before accepted candidates
	// under client-go's fake tracker ordering (namespace, name).
	t.Run("matches realistic profile revision across two retained Jobs with different pull secrets", func(t *testing.T) {
		cronJob := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: namespace, UID: "cron-uid"}}
		sharedLabels := map[string]string{"app": "shared"}
		otherJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "a-other-28677845", Namespace: namespace, UID: "other-job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: "stale-cron-uid"}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: sharedLabels}},
		}
		oldJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677846", Namespace: namespace, UID: "old-job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: sharedLabels}},
		}
		newJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677847", Namespace: namespace, UID: "new-job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: sharedLabels}},
		}
		otherPod := newCronJobPod("a-other-pod", otherJob.Name, otherJob.UID, "registry.example/app:v2", "othercred", sharedLabels)
		strayPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "b-stray-pod", Namespace: namespace, Labels: sharedLabels},
			Spec: corev1.PodSpec{
				ImagePullSecrets: []corev1.LocalObjectReference{{Name: "straycred"}},
				Containers:       []corev1.Container{{Name: "app", Image: "registry.example/app:v2"}},
			},
		}
		oldPod := newCronJobPod("c-old-pod", oldJob.Name, oldJob.UID, "registry.example/app:v1", "oldcred", sharedLabels)
		newPod := newCronJobPod("z-new-pod", newJob.Name, newJob.UID, "registry.example/app:v2", "newcred", sharedLabels)

		wh := newHandler(t, []runtime.Object{newPod, oldPod, strayPod, otherPod}, []runtime.Object{cronJob, newJob, oldJob, otherJob})
		newProfile := generatedCronJobProfile(t, cronJob.Name, newPod, nil)

		got, err := wh.podForProfile(context.Background(), newProfile)
		require.NoError(t, err)
		require.NotNil(t, got, "new CronJob profile must resolve to the matching revision pod")
		assert.Equal(t, newPod.Name, got.Name)
		assert.Equal(t, []corev1.LocalObjectReference{{Name: "newcred"}}, got.Spec.ImagePullSecrets)
		assert.True(t, hasMatchingPod(wh, newProfile))

		// Verify HandleContainerProfileEvents emits a scan command carrying the matching pod
		// when skipProfilesWithoutInstances is enabled.
		events := make(chan watch.Event, 1)
		events <- watch.Event{Type: watch.Added, Object: newProfile}
		close(events)
		cmdCh := make(chan *apis.Command, 1)
		errCh := make(chan error, 1)
		wh.HandleContainerProfileEvents(&CooldownQueue{ResultChan: events}, cmdCh, errCh)
		require.Empty(t, errCh)
		require.Len(t, cmdCh, 1)
		cmd := <-cmdCh
		cmdPod, _ := cmd.Args[utils.ArgsPod].(*corev1.Pod)
		require.NotNil(t, cmdPod)
		assert.Equal(t, newPod.Name, cmdPod.Name)
		assert.Equal(t, []corev1.LocalObjectReference{{Name: "newcred"}}, cmdPod.Spec.ImagePullSecrets)
	})

	t.Run("recovers template hash from instance-id annotation when template hash label is missing", func(t *testing.T) {
		cronJob := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: namespace, UID: "cron-uid"}}
		sharedLabels := map[string]string{"app": "shared"}
		oldJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677846", Namespace: namespace, UID: "old-job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: sharedLabels}},
		}
		newJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677847", Namespace: namespace, UID: "new-job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: sharedLabels}},
		}
		oldPod := newCronJobPod("c-old-pod", oldJob.Name, oldJob.UID, "registry.example/app:v1", "oldcred", sharedLabels)
		newPod := newCronJobPod("z-new-pod", newJob.Name, newJob.UID, "registry.example/app:v2", "newcred", sharedLabels)

		profile := generatedCronJobProfile(t, cronJob.Name, newPod, nil)
		delete(profile.Labels, helpersv1.TemplateHashKey)

		wh := newHandler(t, []runtime.Object{newPod, oldPod}, []runtime.Object{cronJob, newJob, oldJob})
		got, err := wh.podForProfile(context.Background(), profile)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, newPod.Name, got.Name)
		assert.Equal(t, []corev1.LocalObjectReference{{Name: "newcred"}}, got.Spec.ImagePullSecrets)
	})

	t.Run("returns nil when the matching revision has no remaining pod", func(t *testing.T) {
		cronJob := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: namespace, UID: "cron-uid"}}
		sharedLabels := map[string]string{"app": "shared"}
		oldJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677846", Namespace: namespace, UID: "old-job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: sharedLabels}},
		}
		newJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677847", Namespace: namespace, UID: "new-job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: sharedLabels}},
		}
		oldPod := newCronJobPod("c-old-pod", oldJob.Name, oldJob.UID, "registry.example/app:v1", "oldcred", sharedLabels)
		newPod := newCronJobPod("z-new-pod", newJob.Name, newJob.UID, "registry.example/app:v2", "newcred", sharedLabels)

		// Only the new revision's pod remains; the old revision's profile must not match it.
		whOnlyNew := newHandler(t, []runtime.Object{newPod}, []runtime.Object{cronJob, oldJob, newJob})
		oldProfile := generatedCronJobProfile(t, cronJob.Name, oldPod, nil)
		got, err := whOnlyNew.podForProfile(context.Background(), oldProfile)
		require.NoError(t, err)
		assert.Nil(t, got, "old revision profile must not match a pod from the new revision")
		assert.False(t, hasMatchingPod(whOnlyNew, oldProfile))

		// Only the old revision's pod remains; the new revision's profile must not reuse oldcred.
		whOnlyOld := newHandler(t, []runtime.Object{oldPod}, []runtime.Object{cronJob, oldJob, newJob})
		newProfile := generatedCronJobProfile(t, cronJob.Name, newPod, nil)
		got, err = whOnlyOld.podForProfile(context.Background(), newProfile)
		require.NoError(t, err)
		assert.Nil(t, got, "new revision profile must not match a pod from the old revision")
		assert.False(t, hasMatchingPod(whOnlyOld, newProfile))
	})

	t.Run("skips owned Jobs without a selector or present pod before checking later Jobs", func(t *testing.T) {
		now := metav1.Now()
		cronJob := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: namespace, UID: "cron-uid"}}
		// nightly-28677844 < nightly-28677845 < nightly-28677846 in client-go's sorted list order.
		noSelectorJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677844", Namespace: namespace, UID: "job-1-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
		}
		terminatingJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677845", Namespace: namespace, UID: "job-2-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"job-name": "nightly-28677845"}}},
		}
		liveJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677846", Namespace: namespace, UID: "job-3-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"job-name": "nightly-28677846"}}},
		}
		terminatingPod := newCronJobPod("a-terminating-pod", terminatingJob.Name, terminatingJob.UID, "registry.example/app:v1", "cred", map[string]string{"job-name": terminatingJob.Name})
		terminatingPod.DeletionTimestamp = &now
		livePod := newCronJobPod("z-live-pod", liveJob.Name, liveJob.UID, "registry.example/app:v1", "cred", map[string]string{"job-name": liveJob.Name})

		wh := newHandler(t, []runtime.Object{livePod, terminatingPod}, []runtime.Object{cronJob, liveJob, terminatingJob, noSelectorJob})
		got, err := wh.podForProfile(context.Background(), generatedCronJobProfile(t, cronJob.Name, livePod, nil))
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, livePod.Name, got.Name)
	})

	t.Run("respects excludeJsonPaths when matching CronJob pod template hashes", func(t *testing.T) {
		const excludePath = `.containers[*].env[?(@.name=="RUN_ID")]`
		cronJob := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: namespace, UID: "cron-uid"}}
		labels := map[string]string{"job-name": "nightly-28677846"}
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677846", Namespace: namespace, UID: "job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: labels}},
		}
		profilePod := newCronJobPod("profile-pod", job.Name, job.UID, "registry.example/app:v1", "cred", labels, corev1.EnvVar{Name: "RUN_ID", Value: "1"})
		livePod := newCronJobPod("live-pod", job.Name, job.UID, "registry.example/app:v1", "cred", labels, corev1.EnvVar{Name: "RUN_ID", Value: "2"})

		profile := generatedCronJobProfile(t, cronJob.Name, profilePod, []string{excludePath})
		whWithExclude := newHandler(t, []runtime.Object{livePod}, []runtime.Object{cronJob, job}, excludePath)
		got, err := whWithExclude.podForProfile(context.Background(), profile)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, livePod.Name, got.Name)
	})

	t.Run("legacy profile without template hash fails closed across retained revisions", func(t *testing.T) {
		cronJob := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: namespace, UID: "cron-uid"}}
		sharedLabels := map[string]string{"app": "shared"}
		oldJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677846", Namespace: namespace, UID: "old-job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: sharedLabels}},
		}
		newJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677847", Namespace: namespace, UID: "new-job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: sharedLabels}},
		}
		oldPod := newCronJobPod("c-old-pod", oldJob.Name, oldJob.UID, "registry.example/app:v1", "oldcred", sharedLabels)
		newPod := newCronJobPod("z-new-pod", newJob.Name, newJob.UID, "registry.example/app:v2", "newcred", sharedLabels)

		// Two retained revisions with different pull secrets: must not pick an unverified pod.
		whBoth := newHandler(t, []runtime.Object{newPod, oldPod}, []runtime.Object{cronJob, newJob, oldJob})
		legacy := cronJobProfile(cronJob.Name)
		got, err := whBoth.podForProfile(context.Background(), legacy)
		require.NoError(t, err)
		assert.Nil(t, got, "legacy profile without template hash must not attach an unverified pod")
		assert.False(t, hasMatchingPod(whBoth, legacy))
		for _, action := range whBoth.k8sAPI.DynamicClient.(*dynamicfake.FakeDynamicClient).Actions() {
			assert.NotEqual(t, "list", action.GetVerb(), "legacy profile must fail closed before listing Jobs")
		}

		// Only one revision's pod remaining (matching revision missing): must still return nil.
		whOnlyNew := newHandler(t, []runtime.Object{newPod}, []runtime.Object{cronJob, oldJob, newJob})
		got, err = whOnlyNew.podForProfile(context.Background(), legacy)
		require.NoError(t, err)
		assert.Nil(t, got, "legacy profile must not match a retained pod from another revision")
		assert.False(t, hasMatchingPod(whOnlyNew, legacy))
	})

	t.Run("returns nil when only a Job owned by a different CronJob UID exists", func(t *testing.T) {
		cronJob := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: namespace, UID: "new-cron-uid"}}
		oldJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677846", Namespace: namespace, UID: "old-job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: "old-cron-uid"}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"job-name": "nightly-28677846"}}},
		}
		oldPod := newCronJobPod("nightly-old-pod", oldJob.Name, oldJob.UID, "registry.example/app:v1", "oldcred", map[string]string{"job-name": oldJob.Name})
		profile := generatedCronJobProfile(t, cronJob.Name, oldPod, nil)

		wh := newHandler(t, []runtime.Object{oldPod}, []runtime.Object{cronJob, oldJob})
		got, err := wh.podForProfile(context.Background(), profile)
		require.NoError(t, err)
		assert.Nil(t, got)

		// Verify the fixture actually reached the Job ownership check (past the empty-hash guard).
		var listedJobs bool
		for _, action := range wh.k8sAPI.DynamicClient.(*dynamicfake.FakeDynamicClient).Actions() {
			if action.GetVerb() == "list" && action.GetResource().Resource == "jobs" {
				listedJobs = true
			}
		}
		assert.True(t, listedJobs, "wrong-UID test must list Jobs instead of exiting at empty-hash guard")

		// Matching-UID control: the same fixture resolves once the CronJob UID matches.
		matchingCronJob := cronJob.DeepCopy()
		matchingCronJob.UID = "old-cron-uid"
		whMatch := newHandler(t, []runtime.Object{oldPod}, []runtime.Object{matchingCronJob, oldJob})
		got, err = whMatch.podForProfile(context.Background(), profile)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, oldPod.Name, got.Name)
	})

	t.Run("returns nil when CronJob has empty UID", func(t *testing.T) {
		cronJob := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: namespace}}
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677846", Namespace: namespace, UID: "job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"job-name": "nightly-28677846"}}},
		}
		pod := newCronJobPod("nightly-job-pod", job.Name, job.UID, "registry.example/app:v1", "cred", map[string]string{"job-name": job.Name})
		profile := generatedCronJobProfile(t, cronJob.Name, pod, nil)

		wh := newHandler(t, []runtime.Object{pod}, []runtime.Object{cronJob, job})
		got, err := wh.podForProfile(context.Background(), profile)
		require.NoError(t, err)
		assert.Nil(t, got)

		// Verify the empty-UID guard returned before listing Jobs.
		var listedJobs bool
		for _, action := range wh.k8sAPI.DynamicClient.(*dynamicfake.FakeDynamicClient).Actions() {
			if action.GetVerb() == "list" && action.GetResource().Resource == "jobs" {
				listedJobs = true
			}
		}
		assert.False(t, listedJobs, "empty-UID test must return before listing Jobs")

		// Matching-UID control: the same fixture resolves once CronJob and ownerRef share a UID.
		matchingCronJob := cronJob.DeepCopy()
		matchingCronJob.UID = "cron-uid"
		matchingJob := job.DeepCopy()
		matchingJob.OwnerReferences = []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: matchingCronJob.UID}}
		whMatch := newHandler(t, []runtime.Object{pod}, []runtime.Object{matchingCronJob, matchingJob})
		got, err = whMatch.podForProfile(context.Background(), profile)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, pod.Name, got.Name)
	})

	t.Run("returns nil when workload-namespace label differs from profile namespace", func(t *testing.T) {
		const targetNS = "other-ns"
		cronJob := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: targetNS, UID: "cron-uid"}}
		labels := map[string]string{"job-name": "nightly-28677846"}
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677846", Namespace: targetNS, UID: "job-uid",
				OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: cronJob.Name, UID: cronJob.UID}},
			},
			Spec: batchv1.JobSpec{Selector: &metav1.LabelSelector{MatchLabels: labels}},
		}
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-28677846-pod", Namespace: targetNS, Labels: labels,
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: job.Name, UID: job.UID}},
			},
			Spec: corev1.PodSpec{
				ImagePullSecrets: []corev1.LocalObjectReference{{Name: "other-ns-secret"}},
				Containers:       []corev1.Container{{Name: "app", Image: "registry.example/app:v1"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
		}

		// Profile lives in batch-ns but points its workload-namespace label at other-ns.
		profile := generatedCronJobProfile(t, cronJob.Name, pod, nil)
		profile.Namespace = namespace
		profile.Labels[helpersv1.RelatedNamespaceMetadataKey] = targetNS

		wh := newHandler(t, []runtime.Object{pod}, []runtime.Object{cronJob, job})
		got, err := wh.podForProfile(context.Background(), profile)
		require.NoError(t, err)
		assert.Nil(t, got, "CronJob profile must not resolve pods from a different namespace")
		assert.False(t, hasMatchingPod(wh, profile))
		assert.Empty(t, wh.k8sAPI.DynamicClient.(*dynamicfake.FakeDynamicClient).Actions(), "must reject before querying the foreign namespace")
		assert.Empty(t, wh.k8sAPI.KubernetesClient.(*k8sfake.Clientset).Actions(), "must reject before listing pods in the foreign namespace")
	})
}

func TestHandleContainerProfileEvents_ReconnectReplay(t *testing.T) {
	cfg, err := config.LoadConfig("../configuration")
	require.NoError(t, err)
	cfg.ContainerProfileRescanInterval = 0
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
	require.NoError(t, err)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"}}
	wh := NewWatchHandler(operatorConfig, utils.NewK8sInterfaceFake(k8sfake.NewClientset(pod)), nil, nil)
	profile := &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{
		Name: "pod-web", Namespace: pod.Namespace, UID: "original", ResourceVersion: "1",
		Annotations: map[string]string{
			helpersv1.InstanceIDMetadataKey: "instance",
			helpersv1.WlidMetadataKey:       "wlid://cluster-test/namespace-default/pod-web",
		},
		Labels: map[string]string{
			helpersv1.RelatedKindMetadataKey: "Pod",
			helpersv1.RelatedNameMetadataKey: pod.Name,
		},
	}}
	updated := profile.DeepCopy()
	updated.ResourceVersion = "2"
	recreated := profile.DeepCopy()
	recreated.UID = "replacement"
	missingPod := profile.DeepCopy()
	missingPod.Labels[helpersv1.RelatedNameMetadataKey] = "absent"

	// Deliver each event after cooldown, as on successive watch connections.
	for _, tc := range []struct {
		name         string
		initial      *spdxv1beta1.ContainerProfile
		event        watch.Event
		wantCommands int
	}{
		{"replayed add", profile, watch.Event{Type: watch.Added, Object: profile}, 1},
		{"unchanged modification", profile, watch.Event{Type: watch.Modified, Object: profile}, 1},
		{"updated version", profile, watch.Event{Type: watch.Modified, Object: updated}, 2},
		{"recreated under the same name", profile, watch.Event{Type: watch.Added, Object: recreated}, 2},
		{"retry after skipped scan", missingPod, watch.Event{Type: watch.Added, Object: profile}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := make(chan watch.Event, 2)
			events <- watch.Event{Type: watch.Added, Object: tc.initial}
			events <- tc.event
			close(events)
			commands := make(chan *apis.Command, 2)
			errCh := make(chan error, 2)
			wh.HandleContainerProfileEvents(&CooldownQueue{ResultChan: events}, commands, errCh)
			require.Empty(t, errCh)
			require.Len(t, commands, tc.wantCommands)
		})
	}
}

func TestHandleContainerProfileEvents_RescanInterval(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"}}
	profile := func(version, completion string) *spdxv1beta1.ContainerProfile {
		return &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{
			Name: "pod-web", Namespace: pod.Namespace, UID: "original", ResourceVersion: version,
			Annotations: map[string]string{
				helpersv1.InstanceIDMetadataKey: "instance",
				helpersv1.WlidMetadataKey:       "wlid://cluster-test/namespace-default/pod-web",
				helpersv1.StatusMetadataKey:     helpersv1.Completed,
				helpersv1.CompletionMetadataKey: completion,
			},
			Labels: map[string]string{
				helpersv1.RelatedKindMetadataKey: "Pod",
				helpersv1.RelatedNameMetadataKey: pod.Name,
			},
		}}
	}
	newHandler := func(t *testing.T, interval time.Duration) *WatchHandler {
		cfg, err := config.LoadConfig("../configuration")
		require.NoError(t, err)
		cfg.ContainerProfileRescanInterval = interval
		operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
		require.NoError(t, err)
		return NewWatchHandler(operatorConfig, utils.NewK8sInterfaceFake(k8sfake.NewClientset(pod)), nil, nil)
	}
	added := func(obj *spdxv1beta1.ContainerProfile) watch.Event {
		return watch.Event{Type: watch.Modified, Object: obj}
	}

	t.Run("updates inside the interval are one scan", func(t *testing.T) {
		events := make(chan watch.Event, 3)
		events <- added(profile("1", helpersv1.Partial))
		events <- added(profile("2", helpersv1.Partial))
		events <- added(profile("3", helpersv1.Partial))
		close(events)
		commands := make(chan *apis.Command, 3)
		newHandler(t, time.Hour).HandleContainerProfileEvents(&CooldownQueue{ResultChan: events}, commands, make(chan error, 1))
		require.Len(t, commands, 1)
	})

	t.Run("a learning state change is scanned at once", func(t *testing.T) {
		events := make(chan watch.Event, 2)
		events <- added(profile("1", helpersv1.Partial))
		events <- added(profile("2", helpersv1.Full))
		close(events)
		commands := make(chan *apis.Command, 2)
		newHandler(t, time.Hour).HandleContainerProfileEvents(&CooldownQueue{ResultChan: events}, commands, make(chan error, 1))
		require.Len(t, commands, 2)
	})

	// The subtests below feed ResultChan directly: an unbuffered channel hands the events to
	// the handler one by one, in order, with no cooldown queue to merge them.
	t.Run("the last update inside the interval is scanned when it ends", func(t *testing.T) {
		events := make(chan watch.Event)
		commands := make(chan *apis.Command, 4)
		go newHandler(t, time.Second).HandleContainerProfileEvents(&CooldownQueue{ResultChan: events}, commands, make(chan error, 1))
		defer close(events)

		events <- added(profile("1", helpersv1.Partial))
		events <- added(profile("2", helpersv1.Partial))
		events <- added(profile("3", helpersv1.Partial))
		require.Never(t, func() bool { return len(commands) > 1 }, 300*time.Millisecond, 10*time.Millisecond)
		require.Eventually(t, func() bool { return len(commands) == 2 }, 10*time.Second, 10*time.Millisecond)
	})

	t.Run("a profile recreated under the same name drops the old deferred scan", func(t *testing.T) {
		events := make(chan watch.Event)
		commands := make(chan *apis.Command, 4)
		go newHandler(t, 200*time.Millisecond).HandleContainerProfileEvents(&CooldownQueue{ResultChan: events}, commands, make(chan error, 1))
		defer close(events)

		events <- added(profile("1", helpersv1.Partial))
		events <- added(profile("2", helpersv1.Partial))
		recreated := profile("1", helpersv1.Partial)
		recreated.UID = "replacement"
		events <- added(recreated)
		require.Eventually(t, func() bool { return len(commands) == 2 }, time.Second, 5*time.Millisecond)
		require.Never(t, func() bool { return len(commands) > 2 }, 400*time.Millisecond, 5*time.Millisecond)
	})

	t.Run("a deferred scan is retried until its pod can be found", func(t *testing.T) {
		defer func(delay time.Duration) { deferredScanRetryDelay = delay }(deferredScanRetryDelay)
		deferredScanRetryDelay = 50 * time.Millisecond

		cfg, err := config.LoadConfig("../configuration")
		require.NoError(t, err)
		cfg.ContainerProfileRescanInterval = 200 * time.Millisecond
		operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
		require.NoError(t, err)
		client := k8sfake.NewClientset(pod)
		wh := NewWatchHandler(operatorConfig, utils.NewK8sInterfaceFake(client), nil, nil)

		events := make(chan watch.Event)
		commands := make(chan *apis.Command, 4)
		go wh.HandleContainerProfileEvents(&CooldownQueue{ResultChan: events}, commands, make(chan error, 1))
		defer close(events)

		events <- added(profile("1", helpersv1.Partial))
		require.Eventually(t, func() bool { return len(commands) == 1 }, 5*time.Second, 5*time.Millisecond)
		require.NoError(t, client.CoreV1().Pods(pod.Namespace).Delete(context.Background(), pod.Name, metav1.DeleteOptions{}))
		events <- added(profile("2", helpersv1.Partial))
		// the interval and at least one failed attempt pass with no pod
		require.Never(t, func() bool { return len(commands) > 1 }, 400*time.Millisecond, 10*time.Millisecond)
		_, err = client.CoreV1().Pods(pod.Namespace).Create(context.Background(), pod.DeepCopy(), metav1.CreateOptions{})
		require.NoError(t, err)
		require.Eventually(t, func() bool { return len(commands) == 2 }, 10*time.Second, 10*time.Millisecond)
	})

	t.Run("a deleted profile drops its pending retry", func(t *testing.T) {
		defer func(delay time.Duration) { deferredScanRetryDelay = delay }(deferredScanRetryDelay)
		deferredScanRetryDelay = 300 * time.Millisecond

		cfg, err := config.LoadConfig("../configuration")
		require.NoError(t, err)
		cfg.ContainerProfileRescanInterval = 100 * time.Millisecond
		operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
		require.NoError(t, err)
		client := k8sfake.NewClientset(pod)
		wh := NewWatchHandler(operatorConfig, utils.NewK8sInterfaceFake(client), nil, nil)

		events := make(chan watch.Event)
		commands := make(chan *apis.Command, 4)
		go wh.HandleContainerProfileEvents(&CooldownQueue{ResultChan: events}, commands, make(chan error, 1))
		defer close(events)

		events <- added(profile("1", helpersv1.Partial))
		require.Eventually(t, func() bool { return len(commands) == 1 }, 5*time.Second, 5*time.Millisecond)
		require.NoError(t, client.CoreV1().Pods(pod.Namespace).Delete(context.Background(), pod.Name, metav1.DeleteOptions{}))
		events <- added(profile("2", helpersv1.Partial))
		// the deferred scan comes due with no pod (at most 110ms) and waits 300ms for its retry
		time.Sleep(200 * time.Millisecond)
		events <- watch.Event{Type: watch.Deleted, Object: profile("2", helpersv1.Partial)}
		_, err = client.CoreV1().Pods(pod.Namespace).Create(context.Background(), pod.DeepCopy(), metav1.CreateOptions{})
		require.NoError(t, err)
		require.Never(t, func() bool { return len(commands) > 1 }, time.Second, 10*time.Millisecond)
	})

	t.Run("a deleted profile drops its deferred scan", func(t *testing.T) {
		events := make(chan watch.Event)
		commands := make(chan *apis.Command, 4)
		go newHandler(t, 200*time.Millisecond).HandleContainerProfileEvents(&CooldownQueue{ResultChan: events}, commands, make(chan error, 1))
		defer close(events)

		events <- added(profile("1", helpersv1.Partial))
		events <- added(profile("2", helpersv1.Partial))
		events <- watch.Event{Type: watch.Deleted, Object: profile("2", helpersv1.Partial)}
		require.Never(t, func() bool { return len(commands) > 1 }, 500*time.Millisecond, 10*time.Millisecond)
		require.Len(t, commands, 1)
	})
}

// With the default configuration, three updates of one profile in a row are one scan now;
// the latest update is scanned later, when the rescan interval ends.
func TestHandleContainerProfileEvents_DefaultIntervalCoalescesUpdates(t *testing.T) {
	cfg, err := config.LoadConfig("../configuration")
	require.NoError(t, err)
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
	require.NoError(t, err)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"}}
	wh := NewWatchHandler(operatorConfig, utils.NewK8sInterfaceFake(k8sfake.NewClientset(pod)), nil, nil)

	events := make(chan watch.Event, 3)
	for _, version := range []string{"1", "2", "3"} {
		events <- watch.Event{Type: watch.Modified, Object: &spdxv1beta1.ContainerProfile{ObjectMeta: metav1.ObjectMeta{
			Name: "pod-web", Namespace: pod.Namespace, UID: "original", ResourceVersion: version,
			Annotations: map[string]string{
				helpersv1.InstanceIDMetadataKey: "instance",
				helpersv1.WlidMetadataKey:       "wlid://cluster-test/namespace-default/pod-web",
				helpersv1.StatusMetadataKey:     helpersv1.Completed,
				helpersv1.CompletionMetadataKey: helpersv1.Partial,
			},
			Labels: map[string]string{
				helpersv1.RelatedKindMetadataKey: "Pod",
				helpersv1.RelatedNameMetadataKey: pod.Name,
			},
		}}}
	}
	close(events)
	commands := make(chan *apis.Command, 3)
	wh.HandleContainerProfileEvents(&CooldownQueue{ResultChan: events}, commands, make(chan error, 1))
	t.Logf("3 updates of one profile produced %d scan command(s)", len(commands))
	require.Len(t, commands, 1)
}

func TestContainerProfileWatchStopsOnContextCancel(t *testing.T) {
	storageClient := kssfake.NewSimpleClientset()
	fakeWatcher := watch.NewFake()
	watchStarted := make(chan struct{})
	storageClient.PrependWatchReactor("containerprofiles", func(action k8stesting.Action) (bool, watch.Interface, error) {
		close(watchStarted)
		return true, fakeWatcher, nil
	})

	wh := &WatchHandler{
		storageClient: storageClient,
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		wh.ContainerProfileWatch(ctx, nil)
	}()

	select {
	case <-watchStarted:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("timed out waiting for ContainerProfile watch to start")
	}

	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ContainerProfileWatch did not exit after context cancellation")
	}

	assert.True(t, fakeWatcher.IsStopped(), "expected container profile watcher to be stopped on context cancellation")
}

func TestContainerProfileWatch_ContextCancellationDuringRetry(t *testing.T) {
	cfg, err := config.LoadConfig("../configuration")
	require.NoError(t, err)
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
	require.NoError(t, err)

	k8sAPI := &k8sinterface.KubernetesApi{
		KubernetesClient: k8sfake.NewClientset(),
		DynamicClient:    dynamicfake.NewSimpleDynamicClient(runtime.NewScheme()),
	}
	storageClient := kssfake.NewClientset()

	watchAttempted := make(chan struct{})
	storageClient.PrependWatchReactor("containerprofiles", func(action k8stesting.Action) (bool, watch.Interface, error) {
		select {
		case <-watchAttempted:
		default:
			close(watchAttempted)
		}
		return true, nil, errors.New("watch failed")
	})

	wh := NewWatchHandler(operatorConfig, k8sAPI, storageClient, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		wh.ContainerProfileWatch(ctx, nil)
	}()

	select {
	case <-watchAttempted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ContainerProfileWatch to attempt watch")
	}

	// Give the loop a moment to enter notifyWatcherDown backoff sleep.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("ContainerProfileWatch did not exit promptly during retry backoff")
	}
}

func TestContainerProfileWatch_ContextCancellationWithSaturatedPool(t *testing.T) {
	origExpiration := containerProfileCooldownExpiration
	origInterval := containerProfileCooldownInterval
	containerProfileCooldownExpiration = 10 * time.Millisecond
	containerProfileCooldownInterval = 10 * time.Millisecond
	t.Cleanup(func() {
		containerProfileCooldownExpiration = origExpiration
		containerProfileCooldownInterval = origInterval
	})

	cfg, err := config.LoadConfig("../configuration")
	require.NoError(t, err)
	operatorConfig, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, cfg)
	require.NoError(t, err)

	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"}}
	k8sClient := k8sfake.NewClientset(pod)
	podGetCalled := make(chan struct{})
	k8sClient.PrependReactor("get", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		select {
		case <-podGetCalled:
		default:
			close(podGetCalled)
		}
		return false, nil, nil
	})
	k8sAPI := &k8sinterface.KubernetesApi{
		KubernetesClient: k8sClient,
		DynamicClient:    dynamicfake.NewSimpleDynamicClient(runtime.NewScheme()),
	}
	storageClient := kssfake.NewClientset()

	watcher := watch.NewFake()
	watchStarted := make(chan struct{})
	storageClient.PrependWatchReactor("containerprofiles", func(action k8stesting.Action) (bool, watch.Interface, error) {
		close(watchStarted)
		return true, watcher, nil
	})

	workerStarted := make(chan struct{})
	releaseWorker := make(chan struct{})
	var canceledJobExecuted atomic.Bool
	pool, err := ants.NewPoolWithFunc(1, func(i interface{}) {
		if j, ok := i.(utils.Job); ok && j.Obj().Command != nil {
			canceledJobExecuted.Store(true)
			return
		}
		select {
		case <-workerStarted:
		default:
			close(workerStarted)
		}
		<-releaseWorker
	}, ants.WithNonblocking(true))
	require.NoError(t, err)
	defer pool.Release()

	// Saturate the single-worker pool before starting the watch.
	require.NoError(t, pool.Invoke(utils.Job{}))
	<-workerStarted

	wh := NewWatchHandler(operatorConfig, k8sAPI, storageClient, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		wh.ContainerProfileWatch(ctx, pool)
	}()

	select {
	case <-watchStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ContainerProfileWatch to start watcher")
	}

	profile := &spdxv1beta1.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pod-web",
			Namespace: "default",
			Annotations: map[string]string{
				helpersv1.InstanceIDMetadataKey: "apiVersion-v1/namespace-default/kind-Pod/name-web",
				helpersv1.WlidMetadataKey:       "wlid://cluster-test/namespace-default/pod-web",
				helpersv1.CompletionMetadataKey: helpersv1.Full,
				helpersv1.StatusMetadataKey:     helpersv1.Learning,
			},
			Labels: map[string]string{
				helpersv1.RelatedKindMetadataKey: "Pod",
				helpersv1.RelatedNameMetadataKey: pod.Name,
			},
		},
	}
	watcher.Add(profile)

	// Wait until the profile passes filtering and reaches command admission.
	select {
	case <-podGetCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ContainerProfileWatch to process profile")
	}

	// Ensure ContainerProfileWatch is waiting on the saturated pool rather than exiting early.
	select {
	case <-done:
		t.Fatal("ContainerProfileWatch exited before context cancellation")
	case <-time.After(30 * time.Millisecond):
	}

	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ContainerProfileWatch did not exit after context cancellation while worker pool was saturated")
	}

	assert.True(t, watcher.IsStopped(), "expected active watcher to be stopped on context cancellation")

	// Release the busy worker and verify the canceled admission was withdrawn and never runs.
	close(releaseWorker)
	require.Eventually(t, func() bool {
		return pool.Running() == 0
	}, 2*time.Second, 10*time.Millisecond)
	assert.False(t, canceledJobExecuted.Load(), "canceled job should not be submitted after capacity returns")
}

func TestHandleContainerProfileEventsStopsOnContextCancelWhenSendBlocked(t *testing.T) {
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{})
	require.NoError(t, err)
	wh := &WatchHandler{
		cfg:    cfg,
		k8sAPI: utils.NewK8sInterfaceFake(k8sfake.NewClientset()),
	}

	profile := hostContainerProfile("worker-1")
	_, err = wh.k8sAPI.KubernetesClient.CoreV1().Nodes().Create(context.Background(), &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	t.Run("blocked command send", func(t *testing.T) {
		events := make(chan watch.Event)
		cmdCh := make(chan *apis.Command) // unbuffered, no receiver
		errCh := make(chan error)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			wh.handleContainerProfileEvents(ctx, &CooldownQueue{ResultChan: events}, cmdCh, errCh)
		}()

		// Hand off synchronously via the unbuffered events channel so cancel() cannot
		// fire before the handler reads the event and enters the send path.
		events <- watch.Event{Type: watch.Added, Object: profile}
		time.Sleep(10 * time.Millisecond)
		cancel()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("handleContainerProfileEvents remained blocked on command send after context cancellation")
		}
	})

	t.Run("blocked error send", func(t *testing.T) {
		events := make(chan watch.Event)
		cmdCh := make(chan *apis.Command)
		errCh := make(chan error) // unbuffered, no receiver

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			wh.handleContainerProfileEvents(ctx, &CooldownQueue{ResultChan: events}, cmdCh, errCh)
		}()

		// Hand off synchronously via the unbuffered events channel so cancel() cannot
		// fire before the handler reads the event and enters the error send path.
		events <- watch.Event{Type: watch.Added, Object: &corev1.Pod{}}
		time.Sleep(10 * time.Millisecond)
		cancel()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("handleContainerProfileEvents remained blocked on error send after context cancellation")
		}
	})
}

type blockingNodeLookupClient struct {
	kubernetes.Interface
	core typedcorev1.CoreV1Interface
}

func (c *blockingNodeLookupClient) CoreV1() typedcorev1.CoreV1Interface {
	return c.core
}

type blockingCoreV1 struct {
	typedcorev1.CoreV1Interface
	nodes typedcorev1.NodeInterface
}

func (c *blockingCoreV1) Nodes() typedcorev1.NodeInterface {
	return c.nodes
}

type blockingNodes struct {
	typedcorev1.NodeInterface
	started chan struct{}
}

func (n *blockingNodes) Get(ctx context.Context, _ string, _ metav1.GetOptions) (*corev1.Node, error) {
	select {
	case <-n.started:
	default:
		close(n.started)
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestHandleContainerProfileEventsStopsOnContextCancelDuringInFlightLookup(t *testing.T) {
	cfg, err := config.NewOperatorConfig(config.CapabilitiesConfig{}, utilsmetadata.ClusterConfig{}, &beUtils.Credentials{}, config.Config{
		SkipProfilesWithoutInstances: true,
	})
	require.NoError(t, err)

	baseClient := k8sfake.NewClientset()
	lookupStarted := make(chan struct{})
	client := &blockingNodeLookupClient{
		Interface: baseClient,
		core: &blockingCoreV1{
			CoreV1Interface: baseClient.CoreV1(),
			nodes: &blockingNodes{
				NodeInterface: baseClient.CoreV1().Nodes(),
				started:       lookupStarted,
			},
		},
	}

	wh := &WatchHandler{
		cfg:    cfg,
		k8sAPI: utils.NewK8sInterfaceFake(client),
	}

	events := make(chan watch.Event, 1)
	events <- watch.Event{Type: watch.Added, Object: hostContainerProfile("worker-1")}
	cmdCh := make(chan *apis.Command, 1)
	errCh := make(chan error, 1)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		wh.handleContainerProfileEvents(ctx, &CooldownQueue{ResultChan: events}, cmdCh, errCh)
	}()

	select {
	case <-lookupStarted:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("timed out waiting for in-flight node lookup")
	}

	cancel()
	close(events)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleContainerProfileEvents remained blocked on in-flight lookup after context cancellation")
	}
}
