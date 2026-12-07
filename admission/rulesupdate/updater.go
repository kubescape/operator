package rulesupdate

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/kubescape/backend/pkg/command/types/v1alpha1"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

const (
	OperatorCommandTypeRuntimeUpdateRules = "RuntimeUpdateRules"
	defaultUpdateInterval                 = 24 * time.Hour
	defaultCommandTimeout                 = 30 * time.Second
	updateRulesNamePrefix                 = "update-rules-"
	updateRulesLabelSelector              = "kubescape.io/app-name=node-agent,kubescape.io/node-name=operator"
)

type RulesUpdater struct {
	k8sClient      *k8sinterface.KubernetesApi
	interval       time.Duration
	commandTimeout time.Duration
	namespace      string
	ctx            context.Context
	cancel         context.CancelFunc
	mu             sync.Mutex
	started        bool
	wg             sync.WaitGroup
}

type RulesUpdaterConfig struct {
	Interval  time.Duration `mapstructure:"interval"`
	Namespace string        `mapstructure:"namespace"`
	Enabled   bool          `mapstructure:"enabled"`
	// ExcludeClusterObjects stops admission rules from being evaluated
	// against cluster-scoped objects while Enabled makes the admission
	// controller ignore rule bindings and run every rule.
	ExcludeClusterObjects bool `mapstructure:"excludeClusterObjects"`
}

func NewRulesUpdator(ctx context.Context, k8sClient *k8sinterface.KubernetesApi, config RulesUpdaterConfig) *RulesUpdater {
	ctx, cancel := context.WithCancel(ctx)
	interval := config.Interval
	if interval <= 0 {
		interval = defaultUpdateInterval
	}
	updater := &RulesUpdater{
		k8sClient:      k8sClient,
		interval:       interval,
		commandTimeout: defaultCommandTimeout,
		namespace:      config.Namespace,
		ctx:            ctx,
		cancel:         cancel,
	}

	return updater
}

// Stop cancels the updater context and waits for the background loop (including
// any in-flight SendUpdateRulesCommand call) to exit.
func (ru *RulesUpdater) Stop() {
	ru.mu.Lock()
	ru.cancel()
	ru.mu.Unlock()
	ru.wg.Wait()
}

// Start launches the periodic rules-update loop once. Subsequent calls or calls
// after Stop are no-ops.
func (ru *RulesUpdater) Start() {
	ru.mu.Lock()
	if ru.started || ru.ctx.Err() != nil {
		ru.mu.Unlock()
		return
	}
	ru.started = true
	ru.wg.Add(1)
	ru.mu.Unlock()

	logger.L().Info("rules updater started")
	interval := ru.interval
	if interval <= 0 {
		interval = defaultUpdateInterval
	}
	go func() {
		defer ru.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			if err := ru.SendUpdateRulesCommand(); err != nil {
				logger.L().Error("error sending update rules command", helpers.Error(err))
			}
			select {
			case <-ru.ctx.Done():
				logger.L().Info("rules updater stopped")
				return
			case <-ticker.C:
				// continue loop
			}
		}
	}()
}

// SendUpdateRulesCommand cleans up completed update-rules OperatorCommands from
// previous cycles (best-effort) and creates a new RuntimeUpdateRules command
// with a bounded per-call timeout.
func (ru *RulesUpdater) SendUpdateRulesCommand() error {
	if ru.k8sClient == nil || ru.k8sClient.GetDynamicClient() == nil {
		return fmt.Errorf("kubernetes dynamic client is not initialized")
	}

	timeout := ru.commandTimeout
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	cleanupCtx, cleanupCancel := context.WithTimeout(ru.ctx, timeout)
	ru.cleanupCompletedCommands(cleanupCtx)
	cleanupCancel()

	ctx, cancel := context.WithTimeout(ru.ctx, timeout)
	defer cancel()

	logger.L().Debug("sending update rules command")
	cmd := &v1alpha1.OperatorCommand{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "kubescape.io/v1alpha1",
			Kind:       "OperatorCommand",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s%s", updateRulesNamePrefix, uuid.New().String()[:8]),
			Namespace: ru.namespace,
			Labels: map[string]string{
				"kubescape.io/app-name":  "node-agent",
				"kubescape.io/node-name": "operator",
			},
		},
		Spec: v1alpha1.OperatorCommandSpec{
			GUID:           uuid.New().String(),
			CommandType:    OperatorCommandTypeRuntimeUpdateRules,
			CommandVersion: "v1",
		},
	}

	un, err := runtime.DefaultUnstructuredConverter.ToUnstructured(cmd)
	if err != nil {
		return fmt.Errorf("error converting OperatorCommand to unstructured: %v", err)
	}

	_, err = ru.k8sClient.GetDynamicClient().Resource(v1alpha1.SchemaGroupVersionResource).Namespace(ru.namespace).Create(
		ctx,
		&unstructured.Unstructured{Object: un},
		metav1.CreateOptions{},
	)
	if err != nil {
		return fmt.Errorf("error creating OperatorCommand: %v", err)
	}

	logger.L().Debug("update rules command sent")
	return nil
}

// cleanupCompletedCommands removes completed RuntimeUpdateRules OperatorCommands
// created by RulesUpdater so periodic ticks do not accumulate stale CRDs.
// Errors are logged and ignored so cleanup never blocks issuing a new update.
func (ru *RulesUpdater) cleanupCompletedCommands(ctx context.Context) {
	client := ru.k8sClient.GetDynamicClient().Resource(v1alpha1.SchemaGroupVersionResource).Namespace(ru.namespace)
	list, err := client.List(ctx, metav1.ListOptions{LabelSelector: updateRulesLabelSelector})
	if err != nil {
		logger.L().Warning("failed to list completed update-rules commands for cleanup", helpers.Error(err))
		return
	}

	for i := range list.Items {
		item := &list.Items[i]
		if !strings.HasPrefix(item.GetName(), updateRulesNamePrefix) {
			continue
		}
		var existing v1alpha1.OperatorCommand
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &existing); err != nil {
			continue
		}
		if existing.Spec.CommandType != OperatorCommandTypeRuntimeUpdateRules || !existing.Status.Completed {
			continue
		}
		if err := client.Delete(ctx, item.GetName(), metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			logger.L().Warning("failed to delete completed update-rules command",
				helpers.String("name", item.GetName()),
				helpers.Error(err))
		}
	}
}
