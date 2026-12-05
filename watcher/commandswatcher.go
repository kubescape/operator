package watcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/armosec/armoapi-go/apis"
	"github.com/cenkalti/backoff/v4"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/google/uuid"
	"github.com/kubescape/backend/pkg/command"
	"github.com/kubescape/backend/pkg/command/types/v1alpha1"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/operator/config"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/pager"
)

const minOperatorCommandAge = 30 * time.Minute

type CommandWatchHandler struct {
	k8sAPI           *k8sinterface.KubernetesApi
	eventQueue       *CooldownQueue
	commandReceivers mapset.Set[chan v1alpha1.OperatorCommand]
	config           config.IConfig
	newBackOff       func() backoff.BackOff
}

func NewCommandWatchHandler(k8sAPI *k8sinterface.KubernetesApi, config config.IConfig) *CommandWatchHandler {
	return &CommandWatchHandler{
		k8sAPI:           k8sAPI,
		eventQueue:       NewCooldownQueue(),
		commandReceivers: mapset.NewSet[chan v1alpha1.OperatorCommand](),
		config:           config,
		newBackOff:       newBackOff,
	}
}

func (cwh *CommandWatchHandler) RegisterForCommands(receiver chan v1alpha1.OperatorCommand) {
	cwh.commandReceivers.Add(receiver)
}

// CommandWatch lists and watches OperatorCommands and handles them until ctx is
// canceled. It returns once the watch has stopped, after closing the event queue.
func (cwh *CommandWatchHandler) CommandWatch(ctx context.Context) {
	logger.L().Info("start watching CommandWatchHandler")
	// list commands and add them to the queue, this is for the commands that were created before the watch started
	cwh.listCommands(ctx)
	// start watching
	watchCtx, cancelWatch := context.WithCancel(ctx)
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		cwh.watchRetry(watchCtx)
	}()
	// Whichever way the loop ends, stop the watch before waiting for it, so an
	// idle watch or a backoff wait cannot keep CommandWatch from returning.
	defer func() {
		cancelWatch()
		cwh.eventQueue.Stop()
		<-watchDone
	}()

	// process events
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-cwh.eventQueue.ResultChan:
			if !ok {
				return
			}
			switch event.Type {
			case watch.Added:
				cwh.addHandler(ctx, event.Object)
			}
		}
	}
}

func (cwh *CommandWatchHandler) listCommands(ctx context.Context) {
	if err := pager.New(func(ctx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
		return cwh.k8sAPI.GetDynamicClient().Resource(v1alpha1.SchemaGroupVersionResource).Namespace(cwh.config.Namespace()).List(ctx, opts)
	}).EachListItem(ctx, metav1.ListOptions{
		LabelSelector: fmt.Sprintf("%s=%s", command.OperatorCommandAppNameLabelKey, "operator"),
	}, func(obj runtime.Object) error {
		cwh.eventQueue.Enqueue(watch.Event{
			Type:   watch.Added,
			Object: obj,
		})
		return nil
	}); err != nil && ctx.Err() == nil {
		logger.L().Ctx(ctx).Error("failed add list of commands", helpers.Error(err))
	}
}

// watchRetry watches OperatorCommands and reconnects with backoff until ctx is
// canceled or the event queue is closed.
func (cwh *CommandWatchHandler) watchRetry(ctx context.Context) {
	watchOpts := metav1.ListOptions{
		Watch:         true,
		LabelSelector: fmt.Sprintf("%s=%s", command.OperatorCommandAppNameLabelKey, "operator"),
	}
	if err := backoff.RetryNotify(func() error {
		watcher, err := cwh.k8sAPI.GetDynamicClient().Resource(v1alpha1.SchemaGroupVersionResource).Namespace(cwh.config.Namespace()).Watch(ctx, watchOpts)
		if err != nil {
			if ctx.Err() != nil {
				return backoff.Permanent(ctx.Err())
			}
			DropGoneVersion(&watchOpts, err)
			return fmt.Errorf("failed to get commands watcher: %w", err)
		}
		defer watcher.Stop()
		for {
			var event watch.Event
			var chanActive bool
			select {
			case <-ctx.Done():
				return backoff.Permanent(ctx.Err())
			case event, chanActive = <-watcher.ResultChan():
			}
			ResumeFrom(&watchOpts, event)
			if cwh.eventQueue.Closed() {
				return backoff.Permanent(errors.New("event queue closed"))
			}
			if !chanActive {
				// channel closed, retry
				return errWatchClosed
			}
			if event.Type == watch.Error {
				return fmt.Errorf("watch error: %s", event.Object)
			}
			cwh.eventQueue.Enqueue(event)
		}
	}, backoff.WithContext(cwh.newBackOff(), ctx), func(err error, d time.Duration) {
		if !errors.Is(err, errWatchClosed) {
			logger.L().Ctx(ctx).Warning("watch", helpers.Error(err),
				helpers.String("resource", "commands"),
				helpers.String("retry in", d.String()))
		}
	}); err != nil && ctx.Err() == nil && !cwh.eventQueue.Closed() {
		logger.L().Ctx(ctx).Fatal("giving up watch", helpers.Error(err),
			helpers.String("resource", "commands"))
	}
}

// AddHandler delivers a new OperatorCommand to every registered receiver.
func (cwh *CommandWatchHandler) AddHandler(obj runtime.Object) {
	cwh.addHandler(context.Background(), obj)
}

// addHandler delivers a new OperatorCommand to every registered receiver, and
// gives up when ctx is canceled, since a receiver stops reading at shutdown. The
// undelivered command stays in the cluster without a completed status, so the
// list at the next start dispatches it again while it is recent enough.
func (cwh *CommandWatchHandler) addHandler(ctx context.Context, obj runtime.Object) {
	if un, ok := obj.(*unstructured.Unstructured); ok {
		// Convert the unstructured object to a typed object.
		cmd, err := ConvertUnstructuredToOperatorCommand(un)
		if err != nil {
			logger.L().Error("Failed to convert unstructured object to OperatorCommand", helpers.Error(err))
			return
		}

		// Skip the command if it is older than the creation threshold
		if cmd.CreationTimestamp.Time.Before(time.Now().Add(-minOperatorCommandAge)) && !isRecoverablePendingScan(cmd) {
			logger.L().Info("Skipping old OperatorCommand", helpers.String("command", cmd.Name), helpers.String("GUID", cmd.Spec.GUID), helpers.String("CreationTimestamp", cmd.CreationTimestamp.String()))
			return
		}

		// Skip the command if it has already been processed.
		if cmd.Status.Completed {
			logger.L().Info("Command has already been processed, skipping.", helpers.String("command", cmd.Name))
			return
		}

		for _, receiver := range cwh.commandReceivers.ToSlice() {
			select {
			case receiver <- *cmd:
			case <-ctx.Done():
				logger.L().Info("OperatorCommand not delivered, the watcher is stopping", helpers.String("command", cmd.Name))
				return
			}
		}
	}
}

func isRecoverablePendingScan(cmd *v1alpha1.OperatorCommand) bool {
	if !cmd.Status.Started || cmd.Status.Completed || cmd.Spec.CommandType != string(command.OperatorCommandTypeOperatorAPI) {
		return false
	}
	if _, err := uuid.Parse(string(cmd.Status.Payload)); err != nil {
		return false
	}
	var request apis.Command
	if err := json.Unmarshal(cmd.Spec.Body, &request); err != nil {
		return false
	}
	return request.CommandName == apis.TypeRunKubescape || request.CommandName == apis.TypeRunKubescapeJob
}

func ConvertUnstructuredToOperatorCommand(un *unstructured.Unstructured) (*v1alpha1.OperatorCommand, error) {
	cmd := &v1alpha1.OperatorCommand{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(un.Object, cmd); err != nil {
		return nil, err
	}

	return cmd, nil
}
