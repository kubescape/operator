package watcher

import (
	"errors"
	"strings"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/cooldownqueue"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
)

const (
	defaultExpiration = 5 * time.Second
	evictionInterval  = 1 * time.Second
)

// CooldownQueue wraps node-agent's generic CooldownQueue for watch.Event.
// It maintains the same API as the previous implementation for backward compatibility.
type CooldownQueue struct {
	queue      *cooldownqueue.CooldownQueue[watch.Event]
	ResultChan <-chan watch.Event
}

// NewCooldownQueue returns a new Cooldown Queue with default parameters.
func NewCooldownQueue() *CooldownQueue {
	return NewCooldownQueueWithParams(defaultExpiration, evictionInterval)
}

// NewCooldownQueueWithParams returns a new Cooldown Queue with custom parameters.
func NewCooldownQueueWithParams(expiration, interval time.Duration) *CooldownQueue {
	q := cooldownqueue.NewCooldownQueue[watch.Event](expiration, interval)
	return &CooldownQueue{
		queue:      q,
		ResultChan: q.ResultChan(),
	}
}

// makeEventKey creates a unique key for an event from a watcher.
func makeEventKey(e watch.Event) (string, error) {
	gvk := e.Object.GetObjectKind().GroupVersionKind()
	meta, ok := e.Object.(metav1.Object)
	if !ok {
		return "", errors.New("object does not implement metav1.Object")
	}
	return strings.Join([]string{gvk.Group, gvk.Version, gvk.Kind, meta.GetNamespace(), meta.GetName()}, "/"), nil
}

// Closed returns true if the queue has been stopped.
func (q *CooldownQueue) Closed() bool {
	return q.queue.Closed()
}

// Enqueue enqueues an event in the Cooldown Queue.
func (q *CooldownQueue) Enqueue(e watch.Event) {
	eventKey, err := makeEventKey(e)
	if err != nil {
		logger.L().Warning("failed to create event key, dropping event", helpers.Error(err), helpers.String("eventType", string(e.Type)))
		return
	}
	q.queue.Enqueue(e, eventKey)
}

// Stop signals the queue to shut down.
func (q *CooldownQueue) Stop() {
	q.queue.Stop()
}