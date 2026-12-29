package delivery

import (
	"context"
	"sync"

	"github.com/cooloo9871/K8s_Sentinel/internal/eventqueue"
)

// Outbox sends messages on to destinations that may be slow or gone: a
// webhook, a syslog server.
//
// Each destination has its own queue and is sent its messages one at a time,
// in order. So one that does not answer holds up its own messages and no
// others, and never whoever put them: Put returns at once. What waits for a
// destination is bounded, and warnings are given up before criticals (see
// eventqueue.Queue).
type Outbox[T any] struct {
	max  int
	send func(ctx context.Context, dest string, item T)

	mu sync.Mutex
	// The destinations something waits for or is being sent to.
	queues map[string]*eventqueue.Queue[T]
	ctx    context.Context // nil until Start
}

// NewOutbox returns an outbox in which up to max bytes wait for each
// destination, and send is what delivers one message.
func NewOutbox[T any](max int, send func(ctx context.Context, dest string, item T)) *Outbox[T] {
	return &Outbox[T]{max: max, send: send, queues: make(map[string]*eventqueue.Queue[T])}
}

// Start begins sending, until ctx ends. What was put before waits for it.
func (o *Outbox[T]) Start(ctx context.Context) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ctx = ctx
	for dest, q := range o.queues {
		go o.run(dest, q)
	}
}

// Put queues a message of about size bytes for a destination and returns what
// was given up for want of room: the message itself, or warnings that waited.
func (o *Outbox[T]) Put(dest string, item T, critical bool, size int) (givenUp []T) {
	o.mu.Lock()
	defer o.mu.Unlock()
	q := o.queues[dest]
	if q == nil {
		q = eventqueue.New[T](o.max)
		o.queues[dest] = q
		if o.ctx != nil {
			go o.run(dest, q)
		}
	}
	return q.Push(item, critical, size)
}

// run sends what waits for one destination and ends when nothing does.
func (o *Outbox[T]) run(dest string, q *eventqueue.Queue[T]) {
	for o.ctx.Err() == nil {
		o.mu.Lock()
		item, ok := q.TryPop()
		if !ok {
			delete(o.queues, dest)
		}
		o.mu.Unlock()
		if !ok {
			return
		}
		o.send(o.ctx, dest, item)
	}
}
