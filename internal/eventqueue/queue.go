// Package eventqueue holds events between where they arrive and something
// that takes them one at a time: the Security Events store, a webhook, a
// syslog server.
package eventqueue

import (
	"context"
	"sync"
)

// Queue is events waiting in the order they arrived, up to a number of bytes.
//
// When that is reached warnings are given up for criticals: a new warning is
// not taken, and a new critical takes the room of the oldest warnings waiting.
// A critical is given up only when nothing but criticals waits. Nothing waits
// to get in: Push returns at once, with what was given up.
type Queue[T any] struct {
	max int

	mu                  sync.Mutex
	criticals, warnings fifo[T]
	seq                 uint64
	bytes               int
	// Holds one token while something may be waiting, for Pop to wait on.
	wake chan struct{}
}

type waiting[T any] struct {
	item T
	seq  uint64
	size int
}

// fifo is a queue in a slice: taken from the head, which is cut off when it
// is most of the slice.
type fifo[T any] struct {
	items []waiting[T]
	head  int
}

func (f *fifo[T]) len() int { return len(f.items) - f.head }

func (f *fifo[T]) pop() waiting[T] {
	w := f.items[f.head]
	f.items[f.head] = waiting[T]{}
	f.head++
	if f.head == len(f.items) {
		f.items, f.head = f.items[:0], 0
	} else if f.head >= 1024 && f.head*2 >= len(f.items) {
		n := copy(f.items, f.items[f.head:])
		clear(f.items[n:])
		f.items, f.head = f.items[:n], 0
	}
	return w
}

// New returns a queue in which up to max bytes wait.
func New[T any](max int) *Queue[T] {
	return &Queue[T]{max: max, wake: make(chan struct{}, 1)}
}

// Push takes an item of about size bytes, or gives up it or others for it, and
// returns what was given up.
func (q *Queue[T]) Push(item T, critical bool, size int) (givenUp []T) {
	w := waiting[T]{item: item, size: size}
	q.mu.Lock()
	if critical {
		for q.bytes+w.size > q.max && q.warnings.len() > 0 {
			old := q.warnings.pop()
			q.bytes -= old.size
			givenUp = append(givenUp, old.item)
		}
	}
	if q.bytes+w.size > q.max {
		givenUp = append(givenUp, item)
	} else {
		q.seq++
		w.seq = q.seq
		q.bytes += w.size
		if critical {
			q.criticals.items = append(q.criticals.items, w)
		} else {
			q.warnings.items = append(q.warnings.items, w)
		}
	}
	q.mu.Unlock()

	select {
	case q.wake <- struct{}{}:
	default:
	}
	return givenUp
}

// TryPop returns the item that has waited longest, if any waits.
func (q *Queue[T]) TryPop() (T, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	from := &q.criticals
	if q.criticals.len() == 0 || (q.warnings.len() > 0 && q.warnings.items[q.warnings.head].seq < q.criticals.items[q.criticals.head].seq) {
		from = &q.warnings
	}
	if from.len() == 0 {
		var none T
		return none, false
	}
	w := from.pop()
	q.bytes -= w.size
	return w.item, true
}

// Pop returns the item that has waited longest, waiting for one to arrive. It
// returns false when the context has ended and nothing waits.
func (q *Queue[T]) Pop(ctx context.Context) (T, bool) {
	for {
		if item, ok := q.TryPop(); ok {
			return item, true
		}
		select {
		case <-q.wake:
		case <-ctx.Done():
			return q.TryPop()
		}
	}
}

// Bytes is about how much waits.
func (q *Queue[T]) Bytes() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.bytes
}
