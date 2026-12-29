package handler

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/eventloss"
)

// maxHeldAuditBytes is the room all audit requests under way have between
// them, for the event each is reading and the events each holds until its body
// has ended. A sender that opens many requests and ends none is held to it:
// thirty of them took the whole of 512Mi before.
//
// It is more than one request can hold, maxHeldAuditEvents events with every
// text at what is kept of it and an event of maxAuditEventBytes being read, so
// a request by itself always has room. Three API servers that send every batch
// they may at once, 400 events in each, hold a third of it.
const maxHeldAuditBytes = 32 << 20

var (
	auditRoom = newByteRoom(maxHeldAuditBytes)
	// How long a request waits for room, in all, before it is told to send
	// again.
	auditRoomWait = 2 * time.Second
	// How long a request's body may take. The API server gives its own
	// request up after 30 seconds.
	auditReadTime = 30 * time.Second
	// Requests told to send again, for the log: nothing of them is lost
	// unless their sender gives up.
	auditSentBack = eventloss.New("audit requests told to send again")

	errAuditNoRoom = errors.New("no room for what the audit requests under way hold")
)

// byteRoom is a number of bytes shared out among those who ask.
type byteRoom struct {
	mu    sync.Mutex
	free  int
	given chan struct{} // closed when bytes are given back
}

func newByteRoom(bytes int) *byteRoom {
	return &byteRoom{free: bytes, given: make(chan struct{})}
}

// take takes n bytes, waiting up to wait for others to give theirs back, and
// is false when there were not n by then or ctx ended first. left is what
// remains of wait.
func (b *byteRoom) take(ctx context.Context, n int, wait time.Duration) (ok bool, left time.Duration) {
	var late <-chan time.Time
	var since time.Time
	for {
		b.mu.Lock()
		if b.free >= n {
			b.free -= n
			b.mu.Unlock()
			if late != nil {
				wait -= time.Since(since)
			}
			return true, wait
		}
		given := b.given
		b.mu.Unlock()
		if late == nil {
			t := time.NewTimer(wait)
			defer t.Stop()
			late, since = t.C, time.Now()
		}
		select {
		case <-given:
		case <-late:
			return false, 0
		case <-ctx.Done():
			return false, 0
		}
	}
}

func (b *byteRoom) give(n int) {
	if n == 0 {
		return
	}
	b.mu.Lock()
	b.free += n
	close(b.given)
	b.given = make(chan struct{})
	b.mu.Unlock()
}

// heldBytes is about what an event that is held takes, once shortened.
func heldBytes(e admission.Event) int {
	return 256 + len(e.Message) + len(e.RawMessage) + len(e.Namespace) + len(e.InvolvedKind) + len(e.InvolvedName) +
		len(e.Resource) + len(e.Name) + len(e.Operation) + len(e.Username) + len(e.PolicyName) + len(e.BindingName)
}
