package handler

import (
	"bytes"
	"context"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
)

// A list of everything in the cluster is built in memory, from what the
// cluster answers, and written from memory. With a few megabytes of policies
// one such answer costs some twenty megabytes while it is built, and one
// view-only account that asked for sixteen at once had the Pod killed for the
// memory. So the lists that grow with the cluster are answered through here.
//
// An account has one of them under way at a time, and its others wait. Few
// are built at once, and one that was large the last time is built alone.
// What is built is kept only as the bytes of the answer, and the answers
// being written out, to readers who may be slow, have a sum they stay under.
// An account that manages the system waits ahead of the others for its turn
// to build, and for as long as it takes; part of the sum is kept for such
// accounts. It does not build beside a large list that is being built: two
// of those at once are what the memory does not hold.
//
// One thing can be as large as a list, a policy of half a megabyte, and is
// answered through here as well.
const (
	// The turns to build. A list takes one, two when its last answer was
	// over listMiddling, all of them when it was over listLarge or there has
	// been none yet.
	listTurns    = 4
	listMiddling = 256 << 10
	listLarge    = 1 << 20
	// The sum of the answers being written, and how much of it accounts that
	// do not manage the system may take. An answer larger than what is left
	// goes out when it is the only one.
	listBytes         = 32 << 20
	listBytesOrdinary = 24 << 20
	// How many requests of one account may wait behind its one.
	listWaiting = 16
)

// How long a request waits for its turn before it is told to come back.
var listWait = 20 * time.Second

var lists = newListGate()

type listGate struct {
	mu      sync.Mutex
	changed *sync.Cond
	busy    map[string]bool // accounts with one under way
	waiting map[string]int  // requests waiting, by account
	turns   int             // turns to build that are taken
	ahead   int             // accounts that manage the system, waiting to build
	out     int             // bytes of answers being written
	outs    int             // answers being written
	last    map[string]int  // by route: the size of its last answer
}

func newListGate() *listGate {
	g := &listGate{busy: map[string]bool{}, waiting: map[string]int{}, last: map[string]int{}}
	g.changed = sync.NewCond(&g.mu)
	return g
}

// until waits, with the lock held, for ok to be true; false when the request
// is over first.
func (g *listGate) until(ctx context.Context, ok func() bool) bool {
	for !ok() {
		if ctx.Err() != nil {
			return false
		}
		g.changed.Wait()
	}
	return true
}

// held keeps what a handler writes, for the gate to send when it is built.
type held struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (h *held) Header() http.Header         { return h.header }
func (h *held) WriteHeader(status int)      { h.status = status }
func (h *held) Write(p []byte) (int, error) { return h.body.Write(p) }

// bounded answers a list, or one thing of any size, through the gate.
func bounded(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g, user, first := lists, usernameFromCtx(r), administers(r)
		route := chi.RouteContext(r.Context()).RoutePattern()
		// An account that manages the system waits for as long as it asks:
		// a list that takes longer to build than the others may wait is
		// still its to read, next after the one being built.
		waiting := func() (context.Context, func()) {
			ctx, cancel := r.Context(), context.CancelFunc(func() {})
			if !first {
				ctx, cancel = context.WithTimeout(ctx, listWait)
			}
			stop := context.AfterFunc(ctx, func() {
				g.mu.Lock()
				defer g.mu.Unlock()
				g.changed.Broadcast()
			})
			return ctx, func() { stop(); cancel() }
		}
		refuse := func(status int, msg string) {
			w.Header().Set("Retry-After", "5")
			writeError(w, status, msg)
		}

		ctx, done := waiting()
		g.mu.Lock()
		if g.waiting[user] >= listWaiting {
			g.mu.Unlock()
			done()
			refuse(http.StatusTooManyRequests, "Sentinel is busy: this account has too many requests for lists waiting. Try again shortly.")
			return
		}
		g.waiting[user]++
		mine := g.until(ctx, func() bool { return !g.busy[user] })
		if g.waiting[user]--; g.waiting[user] <= 0 {
			delete(g.waiting, user)
		}
		if !mine {
			g.mu.Unlock()
			done()
			refuse(http.StatusServiceUnavailable, "Sentinel is busy with this account's other lists. Try again shortly.")
			return
		}
		g.busy[user] = true
		defer func() {
			g.mu.Lock()
			delete(g.busy, user)
			g.changed.Broadcast()
			g.mu.Unlock()
		}()

		// Its turn to build.
		// One that has not been answered since Sentinel started may be of
		// any size, and is built alone.
		need := 1
		if size, known := g.last[route]; size > listLarge || !known {
			need = listTurns
		} else if size > listMiddling {
			need = 2
		}
		if first {
			g.ahead++
		}
		built := g.until(ctx, func() bool { return g.turns+need <= listTurns && (first || g.ahead == 0) })
		if first {
			g.ahead--
			g.changed.Broadcast()
		}
		done()
		if !built {
			g.mu.Unlock()
			refuse(http.StatusServiceUnavailable, "Sentinel is busy building lists. Try again shortly.")
			return
		}
		g.turns += need
		g.mu.Unlock()

		answer := &held{header: w.Header(), status: http.StatusOK}
		func() {
			defer func() {
				g.mu.Lock()
				g.turns -= need
				g.last[route] = answer.body.Len()
				g.changed.Broadcast()
				g.mu.Unlock()
			}()
			next(answer, r)
			if answer.body.Len() > listLarge {
				// What a large list was built from is given back before
				// the next is built on top of it: the two together are
				// what the Pod's memory does not hold.
				debug.FreeOSMemory()
			}
		}()

		// Its place among the answers being written.
		size, most := answer.body.Len(), listBytes
		if !first {
			most = listBytesOrdinary
		}
		ctx, done = waiting()
		g.mu.Lock()
		room := g.until(ctx, func() bool { return g.out+size <= most || g.outs == 0 })
		done()
		if !room {
			g.mu.Unlock()
			answer.body.Reset()
			refuse(http.StatusServiceUnavailable, "Sentinel is busy sending lists. Try again shortly.")
			return
		}
		g.out += size
		g.outs++
		g.mu.Unlock()
		defer func() {
			g.mu.Lock()
			g.out -= size
			g.outs--
			g.changed.Broadcast()
			g.mu.Unlock()
		}()
		w.WriteHeader(answer.status)
		_, _ = w.Write(answer.body.Bytes())
	}
}
