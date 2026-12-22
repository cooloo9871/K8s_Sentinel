package handler

import (
	"context"
	"strings"
	"sync"
	"time"
)

// changing gives each change its turn: a change to a thing and the writing of
// its entry are done before the next change to that thing is begun. So the
// entries about a thing are in the order the changes took effect, and each
// says the thing was, before, what the entry before it says it became.
//
// A turn is one thing's wherever a thing is known by one name to every route
// that changes it: an account, a role, a policy, a pod by its name, a rule or
// a registry by its ID. Changing one never waits for another. What changes
// every thing of a kind at once (all tracing policies to Monitoring) takes the
// turn of the whole kind, which
// waits for every thing of the kind and holds them all up. A setting that is
// one thing by itself has a turn by itself. A test changes nothing and takes
// no turn.
//
// This orders what is changed through this Sentinel. What something else
// changes in the cluster (kubectl, another replica) takes no turn here: see
// audit.Entry.ResourceVersion.
var changing = &turns{held: map[string]*turn{}}

// How long a change waits for its turn before it is refused instead. A change
// that hangs (a cluster that does not answer) holds up the next change to the
// same thing for this long and no longer.
var changeWait = 30 * time.Second

// How many changes wait for one turn. The next is refused at once: it would
// wait behind all of them, and whoever sent it is better told now.
var maxWaiting = 8

const stillChanging = "Another change to the same thing is still being carried out. Try again shortly."

type turns struct {
	mu   sync.Mutex
	held map[string]*turn
}

// turn is who has a thing, or a kind, and who waits for it, in the order they
// came. A kind is shared by the changes to its things and had alone by what
// changes all of them.
type turn struct {
	sharing int
	alone   bool
	waiting []*waiter
}

type waiter struct {
	shared bool
	go_    chan struct{}
}

func (h *turn) free(shared bool) bool { return !h.alone && (shared || h.sharing == 0) }

func (h *turn) give(shared bool) {
	if shared {
		h.sharing++
	} else {
		h.alone = true
	}
}

// take waits for the turn of a key, and gives back how to give it up. always
// is for what is never refused for the number that wait: see takesAway.
func (t *turns) take(ctx context.Context, key string, shared, always bool, wait time.Duration) (leave func(), ok bool) {
	t.mu.Lock()
	h := t.held[key]
	if h == nil {
		h = &turn{}
		t.held[key] = h
	}
	leave = func() {
		t.mu.Lock()
		if shared {
			h.sharing--
		} else {
			h.alone = false
		}
		t.pass(key, h)
		t.mu.Unlock()
	}
	if len(h.waiting) == 0 && h.free(shared) {
		h.give(shared)
		t.mu.Unlock()
		return leave, true
	}
	if len(h.waiting) >= maxWaiting && !always {
		t.mu.Unlock()
		return nil, false
	}
	w := &waiter{shared: shared, go_: make(chan struct{})}
	h.waiting = append(h.waiting, w)
	t.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-w.go_:
		return leave, true
	case <-ctx.Done():
	case <-timer.C:
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	select {
	case <-w.go_: // it came just as the wait ended
		return leave, true
	default:
	}
	for i, other := range h.waiting {
		if other == w {
			h.waiting = append(h.waiting[:i], h.waiting[i+1:]...)
			break
		}
	}
	t.pass(key, h)
	return nil, false
}

// pass gives the turn to who waits for it, in the order they came.
func (t *turns) pass(key string, h *turn) {
	for len(h.waiting) > 0 && h.free(h.waiting[0].shared) {
		w := h.waiting[0]
		h.waiting = h.waiting[1:]
		h.give(w.shared)
		close(w.go_)
	}
	if h.sharing == 0 && !h.alone && len(h.waiting) == 0 {
		delete(t.held, key)
	}
}

// thingKey is the turn of one thing of a kind. Names are compared as the
// stores compare them at their loosest (a role's is not case-sensitive).
func thingKey(kind, thing string) string { return kind + "\x00" + strings.ToLower(thing) }

// inFlight is how many requests that change something, or carry a body as one
// that does (a preview), each account has being served or waiting. A person and a script need a handful at most; past that
// the next is refused at once, so that no account can hold more than a handful
// of anything: turns, password checks, memory for bodies.
var inFlight = &flights{of: map[string]int{}}

var maxInFlight = 4

type flights struct {
	mu sync.Mutex
	of map[string]int
}

func (f *flights) enter(user string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.of[user] >= maxInFlight {
		return false
	}
	f.of[user]++
	return true
}

func (f *flights) leave(user string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.of[user]--; f.of[user] <= 0 {
		delete(f.of, user)
	}
}
