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

// Who is not refused a place among those that wait, and where the place is.
// Containing a pod cannot wait for others to stop asking, so it always gets a
// place. An account that manages the whole cluster gets one too, ahead of
// every account that does not: no number of other accounts, asking for the
// same thing over and over, can keep an administrator from it for longer than
// the one change that is being carried out.
const (
	waitsLikeAny = iota
	waitsAlways
	waitsAhead
)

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
	ahead  bool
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

// take waits for the turn of a key, and gives back how to give it up. rank is
// one of waitsLikeAny, waitsAlways and waitsAhead.
func (t *turns) take(ctx context.Context, key string, shared bool, rank int, wait time.Duration) (leave func(), ok bool) {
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
	if len(h.waiting) >= maxWaiting && rank == waitsLikeAny {
		t.mu.Unlock()
		return nil, false
	}
	w := &waiter{shared: shared, ahead: rank == waitsAhead, go_: make(chan struct{})}
	at := len(h.waiting)
	for w.ahead && at > 0 && !h.waiting[at-1].ahead {
		at--
	}
	h.waiting = append(h.waiting, nil)
	copy(h.waiting[at+1:], h.waiting[at:])
	h.waiting[at] = w
	t.pass(key, h) // one that shares, put ahead of one that does not, may go now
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

// inFlight is the requests that change something, or carry a body as one
// that does (a preview), each account has being served or waiting. A person
// and a script need a handful at most; past that the next is refused at once,
// so that no account can hold more than a handful of anything: turns, password
// checks, memory for bodies.
var inFlight = &flights{of: map[string][]*flight{}}

var maxInFlight = 4

// flight is one such request: the session it came with, and while its body is
// being read, how to stop reading it.
type flight struct {
	session string
	cut     func()
}

type flights struct {
	mu sync.Mutex
	of map[string][]*flight
}

// enter gives the request its place among the account's, or nil when the
// account has as many under way as it may.
func (f *flights) enter(user, session string) *flight {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.of[user]) >= maxInFlight {
		return nil
	}
	fl := &flight{session: session}
	f.of[user] = append(f.of[user], fl)
	return fl
}

func (f *flights) leave(user string, fl *flight) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, other := range f.of[user] {
		if other == fl {
			f.of[user] = append(f.of[user][:i], f.of[user][i+1:]...)
			break
		}
	}
	if len(f.of[user]) == 0 {
		delete(f.of, user)
	}
}

// reading says how to stop reading the request's body, and with nil that it
// has been read.
func (f *flights) reading(fl *flight, cut func()) {
	f.mu.Lock()
	fl.cut = cut
	f.mu.Unlock()
}

// ended is told that a session is over (with "", every session of the
// account): its password was set, it was deleted, it signed out. A request of
// that session whose body is still arriving is given up there and then, and
// its place with it; nobody is left holding an account's places with requests
// that are never sent to their end. One that has been read is carried out: it
// was sent while the session stood.
func (f *flights) ended(user, session string) {
	liveStreams.ended(user, session)
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, fl := range f.of[user] {
		if fl.cut != nil && (session == "" || fl.session == session) {
			fl.cut()
		}
	}
}
