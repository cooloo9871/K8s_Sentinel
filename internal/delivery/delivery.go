// Package delivery keeps, for each place events are sent on to, whether they
// got there. A webhook that answers 404 or a syslog server that is gone fails
// in the log only, and the rule that points at it looks like any other.
package delivery

import (
	"sync"
	"time"
)

// Status is what is known of one destination since Sentinel started.
type Status struct {
	Failed          uint64 `json:"failed,omitempty"`
	LastFailedAt    string `json:"lastFailedAt,omitempty"`
	LastError       string `json:"lastError,omitempty"`
	LastDeliveredAt string `json:"lastDeliveredAt,omitempty"`
}

// Tracker holds a Status per destination, by the ID of its rule or config. Its
// zero value is ready, and a nil one records nothing.
type Tracker struct {
	mu sync.Mutex
	m  map[string]*Status
}

func (t *Tracker) entry(id string) *Status {
	if t.m == nil {
		t.m = make(map[string]*Status)
	}
	s := t.m[id]
	if s == nil {
		s = &Status{}
		t.m[id] = s
	}
	return s
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// Failed records one message that did not reach its destination, and why.
func (t *Tracker) Failed(id, reason string) {
	if t == nil || id == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.entry(id)
	s.Failed++
	s.LastFailedAt, s.LastError = now(), reason
}

// Delivered records one that did.
func (t *Tracker) Delivered(id string) {
	if t == nil || id == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entry(id).LastDeliveredAt = now()
}

// Get returns a destination's status, or nil when nothing was ever sent to it.
func (t *Tracker) Get(id string) *Status {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.m[id]
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}
