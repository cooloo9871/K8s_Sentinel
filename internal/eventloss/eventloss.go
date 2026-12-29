// Package eventloss counts the events Sentinel received and could not put in a
// list. Such an event is in no list and cannot be recovered: the count is all
// that says the list is incomplete, so it is kept by severity, shown where the
// list is shown, and written to the log.
package eventloss

import (
	"fmt"
	"log"
	"sync"
	"time"
)

// Counts is what was lost since Sentinel started. The zero value is nothing.
type Counts struct {
	Critical uint64 `json:"critical"`
	Warning  uint64 `json:"warning"`
	// Events whose severity is not known, because they could not be read.
	Other  uint64 `json:"other"`
	Since  string `json:"since,omitempty"`  // the first loss
	LastAt string `json:"lastAt,omitempty"` // the last
}

func (c Counts) total() uint64 { return c.Critical + c.Warning + c.Other }

// tally is what was lost, and when the first and the last of it were.
type tally struct {
	n           Counts
	first, last time.Time
}

func (t *tally) add(severity string, n uint64, at time.Time) {
	switch severity {
	case "critical":
		t.n.Critical += n
	case "warning":
		t.n.Warning += n
	default:
		t.n.Other += n
	}
	if t.last = at; t.first.IsZero() {
		t.first = at
	}
}

func (t tally) counts() Counts {
	n := t.n
	if n.total() > 0 {
		n.Since, n.LastAt = t.first.Format(time.RFC3339), t.last.Format(time.RFC3339)
	}
	return n
}

// Counter counts the losses of one list.
type Counter struct {
	what string // what the log line says of them: "security events not recorded"

	mu  sync.Mutex
	all tally
	// The same by the namespace of what was lost, where that is known: an
	// account limited to namespaces is told of its own and no others.
	in      map[string]*tally
	why     string // of the last loss
	logged  Counts // what the log has been told
	pending bool   // a log line is on its way
	now     func() time.Time
}

// New returns a counter whose log lines begin with what, which says what was
// lost and how: "security events not recorded".
func New(what string) *Counter {
	return &Counter{what: what, now: time.Now}
}

// logAfter is how long after a loss the log line is written, with every loss
// until then in it: a burst is one line.
var logAfter = 5 * time.Second

// Add records n events lost, of a severity ("critical", "warning", or anything
// else for one that could not be read), and why. namespace is where they
// happened, or "" when that is not known or it was in none.
func (c *Counter) Add(namespace, severity string, n uint64, why string) {
	if c == nil || n == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	at := c.now().UTC()
	c.all.add(severity, n, at)
	if namespace != "" {
		t := c.in[namespace]
		if t == nil {
			if c.in == nil {
				c.in = make(map[string]*tally)
			}
			t = &tally{}
			c.in[namespace] = t
		}
		t.add(severity, n, at)
	}
	c.why = why
	if !c.pending {
		c.pending = true
		time.AfterFunc(logAfter, c.log)
	}
}

func (c *Counter) log() {
	c.mu.Lock()
	n, was, why := c.all.n, c.logged, c.why
	c.logged, c.pending = n, false
	c.mu.Unlock()
	log.Printf("%s: %s (%s); since Sentinel started: %s",
		c.what, describe(Counts{Critical: n.Critical - was.Critical, Warning: n.Warning - was.Warning, Other: n.Other - was.Other}), why, describe(n))
}

func describe(n Counts) string {
	if n.Critical+n.Warning == 0 {
		return fmt.Sprint(n.Other) // a count of what has no severity: requests
	}
	s := fmt.Sprintf("%d critical, %d warning", n.Critical, n.Warning)
	if n.Other > 0 {
		s += fmt.Sprintf(", %d that could not be read", n.Other)
	}
	return s
}

// Counts returns what was lost so far.
func (c *Counter) Counts() Counts {
	if c == nil {
		return Counts{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.all.counts()
}

// CountsIn returns what was lost so far in the namespaces allowed: the count
// for an account limited to them. What was lost in no namespace that is known
// is not in it.
func (c *Counter) CountsIn(allowed func(namespace string) bool) Counts {
	if c == nil {
		return Counts{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var sum tally
	for namespace, t := range c.in {
		if !allowed(namespace) {
			continue
		}
		sum.n.Critical, sum.n.Warning, sum.n.Other = sum.n.Critical+t.n.Critical, sum.n.Warning+t.n.Warning, sum.n.Other+t.n.Other
		if sum.first.IsZero() || t.first.Before(sum.first) {
			sum.first = t.first
		}
		if t.last.After(sum.last) {
			sum.last = t.last
		}
	}
	return sum.counts()
}
