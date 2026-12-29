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

// Counter counts the losses of one list.
type Counter struct {
	what string // what the log line says of them: "security events not recorded"

	mu          sync.Mutex
	n           Counts
	first, last time.Time
	why         string // of the last loss
	logged      Counts // what the log has been told
	pending     bool   // a log line is on its way
	now         func() time.Time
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
// else for one that could not be read), and why.
func (c *Counter) Add(severity string, n uint64, why string) {
	if c == nil || n == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch severity {
	case "critical":
		c.n.Critical += n
	case "warning":
		c.n.Warning += n
	default:
		c.n.Other += n
	}
	c.last, c.why = c.now().UTC(), why
	if c.first.IsZero() {
		c.first = c.last
	}
	if !c.pending {
		c.pending = true
		time.AfterFunc(logAfter, c.log)
	}
}

func (c *Counter) log() {
	c.mu.Lock()
	n, was, why := c.n, c.logged, c.why
	c.logged, c.pending = c.n, false
	c.mu.Unlock()
	log.Printf("%s: %s (%s); since Sentinel started: %s",
		c.what, describe(Counts{Critical: n.Critical - was.Critical, Warning: n.Warning - was.Warning, Other: n.Other - was.Other}), why, describe(n))
}

func describe(n Counts) string {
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
	n := c.n
	if n.total() > 0 {
		n.Since, n.LastAt = c.first.Format(time.RFC3339), c.last.Format(time.RFC3339)
	}
	return n
}
