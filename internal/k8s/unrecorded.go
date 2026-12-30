package k8s

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"sort"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Unrecorded is a time in which no stream was open to a node's agent. What its
// policies stopped on that node in that time is in no list, and is never filled
// in afterwards: the agent's stream has no replay.
type Unrecorded struct {
	Node string    `json:"node"`
	From time.Time `json:"from"`
	// Unset while it lasts.
	To *time.Time `json:"to,omitempty"`
}

// maxUnrecorded bounds the periods kept. An agent that keeps crashing makes one
// each time it comes back.
const maxUnrecorded = 1000

// streamLasted is how long a stream has to stay open to count as one that
// worked. One that ends sooner without a message never recorded anything, and
// does not start the redial schedule again.
var streamLasted = 10 * time.Second

// unrecordedPeriods keeps the periods, in the order they began, and which
// streams are open, which is what a period is the absence of.
type unrecordedPeriods struct {
	mu      sync.Mutex
	path    string
	now     func() time.Time
	keptFor func() time.Duration
	periods []Unrecorded
	// node → stream → when it opened. A node has two for a moment when its
	// agent is replaced and the old stream is slow to end.
	streams map[string]map[string]time.Time
	dirty   bool
}

func newUnrecordedPeriods() *unrecordedPeriods {
	return &unrecordedPeriods{now: time.Now, streams: map[string]map[string]time.Time{}}
}

// unrecordedFile is what is kept on disk: the periods, and the nodes a stream
// was open to when it was written. A Sentinel that starts and finds nodes there
// was not recording them from then on.
type unrecordedFile struct {
	Periods   []Unrecorded `json:"periods"`
	Streaming struct {
		At    time.Time `json:"at"`
		Nodes []string  `json:"nodes"`
	} `json:"streaming"`
}

// load reads the file and opens a period for every node that had a stream when
// it was written: Sentinel's own time away. It begins when the file was
// written, or at newest when that is later: the time of the last stored event,
// which an older version that ran meanwhile kept storing without writing this
// file.
func (u *unrecordedPeriods) load(path string, newest time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.path = path
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var f unrecordedFile
	if json.Unmarshal(data, &f) != nil {
		return
	}
	u.periods = f.Periods
	from := f.Streaming.At
	if newest.After(from) && !newest.After(u.now()) {
		from = newest
	}
	for _, node := range f.Streaming.Nodes {
		if u.openPeriod(node) == nil {
			u.periods = append(u.periods, Unrecorded{Node: node, From: from})
		}
	}
	u.dirty = true
}

// openPeriod is the node's period that has not ended, if it has one. The
// caller holds u.mu.
func (u *unrecordedPeriods) openPeriod(node string) *Unrecorded {
	for i := len(u.periods) - 1; i >= 0; i-- {
		if u.periods[i].Node == node && u.periods[i].To == nil {
			return &u.periods[i]
		}
	}
	return nil
}

// opened records that a stream to the node's agent is open, which ends the
// node's period.
func (u *unrecordedPeriods) opened(node, stream string) time.Time {
	if u == nil {
		return time.Now()
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	at := u.now().UTC()
	if p := u.openPeriod(node); p != nil {
		p.To = &at
	}
	if u.streams[node] == nil {
		u.streams[node] = map[string]time.Time{}
	}
	u.streams[node][stream] = at
	u.dirty = true
	return at
}

// ended records that a stream has ended, and reports whether the node is left
// without one. Its period begins at the stream's last message, heard, or where
// there was none at its end.
func (u *unrecordedPeriods) ended(node, stream string, heard time.Time) bool {
	if u == nil {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	at := u.now().UTC()
	opened, ok := u.streams[node][stream]
	if !ok {
		return len(u.streams[node]) == 0
	}
	delete(u.streams[node], stream)
	if len(u.streams[node]) == 0 {
		delete(u.streams, node)
	}
	u.dirty = true

	from := heard.UTC()
	if heard.IsZero() {
		from = at
		if at.Sub(opened) < streamLasted {
			// Opened, and closed again before anything came: an agent that
			// accepts and drops. The period its opening ended goes on.
			from = opened
			for i := len(u.periods) - 1; i >= 0; i-- {
				if p := &u.periods[i]; p.Node == node && p.To != nil && p.To.Equal(opened) {
					p.To = nil
					break
				}
			}
		}
	}
	// The agent's next stream opened before this one was known to have ended.
	var next time.Time
	for _, t := range u.streams[node] {
		if next.IsZero() || t.Before(next) {
			next = t
		}
	}
	switch {
	case u.openPeriod(node) != nil:
	case next.IsZero():
		u.add(Unrecorded{Node: node, From: from})
	case next.After(from):
		u.add(Unrecorded{Node: node, From: from, To: &next})
	}
	return len(u.streams[node]) == 0
}

// add keeps a period, and no more than maxUnrecorded: the oldest that has
// ended goes first. The caller holds u.mu.
func (u *unrecordedPeriods) add(p Unrecorded) {
	u.periods = append(u.periods, p)
	for i := 0; len(u.periods) > maxUnrecorded && i < len(u.periods); {
		if u.periods[i].To != nil {
			u.periods = append(u.periods[:i], u.periods[i+1:]...)
		} else {
			i++
		}
	}
}

// gone ends the period of a node that is no longer in the cluster: nothing
// runs there to be recorded.
func (u *unrecordedPeriods) gone(node string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if p := u.openPeriod(node); p != nil {
		at := u.now().UTC()
		p.To = &at
		u.dirty = true
	}
}

// waiting is the nodes with a period that has not ended.
func (u *unrecordedPeriods) waiting() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	var nodes []string
	for _, p := range u.periods {
		if p.To == nil {
			nodes = append(nodes, p.Node)
		}
	}
	return nodes
}

// expire drops the periods that ended longer ago than the events are kept.
// The caller holds u.mu.
func (u *unrecordedPeriods) expire() {
	kept := 7 * 24 * time.Hour
	if u.keptFor != nil {
		kept = u.keptFor()
	}
	cutoff := u.now().Add(-kept)
	live := u.periods[:0]
	for _, p := range u.periods {
		if p.To == nil || p.To.After(cutoff) {
			live = append(live, p)
		} else {
			u.dirty = true
		}
	}
	u.periods = live
}

// list is the periods, the latest first.
func (u *unrecordedPeriods) list() []Unrecorded {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.expire()
	out := make([]Unrecorded, len(u.periods))
	copy(out, u.periods)
	sort.SliceStable(out, func(i, j int) bool { return out[i].From.After(out[j].From) })
	return out
}

// last is the node's latest period of a second or more, if it has one: the
// shorter ones are not shown.
func (u *unrecordedPeriods) last(node string) *Unrecorded {
	for _, p := range u.list() {
		if p.Node == node && (p.To == nil || p.To.Sub(p.From) >= time.Second) {
			return &p
		}
	}
	return nil
}

// save writes the file when anything changed, or when stamp asks for the time
// to be written whatever changed: that time is where a period begins if
// Sentinel is not there to see the streams end.
func (u *unrecordedPeriods) save(stamp bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.path == "" || !(u.dirty || stamp && len(u.streams) > 0) {
		return
	}
	u.expire()
	f := unrecordedFile{Periods: u.periods}
	f.Streaming.At = u.now().UTC()
	for node := range u.streams {
		f.Streaming.Nodes = append(f.Streaming.Nodes, node)
	}
	sort.Strings(f.Streaming.Nodes)
	data, err := json.Marshal(f)
	if err == nil {
		tmp := u.path + ".tmp"
		if err = os.WriteFile(tmp, data, 0600); err == nil {
			err = os.Rename(tmp, u.path)
		}
	}
	if err != nil {
		log.Printf("unrecorded: save: %v", err)
		return
	}
	u.dirty = false
}

// run writes the file a second behind what changes, and every five seconds
// while a stream is open, until ctx ends.
func (u *unrecordedPeriods) run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			u.save(n%5 == 0)
		}
	}
}

// LoadUnrecorded reads the unrecorded periods kept at path, and keeps them
// there from now on. newest is the time of the last stored security event.
func (s *Store) LoadUnrecorded(path string, newest time.Time) {
	s.unrecorded.load(path, newest)
}

// KeepUnrecordedFor sets how long a period is kept after it ended: as long as
// the events it is shown among.
func (s *Store) KeepUnrecordedFor(kept func() time.Duration) {
	s.unrecorded.mu.Lock()
	s.unrecorded.keptFor = kept
	s.unrecorded.mu.Unlock()
}

// UnrecordedPeriods is every period kept, the latest first.
func (s *Store) UnrecordedPeriods() []Unrecorded {
	return s.unrecorded.list()
}

// closeGoneNodes ends the periods of nodes that have no agent and are not in
// the cluster any more. A node that is still there keeps its period: nothing
// records what happens on it.
func (s *Store) closeGoneNodes(ctx context.Context, periods *unrecordedPeriods, agents map[string]podEndpoint) {
	if periods == nil {
		return
	}
	var waiting []string
next:
	for _, node := range periods.waiting() {
		for _, p := range agents {
			if p.Node == node {
				continue next
			}
		}
		waiting = append(waiting, node)
	}
	if len(waiting) == 0 {
		return
	}
	// A list that fails says nothing about which nodes there are.
	list, err := s.typed.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return
	}
	there := make(map[string]bool, len(list.Items))
	for _, n := range list.Items {
		there[n.Name] = true
	}
	for _, node := range waiting {
		if !there[node] {
			periods.gone(node)
		}
	}
}
