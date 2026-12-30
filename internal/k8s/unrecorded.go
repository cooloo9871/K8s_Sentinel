package k8s

import (
	"context"
	"encoding/json"
	"io/fs"
	"log"
	"os"
	"path/filepath"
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
	// Set when this stands for the node's oldest periods, which are no longer
	// kept one by one: how many seconds between From and To were not
	// recorded. The rest of that time was.
	Seconds float64 `json:"seconds,omitempty"`
}

// maxUnrecorded bounds the periods kept, of all nodes together: what the file,
// the memory and the page can be at most. About 110 bytes each, so the file
// is 220 KB at the limit. An agent held back by the kubelet for the five
// minutes that is its longest makes 288 a day.
const maxUnrecorded = 2000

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
	// Sentinel was not looking before this: no period of a node it had not
	// read yet begins earlier.
	since time.Time
	// The last error of writing the file, said once and not every second.
	saveErr string
	// The time written with the nodes a stream was open to.
	stamped time.Time
}

func newUnrecordedPeriods() *unrecordedPeriods {
	return &unrecordedPeriods{now: time.Now, since: time.Now(), streams: map[string]map[string]time.Time{}}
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
	// When the Sentinel that wrote this exited, if it did so in order: the
	// last thing it wrote anywhere.
	Exited time.Time `json:"exited,omitzero"`
}

// load reads the file and opens a period for every node that had a stream when
// it was written: Sentinel's own time away. It begins when the file was
// written. Anything written to the data directory after Sentinel exited, alive
// being the time of the last, is of an older version that ran meanwhile and
// was recording without writing this file: the period begins there. So it
// does when Sentinel was killed, having written the events it stored until
// then. All of these are times of Sentinel's own clock. The time of the last
// stored event is not: it is of the clock of the node it came from.
//
// Without a file, alive is all there is to say when Sentinel stopped, and
// without that, it is only now that it began to look.
func (u *unrecordedPeriods) load(path string, alive time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.path = path
	now := u.now().UTC()
	u.since = now
	if !alive.IsZero() && alive.Before(now) {
		u.since = alive.UTC()
	}
	stopped := u.since
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("unrecorded: the periods kept in %s are not read: %v", path, err)
		}
		return
	}
	var f unrecordedFile
	if err := json.Unmarshal(data, &f); err != nil {
		log.Printf("unrecorded: the periods kept in %s are lost, the file is damaged: %v", path, err)
		return
	}
	u.periods = f.Periods
	// What Sentinel wrote while it stopped, after its streams had ended, says
	// nothing of them. A second is for the file's own time.
	orderly := !f.Exited.IsZero() && !alive.After(f.Exited.Add(time.Second))
	if at := f.Streaming.At; at.Before(now) && (orderly || at.After(stopped) || stopped.Equal(now)) {
		stopped = at
		u.since = at
	}
	for _, node := range f.Streaming.Nodes {
		if u.openPeriod(node) == nil {
			u.periods = append(u.periods, Unrecorded{Node: node, From: stopped})
		}
	}
	u.bound()
	u.dirty = true
}

// found opens a period for a node whose agent is running and has never been
// read: no stream is open to it and no period of it lasts. It begins when
// Sentinel could first have known of the agent. With created, the time its pod
// was made, Sentinel is finding the agents there are, having been away: the
// period begins there, and no earlier than Sentinel stopped looking. Without,
// Sentinel was looking, and it begins now.
func (u *unrecordedPeriods) found(node string, created time.Time) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.streams[node]) > 0 || u.openPeriod(node) != nil {
		return
	}
	from := u.now().UTC()
	if !created.IsZero() && created.Before(from) {
		from = created.UTC()
		if from.Before(u.since) {
			from = u.since
		}
	}
	u.add(Unrecorded{Node: node, From: from})
	u.dirty = true
}

// looking records that Sentinel knows the agents there are, from now on.
func (u *unrecordedPeriods) looking() {
	if u == nil {
		return
	}
	u.mu.Lock()
	u.since = u.now().UTC()
	u.mu.Unlock()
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

// add keeps a period. The caller holds u.mu.
func (u *unrecordedPeriods) add(p Unrecorded) {
	u.periods = append(u.periods, p)
	u.bound()
}

// bound keeps no more than maxUnrecorded periods. Over that, the node that has
// the most gives up one: its two oldest become one that runs from the first to
// the end of the second and says how much of that time was not recorded. No
// second is dropped and none is added, the other nodes keep theirs, and what
// is lost is when exactly, within that time, the node was not recorded. The
// caller holds u.mu.
func (u *unrecordedPeriods) bound() {
	for len(u.periods) > maxUnrecorded {
		count := map[string]int{}
		most := ""
		for _, p := range u.periods {
			if count[p.Node]++; count[p.Node] > count[most] {
				most = p.Node
			}
		}
		// They are in the order they began, and only a node's last may be open.
		first, second := -1, -1
		for i, p := range u.periods {
			if p.Node != most {
				continue
			}
			if first < 0 {
				first = i
			} else {
				second = i
				break
			}
		}
		// More nodes than the limit, each with its one period: all are kept.
		if second < 0 || u.periods[first].To == nil || u.periods[second].To == nil {
			return
		}
		a, b := &u.periods[first], u.periods[second]
		// Two that overlap, as after the clock was set back, are not more
		// than the time they span together.
		seconds := notRecorded(*a) + notRecorded(b)
		if b.To.After(*a.To) {
			a.To = b.To
		}
		a.Seconds = min(seconds, a.To.Sub(a.From).Seconds())
		u.periods = append(u.periods[:second], u.periods[second+1:]...)
	}
}

// notRecorded is how many seconds of a period that has ended were not
// recorded: all of it, unless it stands for several.
func notRecorded(p Unrecorded) float64 {
	if p.Seconds > 0 {
		return p.Seconds
	}
	return p.To.Sub(p.From).Seconds()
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
	if u.write(u.now().UTC(), time.Time{}) {
		u.dirty = false
	}
}

// write writes the file: the periods, the nodes a stream is open to at the
// time at, and when Sentinel exited if it has. The caller holds u.mu.
func (u *unrecordedPeriods) write(at, exited time.Time) bool {
	f := unrecordedFile{Periods: u.periods, Exited: exited}
	f.Streaming.At = at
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
		if err.Error() != u.saveErr {
			u.saveErr = err.Error()
			log.Printf("unrecorded: the periods are not written, and will be when this is over: %v", err)
		}
		return false
	}
	u.saveErr = ""
	u.stamped = at
	return true
}

// exit writes the file a last time as Sentinel stops, with the time of that.
// The streams have ended by now: the time they were open until, and to which
// nodes, stays as it was written then.
func (u *unrecordedPeriods) exit() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.path == "" || u.stamped.IsZero() {
		return
	}
	u.write(u.stamped, u.now().UTC())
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
// there from now on. alive is the last time Sentinel is known to have run
// before: LastWrite of its data directory, read before anything is written
// there.
func (s *Store) LoadUnrecorded(path string, alive time.Time) {
	s.unrecorded.load(path, alive)
}

// ExitUnrecorded is the last thing Sentinel does to its data directory as it
// stops: what is written there later was not written by this Sentinel.
func (s *Store) ExitUnrecorded() {
	if s.tetragonEnded != nil {
		select {
		case <-s.tetragonEnded:
		case <-time.After(3 * time.Second):
		}
	}
	s.unrecorded.exit()
}

// LastWrite is the time of the latest write to a file under dir, and zero when
// there is none: what a Sentinel that ran before left of when it last did.
func LastWrite(dir string) time.Time {
	var last time.Time
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		// .keep is the image's own, as old as the image.
		if err != nil || !d.Type().IsRegular() || d.Name() == ".keep" {
			return nil
		}
		if info, err := d.Info(); err == nil && info.ModTime().After(last) {
			last = info.ModTime()
		}
		return nil
	})
	return last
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
