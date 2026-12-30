package security

import (
	"container/list"
	"context"
	"log"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/eventfile"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// maxOwnEvents is how many events of Sentinel's own are kept: see Store.own.
const maxOwnEvents = 200
const dedupWindowSecs = 30 // dedup window is fixed by design

// Event is a persisted, deduplicated Tetragon kprobe event.
type Event struct {
	ID        string `json:"id"`
	Time      string `json:"time"`
	Count     int    `json:"count"`
	Severity  string `json:"severity"` // "warning" | "critical"
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Container string `json:"container,omitempty"`
	NodeName  string `json:"nodeName,omitempty"`
	Binary    string `json:"binary,omitempty"`
	Arguments string `json:"arguments,omitempty"`
	ParentBin string `json:"parentBin,omitempty"`
	Function  string `json:"function,omitempty"`
	// Which hook kind fired: "kprobe" | "tracepoint" | "uprobe" | "lsm".
	// Empty for policy denials synthesized from Hubble — those are not hooks.
	Hook       string  `json:"hook,omitempty"`
	PolicyName string  `json:"policyName,omitempty"`
	Action     string  `json:"action,omitempty"`
	ProcessUID *uint32 `json:"processUid,omitempty"`
	FilePath   string  `json:"filePath,omitempty"`
	FileOp     string  `json:"fileOp,omitempty"`
	NetDest    string  `json:"netDest,omitempty"`
	NetSrc     string  `json:"netSrc,omitempty"`
	DropReason string  `json:"dropReason,omitempty"`
	// Of a workload a policy no longer selects: see k8s.LostDetail.
	Lost *k8s.LostDetail `json:"lost,omitempty"`
	// Of a rollout a policy blocks: see k8s.RolloutDetail.
	Rollout *k8s.RolloutDetail `json:"rollout,omitempty"`
}

// The most that is kept of an event's texts: a path's length in Linux for
// what a process was and was given, and a name's for the rest.
const (
	maxTextBytes = 4096
	maxNameBytes = 1024
)

// collapseEphemeralPort replaces a client-side port with a fixed marker. The
// kernel picks a different one for every connection (Linux's default range
// starts at 32768), so comparing it verbatim made two attempts at the same
// denied destination look like unrelated events: dedup never matched, and a pod
// retrying in a loop filled the whole list with one repeated denial, evicting
// everything else through the retention cap.
//
// Used only for comparison — the stored event keeps the real port.
func collapseEphemeralPort(addr string) string {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return addr
	}
	if p, err := strconv.Atoi(addr[i+1:]); err == nil && p >= 32768 {
		return addr[:i+1] + "dynamic"
	}
	return addr
}

// Fingerprint renders what this store treats as one and the same event.
//
// It is exported because alerting and syslog forwarding have to agree with the
// events list about what a distinct event is. They used to answer that question
// separately and coarsely, so the console folded a hundred identical denials
// into one row while the webhook fired a hundred times — and, worse, an alert
// cooldown keyed only on the pod swallowed denials to *different* destinations
// as though they were repeats.
//
// The client-side port is collapsed because the kernel picks a fresh one per
// connection; comparing it verbatim would make every retry a new event.
func Fingerprint(e k8s.TetragonEvent) string {
	return strings.Join([]string{
		e.Namespace, e.Pod, e.Binary, e.Function, policyOf(e.PolicyName, e.Lost, e.Rollout), e.Action,
		e.FilePath, e.FileOp, e.NetDest, collapseEphemeralPort(e.NetSrc),
	}, "|")
}

// policyOf is the policy an event names, as what tells the event from
// another: a policy of the whole cluster and one of a namespace may share a
// name, and an event of Sentinel's own says which of the two it is of.
func policyOf(name string, lost *k8s.LostDetail, rollout *k8s.RolloutDetail) string {
	switch {
	case lost != nil && lost.PolicyNamespace != "":
		return lost.PolicyNamespace + "/" + name
	case rollout != nil && rollout.PolicyNamespace != "":
		return rollout.PolicyNamespace + "/" + name
	}
	return name
}

// storedFingerprint is Fingerprint for an event already in the store. Kept next
// to it so the two shapes cannot describe identity differently.
func storedFingerprint(e Event) string {
	return strings.Join([]string{
		e.Namespace, e.Pod, e.Binary, e.Function, policyOf(e.PolicyName, e.Lost, e.Rollout), e.Action,
		e.FilePath, e.FileOp, e.NetDest, collapseEphemeralPort(e.NetSrc),
	}, "|")
}

// identity is Fingerprint as the key the rows are found by: the same texts,
// not joined into one, so that a row's key is no second copy of its file path.
type identity struct {
	namespace, pod, binary, function, policyName, action, filePath, fileOp, netDest, netSrc string
}

func identityOf(e k8s.TetragonEvent) identity {
	return identity{e.Namespace, e.Pod, e.Binary, e.Function, policyOf(e.PolicyName, e.Lost, e.Rollout), e.Action,
		e.FilePath, e.FileOp, e.NetDest, collapseEphemeralPort(e.NetSrc)}
}

func storedIdentity(e Event) identity {
	return identity{e.Namespace, e.Pod, e.Binary, e.Function, policyOf(e.PolicyName, e.Lost, e.Rollout), e.Action,
		e.FilePath, e.FileOp, e.NetDest, collapseEphemeralPort(e.NetSrc)}
}

func sameEvent(a Event, b k8s.TetragonEvent) bool {
	return storedFingerprint(a) == Fingerprint(b)
}

// RetentionConfig holds configurable retention limits for security events.
type RetentionConfig struct {
	MaxWarnings  int `json:"maxWarnings"`
	MaxCriticals int `json:"maxCriticals"`
	TTLDays      int `json:"ttlDays"`
}

func DefaultRetentionConfig() RetentionConfig {
	return RetentionConfig{MaxWarnings: 500, MaxCriticals: 300, TTLDays: 7}
}

// row is an event in the list, with what finding it again needs.
type row struct {
	Event
	at  time.Time // Event.Time, read once
	seq uint64    // its place in the list: the highest is at the top
	fp  identity  // what makes it the same event, built once
	el  *list.Element
}

// Store holds Tetragon kprobe events with file persistence and SSE fanout.
//
// The list is kept as three, one of each severity and one of Sentinel's own
// events, each newest first, with every row numbered in the order it reached
// the top: the list shown is the three merged by that number. A new event is then put at the head of one of them,
// the oldest of a severity is the tail of its own, and a repeat is found by its
// fingerprint, so that storing an event costs the same whatever the lists
// hold. Kept as one slice, each event was compared with every stored one and
// the slice was built again for it.
type Store struct {
	mu                  sync.RWMutex
	warnings, criticals *list.List // of *row
	// What Sentinel says itself of a policy (Protection lost, Rollout blocked), of either
	// severity. A policy of the whole cluster that is deleted raises one in
	// every namespace at once: they are counted apart, with a limit of their
	// own, so that they push out nothing that was recorded in the cluster.
	own  *list.List
	byFP map[identity][]*row // the rows of one fingerprint
	seq  uint64
	subs map[chan Event]struct{}
	// Subscribers that want only the events that opened a new row. The SSE feed
	// needs every update so the count ticks; alerting and syslog want one
	// notification per distinct event, which is what the list shows.
	firstSubs map[chan k8s.TetragonEvent]chan struct{} // with what is closed when it leaves
	path      string
	// A write to disk is under way, and the list has changed since it began.
	flushing, flushAgain bool
	// Tracks flushes still in flight. Writing is asynchronous, which is right for
	// a long-lived process and invisible to it — but a test that ends while a
	// write is landing races with its own cleanup, so it needs a way to wait.
	flushWG sync.WaitGroup
	// One write of the file at a time: the writer's, or Flush's.
	writeMu sync.Mutex
	cfg     RetentionConfig
}

func NewStore(path string) *Store {
	s := &Store{
		warnings:  list.New(),
		criticals: list.New(),
		own:       list.New(),
		byFP:      make(map[identity][]*row),
		subs:      make(map[chan Event]struct{}),
		firstSubs: make(map[chan k8s.TetragonEvent]chan struct{}),
		path:      path,
		cfg:       DefaultRetentionConfig(),
	}
	s.load()
	return s
}

// SetRetention updates the retention config and reapplies caps immediately.
func (s *Store) SetRetention(cfg RetentionConfig) {
	s.mu.Lock()
	s.cfg = cfg
	s.capBySeverity()
	s.flush()
	s.mu.Unlock()
}

// GetRetention returns the current retention config.
func (s *Store) GetRetention() RetentionConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *Store) load() {
	cfg := s.cfg
	events, err := eventfile.Read[Event](s.path, &cfg)
	if err != nil {
		return
	}
	s.cfg = cfg
	cutoff := time.Now().UTC().AddDate(0, 0, -s.cfg.TTLDays)
	s.seq = uint64(len(events))
	for i, e := range events {
		t, err := parseTime(e.Time)
		if err != nil || t.Before(cutoff) {
			continue
		}
		// The file is the list, newest first: the first of each severity are
		// the ones kept.
		if l, most := s.listOf(e.Severity, e.Lost != nil || e.Rollout != nil); l != nil && l.Len() < most {
			eventfile.ShortenAll(maxTextBytes, &e.Binary, &e.Arguments, &e.ParentBin, &e.FilePath)
			s.insert(l.PushBack, &row{Event: e, at: t, seq: s.seq - uint64(i)})
		}
	}
}

func parseTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

// listOf is the list a severity's events are in, or the one of Sentinel's
// own, and how many it may hold. An event of neither severity is in no list.
func (s *Store) listOf(severity string, own bool) (*list.List, int) {
	if own && (severity == "critical" || severity == "warning") {
		return s.own, maxOwnEvents
	}
	switch severity {
	case "critical":
		return s.criticals, s.cfg.MaxCriticals
	case "warning":
		return s.warnings, s.cfg.MaxWarnings
	}
	return nil, 0
}

// insert puts a row at one end of its list (push is that list's PushFront or
// PushBack) and where its fingerprint finds it.
func (s *Store) insert(push func(any) *list.Element, r *row) {
	r.fp = storedIdentity(r.Event)
	r.el = push(r)
	s.byFP[r.fp] = append(s.byFP[r.fp], r)
}

func (s *Store) remove(l *list.List, r *row) {
	l.Remove(r.el)
	same := s.byFP[r.fp]
	for i := range same {
		if same[i] == r {
			same[i] = same[len(same)-1]
			same = same[:len(same)-1]
			break
		}
	}
	if len(same) == 0 {
		delete(s.byFP, r.fp)
	} else {
		s.byFP[r.fp] = same
	}
}

// capBySeverity enforces per-severity maximums, keeping newest events.
func (s *Store) capBySeverity() {
	for _, severity := range []string{"warning", "critical"} {
		l, most := s.listOf(severity, false)
		for l.Len() > most {
			s.remove(l, l.Back().Value.(*row))
		}
	}
	for s.own.Len() > maxOwnEvents {
		s.remove(s.own, s.own.Back().Value.(*row))
	}
}

// expire removes the events older than the TTL. all looks at every row;
// otherwise only at the oldest of each severity, which is where an event that
// has aged out is, and costs nothing when there is none.
func (s *Store) expire(all bool) {
	cutoff := time.Now().UTC().AddDate(0, 0, -s.cfg.TTLDays)
	for _, l := range []*list.List{s.warnings, s.criticals, s.own} {
		for el := l.Back(); el != nil; {
			r, prev := el.Value.(*row), el.Prev()
			if !r.at.After(cutoff) {
				s.remove(l, r)
			} else if !all {
				break
			}
			el = prev
		}
	}
}

// flush has the events written to disk. The caller holds s.mu.
//
// One writer at a time, and one more round for whatever changed while it
// wrote. A write used to be started for every event, each with its own copy of
// the whole list: a burst of a few thousand events a second held gigabytes of
// copies waiting their turn, and the process was killed for its memory.
func (s *Store) flush() {
	if s.flushing {
		s.flushAgain = true
		return
	}
	s.flushing = true
	s.flushWG.Add(1)
	go s.writeUntilCurrent()
}

// flushPause is the least time between two writes of a burst.
var flushPause = time.Second

func (s *Store) writeUntilCurrent() {
	defer s.flushWG.Done()
	for {
		s.write()

		s.mu.Lock()
		if !s.flushAgain {
			s.flushing = false
			s.mu.Unlock()
			return
		}
		s.flushAgain = false
		s.mu.Unlock()
		time.Sleep(flushPause)
	}
}

// write puts the list as it is now on disk.
func (s *Store) write() {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	s.expire(true)
	snapshot := s.list()
	cfgSnap := s.cfg
	s.mu.Unlock()
	if err := eventfile.Write(s.path, snapshot, &cfgSnap); err != nil {
		log.Printf("security-store: flush: %v", err)
	}
}

// Flush writes the list to disk and returns when it is there. For stopping:
// the writer that follows the events is at most a second behind them, and a
// process that ends does not wait for it.
func (s *Store) Flush() {
	s.write()
}

// Add ingests a Tetragon event: dedup, insert newest-first, cap, persist.
func (s *Store) Add(raw k8s.TetragonEvent) {
	if !raw.IsSecurityEvent() {
		return
	}
	severity := raw.Severity()
	eventfile.ShortenAll(maxTextBytes, &raw.Binary, &raw.Arguments, &raw.ParentBin, &raw.FilePath)
	eventfile.ShortenAll(maxNameBytes, &raw.Namespace, &raw.Pod, &raw.Container, &raw.NodeName, &raw.Function,
		&raw.PolicyName, &raw.FileOp, &raw.NetDest, &raw.NetSrc, &raw.DropReason)
	if raw.Lost != nil {
		lost := *raw.Lost
		eventfile.ShortenAll(maxTextBytes, &lost.Selector, &lost.PodLabels)
		if len(lost.Containers) > 32 {
			lost.Containers = lost.Containers[:32]
		}
		raw.Lost = &lost
	}
	if raw.Rollout != nil {
		rollout := *raw.Rollout
		eventfile.ShortenAll(maxNameBytes, &rollout.OldImage, &rollout.NewImage)
		rollout.Stopped = append([]k8s.StoppedProgram(nil), rollout.Stopped...)
		for i := range rollout.Stopped {
			eventfile.ShortenAll(maxTextBytes, &rollout.Stopped[i].Name)
		}
		raw.Rollout = &rollout
	}
	t, err := parseTime(raw.Time)
	if err != nil {
		// A timestamp this store cannot read poisons everything downstream: the
		// TTL filter below drops the event on the way in, the dedup window can
		// never match the row again so every repeat opens a new one, and the
		// first-sighting feed said it had been recorded regardless. Stamp it
		// with arrival time and carry on.
		t = time.Now().UTC()
		raw.Time = t.Format(time.RFC3339Nano)
	}

	s.mu.Lock()
	// Content-based dedup within 30s: the row of this fingerprint nearest the
	// top that is within the window.
	var hit *row
	for _, r := range s.byFP[identityOf(raw)] {
		if t.Sub(r.at).Abs() < dedupWindowSecs*time.Second && (hit == nil || r.seq > hit.seq) {
			hit = r
		}
	}
	if hit != nil {
		hit.Count++
		hit.Time, hit.at = raw.Time, t
		// Fill in what the stored copy is missing. Some fields become
		// known only later — the container name is resolved from the
		// Kubernetes API, and an L7 drop reason arrives on a different
		// flow than the L3/L4 one. A pod retrying in a loop refreshes
		// the same row indefinitely, so without this the first
		// sighting's gaps were permanent: a row recorded before the
		// container lookup existed could never acquire one.
		if hit.Container == "" {
			hit.Container = raw.Container
		}
		if hit.DropReason == "" {
			hit.DropReason = raw.DropReason
		}
		if hit.Hook == "" {
			hit.Hook = raw.HookKind()
		}
		// Moved to the top where it is.
		s.seq++
		hit.seq = s.seq
		l, _ := s.listOf(hit.Severity, hit.Lost != nil || hit.Rollout != nil)
		l.MoveToFront(hit.el)
		updated := hit.Event
		s.flush()
		s.mu.Unlock()
		s.broadcast(updated)
		return
	}

	id := raw.Time + "-" + raw.Pod + "-" + raw.Binary + "-" + raw.PolicyName
	if raw.Lost != nil || raw.Rollout != nil {
		// One look raises one for each namespace, all of one time, and
		// workloads of two namespaces may be named alike.
		id = raw.Time + "-" + raw.Namespace + "/" + raw.Pod + "--" + policyOf(raw.PolicyName, raw.Lost, raw.Rollout)
	}
	newEvt := Event{
		ID:         id,
		Time:       raw.Time,
		Count:      1,
		Severity:   severity,
		Namespace:  raw.Namespace,
		Pod:        raw.Pod,
		Container:  raw.Container,
		NodeName:   raw.NodeName,
		Binary:     raw.Binary,
		Arguments:  raw.Arguments,
		ParentBin:  raw.ParentBin,
		Function:   raw.Function,
		Hook:       raw.HookKind(),
		PolicyName: raw.PolicyName,
		Action:     raw.Action,
		ProcessUID: raw.ProcessUID,
		FilePath:   raw.FilePath,
		FileOp:     raw.FileOp,
		NetDest:    raw.NetDest,
		NetSrc:     raw.NetSrc,
		DropReason: raw.DropReason,
		Lost:       raw.Lost,
		Rollout:    raw.Rollout,
	}
	// Whether the store will actually keep this one. It does not when it is
	// older than the TTL, or of a severity whose retention cap is zero — and
	// notifying about a row that does not exist is precisely the divergence
	// the first-sighting feed exists to prevent.
	cutoff := time.Now().UTC().AddDate(0, 0, -s.cfg.TTLDays)
	l, slots := s.listOf(severity, raw.Lost != nil || raw.Rollout != nil)
	recorded := t.After(cutoff) && slots > 0
	if recorded {
		s.seq++
		s.insert(l.PushFront, &row{Event: newEvt, at: t, seq: s.seq})
	}
	// Expire events older than TTL first, then cap — so cap sees only valid events
	s.expire(false)
	s.capBySeverity()

	s.flush()
	s.mu.Unlock()
	s.broadcast(newEvt)
	if recorded {
		s.broadcastFirst(raw)
	}
}

// list is the events as shown, newest first: the lists merged. The caller
// holds s.mu.
func (s *Store) list() []Event {
	at := []*list.Element{s.warnings.Front(), s.criticals.Front(), s.own.Front()}
	out := make([]Event, 0, s.warnings.Len()+s.criticals.Len()+s.own.Len())
	for {
		next := -1
		for i, el := range at {
			if el != nil && (next < 0 || el.Value.(*row).seq > at[next].Value.(*row).seq) {
				next = i
			}
		}
		if next < 0 {
			return out
		}
		out = append(out, at[next].Value.(*row).Event)
		at[next] = at[next].Next()
	}
}

func (s *Store) List() []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.list()
}

func (s *Store) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 64)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
		close(ch)
	}
}

// SubscribeFirstSightings delivers each event the first time it is recorded.
// A repeat folded into an existing row does not appear — the row already stands
// for it, and a subscriber that acted on every occurrence would report a volume
// the events list contradicts.
func (s *Store) SubscribeFirstSightings() (<-chan k8s.TetragonEvent, func()) {
	ch, gone := make(chan k8s.TetragonEvent, 256), make(chan struct{})
	s.mu.Lock()
	s.firstSubs[ch] = gone
	s.mu.Unlock()
	return ch, func() {
		close(gone) // lets go of a broadcast that is waiting on this one
		s.mu.Lock()
		delete(s.firstSubs, ch)
		s.mu.Unlock()
		close(ch)
	}
}

// broadcastFirst waits for each subscriber: an event left out here is an alert
// nobody is sent, and nothing would say so. The subscribers only match rules
// and queue, and never wait for where they send to, so the wait is short.
func (s *Store) broadcastFirst(e k8s.TetragonEvent) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch, gone := range s.firstSubs {
		select {
		case ch <- e:
		case <-gone:
		}
	}
}

func (s *Store) broadcast(e Event) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- e:
		default:
		}
	}
}

// Run stores the security events as they arrive, until ctx ends. It then
// stores what had arrived and was still waiting, writes the list, and returns:
// a Sentinel that is stopped keeps what it received.
func (s *Store) Run(ctx context.Context, k8sStore *k8s.Store) {
	for {
		evt, ok := k8sStore.NextSecurityEvent(ctx)
		if !ok {
			break
		}
		s.Add(evt)
	}
	for _, evt := range k8sStore.LastSecurityEvents() {
		s.Add(evt)
	}
	s.Flush()
}

// Recall hands the stored events to a k8s store that has just started: what
// was killed in the last minutes, and which rollouts were reported as blocked,
// are what it tells a blocked rollout by.
func (s *Store) Recall(k8sStore *k8s.Store) {
	for _, e := range s.List() {
		if e.Action != "kill" && e.Function != k8s.EventRolloutBlocked {
			continue
		}
		k8sStore.RecallSecurityEvent(k8s.TetragonEvent{
			Time: e.Time, Namespace: e.Namespace, Pod: e.Pod, Container: e.Container, Binary: e.Binary,
			FilePath: e.FilePath, Function: e.Function, Action: e.Action, PolicyName: e.PolicyName, Rollout: e.Rollout,
		}, e.Count)
	}
}

// WaitForFlush blocks until every flush started so far has finished. Test-only:
// nothing in the running program needs it, and a test that ends mid-write would
// otherwise race with the removal of its own temporary directory.
func (s *Store) WaitForFlush() {
	s.flushWG.Wait()
}

// LostRecalled is the losses the stored events tell of and nobody dismissed,
// the latest first: what Sentinel goes by when its memory of what the
// policies selected is gone. See k8s.Store.StartCoverage.
func (s *Store) LostRecalled() []k8s.ProtectionLost {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []k8s.ProtectionLost
	for _, e := range s.list() {
		l := e.Lost
		if l == nil || l.PolicyGone {
			continue
		}
		workloads := l.Workloads
		if l.Count == 0 {
			workloads = []k8s.LostWorkload{{Kind: l.Kind, Name: l.Name, Namespace: e.Namespace}}
		}
		for _, w := range workloads {
			if slices.Contains(l.Dismissed, w.Namespace+"/"+w.Kind+"/"+w.Name) {
				continue
			}
			w.Since = l.Since
			out = append(out, k8s.ProtectionLost{Policy: e.PolicyName, PolicyNamespace: l.PolicyNamespace, LostWorkload: w})
		}
	}
	return out
}

// LostDismissed notes on the stored events of a loss that somebody dismissed
// it.
func (s *Store) LostDismissed(policyNamespace, policy string, w k8s.LostWorkload) {
	key := w.Namespace + "/" + w.Kind + "/" + w.Name
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, l := range []*list.List{s.warnings, s.criticals, s.own} {
		for el := l.Front(); el != nil; el = el.Next() {
			r := el.Value.(*row)
			d := r.Lost
			if d == nil || r.PolicyName != policy || d.PolicyNamespace != policyNamespace || slices.Contains(d.Dismissed, key) {
				continue
			}
			if d.Count == 0 && (r.Namespace != w.Namespace || d.Kind != w.Kind || d.Name != w.Name) ||
				d.Count > 0 && !slices.ContainsFunc(d.Workloads, func(o k8s.LostWorkload) bool {
					return o.Namespace == w.Namespace && o.Kind == w.Kind && o.Name == w.Name
				}) {
				continue
			}
			next := *d
			next.Dismissed = append(slices.Clone(d.Dismissed), key)
			r.Lost = &next
			changed = true
		}
	}
	if changed {
		s.flush()
	}
}
