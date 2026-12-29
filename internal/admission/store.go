package admission

import (
	"container/list"
	"context"
	"log"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/eventfile"
	"github.com/cooloo9871/K8s_Sentinel/internal/eventloss"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
)

const dedupWindowSecs = 30

// Event represents a single VAP violation.
type Event struct {
	ID           string `json:"id"`
	Time         string `json:"time"`
	Count        int    `json:"count"`
	Namespace    string `json:"namespace"`
	InvolvedKind string `json:"involvedKind"` // from K8s Events watcher
	InvolvedName string `json:"involvedName"`
	Resource     string `json:"resource"`  // from webhook
	Name         string `json:"name"`      // from webhook
	Operation    string `json:"operation"` // from webhook
	Username     string `json:"username"`  // from webhook
	PolicyName   string `json:"policyName"`
	BindingName  string `json:"bindingName"`
	Message      string `json:"message"`
	Severity     string `json:"severity"` // "critical" (Deny) or "warning" (Audit/Warn)
	Source       string `json:"source"`   // "audit" or "k8s-event"
	RawMessage   string `json:"rawMessage,omitempty"`
}

// The most that is kept of an event's texts. A policy's message has no limit
// of its own (one made by a messageExpression is cut by the API server at
// 5 kB); a name in Kubernetes has, far under this one.
const (
	maxMessageBytes = 5120
	maxNameBytes    = 1024
)

// Shorten cuts the event's texts to what is kept of them.
func (e *Event) Shorten() {
	eventfile.ShortenAll(maxMessageBytes, &e.Message, &e.RawMessage)
	eventfile.ShortenAll(maxNameBytes, &e.Namespace, &e.InvolvedKind, &e.InvolvedName, &e.Resource, &e.Name,
		&e.Operation, &e.Username, &e.PolicyName, &e.BindingName)
	// The names and the message found in an API server's message are parts
	// of it. Each is made a text of its own, or the row keeps the whole.
	e.PolicyName, e.BindingName, e.Message = strings.Clone(e.PolicyName), strings.Clone(e.BindingName), strings.Clone(e.Message)
}

func parseTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

// RetentionConfig holds configurable retention for admission events.
type RetentionConfig struct {
	MaxWarnings  int `json:"maxWarnings"`
	MaxCriticals int `json:"maxCriticals"`
	TTLDays      int `json:"ttlDays"`
}

// MaxPerSeverity is the most events of one severity that can be asked for.
const MaxPerSeverity = 5000

func DefaultRetentionConfig() RetentionConfig {
	return RetentionConfig{MaxWarnings: 500, MaxCriticals: 500, TTLDays: 30}
}

// storedRetention is the retention on file. Up to v0.98.0 there was one number
// for both severities, maxEvents, and nothing else is read by those versions.
type storedRetention struct {
	RetentionConfig
	MaxEvents int `json:"maxEvents"`
}

// stored is the config as it is written. maxEvents is room for every event
// kept: a version with one number cuts the list to it when it starts.
func stored(cfg RetentionConfig) *storedRetention {
	return &storedRetention{RetentionConfig: cfg, MaxEvents: cfg.MaxWarnings + cfg.MaxCriticals}
}

// config is the config a file holds. A file with the single number gives it to
// each severity, so that whatever it kept under that number is still kept.
func (r storedRetention) config() RetentionConfig {
	cfg := r.RetentionConfig
	if cfg.MaxWarnings == 0 && cfg.MaxCriticals == 0 {
		cfg.MaxWarnings = min(r.MaxEvents, MaxPerSeverity)
		cfg.MaxCriticals = cfg.MaxWarnings
	}
	return cfg
}

// violation is what makes two events one violation, as a value to look a row
// up by.
type violation struct {
	policy, namespace, name, involvedName, operation, source, severity string
}

func violationOf(e Event) violation {
	// A request refused and one let through with a warning are two outcomes.
	return violation{e.PolicyName, e.Namespace, e.Name, e.InvolvedName, e.Operation, e.Source, e.Severity}
}

// row is an event in the list, with what finding it again needs.
type row struct {
	Event
	at  time.Time // Event.Time, read once
	seq uint64    // among rows of one time, the later one stored is the higher
	el  *list.Element
}

// above reports whether r is shown above o: the later time, and of two rows of
// one time the one stored later.
func (r *row) above(o *row) bool {
	return r.at.After(o.at) || (r.at.Equal(o.at) && r.seq > o.seq)
}

// Store holds VAP violation events with file persistence.
//
// The list is kept as two, the warnings and everything else, each in order of
// time: the list shown is the two merged. The oldest of a severity is then the
// tail of its own list, a new event goes in at or near the head, and a repeat
// is found by what makes it one, so that storing an event costs the same
// whatever the lists hold. Kept as one slice, the time of every stored event
// was read again, and the slice moved, for each event that arrived.
type Store struct {
	mu                  sync.RWMutex
	warnings, criticals *list.List           // of *row, newest first
	same                map[violation][]*row // the rows of one violation
	seq                 uint64
	seen                map[string]struct{}     // deduplicate by event ID
	subs                map[chan Event]struct{} // per-subscriber channels for fanout
	// Subscribers that are handed every event, none left out: what sends
	// them on. Each with what is closed when it leaves.
	every map[chan Event]chan struct{}
	path  string // file path for persistence
	cfg   RetentionConfig
	// A write to disk is under way, and the list has changed since it began.
	flushing, flushAgain bool
	// Flushes still in flight, for a test to wait for.
	flushWG sync.WaitGroup
	// One write of the file at a time: the writer's, or Flush's.
	writeMu sync.Mutex
	// Audit events that were sent here and are in no list.
	lost *eventloss.Counter
}

func NewStore(path string) *Store {
	s := &Store{
		warnings:  list.New(),
		criticals: list.New(),
		same:      make(map[violation][]*row),
		seen:      make(map[string]struct{}),
		subs:      make(map[chan Event]struct{}),
		every:     make(map[chan Event]chan struct{}),
		path:      path,
		cfg:       DefaultRetentionConfig(),
		lost:      eventloss.New("audit requests not read in full"),
	}
	s.load()
	return s
}

// SetRetention updates the retention config and reapplies limits immediately.
func (s *Store) SetRetention(cfg RetentionConfig) {
	s.mu.Lock()
	s.cfg = cfg
	s.applyRetentionLocked()
	s.flushLocked()
	s.mu.Unlock()
}

// GetRetention returns the current retention config.
func (s *Store) GetRetention() RetentionConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *Store) load() {
	var retention *storedRetention
	events, err := eventfile.Read[Event](s.path, &retention)
	if err != nil {
		return
	}
	if retention != nil {
		s.cfg = retention.config()
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -s.cfg.TTLDays)
	rows := make([]*row, 0, len(events))
	for _, e := range events {
		if _, exists := s.seen[e.ID]; exists {
			continue
		}
		// Skip TTL-expired events, and one whose time cannot be read: it has
		// no place in a list kept in order of time.
		t, err := parseTime(e.Time)
		if err != nil || t.Before(cutoff) {
			continue
		}
		s.seen[e.ID] = struct{}{}
		e.Shorten()
		rows = append(rows, &row{Event: e, at: t})
	}
	// Newest first, and rows of one time as the file has them.
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].at.After(rows[j].at) })
	s.seq = uint64(len(rows))
	for i, r := range rows {
		r.seq = s.seq - uint64(i)
		r.el = s.listOf(r.Severity).PushBack(r)
		s.same[violationOf(r.Event)] = append(s.same[violationOf(r.Event)], r)
	}
	s.capBySeverityLocked()
}

// listOf is the list a severity's events are in. "warning" is a warning and
// everything else is counted as critical: no event is outside both.
func (s *Store) listOf(severity string) *list.List {
	if severity == "warning" {
		return s.warnings
	}
	return s.criticals
}

// insertSorted puts a row in its list at its time: above the rows of that time
// and of earlier ones. New events are the newest, so that is at or near the
// head.
func (s *Store) insertSorted(r *row) {
	s.seq++
	r.seq = s.seq
	l := s.listOf(r.Severity)
	el := l.Front()
	for el != nil && r.at.Before(el.Value.(*row).at) {
		el = el.Next()
	}
	if el == nil {
		r.el = l.PushBack(r)
	} else {
		r.el = l.InsertBefore(r, el)
	}
	key := violationOf(r.Event)
	s.same[key] = append(s.same[key], r)
}

// remove takes a row out of its list. The row is not forgotten by its ID:
// that is the caller's to decide.
func (s *Store) remove(r *row) {
	s.listOf(r.Severity).Remove(r.el)
	key := violationOf(r.Event)
	rows := s.same[key]
	for i := range rows {
		if rows[i] == r {
			rows[i] = rows[len(rows)-1]
			rows = rows[:len(rows)-1]
			break
		}
	}
	if len(rows) == 0 {
		delete(s.same, key)
	} else {
		s.same[key] = rows
	}
}

// repeated folds an event into the row of the same violation within the
// window, the one shown highest, and returns that row as it then is. The
// caller holds s.mu.
func (s *Store) repeated(e Event, t time.Time) (Event, bool) {
	var hit *row
	for _, r := range s.same[violationOf(e)] {
		if t.Sub(r.at).Abs() < dedupWindowSecs*time.Second && (hit == nil || r.above(hit)) {
			hit = r
		}
	}
	if hit == nil {
		return Event{}, false
	}
	// Removed from its place and put where its new time belongs.
	s.remove(hit)
	hit.Count++
	hit.Time, hit.at = e.Time, t
	s.insertSorted(hit)
	return hit.Event, true
}

// flushLocked has the events written to disk. The caller holds s.mu.
//
// One writer at a time, and one more round for whatever changed while it
// wrote, rather than a write and a copy of the whole list for every event.
func (s *Store) flushLocked() {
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
	s.mu.RLock()
	snapshot := s.list()
	cfgSnap := s.cfg
	s.mu.RUnlock()
	if err := eventfile.Write(s.path, snapshot, stored(cfgSnap)); err != nil {
		log.Printf("admission-store: flush error: %v", err)
	}
}

// Flush writes the list to disk and returns when it is there. For stopping:
// the writer that follows the events is at most a second behind them, and a
// process that ends does not wait for it.
func (s *Store) Flush() {
	s.write()
}

// Refused records n requests of audit events that were sent here and not read
// in full, and why. What was in them that was not read is not known: not
// whether refusals or warnings, nor how many, nor of which namespace.
func (s *Store) Refused(n uint64, why string) { s.lost.Add("", "", n, why) }

// Lost is how many requests of audit events were not read in full, since
// Sentinel started: its Other.
func (s *Store) Lost() eventloss.Counts { return s.lost.Counts() }

// Subscribe returns a per-subscriber channel and an unsubscribe function.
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

// SubscribeEvery delivers every event and every repeat, and leaves none out:
// for alerting and syslog, where an event left out is an alert nobody is sent.
// The store waits for such a subscriber, so it has to take what it is handed
// without waiting on anything itself.
func (s *Store) SubscribeEvery() (<-chan Event, func()) {
	ch, gone := make(chan Event, 256), make(chan struct{})
	s.mu.Lock()
	s.every[ch] = gone
	s.mu.Unlock()
	return ch, func() {
		close(gone) // lets go of a broadcast that is waiting on this one
		s.mu.Lock()
		delete(s.every, ch)
		s.mu.Unlock()
		close(ch)
	}
}

// broadcast sends the event to all registered subscribers: without waiting to
// the pages' streams, which read the list again, and waiting for those that
// asked for every event.
func (s *Store) broadcast(e Event) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- e:
		default:
		}
	}
	for ch, gone := range s.every {
		select {
		case ch <- e:
		case <-gone:
		}
	}
}

// Run watches K8s Warning events and captures VAP violations. Reconnects automatically.
func (s *Store) Run(ctx context.Context, typed kubernetes.Interface) {
	for {
		if ctx.Err() != nil {
			return
		}
		s.watchOnce(ctx, typed)
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (s *Store) watchOnce(ctx context.Context, typed kubernetes.Interface) {
	watcher, err := typed.CoreV1().Events("").Watch(ctx, metav1.ListOptions{
		FieldSelector: "type=Warning",
	})
	if err != nil {
		log.Printf("admission-watcher: watch error: %v", err)
		return
	}
	defer watcher.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case res, ok := <-watcher.ResultChan():
			if !ok {
				return
			}
			// A deleted Event is the apiserver expiring an old one, not a new
			// violation.
			if res.Type != watch.Added && res.Type != watch.Modified {
				continue
			}
			e, ok := res.Object.(*corev1.Event)
			if !ok {
				continue
			}
			if !strings.Contains(e.Message, "ValidatingAdmissionPolicy") {
				continue
			}
			s.addFromK8sEvent(e)
		}
	}
}

func (s *Store) addFromK8sEvent(e *corev1.Event) {
	uid := string(e.UID)
	s.mu.Lock()
	if _, exists := s.seen[uid]; exists {
		s.mu.Unlock()
		return
	}
	s.seen[uid] = struct{}{}

	t := e.LastTimestamp.UTC().Format(time.RFC3339)
	if t == "" || e.LastTimestamp.IsZero() {
		t = time.Now().UTC().Format(time.RFC3339)
	}
	policy, binding, violation := ParseVAPMessage(e.Message)
	evt := Event{
		ID:           uid,
		Count:        1,
		Time:         t,
		Namespace:    e.InvolvedObject.Namespace,
		InvolvedKind: e.InvolvedObject.Kind,
		InvolvedName: e.InvolvedObject.Name,
		PolicyName:   policy,
		BindingName:  binding,
		Message:      violation,
		Severity:     "critical",
		RawMessage:   e.Message,
		Source:       "k8s-event",
	}

	s.addLocked(evt)
}

// Add appends a new event (from audit webhook) with 30s deduplication.
func (s *Store) Add(e Event) {
	if e.Count == 0 {
		e.Count = 1
	}
	s.mu.Lock()
	if _, exists := s.seen[e.ID]; exists {
		s.mu.Unlock()
		return
	}
	s.addLocked(e)
}

// addLocked stores an event whose ID has not been seen: folded into the row of
// the same violation within dedupWindowSecs, or as a row of its own. It is
// called with s.mu held and returns with it released.
func (s *Store) addLocked(e Event) {
	e.Shorten()
	t, err := parseTime(e.Time)
	if err != nil {
		// No place in a list kept in order of time: shown to who is
		// watching, and not kept.
		s.mu.Unlock()
		s.broadcast(e)
		return
	}
	if updated, ok := s.repeated(e, t); ok {
		// A Kubernetes Event comes again under its UID and must not be
		// counted again. An audit event's ID is never seen twice: remembering
		// each one folded into a row grew without end.
		if e.Source != "audit" {
			s.seen[e.ID] = struct{}{}
		}
		s.flushLocked()
		s.mu.Unlock()
		s.broadcast(updated)
		return
	}
	s.seen[e.ID] = struct{}{}
	s.insertSorted(&row{Event: e, at: t})
	s.applyRetentionLocked()
	s.flushLocked()
	s.mu.Unlock()
	s.broadcast(e)
}

// applyRetentionLocked applies TTL and the caps of each severity. Caller must hold s.mu.Lock().
func (s *Store) applyRetentionLocked() {
	// TTL eviction first, then count cap. The lists are in order of time, so
	// what has aged out is at their tails.
	cutoff := time.Now().UTC().AddDate(0, 0, -s.cfg.TTLDays)
	for _, l := range []*list.List{s.warnings, s.criticals} {
		for l.Len() > 0 && l.Back().Value.(*row).at.Before(cutoff) {
			s.forget(l.Back().Value.(*row))
		}
	}
	s.capBySeverityLocked()
}

// capBySeverityLocked keeps the newest of each severity, up to its number, so
// that neither can push the other out.
func (s *Store) capBySeverityLocked() {
	for s.warnings.Len() > s.cfg.MaxWarnings {
		s.forget(s.warnings.Back().Value.(*row))
	}
	for s.criticals.Len() > s.cfg.MaxCriticals {
		s.forget(s.criticals.Back().Value.(*row))
	}
}

// forget removes a row for good.
func (s *Store) forget(r *row) {
	s.remove(r)
	delete(s.seen, r.ID)
}

// list is the events as shown, newest first: the two lists merged. The caller
// holds s.mu.
func (s *Store) list() []Event {
	out := make([]Event, 0, s.warnings.Len()+s.criticals.Len())
	w, c := s.warnings.Front(), s.criticals.Front()
	for w != nil || c != nil {
		if c == nil || (w != nil && w.Value.(*row).above(c.Value.(*row))) {
			out = append(out, w.Value.(*row).Event)
			w = w.Next()
		} else {
			out = append(out, c.Value.(*row).Event)
			c = c.Next()
		}
	}
	return out
}

// List returns all stored events (newest first).
func (s *Store) List() []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.list()
}

var vapPattern = regexp.MustCompile(`ValidatingAdmissionPolicy '([^']+)' with binding '([^']+)'`)

// ParseVAPMessage extracts policyName, bindingName, and violation message from a K8s denial message.
func ParseVAPMessage(msg string) (policy, binding, violation string) {
	m := vapPattern.FindStringSubmatch(msg)
	if len(m) == 3 {
		policy, binding = m[1], m[2]
	}
	if idx := strings.Index(msg, "denied request: "); idx >= 0 {
		violation = msg[idx+len("denied request: "):]
	} else {
		violation = msg
	}
	return
}

// WaitForFlush blocks until every flush started so far has finished. Test-only.
func (s *Store) WaitForFlush() {
	s.flushWG.Wait()
}
