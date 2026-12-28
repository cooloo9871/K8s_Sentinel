package admission

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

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

func sameViolation(a, b Event) bool {
	return a.PolicyName == b.PolicyName &&
		a.Namespace == b.Namespace &&
		a.Name == b.Name &&
		a.InvolvedName == b.InvolvedName &&
		a.Operation == b.Operation &&
		a.Source == b.Source &&
		// A request refused and one let through with a warning are two outcomes.
		a.Severity == b.Severity
}

func parseTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

func timeDiffSecs(t1, t2 string) float64 {
	d1, err1 := parseTime(t1)
	d2, err2 := parseTime(t2)
	if err1 != nil || err2 != nil {
		return 9999
	}
	diff := d1.Sub(d2)
	if diff < 0 {
		diff = -diff
	}
	return diff.Seconds()
}

type eventFile struct {
	Events    []Event          `json:"events"`
	Retention *storedRetention `json:"retention,omitempty"`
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

// Store holds VAP violation events in a ring buffer with file persistence.
type Store struct {
	mu     sync.RWMutex
	events []Event
	seen   map[string]struct{}     // deduplicate by event ID
	subs   map[chan Event]struct{} // per-subscriber channels for fanout
	path   string                  // file path for persistence
	cfg    RetentionConfig
	// A write to disk is under way, and the list has changed since it began.
	flushing, flushAgain bool
	// Flushes still in flight, for a test to wait for.
	flushWG sync.WaitGroup
}

func NewStore(path string) *Store {
	cfg := DefaultRetentionConfig()
	s := &Store{
		events: make([]Event, 0, cfg.MaxWarnings+cfg.MaxCriticals),
		seen:   make(map[string]struct{}),
		subs:   make(map[chan Event]struct{}),
		path:   path,
		cfg:    cfg,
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
	data, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var f eventFile
	if err := json.Unmarshal(data, &f); err != nil {
		return
	}
	if f.Retention != nil {
		s.cfg = f.Retention.config()
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -s.cfg.TTLDays)
	for _, e := range f.Events {
		if _, exists := s.seen[e.ID]; exists {
			continue
		}
		// Skip TTL-expired events
		if t, err2 := parseTime(e.Time); err2 == nil && t.Before(cutoff) {
			continue
		}
		s.seen[e.ID] = struct{}{}
		s.events = append(s.events, e)
	}
	sortEventsDesc(s.events)
	s.capBySeverityLocked()
}

// sortEventsDesc sorts events newest-first in place using Go sort.
func sortEventsDesc(events []Event) {
	// Simple insertion sort (list is typically nearly sorted)
	for i := 1; i < len(events); i++ {
		key := events[i]
		keyT, err := parseTime(key.Time)
		if err != nil {
			continue
		}
		j := i - 1
		for j >= 0 {
			jT, err2 := parseTime(events[j].Time)
			if err2 != nil || !keyT.After(jT) {
				break
			}
			events[j+1] = events[j]
			j--
		}
		events[j+1] = key
	}
}

// insertSorted inserts evt into s.events maintaining newest-first order.
func (s *Store) insertSorted(evt Event) {
	evtT, err := parseTime(evt.Time)
	if err != nil {
		s.events = append([]Event{evt}, s.events...)
		return
	}
	for i, existing := range s.events {
		exT, err2 := parseTime(existing.Time)
		if err2 != nil || !evtT.Before(exT) {
			// Insert at position i
			s.events = append(s.events, Event{})
			copy(s.events[i+1:], s.events[i:])
			s.events[i] = evt
			return
		}
	}
	s.events = append(s.events, evt)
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
		s.mu.RLock()
		snapshot := make([]Event, len(s.events))
		copy(snapshot, s.events)
		cfgSnap := s.cfg
		s.mu.RUnlock()

		if data, err := json.Marshal(eventFile{Events: snapshot, Retention: stored(cfgSnap)}); err != nil {
			log.Printf("admission-store: flush marshal error: %v", err)
		} else if err := os.WriteFile(s.path+".tmp", data, 0600); err != nil {
			log.Printf("admission-store: flush write error: %v", err)
		} else if err := os.Rename(s.path+".tmp", s.path); err != nil {
			log.Printf("admission-store: flush rename error: %v", err)
		}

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

// broadcast sends the event to all registered subscribers (non-blocking).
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

	// Content-based dedup within 30s (K8s may create new UIDs for the same retry)
	for i, existing := range s.events {
		if sameViolation(existing, evt) && timeDiffSecs(evt.Time, existing.Time) < dedupWindowSecs {
			updated := existing
			updated.Count++
			updated.Time = evt.Time
			// Remove from current position, then re-insert at sorted position
			s.events = append(s.events[:i], s.events[i+1:]...)
			s.insertSorted(updated)
			s.flushLocked()
			s.mu.Unlock()
			s.broadcast(updated)
			return
		}
	}

	s.insertSorted(evt)
	s.applyRetentionLocked()
	s.flushLocked()
	s.mu.Unlock()

	s.broadcast(evt)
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
	// Dedup: if same violation within dedupWindowSecs, increment count and move to top
	for i, existing := range s.events {
		if sameViolation(existing, e) && timeDiffSecs(e.Time, existing.Time) < dedupWindowSecs {
			updated := existing
			updated.Count++
			updated.Time = e.Time
			updated.Operation = e.Operation // update to latest verb
			// Remove from current position, then re-insert at sorted position
			s.events = append(s.events[:i], s.events[i+1:]...)
			s.insertSorted(updated)
			s.seen[e.ID] = struct{}{}
			s.flushLocked()
			s.mu.Unlock()
			s.broadcast(updated)
			return
		}
	}
	s.seen[e.ID] = struct{}{}
	s.insertSorted(e)
	s.applyRetentionLocked()
	s.flushLocked()
	s.mu.Unlock()
	s.broadcast(e)
}

// applyRetentionLocked applies TTL and the caps of each severity. Caller must hold s.mu.Lock().
func (s *Store) applyRetentionLocked() {
	// TTL eviction first, then count cap
	cutoff := time.Now().UTC().AddDate(0, 0, -s.cfg.TTLDays)
	kept := s.events[:0]
	for _, e := range s.events {
		if t, err := parseTime(e.Time); err != nil || t.Before(cutoff) {
			delete(s.seen, e.ID)
			continue
		}
		kept = append(kept, e)
	}
	s.events = kept
	s.capBySeverityLocked()
}

// capBySeverityLocked keeps the newest of each severity, up to its number, so
// that neither can push the other out. "warning" is a warning and everything
// else is counted as critical: no event is outside both numbers.
func (s *Store) capBySeverityLocked() {
	warnSlots, critSlots := s.cfg.MaxWarnings, s.cfg.MaxCriticals
	kept := s.events[:0]
	for _, e := range s.events {
		slots := &critSlots
		if e.Severity == "warning" {
			slots = &warnSlots
		}
		if *slots == 0 {
			delete(s.seen, e.ID)
			continue
		}
		*slots--
		kept = append(kept, e)
	}
	s.events = kept
}

// List returns all stored events (newest first).
func (s *Store) List() []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make([]Event, len(s.events))
	copy(cp, s.events)
	return cp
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
