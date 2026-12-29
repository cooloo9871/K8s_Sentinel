package admission

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// listAsBefore is the list as it was kept up to v0.98.0: one slice in order of
// time, searched and filtered whole for each event. What the store holds now
// has to be this, event for event and in this order.
type listAsBefore struct {
	events []Event
	seen   map[string]bool
	cfg    RetentionConfig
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

func (r *listAsBefore) insertSorted(evt Event) {
	evtT, err := parseTime(evt.Time)
	if err != nil {
		r.events = append([]Event{evt}, r.events...)
		return
	}
	for i, existing := range r.events {
		exT, err2 := parseTime(existing.Time)
		if err2 != nil || !evtT.Before(exT) {
			r.events = append(r.events, Event{})
			copy(r.events[i+1:], r.events[i:])
			r.events[i] = evt
			return
		}
	}
	r.events = append(r.events, evt)
}

func (r *listAsBefore) applyRetention() {
	cutoff := time.Now().UTC().AddDate(0, 0, -r.cfg.TTLDays)
	kept := r.events[:0]
	for _, e := range r.events {
		if t, err := parseTime(e.Time); err != nil || t.Before(cutoff) {
			delete(r.seen, e.ID)
			continue
		}
		kept = append(kept, e)
	}
	r.events = kept
	warnSlots, critSlots := r.cfg.MaxWarnings, r.cfg.MaxCriticals
	kept = r.events[:0]
	for _, e := range r.events {
		slots := &critSlots
		if e.Severity == "warning" {
			slots = &warnSlots
		}
		if *slots == 0 {
			delete(r.seen, e.ID)
			continue
		}
		*slots--
		kept = append(kept, e)
	}
	r.events = kept
}

func (r *listAsBefore) add(e Event) {
	if e.Count == 0 {
		e.Count = 1
	}
	if r.seen[e.ID] {
		return
	}
	for i, existing := range r.events {
		if sameViolation(existing, e) && timeDiffSecs(e.Time, existing.Time) < dedupWindowSecs {
			updated := existing
			updated.Count++
			updated.Time = e.Time
			r.events = append(r.events[:i], r.events[i+1:]...)
			r.insertSorted(updated)
			// A Kubernetes Event is delivered again under the same UID; an
			// audit event never is.
			if e.Source == "k8s-event" {
				r.seen[e.ID] = true
			}
			return
		}
	}
	r.seen[e.ID] = true
	r.insertSorted(e)
	r.applyRetention()
}

func TestTheListIsWhatItWasEventForEvent(t *testing.T) {
	old := flushPause
	flushPause = time.Millisecond
	defer func() { flushPause = old }()

	for seed := int64(1); seed <= 20; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		path := filepath.Join(t.TempDir(), "events.json")
		s := NewStore(path)
		ref := &listAsBefore{seen: map[string]bool{}, cfg: s.GetRetention()}
		at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
		for step := 0; step < 3000; step++ {
			switch n := rnd.Intn(100); {
			case n < 2:
				cfg := RetentionConfig{MaxWarnings: rnd.Intn(30), MaxCriticals: rnd.Intn(30), TTLDays: 30}
				s.SetRetention(cfg)
				ref.cfg = cfg
				ref.applyRetention()
			case n < 4:
				// Stopped and started: the file is the list, and what it
				// has seen is what the list holds.
				s.WaitForFlush()
				s = NewStore(path)
				ref.seen = map[string]bool{}
				for _, e := range ref.events {
					ref.seen[e.ID] = true
				}
			default:
				// The API server's times are whole seconds or finer, mostly
				// later, sometimes the same, sometimes earlier.
				at = at.Add(time.Duration(rnd.Intn(4)-1) * 700 * time.Millisecond)
				if rnd.Intn(40) == 0 {
					at = at.Add(40 * time.Second)
				}
				when := at
				if rnd.Intn(50) == 0 {
					when = at.AddDate(0, 0, -31) // older than is kept
				}
				stamp := when.Format(time.RFC3339Nano)
				if rnd.Intn(3) == 0 {
					stamp = when.Format(time.RFC3339)
				}
				if rnd.Intn(60) == 0 {
					stamp = "not a time"
				}
				severity := []string{"critical", "warning", ""}[rnd.Intn(3)]
				ns, name := fmt.Sprintf("ns-%d", rnd.Intn(3)), fmt.Sprintf("cm-%d", rnd.Intn(8))
				if rnd.Intn(5) == 0 {
					// The Events watcher: a UID that comes again, a refusal.
					ke := &corev1.Event{
						ObjectMeta:     metav1.ObjectMeta{UID: types.UID(fmt.Sprintf("uid-%d", rnd.Intn(300)))},
						InvolvedObject: corev1.ObjectReference{Kind: "ConfigMap", Namespace: ns, Name: name},
						LastTimestamp:  metav1.NewTime(when),
						Message:        "ValidatingAdmissionPolicy 'p' with binding 'b' denied request: no",
					}
					s.addFromK8sEvent(ke)
					ref.add(Event{
						ID: string(ke.UID), Time: when.UTC().Format(time.RFC3339), Namespace: ns,
						InvolvedKind: "ConfigMap", InvolvedName: name, PolicyName: "p", BindingName: "b",
						Message: "no", Severity: "critical", RawMessage: ke.Message, Source: "k8s-event",
					})
				} else {
					e := Event{
						ID: fmt.Sprintf("audit-%d-%d", seed, step), Time: stamp, Namespace: ns, Resource: "configmaps",
						Name: name, Operation: []string{"create", "update"}[rnd.Intn(2)], PolicyName: "p",
						BindingName: "b", Message: "no", Severity: severity, Source: "audit",
					}
					s.Add(e)
					ref.add(e)
				}
			}
			if got := s.List(); !reflect.DeepEqual(got, append([]Event{}, ref.events...)) {
				t.Fatalf("seed %d, step %d: the list holds %d events, before this change it held %d\n got %+v\nwant %+v",
					seed, step, len(got), len(ref.events), first(got, 4), first(ref.events, 4))
			}
		}
		s.WaitForFlush()
	}
}

func first(e []Event, n int) []Event {
	if len(e) > n {
		return e[:n]
	}
	return e
}

// Storing an event costs the same whether the list holds ten events or ten
// thousand. It used to read the time of every stored event, and move the list,
// for each event that arrived.
func TestStoringAnEventCostsTheSameHoweverLongTheListIs(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "events.json"))
	t.Cleanup(s.WaitForFlush)
	s.SetRetention(RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 30})
	n := 0
	add := func() {
		n++
		s.Add(Event{
			ID: fmt.Sprintf("a-%d", n), Time: time.Now().UTC().Format(time.RFC3339Nano), Namespace: "ns",
			Name: fmt.Sprintf("cm-%d", n), Operation: "create", PolicyName: "p", Message: "no",
			Severity: []string{"critical", "warning"}[n%2], Source: "audit",
		})
	}
	for i := 0; i < 12000; i++ {
		add()
	}
	if got := len(s.List()); got != 10000 {
		t.Fatalf("the list holds %d events, want 10000", got)
	}
	if allocs := testing.AllocsPerRun(500, add); allocs > 40 {
		t.Fatalf("storing one event into a full list made %.0f allocations", allocs)
	}
	start := time.Now()
	for i := 0; i < 20000; i++ {
		add()
	}
	if per := time.Since(start) / 20000; per > 200*time.Microsecond {
		t.Fatalf("storing one event into a full list took %v", per)
	}
}

// An audit event folded into a row is not remembered by its ID: no two have
// the same one, and remembering each grew without end under a retry loop.
func TestRepeatsFoldedIntoARowAreNotRemembered(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "events.json"))
	t.Cleanup(s.WaitForFlush)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for i := 0; i < 1000; i++ {
		s.Add(Event{ID: fmt.Sprintf("a-%d", i), Time: now, Namespace: "ns", Name: "cm", Operation: "create", PolicyName: "p", Severity: "critical", Source: "audit"})
	}
	if got := s.List(); len(got) != 1 || got[0].Count != 1000 {
		t.Fatalf("got %+v, want one row of 1000", got)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.seen) != 1 {
		t.Fatalf("%d IDs are remembered for one row", len(s.seen))
	}
}
