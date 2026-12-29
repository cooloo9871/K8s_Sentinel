package security

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// listAsBefore is the list as it was kept up to v0.98.0: one slice, every
// stored event compared with each new one, and filtered and cut again for each.
// What the store holds now has to be this, event for event and in this order.
type listAsBefore struct {
	evts []Event
	cfg  RetentionConfig
}

func (r *listAsBefore) cap(evts []Event) []Event {
	warnSlots, critSlots := r.cfg.MaxWarnings, r.cfg.MaxCriticals
	out := make([]Event, 0, len(evts))
	for _, e := range evts {
		if e.Severity == "critical" && critSlots > 0 {
			out = append(out, e)
			critSlots--
		} else if e.Severity == "warning" && warnSlots > 0 {
			out = append(out, e)
			warnSlots--
		}
	}
	return out
}

func (r *listAsBefore) add(raw k8s.TetragonEvent) {
	t, _ := parseTime(raw.Time)
	for i, e := range r.evts {
		if sameEvent(e, raw) {
			et, _ := parseTime(e.Time)
			if t.Sub(et).Abs() < dedupWindowSecs*time.Second {
				updated := e
				updated.Count++
				updated.Time = raw.Time
				if updated.Container == "" {
					updated.Container = raw.Container
				}
				copy(r.evts[1:i+1], r.evts[:i])
				r.evts[0] = updated
				return
			}
		}
	}
	newEvt := Event{
		ID:   raw.Time + "-" + raw.Pod + "-" + raw.Binary + "-" + raw.PolicyName,
		Time: raw.Time, Count: 1, Severity: raw.Severity(),
		Namespace: raw.Namespace, Pod: raw.Pod, Container: raw.Container,
		Binary: raw.Binary, Function: raw.Function, Hook: raw.HookKind(),
		PolicyName: raw.PolicyName, Action: raw.Action, FilePath: raw.FilePath, FileOp: raw.FileOp,
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -r.cfg.TTLDays)
	withNew := append([]Event{newEvt}, r.evts...)
	filtered := withNew[:0]
	for _, e := range withNew {
		if et, err := parseTime(e.Time); err == nil && et.After(cutoff) {
			filtered = append(filtered, e)
		}
	}
	r.evts = r.cap(filtered)
}

func TestTheListIsWhatItWasEventForEvent(t *testing.T) {
	old := flushPause
	flushPause = time.Millisecond
	defer func() { flushPause = old }()

	for seed := int64(1); seed <= 20; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		path := filepath.Join(t.TempDir(), "events.json")
		s := NewStore(path)
		ref := &listAsBefore{cfg: s.GetRetention()}
		at := time.Now().UTC().Add(-time.Hour)
		for step := 0; step < 3000; step++ {
			switch n := rnd.Intn(100); {
			case n < 2:
				cfg := RetentionConfig{MaxWarnings: rnd.Intn(30), MaxCriticals: rnd.Intn(30), TTLDays: 7}
				s.SetRetention(cfg)
				ref.cfg = cfg
				ref.evts = ref.cap(ref.evts)
			case n < 4:
				// Stopped and started: the file is the list.
				s.WaitForFlush()
				s = NewStore(path)
			default:
				// Mostly a little later, sometimes past the window, sometimes
				// a little earlier, as two nodes' clocks are.
				at = at.Add(time.Duration(rnd.Intn(4000)-500) * time.Millisecond)
				if rnd.Intn(40) == 0 {
					at = at.Add(40 * time.Second)
				}
				when := at
				if rnd.Intn(50) == 0 {
					when = at.AddDate(0, 0, -8) // older than is kept
				}
				action := "monitor"
				if rnd.Intn(2) == 0 {
					action = "kill"
				}
				e := k8s.TetragonEvent{
					Type: "kprobe", PolicyName: "p", Action: action, Function: "security_file_permission",
					Namespace: "ns", Pod: fmt.Sprintf("pod-%d", rnd.Intn(4)), Binary: "/bin/sh",
					FilePath: fmt.Sprintf("/tmp/f%d", rnd.Intn(12)), FileOp: "write",
					Time: when.Format(time.RFC3339Nano),
				}
				if rnd.Intn(3) == 0 {
					e.Container = "app"
				}
				s.Add(e)
				ref.add(e)
			}
			if got := s.List(); !reflect.DeepEqual(got, append([]Event{}, ref.evts...)) {
				t.Fatalf("seed %d, step %d: the list holds %d events, before this change it held %d\n got %+v\nwant %+v",
					seed, step, len(got), len(ref.evts), first(got, 5), first(ref.evts, 5))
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
// thousand. It used to build a string for every stored event and a new list,
// for each event that arrived: with full lists Sentinel could not keep up with
// 200 a second, and what it could not take was dropped.
func TestStoringAnEventCostsTheSameHoweverLongTheListIs(t *testing.T) {
	s := newTestStore(t)
	s.SetRetention(RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 7})
	n := 0
	add := func() {
		n++
		action := "monitor"
		if n%2 == 0 {
			action = "kill"
		}
		s.Add(k8s.TetragonEvent{
			Type: "kprobe", PolicyName: "p", Action: action, Function: "security_file_permission",
			Namespace: "ns", Pod: "pod", Binary: "/bin/sh", FilePath: fmt.Sprintf("/tmp/f%d", n), FileOp: "write",
			Time: time.Now().UTC().Format(time.RFC3339Nano),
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
