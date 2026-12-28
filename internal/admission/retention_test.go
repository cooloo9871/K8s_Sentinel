package admission

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// fill adds n events of a severity, each its own, the last added the newest.
// It gives their IDs, oldest first.
func fill(s *Store, severity, prefix string, n int) []string {
	ids := make([]string, n)
	start := time.Now().UTC().Add(-time.Hour)
	for i := range ids {
		ids[i] = fmt.Sprintf("%s-%d", prefix, i)
		s.Add(Event{
			ID: ids[i], Time: start.Add(time.Duration(i) * time.Second).Format(time.RFC3339),
			Namespace: "demo", Name: ids[i], Operation: "create", PolicyName: "p", Source: "audit", Severity: severity,
		})
	}
	return ids
}

// held is the IDs the store holds of a severity, oldest first.
func held(s *Store, severity string) []string {
	ids := []string{}
	for _, e := range s.List() {
		if e.Severity == severity {
			ids = append([]string{e.ID}, ids...)
		}
	}
	return ids
}

func init() { flushPause = time.Millisecond }

// newStore is an empty store on a file of the test's own.
func newStore(t *testing.T) *Store {
	return openStore(t, filepath.Join(t.TempDir(), "admission.json"))
}

// openStore is a store on the file given. A write still landing when the test
// ends would race with the removal of its directory.
func openStore(t *testing.T, path string) *Store {
	s := NewStore(path)
	t.Cleanup(s.WaitForFlush)
	return s
}

func same(a, b []string) bool { return fmt.Sprint(a) == fmt.Sprint(b) }

func TestAFloodOfOneSeverityLeavesTheOther(t *testing.T) {
	for _, c := range []struct{ flood, other string }{{"warning", "critical"}, {"critical", "warning"}} {
		t.Run(c.flood, func(t *testing.T) {
			s := newStore(t)
			s.SetRetention(RetentionConfig{MaxWarnings: 3, MaxCriticals: 3, TTLDays: 30})
			kept := fill(s, c.other, "kept", 3)
			flood := fill(s, c.flood, "flood", 50)
			if got := held(s, c.other); !same(got, kept) {
				t.Errorf("a flood of %s left %v of %s, want %v", c.flood, got, c.other, kept)
			}
			if got := held(s, c.flood); !same(got, flood[47:]) {
				t.Errorf("of the flood %v are kept, want the newest three %v", got, flood[47:])
			}
		})
	}
}

func TestLoweringANumberRemovesTheOldestOfThatSeverityOnly(t *testing.T) {
	s := newStore(t)
	s.SetRetention(RetentionConfig{MaxWarnings: 5, MaxCriticals: 5, TTLDays: 30})
	warnings, criticals := fill(s, "warning", "w", 5), fill(s, "critical", "c", 5)

	s.SetRetention(RetentionConfig{MaxWarnings: 2, MaxCriticals: 5, TTLDays: 30})
	if got := held(s, "warning"); !same(got, warnings[3:]) {
		t.Errorf("warnings kept %v, want the newest two %v", got, warnings[3:])
	}
	if got := held(s, "critical"); !same(got, criticals) {
		t.Errorf("lowering the warnings left criticals %v, want all of %v", got, criticals)
	}

	s.SetRetention(RetentionConfig{MaxWarnings: 2, MaxCriticals: 1, TTLDays: 30})
	if got := held(s, "critical"); !same(got, criticals[4:]) {
		t.Errorf("criticals kept %v, want the newest %v", got, criticals[4:])
	}
	if got := held(s, "warning"); !same(got, warnings[3:]) {
		t.Errorf("lowering the criticals left warnings %v, want %v", got, warnings[3:])
	}
	// An event that went can come again.
	s.SetRetention(RetentionConfig{MaxWarnings: 5, MaxCriticals: 5, TTLDays: 30})
	fill(s, "warning", "w", 1)
	if got := held(s, "warning"); len(got) != 3 {
		t.Errorf("an event removed by the cap was not taken again: %v", got)
	}
}

// What a version with one number for both severities wrote.
func oldFile(t *testing.T, maxEvents int, events []Event) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "admission.json")
	data, _ := json.Marshal(map[string]any{"events": events, "retention": map[string]int{"maxEvents": maxEvents, "ttlDays": 45}})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTheSingleNumberOfAnOlderVersionIsEachSeveritys(t *testing.T) {
	now := time.Now().UTC()
	var events []Event
	// Full of refusals: the single number was the most of either severity.
	for i := 0; i < 8; i++ {
		severity := "critical"
		if i == 3 {
			severity = "warning"
		}
		events = append(events, Event{ID: fmt.Sprint(i), Count: 1, Time: now.Add(-time.Duration(i) * time.Minute).Format(time.RFC3339), Name: fmt.Sprint(i), Severity: severity, Source: "audit"})
	}
	s := openStore(t, oldFile(t, 8, events))
	if got, want := s.GetRetention(), (RetentionConfig{MaxWarnings: 8, MaxCriticals: 8, TTLDays: 45}); got != want {
		t.Errorf("retention %+v, want %+v", got, want)
	}
	if got := s.List(); len(got) != 8 {
		t.Errorf("%d events after the upgrade, want all 8", len(got))
	}

	// More than a severity may be given is what an older version was left by
	// this one: the two numbers together.
	if got := openStore(t, oldFile(t, 10000, nil)).GetRetention(); got.MaxWarnings != 5000 || got.MaxCriticals != 5000 {
		t.Errorf("retention %+v, want 5000 of each", got)
	}
}

// The file as a version with one number reads it.
type olderFile struct {
	Events    []Event `json:"events"`
	Retention *struct {
		MaxEvents int `json:"maxEvents"`
		TTLDays   int `json:"ttlDays"`
	} `json:"retention"`
}

func TestAnOlderVersionKeepsEveryEventOfTheFile(t *testing.T) {
	s := newStore(t)
	path := s.path
	s.SetRetention(RetentionConfig{MaxWarnings: 4, MaxCriticals: 3, TTLDays: 60})
	fill(s, "warning", "w", 9)
	fill(s, "critical", "c", 9)
	s.WaitForFlush()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f olderFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Events) != 7 {
		t.Fatalf("%d events on file, want 7", len(f.Events))
	}
	// It cuts the list to maxEvents when it starts.
	if f.Retention == nil || f.Retention.MaxEvents != 7 || f.Retention.TTLDays != 60 {
		t.Errorf("an older version reads retention %+v, want room for all 7 and 60 days", f.Retention)
	}

	// And this version reads its own file as it wrote it.
	again := openStore(t, path)
	if got, want := again.GetRetention(), (RetentionConfig{MaxWarnings: 4, MaxCriticals: 3, TTLDays: 60}); got != want {
		t.Errorf("after a restart retention is %+v, want %+v", got, want)
	}
	if w, c := held(again, "warning"), held(again, "critical"); len(w) != 4 || len(c) != 3 {
		t.Errorf("after a restart %d warnings and %d criticals, want 4 and 3", len(w), len(c))
	}
}

// Only "warning" and "critical" are written, but nothing on file is left
// outside both numbers, to be kept for ever or dropped unseen.
func TestAnEventOfNoKnownSeverityCountsAsCritical(t *testing.T) {
	now := time.Now().UTC()
	var events []Event
	for i := 0; i < 4; i++ {
		events = append(events, Event{ID: fmt.Sprint(i), Count: 1, Time: now.Add(-time.Duration(i) * time.Minute).Format(time.RFC3339), Name: fmt.Sprint(i), Source: "k8s-event"})
	}
	s := openStore(t, oldFile(t, 4, events))
	if got := s.List(); len(got) != 4 {
		t.Fatalf("%d events kept, want all 4", len(got))
	}
	s.SetRetention(RetentionConfig{MaxWarnings: 4, MaxCriticals: 2, TTLDays: 45})
	got := s.List()
	if len(got) != 2 || got[0].ID != "0" || got[1].ID != "1" {
		t.Errorf("under 2 criticals %+v are kept, want the newest two", got)
	}
}
