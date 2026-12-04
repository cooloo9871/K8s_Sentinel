package admission

import (
	"testing"
	"time"
)

// Seen on a real cluster: a request let through with a warning, seconds after
// the same one was refused, was counted into the refusal and never shown.
func TestARefusalAndAWarningAreNotOneEvent(t *testing.T) {
	s := NewStore("")
	e := Event{Time: time.Now().UTC().Format(time.RFC3339), Namespace: "demo", Name: "web", Operation: "CREATE", PolicyName: "p", Source: "audit"}
	add := func(id, severity string) {
		e.ID, e.Severity = id, severity
		s.Add(e)
	}
	add("1", "critical")
	add("2", "warning")
	add("3", "critical")
	events := s.List()
	if len(events) != 2 {
		t.Fatalf("%d events, want the refusal and the warning: %+v", len(events), events)
	}
	for _, got := range events {
		if want := map[string]int{"critical": 2, "warning": 1}[got.Severity]; got.Count != want {
			t.Errorf("%s counted %d times, want %d", got.Severity, got.Count, want)
		}
	}
}
