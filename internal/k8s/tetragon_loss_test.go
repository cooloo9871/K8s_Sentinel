package k8s

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnAgentsLossCountersAreAddedUp(t *testing.T) {
	metrics := `# HELP tetragon_notify_overflowed_events_total The total number of events dropped because listener buffer was full
# TYPE tetragon_notify_overflowed_events_total counter
tetragon_notify_overflowed_events_total 40
tetragon_observer_ringbuf_events_lost_total 2
tetragon_observer_ringbuf_queue_events_lost_total{cpu="1"} 3
tetragon_observer_ringbuf_events_received_total 99999
tetragon_events_total{type="PROCESS_KPROBE"} 12345
`
	if got := parseTetragonLost(strings.NewReader(metrics)); got != 45 {
		t.Fatalf("lost = %d, want 45", got)
	}
}

func TestLostEventsAreCountedOnTheirSource(t *testing.T) {
	h := NewIngestionHealth()
	h.AddTetragonLost("w1", 5) // a node no stream has been tried for
	if _, ok := h.TetragonStatus("w1"); ok {
		t.Fatal("a count made a source of a node nothing streams from")
	}
	h.MarkTetragonConnected("w1")
	h.AddTetragonLost("w1", 5)
	h.AddTetragonLost("w1", 2)
	h.AddHubbleLost(9)
	st, _ := h.TetragonStatus("w1")
	if st.Lost != 7 || st.LastLostAt == "" || !st.Connected {
		t.Fatalf("tetragon = %+v, want 7 lost on a connected stream", st)
	}
	snap := h.Snapshot()
	if hub := snap[len(snap)-1]; hub.Lost != 9 || hub.LastLostAt == "" {
		t.Fatalf("hubble = %+v, want 9 lost", hub)
	}
}

func TestAnAuditForwarderIsASourceWithAPositionAndACount(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "audit-forwarders.json")
	h := NewIngestionHealth()
	h.now = func() time.Time { return now }
	h.LoadAuditPositions(path)

	if got := h.AuditPosition("master1"); got != "" {
		t.Fatalf("position of a forwarder never heard from = %q", got)
	}
	h.AuditHeard("master1", "2026-01-01T00:00:00.000001Z", 0)
	h.AuditHeard("master1", "2026-01-01T00:00:00.000000Z", 7) // an older word does not move it back
	if got := h.AuditPosition("master1"); got != "2026-01-01T00:00:00.000001Z" {
		t.Fatalf("position = %q", got)
	}
	audit := func(h *IngestionHealth) []SourceStatus {
		var out []SourceStatus
		for _, s := range h.Snapshot() {
			if s.Kind == "audit" {
				out = append(out, s)
			}
		}
		return out
	}
	if got := audit(h); len(got) != 1 || !got[0].Connected || got[0].Lost != 7 || got[0].LastLostAt == "" {
		t.Fatalf("audit sources = %+v, want master1 connected with 7 lost", got)
	}

	// Silent for longer than it ever is between two words.
	now = now.Add(2 * time.Minute)
	if got := audit(h); got[0].Connected || got[0].LastError == "" {
		t.Fatalf("a silent forwarder = %+v, want not connected and saying why", got[0])
	}

	// A Sentinel that starts again still knows where the forwarder was, and
	// does not list it until it is heard from.
	again := NewIngestionHealth()
	again.LoadAuditPositions(path)
	if got := again.AuditPosition("master1"); got != "2026-01-01T00:00:00.000001Z" {
		t.Fatalf("position after a restart = %q", got)
	}
	if got := audit(again); len(got) != 0 {
		t.Fatalf("after a restart, before any word: %+v", got)
	}
}
