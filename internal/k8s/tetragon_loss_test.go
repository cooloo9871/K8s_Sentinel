package k8s

import (
	"strings"
	"testing"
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
