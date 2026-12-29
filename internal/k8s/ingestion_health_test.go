package k8s

import (
	"fmt"
	"testing"
	"time"
)

// fixedClock returns a controllable now() for deterministic timestamps.
func fixedClock(t *time.Time) func() time.Time {
	return func() time.Time { return *t }
}

func TestIngestionHealthConnectEventError(t *testing.T) {
	clock := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)

	h.MarkTetragonConnected("node-a")
	h.MarkTetragonEvent("node-a")
	h.MarkTetragonEvent("node-a")

	st, ok := h.TetragonStatus("node-a")
	if !ok {
		t.Fatal("node-a not recorded")
	}
	if !st.Connected {
		t.Error("node-a should be connected")
	}
	if st.EventCount != 2 {
		t.Errorf("EventCount = %d, want 2", st.EventCount)
	}
	if st.ConsecutiveFailures != 0 {
		t.Errorf("ConsecutiveFailures = %d, want 0", st.ConsecutiveFailures)
	}
	if st.LastEventAt == "" || st.LastConnectAt == "" {
		t.Error("connect/event timestamps should be set")
	}

	// A stream error marks it disconnected and starts the failure streak.
	clock = clock.Add(time.Minute)
	h.MarkTetragonError("node-a", fmt.Errorf("connection refused"))
	st, _ = h.TetragonStatus("node-a")
	if st.Connected {
		t.Error("node-a should be disconnected after an error")
	}
	if st.ConsecutiveFailures != 1 {
		t.Errorf("ConsecutiveFailures = %d, want 1", st.ConsecutiveFailures)
	}
	if st.LastError != "connection refused" {
		t.Errorf("LastError = %q, want %q", st.LastError, "connection refused")
	}

	// A second consecutive failure accumulates.
	h.MarkTetragonError("node-a", fmt.Errorf("connection refused"))
	st, _ = h.TetragonStatus("node-a")
	if st.ConsecutiveFailures != 2 {
		t.Errorf("ConsecutiveFailures = %d, want 2", st.ConsecutiveFailures)
	}

	// Reconnecting clears the streak but keeps the cumulative event count.
	h.MarkTetragonConnected("node-a")
	st, _ = h.TetragonStatus("node-a")
	if !st.Connected || st.ConsecutiveFailures != 0 {
		t.Errorf("after reconnect: connected=%v failures=%d, want true/0", st.Connected, st.ConsecutiveFailures)
	}
	if st.EventCount != 2 {
		t.Errorf("EventCount after reconnect = %d, want 2 (cumulative)", st.EventCount)
	}
}

// A node whose very first attempt fails must still be recorded, so a
// never-reachable agent is visible rather than silently absent.
func TestIngestionHealthErrorBeforeAnyConnect(t *testing.T) {
	h := NewIngestionHealth()
	h.MarkTetragonError("node-b", fmt.Errorf("dial: i/o timeout"))
	st, ok := h.TetragonStatus("node-b")
	if !ok {
		t.Fatal("node-b not recorded after a first-attempt failure")
	}
	if st.Connected || st.ConsecutiveFailures != 1 {
		t.Errorf("node-b: connected=%v failures=%d, want false/1", st.Connected, st.ConsecutiveFailures)
	}
}

func TestIngestionHealthSnapshotOrder(t *testing.T) {
	h := NewIngestionHealth()
	h.MarkTetragonConnected("node-c")
	h.MarkTetragonConnected("node-a")
	h.MarkHubbleConnected()
	h.MarkHubbleEvent()

	snap := h.Snapshot()
	if len(snap) != 4 {
		t.Fatalf("snapshot has %d sources, want 4", len(snap))
	}
	// Tetragon nodes sorted by name, then Hubble, then the audit log.
	want := []struct{ kind, name string }{
		{"tetragon", "node-a"},
		{"tetragon", "node-c"},
		{"hubble", "hubble"},
		{"audit-webhook", "kube-apiserver"},
	}
	for i, w := range want {
		if snap[i].Kind != w.kind || snap[i].Name != w.name {
			t.Errorf("snap[%d] = %s/%s, want %s/%s", i, snap[i].Kind, snap[i].Name, w.kind, w.name)
		}
	}
}

// Hubble's connect point is its first flow, so an event alone must flip it to
// connected.
func TestIngestionHealthHubbleEventImpliesConnected(t *testing.T) {
	h := NewIngestionHealth()
	h.MarkHubbleEvent()
	hubble := h.Snapshot()[0]
	if hubble.Kind != "hubble" || !hubble.Connected || hubble.EventCount != 1 {
		t.Errorf("hubble = %+v, want connected with 1 event", hubble)
	}
}

// Every method is safe on a nil receiver, so stream-path wiring never needs a
// guard.
func TestIngestionHealthNilSafe(t *testing.T) {
	var h *IngestionHealth
	h.MarkTetragonConnected("x")
	h.MarkTetragonError("x", fmt.Errorf("e"))
	h.MarkTetragonEvent("x")
	h.MarkHubbleConnected()
	h.MarkHubbleError(fmt.Errorf("e"))
	h.MarkHubbleEvent()
	if _, ok := h.TetragonStatus("x"); ok {
		t.Error("nil receiver should report nothing recorded")
	}
	if h.Snapshot() != nil {
		t.Error("nil receiver Snapshot should be nil")
	}
}

// A recovered source clears its failure streak on the next event, so it never
// shows connected-yet-failing.
func TestIngestionHealthEventClearsFailures(t *testing.T) {
	h := NewIngestionHealth()
	h.MarkTetragonError("node-a", fmt.Errorf("boom"))
	h.MarkTetragonEvent("node-a")
	st, _ := h.TetragonStatus("node-a")
	if !st.Connected || st.ConsecutiveFailures != 0 {
		t.Errorf("after event: connected=%v failures=%d, want true/0", st.Connected, st.ConsecutiveFailures)
	}
}

// PruneTetragon drops nodes no longer present and keeps the ones still alive.
func TestIngestionHealthPrune(t *testing.T) {
	h := NewIngestionHealth()
	h.MarkTetragonConnected("node-a")
	h.MarkTetragonConnected("node-b")
	h.PruneTetragon(map[string]bool{"node-a": true})
	if _, ok := h.TetragonStatus("node-a"); !ok {
		t.Error("node-a should be kept")
	}
	if _, ok := h.TetragonStatus("node-b"); ok {
		t.Error("node-b should have been pruned")
	}
}

// webhookState is the state of the API server's audit webhook as Event
// Sources is given it, and whether it is given at all.
func webhookState(h *IngestionHealth) (SourceStatus, bool) {
	for _, s := range h.Snapshot() {
		if s.Kind == "audit-webhook" {
			return s, true
		}
	}
	return SourceStatus{}, false
}

// Every cluster has the audit log as a source. One that was never sent a
// batch has received nothing, and that is not a failure: connected is false
// and there is no error for the Dashboard to raise.
func TestAuditWebhookWithNothingReceived(t *testing.T) {
	h := NewIngestionHealth()
	s, ok := webhookState(h)
	if !ok {
		t.Fatal("no audit webhook source on a cluster that sends nothing")
	}
	if s.State != "none" || s.Connected || s.LastError != "" || s.ConsecutiveFailures != 0 {
		t.Errorf("got %+v, want state none, not connected, no error", s)
	}
}

// A batch says the API server is connected, and goes on saying it through a
// quiet day: an API server with nothing to send is not one that is cut off.
// After that day nothing was received.
func TestAuditWebhookReceivingOutlastsAQuietDay(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	h.AuditWebhookReceived()

	clock = clock.Add(23 * time.Hour)
	if s, _ := webhookState(h); s.State != "receiving" || !s.Connected || s.LastEventAt != "2026-12-29T10:00:00Z" {
		t.Errorf("23 hours after a batch: %+v, want receiving since 10:00", s)
	}
	clock = clock.Add(2 * time.Hour)
	if s, _ := webhookState(h); s.State != "none" || s.Connected || s.LastEventAt != "2026-12-29T10:00:00Z" {
		t.Errorf("25 hours after a batch: %+v, want none, with the time of the last batch", s)
	}
}

// A refusal after the last batch is the state, and says which of the two
// reasons it has. A batch that gets in afterwards ends it once the refusals
// have stopped for a minute and a half: while they go on beside batches that
// get in, one API server of several is still being refused.
func TestAuditWebhookRefused(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	h.AuditWebhookReceived()

	clock = clock.Add(time.Hour)
	h.AuditWebhookRefused(false)
	clock = clock.Add(5 * time.Hour)
	s, _ := webhookState(h)
	if s.State != "refused" || s.Connected || s.LastErrorAt != "2026-12-29T11:00:00Z" {
		t.Errorf("hours after a refusal with no batch since: %+v, want refused at 11:00", s)
	}
	if s.LastError != "A post with a wrong or missing token was refused" {
		t.Errorf("LastError = %q", s.LastError)
	}

	h.AuditWebhookRefused(false)
	clock = clock.Add(10 * time.Second)
	h.AuditWebhookReceived()
	if s, _ := webhookState(h); s.State != "refused" {
		t.Errorf("a batch ten seconds after a refusal: state %q, want refused still", s.State)
	}
	clock = clock.Add(2 * time.Minute)
	if s, _ := webhookState(h); s.State != "receiving" || s.LastError != "" {
		t.Errorf("two minutes after the last refusal, a batch since: %+v, want receiving and no error", s)
	}

	h.AuditWebhookRefused(true)
	if s, _ := webhookState(h); s.State != "refused" || s.LastError != "Sentinel has no audit webhook token, so every post is refused" {
		t.Errorf("refused for want of a token: %+v", s)
	}
	clock = clock.Add(25 * time.Hour)
	if s, _ := webhookState(h); s.State != "none" {
		t.Errorf("a day after the last refusal: state %q, want none", s.State)
	}
}

// When the last batch arrived is kept in the data directory, so that a
// Sentinel that starts again does not show a quiet API server as sending
// nothing until its next batch.
func TestAuditWebhookRemembersTheLastBatchOverARestart(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	path := t.TempDir() + "/audit-webhook.json"
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	h.LoadAuditWebhook(path)
	h.AuditWebhookReceived()

	clock = clock.Add(3 * time.Hour)
	again := NewIngestionHealth()
	again.now = fixedClock(&clock)
	again.LoadAuditWebhook(path)
	if s, _ := webhookState(again); s.State != "receiving" || s.LastEventAt != "2026-12-29T10:00:00Z" {
		t.Errorf("after a restart: %+v, want receiving since 10:00", s)
	}

	// Written at most once a minute, however many batches arrive.
	clock = clock.Add(30 * time.Second)
	again.AuditWebhookReceived()
	clock = clock.Add(20 * time.Second)
	again.AuditWebhookReceived()
	third := NewIngestionHealth()
	third.now = fixedClock(&clock)
	third.LoadAuditWebhook(path)
	if s, _ := webhookState(third); s.LastEventAt != "2026-12-29T13:00:30Z" {
		t.Errorf("LastEventAt = %q, want the batch that was written, 13:00:30", s.LastEventAt)
	}
}

// Where the audit log is read by forwarders on the nodes, they are the source
// and the webhook nobody set up is not shown beside them. One that is being
// sent something is, and no longer once that has stopped: the audit log
// arrives by the forwarders, and one post refused in passing is not a day of
// the audit log not arriving.
func TestAuditWebhookIsShownBesideForwardersOnlyWhileItIsSentSomething(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	heard := func() { h.AuditHeard("master-0", "2026-12-29T10:00:00Z", 0) }
	heard()
	if s, ok := webhookState(h); ok {
		t.Errorf("shown beside a forwarder with nothing received: %+v", s)
	}
	h.AuditWebhookRefused(false)
	if s, ok := webhookState(h); !ok || s.State != "refused" {
		t.Errorf("a post being refused beside a forwarder: shown=%v %+v, want refused", ok, s)
	}
	clock = clock.Add(2 * time.Minute)
	heard()
	if s, ok := webhookState(h); ok {
		t.Errorf("two minutes after the one refused post, beside a forwarder: still shown, %+v", s)
	}
	h.AuditWebhookReceived()
	clock = clock.Add(time.Hour)
	heard()
	if s, ok := webhookState(h); !ok || s.State != "receiving" {
		t.Errorf("a webhook that does receive, beside a forwarder: shown=%v %+v, want receiving", ok, s)
	}
}

func TestAuditWebhookOnANilReceiver(t *testing.T) {
	var h *IngestionHealth
	h.AuditWebhookReceived()
	h.AuditWebhookRefused(true)
}
