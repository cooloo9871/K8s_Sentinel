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

// batches posts a batch every gap, n times, and leaves the clock at the last.
func batches(h *IngestionHealth, clock *time.Time, gap time.Duration, n int) {
	for i := 0; i < n; i++ {
		if i > 0 {
			*clock = clock.Add(gap)
		}
		h.AuditWebhookReceived()
	}
}

// An audit log that was arriving and stops is shown as stopped, not as
// receiving for a day: an API server that posted every five seconds and is
// quiet for five minutes has lost its webhook. After a day without a batch it
// is a cluster that sends none.
func TestAuditWebhookThatStops(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	batches(h, &clock, 5*time.Second, 13) // to 10:01:00

	clock = clock.Add(4 * time.Minute)
	if s, _ := webhookState(h); s.State != "receiving" || !s.Connected || s.LastError != "" {
		t.Errorf("four minutes after the last batch: %+v, want receiving", s)
	}
	clock = clock.Add(2 * time.Minute)
	s, _ := webhookState(h)
	if s.State != "stopped" || s.Connected || s.LastEventAt != "2026-12-29T10:01:00Z" {
		t.Errorf("six minutes after the last batch: %+v, want stopped, last batch 10:01", s)
	}
	if s.LastError != "The API server has stopped sending its audit log" || s.LastErrorAt != "2026-12-29T10:06:00Z" {
		t.Errorf("stopped: error %q at %q", s.LastError, s.LastErrorAt)
	}
	clock = clock.Add(23 * time.Hour)
	if s, _ := webhookState(h); s.State != "stopped" {
		t.Errorf("23 hours after the last batch: state %q, want stopped", s.State)
	}
	clock = clock.Add(time.Hour)
	if s, _ := webhookState(h); s.State != "none" || s.LastError != "" || s.LastEventAt != "2026-12-29T10:01:00Z" {
		t.Errorf("a day after the last batch: %+v, want none, with the time of the last batch", s)
	}
	h.AuditWebhookReceived()
	if s, _ := webhookState(h); s.State != "receiving" {
		t.Errorf("a batch again: state %q, want receiving", s.State)
	}
}

// How long an API server may be quiet is taken from how it posts: three
// times its usual gap, which is a gap that has come twice. One whose policy
// records little and that posts once an hour is believed from its third hour.
func TestAuditWebhookQuietIsLearntFromTheGaps(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	h.AuditWebhookReceived()
	for hour := 1; hour <= 2; hour++ {
		clock = clock.Add(6 * time.Minute)
		if s, _ := webhookState(h); s.State != "stopped" {
			t.Errorf("hour %d of an hourly API server, six minutes in: state %q, want stopped", hour, s.State)
		}
		clock = clock.Add(54 * time.Minute)
		h.AuditWebhookReceived()
	}
	clock = clock.Add(2*time.Hour + 59*time.Minute)
	if s, _ := webhookState(h); s.State != "receiving" {
		t.Errorf("an hourly API server, quiet for under three hours: state %q, want receiving", s.State)
	}
	clock = clock.Add(2 * time.Minute)
	if s, _ := webhookState(h); s.State != "stopped" {
		t.Errorf("an hourly API server, quiet for over three hours: state %q, want stopped", s.State)
	}

	// The gaps are forgotten after nine days of shorter ones.
	h.AuditWebhookReceived()
	batches(h, &clock, 10*time.Minute, 10*24*6)
	clock = clock.Add(31 * time.Minute)
	if s, _ := webhookState(h); s.State != "stopped" {
		t.Errorf("ten days of a batch every ten minutes, then 31 quiet minutes: state %q, want stopped", s.State)
	}

	// Never more than a day, whatever the gaps were.
	h.AuditWebhookReceived()
	batches(h, &clock, 20*time.Hour, 3)
	clock = clock.Add(23 * time.Hour)
	if s, _ := webhookState(h); s.State != "receiving" {
		t.Errorf("23 hours after a batch, the gaps 20 hours: state %q, want receiving", s.State)
	}
	clock = clock.Add(2 * time.Hour)
	if s, _ := webhookState(h); s.State != "none" {
		t.Errorf("25 hours after a batch: state %q, want none", s.State)
	}
}

// webhookDays steps a clock a minute at a time from start to end, with act
// saying what happens in each, and gives the minutes of each day (by its
// number from start) that the audit webhook was in each state.
func webhookDays(h *IngestionHealth, clock *time.Time, start, end time.Time, act func(now time.Time)) []map[string]int {
	var days []map[string]int
	for *clock = start; clock.Before(end); *clock = clock.Add(time.Minute) {
		act(*clock)
		day := int(clock.Sub(start) / (24 * time.Hour))
		for len(days) <= day {
			days = append(days, map[string]int{})
		}
		s, _ := webhookState(h)
		days[day][s.State]++
	}
	return days
}

// A cluster whose audit policy records only what people do: a batch every
// five minutes from 08:00 to 18:00, Monday to Friday, none at night or over
// the weekend. Its first two nights show as stopped, since a gap counts once
// it has come twice. After that it is never stopped again, in any week, the
// one with a Monday off included: what was learnt of the nights is not lost
// over the days nothing arrives.
func TestAuditWebhookOnAClusterWorkedOnInWorkingHours(t *testing.T) {
	monday := time.Date(2027, 1, 4, 0, 0, 0, 0, time.UTC)
	holiday := monday.AddDate(0, 0, 14) // the Monday of the third week
	office := func(now time.Time) bool {
		day := now.Truncate(24 * time.Hour)
		return now.Weekday() >= time.Monday && now.Weekday() <= time.Friday && !day.Equal(holiday) &&
			now.Hour() >= 8 && now.Hour() < 18
	}
	var clock time.Time
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	h.LoadAuditWebhook(t.TempDir() + "/audit-webhook.json")
	days := webhookDays(h, &clock, monday, monday.AddDate(0, 0, 28), func(now time.Time) {
		if office(now) && now.Minute()%5 == 0 {
			h.AuditWebhookReceived()
		}
	})
	stopped := 0
	for day, states := range days {
		t.Logf("day %2d %s: %v", day+1, monday.AddDate(0, 0, day).Format("Mon"), states)
		if day >= 3 && states["stopped"] > 0 {
			t.Errorf("day %d (%s): stopped for %d minutes on a cluster where nothing is wrong",
				day+1, monday.AddDate(0, 0, day).Format("Mon"), states["stopped"])
		}
		stopped += states["stopped"]
	}
	// The two nights it had to see: from 18:05 and from 18:15 to 08:00.
	if want := (13*60 + 55) + (13*60 + 45); stopped != want {
		t.Errorf("stopped for %d minutes in all, want the first two nights, %d", stopped, want)
	}
	// The weekend is a day of receiving and then no audit log, in grey.
	if sunday := days[6]; sunday["none"] != 24*60 {
		t.Errorf("the first Sunday: %v, want none all day", sunday)
	}
}

// The one time the audit log was cut off does not make the next stop show
// late, however long it was: on the documented policy a stop shows after five
// minutes before it and after it. A second one within the eight days does.
func TestAuditWebhookAfterAnOutage(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	stopsAfter := func() time.Duration {
		was := clock
		defer func() { clock = was }()
		for {
			if s, _ := webhookState(h); s.State != "receiving" {
				return clock.Sub(was)
			}
			clock = clock.Add(5 * time.Second)
		}
	}
	batches(h, &clock, 5*time.Second, 720)
	if got := stopsAfter(); got != 5*time.Minute {
		t.Errorf("a batch every 5 s, then none: not receiving after %v, want 5m", got)
	}
	clock = clock.Add(8 * time.Hour) // cut off for eight hours
	batches(h, &clock, 5*time.Second, 720)
	if got := stopsAfter(); got != 5*time.Minute {
		t.Errorf("after one outage of 8 h: the next stop shows after %v, want 5m", got)
	}
	clock = clock.Add(2 * time.Hour) // and again, for two
	batches(h, &clock, 5*time.Second, 720)
	if got := stopsAfter(); got != 6*time.Hour {
		t.Errorf("after outages of 8 h and 2 h: the next stop shows after %v, want 6h", got)
	}
	// Forgotten nine days after the first of them.
	batches(h, &clock, time.Minute, 9*24*60)
	if got := stopsAfter(); got != 5*time.Minute {
		t.Errorf("nine days after the outages: a stop shows after %v, want 5m", got)
	}
}

// One post without the token, from anything in the cluster, does not turn a
// working audit log red: while batches arrive the state is receiving, and the
// refusal shows as a time only.
func TestAuditWebhookARefusedPostBesideBatchesIsNotRefused(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	batches(h, &clock, 5*time.Second, 13)

	// For five minutes: a refused post, then the batch, then a look.
	for i := 0; i < 60; i++ {
		clock = clock.Add(time.Second)
		h.AuditWebhookRefused(false)
		if s, _ := webhookState(h); s.State != "receiving" {
			t.Fatalf("a second after a refused post, batches arriving: state %q", s.State)
		}
		clock = clock.Add(4 * time.Second)
		h.AuditWebhookReceived()
		s, _ := webhookState(h)
		if s.State != "receiving" || !s.Connected || s.LastError != "" {
			t.Fatalf("refused posts beside batches: %+v, want receiving and no error", s)
		}
		if s.LastRefusedAt == "" {
			t.Fatal("the refusal is not shown as a time")
		}
	}
}

// Refused is an API server whose posts are refused and that gets none in: it
// begins once that has lasted longer than its batches are apart, says which
// of the two reasons it has, and ends five minutes after the last refusal,
// when the state is what it would have been without them.
func TestAuditWebhookRefused(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	batches(h, &clock, 5*time.Second, 13) // to 10:01:00

	// The token is taken out of the API server's file: every post refused.
	for i := 0; i < 4; i++ {
		clock = clock.Add(10 * time.Second)
		h.AuditWebhookRefused(false)
	}
	s, _ := webhookState(h)
	if s.State != "refused" || s.Connected || s.LastErrorAt != "2026-12-29T10:01:40Z" || s.LastRefusedAt != "2026-12-29T10:01:40Z" {
		t.Errorf("refused for 30 seconds, no batch since: %+v, want refused at 10:01:40", s)
	}
	if s.LastError != "Every post is refused: the token is wrong or missing" {
		t.Errorf("LastError = %q", s.LastError)
	}
	h.AuditWebhookRefused(true)
	if s, _ := webhookState(h); s.State != "refused" || s.LastError != "Every post is refused: Sentinel has no audit webhook token" {
		t.Errorf("refused for want of a token: %+v", s)
	}

	// Put right: the first batch ends it.
	clock = clock.Add(10 * time.Second)
	h.AuditWebhookReceived()
	if s, _ := webhookState(h); s.State != "receiving" || s.LastError != "" || s.LastRefusedAt != "2026-12-29T10:01:40Z" {
		t.Errorf("a batch after the refusals: %+v, want receiving, last refused 10:01:40", s)
	}
	// And the time it was refused is not how this API server posts.
	clock = clock.Add(6 * time.Minute)
	if s, _ := webhookState(h); s.State != "stopped" {
		t.Errorf("six quiet minutes after that: state %q, want stopped", s.State)
	}
}

// The refusals end, and with them the state, never a day later.
func TestAuditWebhookRefusedEndsMinutesAfterTheLastRefusal(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)

	// A cluster that sends no audit log, and one post from a pod.
	h.AuditWebhookRefused(false)
	if s, _ := webhookState(h); s.State != "none" {
		t.Errorf("at the one refused post: state %q, want none", s.State)
	}
	clock = clock.Add(time.Minute)
	if s, _ := webhookState(h); s.State != "refused" {
		t.Errorf("a minute after a refused post, nothing ever received: state %q, want refused", s.State)
	}
	clock = clock.Add(4*time.Minute + time.Second)
	if s, _ := webhookState(h); s.State != "none" || s.LastError != "" || s.LastRefusedAt != "2026-12-29T10:00:00Z" {
		t.Errorf("five minutes after the one refused post: %+v, want none, last refused 10:00", s)
	}
	clock = clock.Add(24 * time.Hour)
	if s, _ := webhookState(h); s.LastRefusedAt != "" {
		t.Errorf("a day later the refusal is still shown: %q", s.LastRefusedAt)
	}

	// On an API server that posts every ten minutes, refusals count after
	// two, and return it to receiving five after they end.
	batches(h, &clock, 10*time.Minute, 4)
	for i := 0; i < 3; i++ {
		clock = clock.Add(time.Minute)
		h.AuditWebhookRefused(false)
		want := "receiving"
		if i == 2 {
			want = "refused"
		}
		if s, _ := webhookState(h); s.State != want {
			t.Errorf("refused for %d minutes on a ten-minute API server: state %q, want %s", i, s.State, want)
		}
	}
	clock = clock.Add(5*time.Minute + time.Second)
	if s, _ := webhookState(h); s.State != "receiving" {
		t.Errorf("five minutes after the last refusal, eight after the last batch: state %q, want receiving", s.State)
	}
}

// What is kept in the data directory: when the last batch arrived and how far
// apart they were. A Sentinel that starts again shows a quiet API server as
// before, and the time it was down itself is not the audit log's silence.
func TestAuditWebhookOverARestart(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	path := t.TempDir() + "/audit-webhook.json"
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	h.LoadAuditWebhook(path)
	batches(h, &clock, time.Hour, 3) // to 12:00, the last one written, an hour learnt

	// Down for five hours: more than this API server is allowed quiet.
	clock = clock.Add(5 * time.Hour)
	again := NewIngestionHealth()
	again.now = fixedClock(&clock)
	again.LoadAuditWebhook(path)
	if s, _ := webhookState(again); s.State != "receiving" || s.LastEventAt != "2026-12-29T12:00:00Z" {
		t.Errorf("after a restart: %+v, want receiving, last batch 12:00", s)
	}
	// The three hours it had are counted from the start.
	clock = clock.Add(2*time.Hour + 59*time.Minute)
	if s, _ := webhookState(again); s.State != "receiving" {
		t.Errorf("under three hours after the start: state %q, want receiving", s.State)
	}
	clock = clock.Add(2 * time.Minute)
	if s, _ := webhookState(again); s.State != "stopped" {
		t.Errorf("over three hours after the start: state %q, want stopped", s.State)
	}
	// The gap over the time down is not learnt: still three hours.
	again.AuditWebhookReceived()
	clock = clock.Add(3*time.Hour + time.Minute)
	if s, _ := webhookState(again); s.State != "stopped" {
		t.Errorf("three hours after the batch that followed the restart: state %q, want stopped", s.State)
	}

	// Written at most once a minute, however many batches arrive.
	again.AuditWebhookReceived() // 23:02, written
	clock = clock.Add(30 * time.Second)
	again.AuditWebhookReceived()
	third := NewIngestionHealth()
	third.now = fixedClock(&clock)
	third.LoadAuditWebhook(path)
	if s, _ := webhookState(third); s.LastEventAt != "2026-12-29T23:02:00Z" {
		t.Errorf("LastEventAt = %q, want the batch that was written, 23:02:00", s.LastEventAt)
	}
}

// Where the audit log is read by forwarders on the nodes, they are the source
// and the webhook nobody set up is not shown beside them. Posts that are
// refused do not add it, however long they go on: only batches that get in.
func TestAuditWebhookBesideForwarders(t *testing.T) {
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	h := NewIngestionHealth()
	h.now = fixedClock(&clock)
	heard := func() { h.AuditHeard("master-0", "2026-12-29T10:00:00Z", 0) }
	heard()
	if s, ok := webhookState(h); ok {
		t.Errorf("shown beside a forwarder with nothing received: %+v", s)
	}
	for i := 0; i < 12; i++ {
		clock = clock.Add(10 * time.Second)
		heard()
		h.AuditWebhookRefused(false)
		if s, ok := webhookState(h); ok {
			t.Fatalf("posts being refused beside a forwarder: shown, %+v", s)
		}
	}
	h.AuditWebhookReceived()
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
