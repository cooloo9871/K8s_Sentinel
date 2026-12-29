package alert

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
)

type scene struct {
	rules    *Store
	events   *security.Store
	admitted *admission.Store
	d        *Dispatcher
}

// newScene is a dispatcher running over stores of its own, sending as fast as
// the webhook answers.
func newScene(t *testing.T) *scene {
	t.Helper()
	dir := t.TempDir()
	s := &scene{
		rules:    NewStore(filepath.Join(dir, "alerts.json")),
		events:   security.NewStore(filepath.Join(dir, "security.json")),
		admitted: admission.NewStore(filepath.Join(dir, "admission.json")),
	}
	s.events.SetRetention(security.RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 7})
	s.admitted.SetRetention(admission.RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 30})
	s.d = NewDispatcher(s.rules, s.events, s.admitted)
	s.d.pace = 0
	ctx, cancel := context.WithCancel(context.Background())
	s.d.Run(ctx)
	t.Cleanup(func() {
		cancel()
		s.events.WaitForFlush()
		s.admitted.WaitForFlush()
	})
	time.Sleep(20 * time.Millisecond) // the dispatcher has subscribed
	return s
}

func (s *scene) rule(t *testing.T, id, url string) {
	t.Helper()
	if err := s.rules.Create(AlertRule{
		ID: id, Name: id, WebhookURL: url, Enabled: true,
		EventTypes: []string{"security", "admission"}, Severities: []string{"warning", "critical"},
	}); err != nil {
		t.Fatal(err)
	}
}

func killed(i int) k8s.TetragonEvent {
	return k8s.TetragonEvent{
		Type: "kprobe", PolicyName: "file-monitoring", Action: "kill", Function: "security_file_permission",
		Namespace: "ns", Pod: "pod", Binary: "/usr/bin/cat", FilePath: fmt.Sprintf("/etc/app/%06d.conf", i),
		Time: time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited 20s for %s", what)
		}
	}
}

// 2200 criticals in a burst, each a different event: each is sent. Up to 256
// waited before, and the rest were dropped with a line in the log.
func TestABurstOfCriticalsIsAllSent(t *testing.T) {
	var got atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Microsecond)
		got.Add(1)
	}))
	defer srv.Close()
	s := newScene(t)
	s.rule(t, "r1", srv.URL)

	for i := 0; i < 2200; i++ {
		s.events.Add(killed(i))
	}
	waitFor(t, "2200 alerts", func() bool { return got.Load() == 2200 })
	if st := s.d.Delivery("r1"); st == nil || st.Failed != 0 {
		t.Fatalf("delivery of the rule: %+v", st)
	}
}

// The same for refusals at admission: a batch of 400 from the API server is
// stored in a moment, and each is sent. The dispatcher was handed them through
// 64 places that dropped what did not fit, without a word.
func TestABatchOfRefusalsIsAllSent(t *testing.T) {
	var got atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Microsecond)
		got.Add(1)
	}))
	defer srv.Close()
	s := newScene(t)
	s.rule(t, "r1", srv.URL)

	now := time.Now().UTC().Format(time.RFC3339Nano)
	for i := 0; i < 1200; i++ {
		s.admitted.Add(admission.Event{
			ID: fmt.Sprintf("a-%d", i), Time: now, Namespace: "ns", Resource: "configmaps", Name: fmt.Sprintf("cm-%d", i),
			Operation: "create", PolicyName: "p", BindingName: "b", Message: "no", Severity: "critical", Source: "audit",
		})
	}
	waitFor(t, "1200 alerts", func() bool { return got.Load() == 1200 })
}

// A webhook that does not answer holds up neither the storing of events nor
// the alerts to another webhook.
func TestAWebhookThatDoesNotAnswerHoldsUpOnlyItsOwnAlerts(t *testing.T) {
	release := make(chan struct{})
	stuck := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer stuck.Close()
	defer close(release)
	var got atomic.Int64
	fine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got.Add(1) }))
	defer fine.Close()
	s := newScene(t)
	s.rule(t, "stuck", stuck.URL)
	s.rule(t, "fine", fine.URL)

	start := time.Now()
	for i := 0; i < 600; i++ {
		s.events.Add(killed(i))
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("storing 600 events took %v with a webhook that does not answer", took)
	}
	if n := len(s.events.List()); n != 600 {
		t.Fatalf("%d of 600 events stored", n)
	}
	waitFor(t, "600 alerts to the webhook that answers", func() bool { return got.Load() == 600 })
}

// With more waiting for a webhook than there is room for, warnings are given
// up for criticals. An alert given up is counted against its rule, where the
// Alerts page shows it, and its cooldown is forgotten: the next occurrence is
// sent, not held back as a repeat of an alert that never went out.
func TestAlertsGivenUpAreCountedAndTheirCooldownForgotten(t *testing.T) {
	d := NewDispatcher(nil, nil, nil)
	d.outbox = newOutbox(d, 1200) // room for two; never started, so everything waits
	d.last["k-w1"], d.last["k-w2"], d.last["k-c3"] = time.Now(), time.Now(), time.Now()
	body := make([]byte, 300)

	if !d.enqueue(queuedSend{id: "warn-rule", url: "u", body: body, cooldownKey: "k-w1"}, false) ||
		!d.enqueue(queuedSend{id: "warn-rule", url: "u", body: body, cooldownKey: "k-w2"}, false) {
		t.Fatal("an alert was not taken while there was room")
	}
	// No room: the oldest warning makes room for the critical.
	if !d.enqueue(queuedSend{id: "crit-rule", url: "u", body: body, cooldownKey: "k-c3"}, true) {
		t.Fatal("a critical was not taken while a warning waited")
	}
	// No room, and a warning: not taken.
	if d.enqueue(queuedSend{id: "warn-rule", url: "u", body: body, cooldownKey: "k-w4"}, false) {
		t.Fatal("a warning was taken with no room")
	}
	if st := d.Delivery("warn-rule"); st == nil || st.Failed != 2 {
		t.Fatalf("the warnings' rule counts %+v, want 2 not sent", st)
	}
	if st := d.Delivery("crit-rule"); st != nil {
		t.Fatalf("the critical's rule counts %+v, want nothing", st)
	}
	if _, held := d.last["k-w1"]; held {
		t.Error("the cooldown of the warning given up is still held")
	}
	if _, held := d.last["k-w2"]; !held {
		t.Error("the cooldown of the warning that waits was forgotten")
	}
}
