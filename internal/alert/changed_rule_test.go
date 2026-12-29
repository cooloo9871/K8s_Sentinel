package alert

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// slowHook is a webhook that takes a while over each alert, so that a burst
// waits for it, and keeps the paths of the files the alerts were about.
type slowHook struct {
	*httptest.Server
	mu  sync.Mutex
	got int
}

func newSlowHook(t *testing.T) *slowHook {
	h := &slowHook{}
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Millisecond)
		h.mu.Lock()
		h.got++
		h.mu.Unlock()
	}))
	t.Cleanup(h.Close)
	return h
}

func (h *slowHook) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.got
}

// settled waits until the webhook has been sent nothing for a while and
// returns how many alerts it got in all.
func (h *slowHook) settled() int {
	for last, since := h.count(), time.Now(); ; time.Sleep(5 * time.Millisecond) {
		if n := h.count(); n != last {
			last, since = n, time.Now()
		} else if time.Since(since) > 300*time.Millisecond {
			return n
		}
	}
}

// burst stores n criticals and waits until some of their alerts are out and
// most still wait.
func burst(t *testing.T, s *scene, h *slowHook, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		s.events.Add(killed(i))
	}
	waitFor(t, "the first alerts", func() bool { return h.count() >= 5 })
}

// The alerts of a rule wait for its webhook, one a second. Deleted or disabled
// meanwhile, the rule sends no more: a full queue went on for over an hour.
func TestAlertsThatWaitAreNotSentOnceTheirRuleIsGone(t *testing.T) {
	for name, remove := range map[string]func(s *scene){
		"deleted":  func(s *scene) { s.rules.Delete("r1") },
		"disabled": func(s *scene) { r, _ := s.rules.Get("r1"); r.Enabled = false; s.rules.Update(r) },
	} {
		h := newSlowHook(t)
		s := newScene(t)
		s.rule(t, "r1", h.URL)
		burst(t, s, h, 600)
		remove(s)
		at := h.count()
		if after := h.settled(); after > at+1 { // the one on its way
			t.Errorf("%s with %d alerts sent: %d more went out", name, at, after-at)
		}
	}
}

// A rule that was changed: what waits is sent if the rule as it is now would
// send it to the same webhook, and not otherwise.
func TestAlertsThatWaitAreJudgedByTheRuleAsItIsNow(t *testing.T) {
	for name, c := range map[string]struct {
		change func(r *AlertRule, other string)
		sent   bool
	}{
		"its name":            {func(r *AlertRule, _ string) { r.Name = "renamed" }, true},
		"its cooldown":        {func(r *AlertRule, _ string) { r.CooldownMin = 5 }, true},
		"warnings only":       {func(r *AlertRule, _ string) { r.Severities = []string{"warning"} }, false},
		"another namespace":   {func(r *AlertRule, _ string) { r.Namespaces = []string{"elsewhere"} }, false},
		"another policy":      {func(r *AlertRule, _ string) { r.Policies = []string{"other-policy"} }, false},
		"admission only":      {func(r *AlertRule, _ string) { r.EventTypes = []string{"admission"} }, false},
		"another webhook URL": {func(r *AlertRule, other string) { r.WebhookURL = other }, false},
	} {
		h, other := newSlowHook(t), newSlowHook(t)
		s := newScene(t)
		s.rule(t, "r1", h.URL)
		burst(t, s, h, 300)
		r, _ := s.rules.Get("r1")
		c.change(&r, other.URL)
		s.rules.Update(r)
		at := h.count()
		after := h.settled()
		if c.sent && after != 300 {
			t.Errorf("%s changed: %d of 300 alerts were sent", name, after)
		}
		if !c.sent && after > at+1 {
			t.Errorf("%s changed with %d alerts sent: %d more went out", name, at, after-at)
		}
		if other.count() != 0 {
			t.Errorf("%s changed: %d alerts that waited for one webhook went to another", name, other.count())
		}
	}
}

// An alert that was not sent because its rule changed is not a sent alert: the
// next occurrence of the event is not held back as a repeat of it.
func TestAnAlertDroppedForItsRuleDoesNotHoldBackTheNext(t *testing.T) {
	h := newSlowHook(t)
	s := newScene(t)
	if err := s.rules.Create(AlertRule{ID: "r1", Name: "r1", WebhookURL: h.URL, Enabled: true, CooldownMin: 60,
		EventTypes: []string{"security"}, Severities: []string{"critical"}}); err != nil {
		t.Fatal(err)
	}
	burst(t, s, h, 300)
	r, _ := s.rules.Get("r1")
	r.Enabled = false
	s.rules.Update(r)
	h.settled()
	s.d.mu.Lock()
	held := len(s.d.last)
	s.d.mu.Unlock()
	if sent := h.count(); held > sent {
		t.Fatalf("%d alerts were sent and %d events are held back as repeats", sent, held)
	}
}
