package rsyslog

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
)

// newWaitingScene is a dispatcher that takes events and sends nothing until
// start is called.
func newWaitingScene(t *testing.T, configs ...Config) (s *scene, start func()) {
	t.Helper()
	dir := t.TempDir()
	s = &scene{
		configs:  NewStore(filepath.Join(dir, "rsyslog.json")),
		events:   security.NewStore(filepath.Join(dir, "security.json")),
		admitted: admission.NewStore(filepath.Join(dir, "admission.json")),
	}
	s.events.SetRetention(security.RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 7})
	for _, c := range configs {
		if err := s.configs.Create(c); err != nil {
			t.Fatal(err)
		}
	}
	s.d = NewDispatcher(s.configs, s.events, s.admitted)
	ctx, cancel := context.WithCancel(context.Background())
	go s.d.runTetragon(ctx)
	t.Cleanup(func() {
		cancel()
		s.events.WaitForFlush()
	})
	time.Sleep(20 * time.Millisecond) // the dispatcher has subscribed
	return s, func() { s.d.outbox.Start(ctx) }
}

// settled waits until the server has been sent nothing for a while.
func (r *lineReceiver) settled() int {
	for last, since := r.count(), time.Now(); ; time.Sleep(5 * time.Millisecond) {
		if n := r.count(); n != last {
			last, since = n, time.Now()
		} else if time.Since(since) > 300*time.Millisecond {
			return n
		}
	}
}

// What waits for a syslog server is judged as it is sent, by the destination
// as it is then: nothing for one that was deleted or disabled or no longer
// takes such events, and to the new address of one that was moved.
func TestMessagesThatWaitAreJudgedByTheDestinationAsItIsNow(t *testing.T) {
	const n = 4000
	for name, c := range map[string]struct {
		change func(s *scene, c Config, other Config)
		sent   bool
	}{
		"deleted":           {func(s *scene, c, _ Config) { s.configs.Delete(c.ID) }, false},
		"disabled":          {func(s *scene, c, _ Config) { c.Enabled = false; s.configs.Update(c) }, false},
		"warnings only":     {func(s *scene, c, _ Config) { c.Severities = []string{"warning"}; s.configs.Update(c) }, false},
		"another namespace": {func(s *scene, c, _ Config) { c.Namespaces = []string{"elsewhere"}; s.configs.Update(c) }, false},
		"admission only":    {func(s *scene, c, _ Config) { c.EventTypes = []string{"admission"}; s.configs.Update(c) }, false},
		"renamed":           {func(s *scene, c, _ Config) { c.Name = "renamed"; s.configs.Update(c) }, true},
		"moved":             {func(s *scene, c, other Config) { c.Port = other.Port; s.configs.Update(c) }, true},
	} {
		r, other := newLineReceiver(t, true), newLineReceiver(t, true)
		// The lines wait, and nothing is sent before the change.
		s, start := newWaitingScene(t, r.config("c1"))
		for i := 0; i < n; i++ {
			s.events.Add(killed(i, 0))
		}
		cfg, _ := s.configs.Get("c1")
		c.change(s, cfg, other.config("other"))
		start()
		got := r.settled() + other.settled()
		if c.sent && got != n {
			t.Errorf("%s: %d of %d lines were sent", name, got, n)
		}
		if !c.sent && got != 0 {
			t.Errorf("%s: %d lines went out afterwards", name, got)
		}
		if name == "moved" && r.count() != 0 {
			t.Errorf("moved: %d lines went to the old address", r.count())
		}
	}
}
