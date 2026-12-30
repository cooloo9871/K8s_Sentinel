package k8s

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// A clock the test moves.
type testClock struct{ at time.Time }

func (c *testClock) now() time.Time               { return c.at }
func (c *testClock) pass(d time.Duration)         { c.at = c.at.Add(d) }
func (c *testClock) in(d time.Duration) time.Time { return c.at.Add(d) }

func periodsAt(start string) (*unrecordedPeriods, *testClock) {
	at, _ := time.Parse(time.RFC3339, start)
	c := &testClock{at: at}
	u := newUnrecordedPeriods()
	u.now = c.now
	return u, c
}

func TestAPeriodRunsFromTheLastMessageToTheNextStream(t *testing.T) {
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.opened("w1", "a")
	c.pass(time.Hour)
	heard := c.now()
	c.pass(3 * time.Second)
	if !u.ended("w1", "a", heard) {
		t.Error("the node is said to still have a stream")
	}
	if got := u.list(); len(got) != 1 || got[0].To != nil || !got[0].From.Equal(heard) {
		t.Fatalf("periods = %+v, want one from the last message, not ended", got)
	}
	c.pass(4 * time.Second)
	u.opened("w1", "b")
	got := u.list()
	if len(got) != 1 || got[0].To == nil || got[0].To.Sub(got[0].From) != 7*time.Second {
		t.Fatalf("periods = %+v, want one of 7 s", got)
	}
}

// A node that has been quiet is not one that was not recorded: without a
// message, the period begins where the stream ended.
func TestAQuietStreamsPeriodBeginsAtItsEnd(t *testing.T) {
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.opened("w1", "a")
	c.pass(6 * time.Hour)
	u.ended("w1", "a", time.Time{})
	if got := u.list(); len(got) != 1 || !got[0].From.Equal(c.now()) {
		t.Fatalf("periods = %+v, want one from the end of the stream", got)
	}
}

func TestAStreamDroppedAsItOpensLeavesThePeriodOpen(t *testing.T) {
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.opened("w1", "a")
	c.pass(time.Minute)
	began := c.now()
	u.ended("w1", "a", began)
	for i := 0; i < 5; i++ {
		c.pass(2 * time.Second)
		u.opened("w1", "a")
		c.pass(10 * time.Millisecond)
		u.ended("w1", "a", time.Time{})
	}
	if got := u.list(); len(got) != 1 || got[0].To != nil || !got[0].From.Equal(began) {
		t.Fatalf("periods = %+v, want the one period, still open", got)
	}
}

// The old agent's stream can be slow to end: by then the new agent's is open.
func TestAStreamThatEndsAfterTheNextOpened(t *testing.T) {
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.opened("w1", "old")
	c.pass(time.Minute)
	heard := c.now()
	c.pass(5 * time.Second)
	opened := u.opened("w1", "new")
	c.pass(20 * time.Second)
	if u.ended("w1", "old", heard) {
		t.Error("the node is said to have no stream")
	}
	got := u.list()
	if len(got) != 1 || got[0].To == nil || !got[0].From.Equal(heard) || !got[0].To.Equal(opened) {
		t.Fatalf("periods = %+v, want one from the old stream's last message to the new one's opening", got)
	}
}

// Sentinel's own time away is a period of every node it had a stream to.
func TestPeriodsSurviveARestartAndItsTimeAwayIsOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unrecorded.json")
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.load(path, time.Time{})
	u.opened("w1", "a")
	u.opened("w2", "a")
	c.pass(time.Minute)
	u.ended("w2", "a", c.now())
	c.pass(5 * time.Second)
	u.opened("w2", "b")
	c.pass(time.Minute)
	u.save(false)
	stopped := c.now()

	// Killed: nothing more is written. It starts again 40 s later.
	c.pass(40 * time.Second)
	u2 := newUnrecordedPeriods()
	u2.now = c.now
	u2.load(path, time.Time{})
	got := u2.list()
	if len(got) != 3 {
		t.Fatalf("periods = %+v, want the one kept and one for each node", got)
	}
	for _, p := range got[:2] {
		if p.To != nil || !p.From.Equal(stopped) {
			t.Errorf("%+v: want open, from when Sentinel last wrote", p)
		}
	}
	if got[2].Node != "w2" || got[2].To == nil || got[2].To.Sub(got[2].From) != 5*time.Second {
		t.Errorf("the period from before the restart = %+v", got[2])
	}
	c.pass(2 * time.Second)
	u2.opened("w1", "a")
	if p := u2.last("w1"); p == nil || p.To == nil || p.To.Sub(p.From) != 42*time.Second {
		t.Errorf("w1 = %+v, want 42 s", p)
	}

	// A version that does not know the file ran meanwhile and stored events:
	// what it stored was recorded.
	c.pass(time.Hour)
	u2.save(true)
	c.pass(24 * time.Hour)
	newest := c.in(-time.Minute)
	u3 := newUnrecordedPeriods()
	u3.now = c.now
	u3.load(path, newest)
	if p := u3.last("w1"); p == nil || p.To != nil || !p.From.Equal(newest) {
		t.Errorf("w1 = %+v, want open from the last stored event", p)
	}
}

func TestPeriodsAreKeptAsLongAsTheEvents(t *testing.T) {
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.keptFor = func() time.Duration { return 48 * time.Hour }
	u.opened("w1", "a")
	u.ended("w1", "a", c.now())
	c.pass(time.Minute)
	u.opened("w1", "a")
	u.ended("w2", "a", c.now()) // never had a stream: nothing
	c.pass(47 * time.Hour)
	if len(u.list()) != 1 {
		t.Fatalf("periods = %+v, want the one that ended 47 h ago", u.list())
	}
	c.pass(2 * time.Hour)
	if len(u.list()) != 0 {
		t.Fatalf("periods = %+v, want none after 49 h", u.list())
	}
	// One that has not ended is kept however old.
	u.ended("w1", "a", c.now())
	c.pass(30 * 24 * time.Hour)
	if len(u.list()) != 1 {
		t.Fatalf("periods = %+v, want the open one", u.list())
	}
}

func TestPeriodsAreBounded(t *testing.T) {
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.opened("gone", "a")
	c.pass(time.Minute)
	u.ended("gone", "a", c.now())
	for i := 0; i < maxUnrecorded+50; i++ {
		stream := fmt.Sprint(i)
		u.opened("w1", stream)
		c.pass(15 * time.Second)
		u.ended("w1", stream, c.now())
		c.pass(time.Second)
	}
	got := u.list()
	if len(got) != maxUnrecorded {
		t.Fatalf("%d periods kept, want %d", len(got), maxUnrecorded)
	}
	// The oldest go, but never one that has not ended.
	if last := got[len(got)-1]; last.Node != "gone" || last.To != nil {
		t.Errorf("the oldest kept = %+v, want the open period of the other node", last)
	}
}

// Event Sources shows what Security Events has a row for: a period of under a
// second is in neither.
func TestTheLastPeriodIsOneOfASecondOrMore(t *testing.T) {
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.opened("w1", "a")
	c.pass(time.Minute)
	u.ended("w1", "a", c.now())
	c.pass(5 * time.Second)
	u.opened("w1", "b")
	c.pass(time.Minute)
	u.ended("w1", "b", c.now())
	c.pass(50 * time.Millisecond)
	u.opened("w1", "c")
	if p := u.last("w1"); p == nil || p.To == nil || p.To.Sub(p.From) != 5*time.Second {
		t.Errorf("w1 = %+v, want the period of 5 s", p)
	}
	c.pass(time.Minute)
	u.ended("w1", "c", c.now())
	if p := u.last("w1"); p == nil || p.To != nil {
		t.Errorf("w1 = %+v, want the period that has not ended", p)
	}
}
