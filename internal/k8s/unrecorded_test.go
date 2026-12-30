package k8s

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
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
	u.since = at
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

	// A version that does not know the file ran meanwhile, and wrote its own
	// files until it stopped: it was recording until then.
	c.pass(time.Hour)
	u2.save(true)
	c.pass(24 * time.Hour)
	alive := c.in(-time.Minute)
	u3 := newUnrecordedPeriods()
	u3.now = c.now
	u3.load(path, alive)
	if p := u3.last("w1"); p == nil || p.To != nil || !p.From.Equal(alive) {
		t.Errorf("w1 = %+v, want open from the last write to the data directory", p)
	}
}

// Sentinel stops its streams first and writes its lists after, which takes as
// long as its last requests do: that time is not recorded, though Sentinel
// was still writing.
func TestStoppingInOrderThePeriodBeginsWhenTheStreamsEnded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unrecorded.json")
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.load(path, time.Time{})
	u.opened("w1", "a")
	c.pass(time.Hour)
	u.save(true)
	ended := c.now()
	c.pass(9 * time.Second)
	wrote := c.now() // the other lists
	c.pass(100 * time.Millisecond)
	u.exit()

	c.pass(20 * time.Second)
	u2 := newUnrecordedPeriods()
	u2.now = c.now
	u2.load(path, c.in(-20*time.Second)) // the file's own time
	if p := u2.last("w1"); p == nil || p.To != nil || !p.From.Equal(ended) {
		t.Errorf("w1 = %+v, want open from when the streams ended, %s, not from the last write, %s", p, ended, wrote)
	}

	// An older version ran after that, for a day, and wrote its own lists.
	c.pass(24 * time.Hour)
	u3 := newUnrecordedPeriods()
	u3.now = c.now
	u3.load(path, c.in(-time.Minute))
	if p := u3.last("w1"); p == nil || p.To != nil || !p.From.Equal(c.in(-time.Minute)) {
		t.Errorf("w1 = %+v, want open from the older version's last write", p)
	}
}

// A node whose agent has never been read is not recorded either, and no stream
// ever ended to say so. Its period begins when Sentinel could have known of
// the agent, and claims nothing before that.
func TestANodeNeverReadHasAPeriodFromWhenItCouldBeKnown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unrecorded.json")
	at := func(u *unrecordedPeriods, node string) time.Time {
		t.Helper()
		p := u.last(node)
		if p == nil || p.To != nil {
			t.Fatalf("%s = %+v, want a period that has not ended", node, p)
		}
		return p.From
	}

	// An upgrade from a version without the file: it wrote its last a minute
	// ago, and its time away is of every node.
	u, c := periodsAt("2026-12-29T08:00:00Z")
	stopped := c.in(-time.Minute)
	u.load(path, stopped)
	u.found("w1", c.in(-30*24*time.Hour))
	if got := at(u, "w1"); !got.Equal(stopped) {
		t.Errorf("w1 from %s, want from when the old version stopped, %s", got, stopped)
	}
	// A node that joined while Sentinel was away: not before it was there.
	joined := c.in(-20 * time.Second)
	u.found("w2", joined)
	if got := at(u, "w2"); !got.Equal(joined) {
		t.Errorf("w2 from %s, want from when its agent was made, %s", got, joined)
	}
	// One with a clock ahead of Sentinel's: not in the time to come.
	u.found("w3", c.in(time.Hour))
	if got := at(u, "w3"); !got.Equal(c.now()) {
		t.Errorf("w3 from %s, want from now", got)
	}
	// Its first stream ends it, as any period.
	c.pass(3 * time.Second)
	u.opened("w1", "a")
	if p := u.last("w1"); p.To == nil || p.To.Sub(p.From) != 63*time.Second {
		t.Errorf("w1 = %+v, want 63 s", p)
	}
	// Found again, it has a stream: no period.
	u.found("w1", time.Time{})
	if p := u.last("w1"); p.To == nil {
		t.Errorf("w1 = %+v: a node that is being read has a period", p)
	}
	// While Sentinel looks, an agent that appears is not read from then on.
	u.looking()
	c.pass(time.Hour)
	u.found("w4", time.Time{})
	if got := at(u, "w4"); !got.Equal(c.now()) {
		t.Errorf("w4 from %s, want from now", got)
	}
	// And once: the one it has goes on.
	c.pass(time.Minute)
	u.found("w4", time.Time{})
	if n := len(u.list()); n != 4 {
		t.Errorf("%d periods, want 4", n)
	}

	// A new state: nothing was ever written. Sentinel knows of nothing before
	// it started, however long the agent has been there.
	fresh, c := periodsAt("2026-12-29T08:00:00Z")
	fresh.load(filepath.Join(t.TempDir(), "unrecorded.json"), time.Time{})
	started := c.now()
	c.pass(100 * time.Second)
	fresh.found("w1", c.in(-30*24*time.Hour))
	if got := at(fresh, "w1"); !got.Equal(started) {
		t.Errorf("w1 from %s, want from when Sentinel started, %s", got, started)
	}
}

// A file that cannot be read is said to be, and is as no file: the periods it
// held are lost, Sentinel's time away is not.
func TestADamagedFileIsSaidAndSentinelsTimeAwayStillShown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unrecorded.json")
	if err := os.WriteFile(path, []byte(`{"periods":[{"node":"w1","from":"2026-12-2`), 0600); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	log.SetOutput(&said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	u, c := periodsAt("2026-12-29T08:00:00Z")
	stopped := c.in(-30 * time.Second)
	u.load(path, stopped)
	if !strings.Contains(said.String(), "damaged") || !strings.Contains(said.String(), path) {
		t.Errorf("log = %q, want it to say the file is damaged", said.String())
	}
	u.found("w1", c.in(-time.Hour))
	if p := u.last("w1"); p == nil || !p.From.Equal(stopped) {
		t.Errorf("w1 = %+v, want a period from when Sentinel stopped", p)
	}
}

// A write that fails is said once, not every second for as long as it lasts.
func TestAFailingWriteIsSaidOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unrecorded.json")
	if err := os.Mkdir(path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	log.SetOutput(&said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	u, _ := periodsAt("2026-12-29T08:00:00Z")
	u.load(path, time.Time{})
	u.opened("w1", "a")
	for range 5 {
		u.save(false)
	}
	if n := strings.Count(said.String(), "\n"); n != 1 {
		t.Errorf("%d log lines, want 1:\n%s", n, said.String())
	}
	os.Remove(path + ".tmp")
	u.save(false)
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the file is not written once it can be: %v", err)
	}
}

func TestLastWriteIsTheLatestFileOfTheDirectory(t *testing.T) {
	dir := t.TempDir()
	if got := LastWrite(dir); !got.IsZero() {
		t.Errorf("an empty directory: %s, want no time", got)
	}
	day := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	write := func(name string, at time.Time) {
		t.Helper()
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0700)
		if err := os.WriteFile(p, nil, 0600); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(p, at, at)
	}
	write("users.json", day)
	write("topology-history/1.json", day.Add(time.Hour))
	// The image's own file is as old as the image, or as new as the volume.
	write(".keep", day.Add(48*time.Hour))
	if got := LastWrite(dir); !got.Equal(day.Add(time.Hour)) {
		t.Errorf("LastWrite = %s, want %s", got, day.Add(time.Hour))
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

// One node whose agent keeps coming back does not take the place of the other
// nodes' periods, and none of its own time is dropped: the periods closest to
// each other become one.
func TestANodesPeriodsAreBoundedWithoutLosingAny(t *testing.T) {
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.opened("other", "a")
	c.pass(time.Minute)
	u.ended("other", "a", c.now())
	c.pass(time.Minute)
	u.opened("other", "b")

	var made []Unrecorded
	for i := 0; i < 1200; i++ {
		stream := fmt.Sprint(i)
		u.opened("w1", stream)
		// Now and then it stays up for an hour.
		c.pass(15 * time.Second)
		if i%20 == 0 {
			c.pass(time.Hour)
		}
		from := c.now()
		u.ended("w1", stream, from)
		c.pass(time.Second)
		to := c.now()
		made = append(made, Unrecorded{Node: "w1", From: from, To: &to})
	}
	u.opened("w1", "last")

	var w1, other []Unrecorded
	for _, p := range u.list() {
		if p.Node == "w1" {
			w1 = append(w1, p)
		} else {
			other = append(other, p)
		}
	}
	if len(other) != 1 || other[0].To.Sub(other[0].From) != time.Minute {
		t.Errorf("the other node's periods = %+v, want its one of a minute", other)
	}
	if len(w1) != maxUnrecordedPerNode {
		t.Errorf("%d periods of the node kept, want %d", len(w1), maxUnrecordedPerNode)
	}
	for _, m := range made {
		in := false
		for _, p := range w1 {
			in = in || !p.From.After(m.From) && !p.To.Before(*m.To)
		}
		if !in {
			t.Fatalf("the time from %s to %s is in no period any more", m.From, m.To)
		}
	}
	// The long stays are still between periods: what was joined is the short.
	var covered time.Duration
	for _, p := range w1 {
		covered += p.To.Sub(p.From)
	}
	if whole := made[len(made)-1].To.Sub(made[0].From); covered > whole/4 {
		t.Errorf("%s of %s is said to be not recorded: too much was joined", covered, whole)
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
