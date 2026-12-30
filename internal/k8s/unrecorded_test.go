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

// An agent that starts again every five minutes, the longest the kubelet holds
// one back, for a day: ten seconds not recorded each time, fifty minutes in
// all. What was recorded between them is not shown as not recorded.
func TestTimeThatWasRecordedIsNotShownAsNotRecorded(t *testing.T) {
	u, c := periodsAt("2026-12-29T08:00:00Z")
	for i := 0; i < 300; i++ {
		stream := fmt.Sprint(i)
		u.opened("w1", stream)
		c.pass(5 * time.Minute)
		u.ended("w1", stream, c.now())
		c.pass(10 * time.Second)
	}
	u.opened("w1", "last")

	var shown, longest time.Duration
	for _, p := range u.list() {
		d := p.To.Sub(p.From)
		shown += d
		longest = max(longest, d)
	}
	if shown != 50*time.Minute || longest != 10*time.Second {
		t.Errorf("%s shown as not recorded, the longest row %s: want 50m0s and 10s", shown, longest)
	}
}

// Over the limit the oldest periods of the node that has the most are kept as
// one that says how much of its time was not recorded: no second more, none
// less, and the other nodes keep theirs.
func TestOverTheLimitTheOldestBecomeOneThatSaysHowMuch(t *testing.T) {
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.keptFor = func() time.Duration { return 90 * 24 * time.Hour }
	u.opened("other", "a")
	c.pass(time.Minute)
	u.ended("other", "a", c.now())
	c.pass(time.Minute)
	u.opened("other", "b")

	began := c.in(5 * time.Minute)
	const made = maxUnrecorded + 500
	for i := 0; i < made; i++ {
		stream := fmt.Sprint(i)
		u.opened("w1", stream)
		c.pass(5 * time.Minute)
		u.ended("w1", stream, c.now())
		c.pass(10 * time.Second)
	}
	u.opened("w1", "last")
	ended := c.now()

	got := u.list() // the latest first
	if len(got) != maxUnrecorded {
		t.Fatalf("%d periods kept, want %d", len(got), maxUnrecorded)
	}
	if p := got[len(got)-1]; p.Node != "other" || p.Seconds != 0 || p.To.Sub(p.From) != time.Minute {
		t.Errorf("the other node's period = %+v, want its one of a minute", p)
	}
	var seconds float64
	for _, p := range got[:len(got)-2] {
		if p.Node != "w1" || p.Seconds != 0 || p.To.Sub(p.From) != 10*time.Second {
			t.Fatalf("%+v: want a period of w1 of 10 s, as it was", p)
		}
		seconds += 10
	}
	oldest := got[len(got)-2]
	// The 2000 are the other node's one, w1's 1998 as they were, and this.
	if want := float64(made-(maxUnrecorded-2)) * 10; oldest.Node != "w1" || oldest.Seconds != want || !oldest.From.Equal(began) {
		t.Errorf("the oldest of w1 = %+v, want from %s with %v s not recorded", oldest, began, want)
	}
	if next := got[len(got)-3]; !oldest.To.Before(next.From) {
		t.Errorf("the oldest of w1 ends %s, after the next begins, %s", oldest.To, next.From)
	}
	if seconds += oldest.Seconds; seconds != made*10 {
		t.Errorf("%v s said to be not recorded between %s and %s, want %d", seconds, began, ended, made*10)
	}
}

// Periods of one node that overlap, as after its clock was set back: the time
// not recorded is never more than the time the period spans.
func TestAJoinedPeriodNeverSaysMoreThanItSpans(t *testing.T) {
	u, c := periodsAt("2026-12-29T08:00:00Z")
	u.keptFor = func() time.Duration { return 90 * 24 * time.Hour }
	start := c.now()
	period := func(from, to time.Duration) Unrecorded {
		end := start.Add(to)
		return Unrecorded{Node: "w1", From: start.Add(from), To: &end}
	}
	for _, tc := range []struct {
		name          string
		first, second Unrecorded
		span          time.Duration
	}{
		{"the second begins before the first ends", period(0, 4*time.Minute), period(10*time.Second, 260*time.Second), 260 * time.Second},
		{"the second lies inside the first", period(0, 10*time.Minute), period(time.Minute, 2*time.Minute), 10 * time.Minute},
	} {
		u.periods = []Unrecorded{tc.first, tc.second}
		for i := 0; i < maxUnrecorded-1; i++ {
			u.periods = append(u.periods, period(time.Hour+time.Duration(i)*time.Minute, time.Hour+time.Duration(i)*time.Minute+time.Second))
		}
		u.bound()
		got := u.periods[0]
		if len(u.periods) != maxUnrecorded || !got.From.Equal(start) || got.To.Sub(got.From) != tc.span || got.Seconds != tc.span.Seconds() {
			t.Errorf("%s: %d periods, the oldest %v s of %s, want %d and %v s of %s",
				tc.name, len(u.periods), got.Seconds, got.To.Sub(got.From), maxUnrecorded, tc.span.Seconds(), tc.span)
		}
	}
}

// The file of v0.100.0, which kept 100 periods of each node, is read as it is.
func TestTheFileOfTheVersionBeforeIsRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unrecorded.json")
	old := `{"periods":[` +
		`{"node":"w1","from":"2026-12-29T07:00:00Z","to":"2026-12-29T07:00:10Z"},` +
		`{"node":"w2","from":"2026-12-29T07:30:00Z"}],` +
		`"streaming":{"at":"2026-12-29T07:59:00Z","nodes":["w1"]},"exited":"2026-12-29T07:59:05Z"}`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	u, _ := periodsAt("2026-12-29T08:00:00Z")
	u.load(path, time.Time{})
	got := u.list()
	if len(got) != 3 || got[0].Node != "w1" || got[0].To != nil || got[1].Node != "w2" || got[1].To != nil ||
		got[2].To == nil || got[2].To.Sub(got[2].From) != 10*time.Second || got[2].Seconds != 0 {
		t.Fatalf("periods = %+v, want the two of the file and Sentinel's time away on w1", got)
	}
	// And what is written is what that version reads: the same names, and one
	// it does not know only on a period that stands for several.
	u.save(true)
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "seconds") {
		t.Errorf("the file says seconds of a period that stands for one:\n%s", data)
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
