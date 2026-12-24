package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// read is every entry from a place on, as Next gives them, and the place
// after the last.
func (l *testLog) read(p Pos) ([]Entry, Pos) {
	var out []Entry
	for {
		_, e, next, ok := l.Next(p)
		if p = next; !ok {
			return out, p
		}
		out = append(out, e)
	}
}

// The log is read on from a place in it, in the order it was written, across
// days, and a day that was taken away is passed over.
func TestTheLogIsReadOnFromAPlace(t *testing.T) {
	l := newLog(t)
	start := l.End()
	for i := 0; i < 3; i++ {
		l.Record(change(i))
	}
	got, at := l.read(start)
	if len(got) != 3 || *got[0].Changes[0].Before != "0" || *got[2].Changes[0].Before != "2" {
		t.Fatalf("read %d entries from the start: %+v", len(got), got)
	}
	if more, again := l.read(at); len(more) != 0 || again != at || at != l.End() {
		t.Errorf("with nothing new: %d entries, at %+v then %+v, the end is %+v", len(more), at, again, l.End())
	}
	// The next day's entries wait until the day before takes no more.
	l.clock.add(15*time.Hour + time.Minute) // 00:01 the next day
	l.Record(change(3))
	if more, _ := l.read(at); len(more) != 0 {
		t.Errorf("read %d entries of the next day while the day before can still be written to", len(more))
	}
	l.clock.add(2 * time.Minute)
	more, at := l.read(at)
	if len(more) != 1 || *more[0].Changes[0].Before != "3" || at.Day != "2026-03-02" {
		t.Fatalf("after the day closed: %d entries, at %+v", len(more), at)
	}
	// Two days on, with the day between taken away.
	l.clock.add(24 * time.Hour)
	l.Record(change(4))
	l.clock.add(24 * time.Hour)
	l.Record(change(5))
	if err := os.Remove(filepath.Join(strings.TrimSuffix(l.path, ".json"), "2026-03-03.jsonl")); err != nil {
		t.Fatal(err)
	}
	more, _ = l.read(at)
	if len(more) != 1 || *more[0].Changes[0].Before != "5" {
		t.Errorf("past a day that is gone: %+v", more)
	}
}

// The retention period: for ever unless it is set, never under 180 days, and
// what it removes is whole days that are over, with an entry that says which.
func TestDaysOlderThanTheRetentionPeriodAreRemoved(t *testing.T) {
	l := newLog(t)
	if l.Retention() != 0 {
		t.Fatalf("the retention period is %d days before it is set", l.Retention())
	}
	for day := 0; day < 200; day += 10 {
		l.Record(change(day))
		l.Record(change(day + 1))
		l.clock.add(10 * 24 * time.Hour)
	}
	dir := strings.TrimSuffix(l.path, ".json")
	days := func() int {
		n := 0
		for range l.segments() {
			n++
		}
		return n
	}
	l.Expire()
	if days() != 20 {
		t.Fatalf("%d days on file with no retention period, want 20", days())
	}
	for _, d := range []int{1, 30, 179, -1} {
		if err := l.SetRetention(d, "root"); err == nil {
			t.Errorf("a retention period of %d days was taken", d)
		}
	}
	if days() != 20 {
		t.Fatalf("a period that was refused removed days: %d left", days())
	}
	// Now is 2026-09-17, 200 days after the first entry: 180 days back is
	// 2026-03-21, and the days of 1 and 11 March are older.
	if err := l.SetRetention(180, "root"); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"2026-03-01", "2026-03-11"} {
		if _, err := os.Stat(filepath.Join(dir, gone+".jsonl")); err == nil {
			t.Errorf("%s is still on file", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "2026-03-21.jsonl")); err != nil {
		t.Errorf("the day that is exactly 180 days old was removed: %v", err)
	}
	said := l.all(Query{Kinds: []string{KindLog}})
	if len(said) != 1 || said[0].Action != ActionExpired || said[0].Name != "2026-03-01 to 2026-03-11" {
		t.Fatalf("the log says of it: %+v", said)
	}
	whole, _ := l.Get(said[0].ID)
	if got := whole.Changes; len(got) != 5 || *got[4].After != "root" || *got[0].Before != "2026-03-01 to 2026-03-11" || *got[1].Before != "2" || *got[2].Before != "4" {
		t.Errorf("which days and how many entries: %+v", got)
	}
	// It is kept across a restart, and a day goes when it comes of age.
	l.open()
	if l.Retention() != 180 {
		t.Fatalf("after a restart the period is %d days", l.Retention())
	}
	l.clock.add(24 * time.Hour)
	l.Expire()
	if _, err := os.Stat(filepath.Join(dir, "2026-03-21.jsonl")); err == nil {
		t.Error("a day older than the period by a day is still on file")
	}
	// For ever again: nothing more goes.
	if err := l.SetRetention(0, "root"); err != nil {
		t.Fatal(err)
	}
	left := days()
	l.clock.add(400 * 24 * time.Hour)
	l.Expire()
	if days() != left {
		t.Errorf("with the period set to for ever, %d days became %d", left, days())
	}
}

// The review of the forwarding. A day that was over and ended in half a line
// was where every reader stopped for good, with nothing said.
func TestAReaderIsNotStoppedByWhatIsNotAnEntry(t *testing.T) {
	l := newLog(t)
	dir := strings.TrimSuffix(l.path, ".json")
	start := l.End()
	add := func(day, text string) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(dir, day+".jsonl"), os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(text)
		f.Close()
	}
	l.Record(change(1))
	l.Record(change(2))
	l.clock.add(24*time.Hour + closes)
	// The day is over, and ends with a line that is not an entry and half
	// of one: what a volume that filled, or a hand, leaves behind.
	add(start.Day, "this is not an entry\n"+`{"id":"cut short","time":"20`)
	l.Record(change(3))
	// A file named for a day that is not yet is not the log's to read.
	os.WriteFile(filepath.Join(dir, "2999-01-01.jsonl"), []byte("{}\n"), 0600)
	got, at := l.read(start)
	names := ""
	for _, e := range got {
		if e.Action != ActionPassed {
			names += e.Name + " "
		}
	}
	if want := change(1).Name + " " + change(2).Name + " " + change(3).Name + " "; names != want {
		t.Fatalf("read past the day that ends in half a line: %q, want %q", names, want)
	}
	if at.Day == "2999-01-01" {
		t.Error("the reader went on to a day that is not yet")
	}
	// Each line passed over is written down, once however many read past it.
	l.read(start)
	said := 0
	for _, e := range l.all(Query{Kinds: []string{KindLog}}) {
		if e.Action == ActionPassed {
			said++
		}
	}
	if said != 2 {
		t.Errorf("%d entries say a line was passed over, want 2", said)
	}
	// While a day takes entries, half a line is waited for, not passed.
	_, at = l.read(at)
	add(at.Day, `{"id":"being written`)
	if got, next := l.read(at); len(got) != 0 || next != at {
		t.Errorf("half a line of today was not waited for: %d entries, %+v, was at %+v", len(got), next, at)
	}
	// A place after today, as when the clock is set back: reading goes on
	// from now, not from a day that never comes.
	if _, _, next, ok := l.Next(Pos{"2030-01-01", 0}); ok || next.Day > l.End().Day {
		t.Errorf("from a place after today: %+v %v", next, ok)
	}
}

// Sentinel was killed while it removed days: they were gone, no entry said
// so, and the setting on file still said for ever.
func TestARemovalIsWrittenDownBeforeAnyDayGoes(t *testing.T) {
	l := newLog(t)
	for day := 0; day < 200; day += 10 {
		l.Record(change(day))
		l.clock.add(10 * 24 * time.Hour)
	}
	dir := strings.TrimSuffix(l.path, ".json")
	count := func() (n int) {
		for range l.segments() {
			n++
		}
		return n
	}
	// The period in memory without the file saying so removes nothing.
	l.mu.Lock()
	l.retention = 180
	l.mu.Unlock()
	if l.Expire(); count() != 20 {
		t.Fatalf("days were removed while the setting on file says for ever: %d left", count())
	}
	l.mu.Lock()
	l.retention = 0
	l.mu.Unlock()
	// A setting that cannot be saved is not in effect, and removes nothing.
	os.MkdirAll(l.retentionPath()+".tmp/in the way", 0700)
	if err := l.SetRetention(180, "root"); err == nil || l.Retention() != 0 || count() != 20 {
		t.Fatalf("a setting that could not be saved: %v, in effect %d, %d days left", err, l.Retention(), count())
	}
	os.RemoveAll(l.retentionPath() + ".tmp")
	// A removal that was cut short after its entry and its first file: the
	// entry is there, and the start finishes the rest.
	// Nor does a removal that was cut short go on once the file says so.
	os.WriteFile(l.removingPath(), []byte("2026-03-21\n"), 0600)
	if l.Expire(); count() != 20 {
		t.Fatalf("a removal was finished while the setting on file says for ever: %d days left", count())
	}
	if _, err := os.Stat(l.removingPath()); err == nil {
		t.Error("a removal that is not to be finished is still marked as under way")
	}
	if err := l.saveRetention(180, "root"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(l.removingPath(), []byte("2026-03-21\n"), 0600)
	os.Remove(filepath.Join(dir, "2026-03-01.jsonl"))
	l.open()
	l.Expire()
	if _, err := os.Stat(filepath.Join(dir, "2026-03-11.jsonl")); err == nil {
		t.Error("the removal that was cut short is not finished")
	}
	if _, err := os.Stat(l.removingPath()); err == nil {
		t.Error("the removal is still marked as under way")
	}
	late := false
	for _, e := range l.all(Query{Kinds: []string{KindLog}}) {
		late = late || e.Action == ActionExpiredLate
	}
	if !late {
		t.Error("nothing says the removal was finished after a restart")
	}
	// Whoever has not read the days that go is named.
	l.Readers(func(before string) []string { return []string{"siem (" + before + ")"} })
	l.clock.add(20 * 24 * time.Hour)
	l.Expire()
	last := l.all(Query{Kinds: []string{KindLog}})[0]
	whole, _ := l.Get(last.ID)
	named, setBy := false, ""
	for _, c := range whole.Changes {
		named = named || c.Path == "notSentTo" && strings.HasPrefix(*c.Before, "siem")
		if c.Path == "setBy" {
			setBy = *c.After
		}
	}
	if last.Action != ActionExpired || !named {
		t.Errorf("the removal does not name who had not read the days: %+v", whole.Changes)
	}
	// Nor was this removal asked for by anyone just now: it names who set
	// the period, which the file has kept.
	if setBy != "root" {
		t.Errorf("a removal done later names %q as who set the period, want root", setBy)
	}
}
