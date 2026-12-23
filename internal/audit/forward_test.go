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
		if err := l.SetRetention(d); err == nil {
			t.Errorf("a retention period of %d days was taken", d)
		}
	}
	if days() != 20 {
		t.Fatalf("a period that was refused removed days: %d left", days())
	}
	// Now is 2026-09-17, 200 days after the first entry: 180 days back is
	// 2026-03-21, and the days of 1 and 11 March are older.
	if err := l.SetRetention(180); err != nil {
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
	if got := whole.Changes; len(got) != 4 || *got[0].Before != "2026-03-01 to 2026-03-11" || *got[1].Before != "2" || *got[2].Before != "4" {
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
	if err := l.SetRetention(0); err != nil {
		t.Fatal(err)
	}
	left := days()
	l.clock.add(400 * 24 * time.Hour)
	l.Expire()
	if days() != left {
		t.Errorf("with the period set to for ever, %d days became %d", left, days())
	}
}
