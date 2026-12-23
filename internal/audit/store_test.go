package audit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// clock is a time a test moves.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type testLog struct {
	*Store
	t     *testing.T
	path  string
	clock *clock
	space Space
}

// Spent reports whether there is no room left for one more entry of the
// account's, without taking any.
func (l *testLog) Spent(user string) error {
	err := l.Reserve(user, false)
	if err == nil {
		l.mu.Lock()
		l.giveBack(user, false, l.opts.Now())
		l.mu.Unlock()
	}
	return err
}

func newLog(t *testing.T) *testLog {
	t.Helper()
	l := &testLog{t: t, path: filepath.Join(t.TempDir(), "audit.json"), clock: &clock{t: time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)}}
	l.space = Space{Free: 10 << 30, Total: 20 << 30}
	l.open()
	return l
}

func (l *testLog) open() {
	l.Store = NewStoreWith(l.path, Options{Now: l.clock.now, Space: func(string) (Space, error) { return l.space, nil }, Reserve: 64 << 10})
}

// all is every entry a query gives, newest first, read a page at a time.
func (l *testLog) all(q Query) []Entry {
	l.t.Helper()
	var out []Entry
	for i := 0; ; i++ {
		p := l.Page(context.Background(), q)
		out = append(out, p.Entries...)
		if p.Next == "" {
			return out
		}
		if i > 1_000_000 {
			l.t.Fatal("the pages do not end")
		}
		q.Cursor = p.Next
	}
}

func (l *testLog) bytes() int64 {
	var n int64
	names, _ := os.ReadDir(strings.TrimSuffix(l.path, ".json"))
	for _, e := range names {
		if info, err := e.Info(); err == nil && e.Name() != "reserve" {
			n += info.Size()
		}
	}
	return n
}

func change(n int) Entry {
	return Entry{User: "root", Action: "Set session timeout", Kind: "Session timeout", Verb: "Change", Method: "PUT", Path: "/api/settings/session-ttl", Status: 204, IP: "192.0.2.1",
		Changes: []Change{{Path: "sessionTTL", Before: cut(fmt.Sprint(n)), After: cut(fmt.Sprint(n + 1))}}}
}

func refusal(user, name string) Entry {
	return Entry{User: user, Action: "Create user", Kind: "User", Verb: "Create", Name: name, Method: "POST", Path: "/api/users", Status: 403, IP: "192.0.2.9", Reason: "your role does not allow this"}
}

// The owner's rule: the log has no limit on the number of entries. Nothing
// that is written is dropped to make room, whatever comes after it.
func TestNothingIsEverDropped(t *testing.T) {
	l := newLog(t)
	const n = 12000
	for i := 0; i < n; i++ {
		e := change(i)
		e.Name = fmt.Sprint(i)
		l.Record(e)
		if i%100 == 0 {
			l.Record(Entry{User: "eve", Action: "Sign in", Kind: KindSession, Verb: "Sign in", Status: 401, IP: fmt.Sprintf("198.51.100.%d", i/100), Method: "POST", Path: "/api/auth/login"})
		}
		if i%1000 == 0 {
			l.clock.add(25 * time.Hour)
		}
	}
	got := l.all(Query{Result: "ok"})
	if len(got) != n {
		t.Fatalf("%d successful entries, want all %d", len(got), n)
	}
	for i, e := range got {
		if want := fmt.Sprint(n - 1 - i); e.Name != want {
			t.Fatalf("entry %d is of %s, want %s: the list is not in order", i, e.Name, want)
		}
	}
	if failed := l.all(Query{Result: "failed"}); len(failed) != n/100 {
		t.Errorf("%d failed entries, want %d", len(failed), n/100)
	}
	// And after a restart.
	l.open()
	if got := l.all(Query{}); len(got) != n+n/100 {
		t.Errorf("after a restart %d entries, want %d", len(got), n+n/100)
	}
}

// A list shows what happened, not every field of it: those are the detail's.
func TestAListIsWithoutTheDetail(t *testing.T) {
	l := newLog(t)
	e := change(1)
	e.Before, e.After = "sessionTTL: 1\n", "sessionTTL: 2\n"
	l.Record(e)
	row := l.Page(context.Background(), Query{}).Entries[0]
	if row.Changes != nil || row.Before != "" || row.After != "" {
		t.Errorf("the list carries the detail: %+v", row)
	}
	full, ok := l.Get(row.ID)
	if !ok || len(full.Changes) != 1 || full.Before != e.Before || full.After != e.After || full.Objects != ObjectsKept {
		t.Errorf("the detail is %+v", full)
	}
	for _, id := range []string{"", "x", "../../etc/passwd", row.ID + "9", row.ID[:len(row.ID)-1] + "7", "2026-03-01T09:00:00Z-99999999"} {
		if _, ok := l.Get(id); ok {
			t.Errorf("there is an entry %q", id)
		}
	}
}

// Must-fix 1 of the review: whatever a request carries, the entry it leaves is
// small, and a refused one smaller.
func TestAnEntryIsBoundedWhateverTheRequestCarried(t *testing.T) {
	l := newLog(t)
	huge := strings.Repeat("N", 900<<10)
	odd := strings.Repeat("\x00\n\"\\é", 200<<10)
	for i, text := range []string{huge, odd} {
		before := l.bytes()
		l.Record(Entry{User: text, Source: text, Action: text, Target: text, Method: text, Path: text, Status: 403, IP: text, Kind: text, Verb: text, Namespace: text, Name: text, Reason: text, Objects: text,
			Changes: []Change{{Path: text, Before: &text, After: &text, Secret: text}}, Before: text, After: text})
		if grew := l.bytes() - before; grew > maxFailedLine+256 {
			t.Errorf("case %d: a refused request left %d bytes, want at most %d", i, grew, maxFailedLine)
		}
		before = l.bytes()
		many := make([]Change, 5000)
		for j := range many {
			many[j] = Change{Path: text, Before: &text, After: &text}
		}
		l.Record(Entry{User: text, Action: text, Path: text, Status: 200, Namespace: text, Name: text, Changes: many, Before: text[:MaxObject], After: text[:MaxObject]})
		if grew := l.bytes() - before; grew > maxLine+256 {
			t.Errorf("case %d: a request left %d bytes, want at most %d", i, grew, maxLine)
		}
	}
	got := l.all(Query{})
	if len(got) != 4 {
		t.Fatalf("%d entries, want 4", len(got))
	}
	for _, e := range got {
		full, ok := l.Get(e.ID)
		if !ok {
			t.Fatalf("entry %s cannot be read back", e.ID)
		}
		if len(full.Changes)+full.ChangesOmitted == 0 {
			t.Errorf("an entry lost its changes without saying so")
		}
		if !e.failed() && full.ChangesOmitted != 5000-len(full.Changes) {
			t.Errorf("%d changes listed and %d counted, of 5000", len(full.Changes), full.ChangesOmitted)
		}
	}
}

// The same thing sent again and again is one entry and a count, with when it
// was last sent: every distinct fact is kept.
func TestTheSameRequestAgainIsCounted(t *testing.T) {
	l := newLog(t)
	for i := 0; i < 1000; i++ {
		l.Record(refusal("viewer", "mallory"))
		l.clock.add(10 * time.Millisecond)
	}
	if got := l.all(Query{}); len(got) != 1 || got[0].Count != 0 {
		t.Fatalf("within the minute: %+v", got)
	}
	l.clock.add(2 * time.Minute)
	got := l.all(Query{})
	if len(got) != 2 {
		t.Fatalf("%d entries, want the first and the count of the rest", len(got))
	}
	again := got[0]
	if again.Count != 999 || again.User != "viewer" || again.Name != "mallory" || again.Status != 403 || again.IP != "192.0.2.9" ||
		again.Time != "2026-03-01T09:00:00Z" || again.Until != "2026-03-01T09:00:09Z" {
		t.Errorf("the count is %+v", again)
	}
	// A different account, address or name is a different fact.
	l.Record(refusal("viewer", "mallory"))
	l.Record(refusal("viewer", "trent"))
	l.Record(refusal("other", "mallory"))
	e := refusal("viewer", "mallory")
	e.IP = "192.0.2.77"
	l.Record(e)
	if got := l.all(Query{}); len(got) != 6 {
		t.Errorf("%d entries, want 6", len(got))
	}
	// What was counted is written when Sentinel stops.
	l.Record(refusal("viewer", "trent"))
	l.Flush()
	if got := l.all(Query{}); len(got) != 7 || got[0].Count != 1 {
		t.Errorf("after a stop: %d entries, newest %+v", len(got), got[0])
	}
}

// Must-fix 1, by volume: an account that is refused cannot make the log grow
// by more than a little a minute, however much it sends and however it varies
// what it sends.
func TestRefusalsCannotFillTheLog(t *testing.T) {
	l := newLog(t)
	l.Record(change(1))
	start := l.bytes()
	for minute := 0; minute < 3; minute++ {
		for i := 0; i < 20000; i++ {
			l.Record(refusal("viewer", fmt.Sprintf("name-%d-%d", minute, i)))
		}
		l.clock.add(61 * time.Second)
	}
	l.Flush()
	if grew := l.bytes() - start; grew > 3*(maxRefusals+1)*400 {
		t.Errorf("60000 refused requests in three minutes left %d bytes", grew)
	}
	got := l.all(Query{Users: []string{"viewer"}})
	listed, counted := 0, 0
	for _, e := range got {
		if e.Action == ActionRefused {
			counted += e.Count
			if e.Status != 429 || e.Until == "" || e.IP == "" {
				t.Errorf("the count does not say how it ended, until when and from where: %+v", e)
			}
		} else {
			listed++
		}
	}
	if listed != 3*maxRefusals || listed+counted != 60000 {
		t.Errorf("%d listed and %d counted, want %d listed and 60000 in all", listed, counted, 3*maxRefusals)
	}
	// Somebody else's refusals are not counted away with them.
	l.Record(refusal("other", "x"))
	if got := l.all(Query{Users: []string{"other"}}); len(got) != 1 {
		t.Errorf("another account's refusal: %+v", got)
	}
	if got := l.all(Query{Result: "ok"}); len(got) != 1 {
		t.Errorf("the change is gone")
	}
}

// Without a session the caller is an address: what it types as the account is
// its own to choose, and does not make it someone else.
func TestSignInsThatFailAreFollowedByAddress(t *testing.T) {
	l := newLog(t)
	for i := 0; i < 5000; i++ {
		l.Record(Entry{User: fmt.Sprintf("guess-%d", i), Action: "Sign in", Kind: KindSession, Verb: "Sign in", Status: 401, IP: "203.0.113.5", Target: "203.0.113.5", Method: "POST", Path: "/api/auth/login", Reason: "invalid credentials"})
	}
	l.Record(Entry{User: "root", Action: "Sign in", Kind: KindSession, Verb: "Sign in", Status: 401, IP: "192.0.2.1", Method: "POST", Path: "/api/auth/login"})
	l.Flush()
	got := l.all(Query{})
	if len(got) != maxRefusals+2 {
		t.Fatalf("%d entries, want %d", len(got), maxRefusals+2)
	}
	if accounts := l.Accounts(); len(accounts) != 0 {
		t.Errorf("what was typed into a failed sign-in is listed as an account: %v", accounts)
	}
}

// Each from an address of its own, as a proxy's header can be made to say.
func TestSignInsThatFailFromEverywhere(t *testing.T) {
	l := newLog(t)
	l.Record(change(1))
	for i := 0; i < 20000; i++ {
		ip := fmt.Sprintf("203.%d.%d.%d", i>>16, i>>8&255, i&255)
		l.Record(Entry{User: fmt.Sprintf("guess-%d", i), Action: "Sign in", Kind: KindSession, Verb: "Sign in", Status: 401, IP: ip, Method: "POST", Path: "/api/auth/login", Reason: "invalid credentials"})
	}
	l.Flush()
	got := l.all(Query{})
	if len(got) != 1+maxSignIns+1 {
		t.Fatalf("%d entries, want %d", len(got), 1+maxSignIns+1)
	}
	if sum := got[0]; sum.Action != ActionRefused || sum.Count != 20000-maxSignIns || sum.IP != "" {
		t.Errorf("the rest are said to be %+v", sum)
	}
	if got[len(got)-1].Status != 204 {
		t.Errorf("what was changed is not there: %+v", got[len(got)-1])
	}
}

func TestPagesFiltersAndSearch(t *testing.T) {
	l := newLog(t)
	kinds := []string{"Network policy", "User", "Role"}
	for i := 0; i < 900; i++ {
		e := Entry{User: []string{"root", "erin"}[i%2], Action: "Update " + strings.ToLower(kinds[i%3]), Kind: kinds[i%3], Verb: "Change", Status: []int{204, 403}[i%5/4],
			Namespace: []string{"shop", "bank", ""}[i%3], Name: fmt.Sprintf("Thing-%03d", i), Method: "PUT", Path: "/api/x", IP: "192.0.2.1"}
		l.Record(e)
		l.clock.add(7 * time.Minute)
	}
	count := func(q Query) int { q.Limit = 37; return len(l.all(q)) }
	for name, c := range map[string]struct {
		q    Query
		want int
	}{
		"everything":      {Query{}, 900},
		"an account":      {Query{Users: []string{"erin"}}, 450},
		"kinds":           {Query{Kinds: []string{"User", "Role"}}, 600},
		"what failed":     {Query{Result: "failed"}, 180},
		"what did not":    {Query{Result: "ok"}, 720},
		"a namespace":     {Query{Namespaces: []string{"bank"}}, 300},
		"a name":          {Query{Search: "thing-04"}, 10},
		"an action":       {Query{Search: "UPDATE ROLE"}, 300},
		"nothing":         {Query{Search: "no such thing"}, 0},
		"together":        {Query{Users: []string{"root"}, Kinds: []string{"Network policy"}, Result: "ok", Search: "thing"}, 120},
		"a day":           {Query{From: time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 3, 3, 0, 0, 0, 0, time.UTC)}, 206},
		"since":           {Query{From: time.Date(2026, 3, 5, 9, 0, 0, 0, time.UTC)}, 77},
		"until":           {Query{To: time.Date(2026, 3, 1, 9, 0, 1, 0, time.UTC)}, 1},
		"not in the text": {Query{Search: "192.0.2.1"}, 0},
	} {
		if got := count(c.q); got != c.want {
			t.Errorf("%s: %d entries, want %d", name, got, c.want)
		}
	}
	// A page at a time gives every entry once, newest first.
	seen := map[string]bool{}
	last := "9999"
	for _, e := range l.all(Query{Limit: 50}) {
		if seen[e.ID] || e.Time > last {
			t.Fatalf("entry %s twice or out of order", e.ID)
		}
		seen[e.ID], last = true, e.Time
	}
}

// Lines of every length are read back the same from the end as from the start.
func TestReadingBackwards(t *testing.T) {
	l := newLog(t)
	var want []string
	for i := 0; i < 400; i++ {
		e := change(i)
		e.After = strings.Repeat("y", (i*7919)%MaxObject)
		e.Name = fmt.Sprint("n", i)
		l.Record(e)
		want = append(want, e.Name)
	}
	got := l.all(Query{Limit: 500})
	if len(got) != len(want) {
		t.Fatalf("%d entries, want %d", len(got), len(want))
	}
	for i, e := range got {
		if e.Name != want[len(want)-1-i] {
			t.Fatalf("entry %d is %s, want %s", i, e.Name, want[len(want)-1-i])
		}
		if full, ok := l.Get(e.ID); !ok || len(full.After) != ((len(want)-1-i)*7919)%MaxObject {
			t.Fatalf("entry %s read back wrong", e.Name)
		}
	}
	n := 0
	l.Each(context.Background(), Query{}, func(e Entry) bool { n++; return len(e.Changes) == 1 })
	if n != 400 {
		t.Errorf("an export reads %d entries whole, want 400", n)
	}
}

// Should-fix 4 of the review: every entry an earlier version kept is still
// read, whatever its result and however many there are, and its file is as it
// was.
func TestEntriesOfAnEarlierVersionAreAllRead(t *testing.T) {
	l := newLog(t)
	var old auditFile
	for i := 0; i < 4000; i++ {
		at := time.Date(2026, 1, 1+i/400, 8, 0, i%400, 0, time.UTC).Format(time.RFC3339)
		old.Entries = append(old.Entries, Entry{ID: fmt.Sprintf("%s-%d", at, i+1), Time: at, User: "root", Action: "Delete network policy", Target: fmt.Sprintf("old-np-%d", i), Method: "DELETE", Path: "/api/cnp/x", Status: []int{204, 403}[i%2]})
	}
	old.Entries = append(old.Entries, Entry{ID: "2026-01-20T08:00:00Z-9000", Time: "2026-01-20T08:00:00Z", User: "root", Action: "Create user", Target: strings.Repeat("T", 2<<20), Status: 201})
	data, _ := json.Marshal(old)
	if err := os.WriteFile(l.path, data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	// What an unreleased version of this change wrote beside it.
	branch, _ := json.Marshal(Entry{ID: "2026-02-01T10:00:00Z-1", Time: "2026-02-01T10:00:00Z", User: "erin", Action: "Update network policy", Kind: "Network policy", Verb: "Change", Namespace: "shop", Name: "allow-web", Status: 204,
		Changes: []Change{{Path: "spec.port", Before: cut("80"), After: cut("8080")}}, Before: "a: 1\n", After: "a: 2\n", Objects: ObjectsKept})
	if err := os.WriteFile(l.path+"l", append(branch, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	for start := 0; start < 3; start++ {
		l.Store = NewStoreWith(l.path, Options{Now: l.clock.now, Old: func(e *Entry) {
			if e.Action == "Delete network policy" {
				e.Kind, e.Verb = "Network policy", "Delete"
			}
		}})
		l.Record(change(start))
		if got := l.all(Query{}); len(got) != 4002+start+1 {
			t.Fatalf("start %d: %d entries, want %d", start, len(got), 4002+start+1)
		}
	}
	if got := l.all(Query{Result: "failed"}); len(got) != 2000 {
		t.Errorf("%d refused entries of the earlier version, want all 2000", len(got))
	}
	// Should-fix 10: they are found by what they did and by their kind.
	if got := l.all(Query{Kinds: []string{"Network policy"}, Verbs: []string{"Delete"}}); len(got) != 4000 {
		t.Errorf("%d found by kind and action, want 4000", len(got))
	}
	if got := l.all(Query{Search: "delete network policy"}); len(got) != 4000 {
		t.Errorf("%d found by the words of the action, want 4000", len(got))
	}
	got := l.all(Query{Search: "old-np-1234"})
	if len(got) != 1 {
		t.Fatalf("an old entry is not found by its target")
	}
	if e, ok := l.Get(got[0].ID); !ok || e.Target != "old-np-1234" {
		t.Errorf("an old entry cannot be opened: %+v", e)
	}
	if e, ok := l.Get("2026-02-01T10:00:00Z-1"); !ok || len(e.Changes) != 1 || e.Before != "a: 1\n" {
		t.Errorf("an entry of the unreleased version is not whole: %+v", e)
	}
	if e, _ := l.Get("2026-01-20T08:00:00Z-9000"); len(e.Target) > 1024 {
		t.Errorf("an old entry is read at its full %d bytes", len(e.Target))
	}
	now, _ := os.ReadFile(l.path)
	if sha256.Sum256(now) != sum {
		t.Error("the file of the earlier version was changed")
	}
	if accounts := l.Accounts(); strings.Join(accounts, ",") != "erin,root" {
		t.Errorf("accounts are %v", accounts)
	}
}

// Should-fix 5 of the review, and the state the owner asked about: the volume
// is full or cannot be written.
func TestWhenTheLogCannotBeWritten(t *testing.T) {
	l := newLog(t)
	l.Record(change(1))
	if err := l.Ready(); err != nil {
		t.Fatalf("ready: %v", err)
	}
	l.space.Free = headroom - 1
	if err := l.Ready(); err != ErrFull {
		t.Errorf("with the volume full: %v", err)
	}
	l.space = Space{Free: 10 << 30, Total: 20 << 30, ReadOnly: true}
	if err := l.Ready(); err != ErrReadOnly || l.Usage().Blocked == "" {
		t.Errorf("with the volume read-only: %v", err)
	}
	l.space.ReadOnly = false

	// A write fails: the directory is not there to be written.
	dir := strings.TrimSuffix(l.path, ".json")
	l.clock.add(25 * time.Hour) // a new day, so a new file
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	l.Record(change(2))
	l.Record(change(3))
	if err := l.Ready(); err == nil {
		t.Error("ready, after a write that failed")
	}
	// It can be written again.
	os.Remove(dir)
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	l.clock.add(time.Minute)
	if err := l.Ready(); err != nil {
		t.Fatalf("not ready once it can be written: %v", err)
	}
	e := change(4)
	e.Before, e.After = "v: 4\n", "v: 5\n"
	l.Record(e)
	got := l.all(Query{})
	if len(got) != 3 {
		t.Fatalf("%d entries, want the first, the gap and the last: %+v", len(got), got)
	}
	// Two changes, and the log's own word that its file was gone.
	if g := got[1]; g.Action != ActionGap || g.Count != 3 || g.Until == "" {
		t.Errorf("the gap is %+v", g)
	}
	// What was written after it is read back whole: nothing is out of place.
	if full, ok := l.Get(got[0].ID); !ok || full.Before != "v: 4\n" || len(full.Changes) != 1 {
		t.Errorf("the entry after the gap is %+v", full)
	}
	if full, ok := l.Get(got[2].ID); !ok || len(full.Changes) != 1 {
		t.Errorf("the entry before the gap is %+v", full)
	}
}

// A stop in the middle of a write leaves a line cut short. It is passed over,
// and what is written after it is on a line of its own.
func TestALineCutShortIsPassedOver(t *testing.T) {
	for name, cutAt := range map[string]int{"mid-line": 40, "before the newline": 1} {
		l := newLog(t)
		for i := 0; i < 10; i++ {
			l.Record(change(i))
		}
		file := filepath.Join(strings.TrimSuffix(l.path, ".json"), "2026-03-01.jsonl")
		data, _ := os.ReadFile(file)
		if err := os.WriteFile(file, data[:len(data)-cutAt], 0600); err != nil {
			t.Fatal(err)
		}
		l.open()
		e := change(99)
		e.After = "v: 99\n"
		l.Record(e)
		want := 10
		if cutAt == 1 {
			want = 11 // the line was whole but for its end
		}
		got := l.all(Query{})
		if len(got) != want {
			t.Errorf("%s: %d entries, want %d", name, len(got), want)
		}
		if full, ok := l.Get(got[0].ID); !ok || full.After != "v: 99\n" {
			t.Errorf("%s: the entry written after it is %+v", name, full)
		}
	}
}

// A day that is over can be taken off the volume while Sentinel runs, and put
// back.
func TestADayCanBeTakenAwayAndPutBack(t *testing.T) {
	l := newLog(t)
	for day := 0; day < 5; day++ {
		for i := 0; i < 10; i++ {
			l.Record(change(day*10 + i))
		}
		l.clock.add(24 * time.Hour)
	}
	dir := strings.TrimSuffix(l.path, ".json")
	away := filepath.Join(t.TempDir(), "2026-03-02.jsonl")
	if err := os.Rename(filepath.Join(dir, "2026-03-02.jsonl"), away); err != nil {
		t.Fatal(err)
	}
	if got := l.all(Query{Limit: 7}); len(got) != 40 {
		t.Errorf("without the day: %d entries, want 40", len(got))
	}
	l.Record(change(1000))
	if err := os.Rename(away, filepath.Join(dir, "2026-03-02.jsonl")); err != nil {
		t.Fatal(err)
	}
	if got := l.all(Query{Limit: 7}); len(got) != 51 {
		t.Errorf("with the day back: %d entries, want 51", len(got))
	}
}

func TestUsage(t *testing.T) {
	l := newLog(t)
	for i := 0; i < 100; i++ {
		l.Record(change(i))
	}
	u := l.Usage()
	if u.Bytes != l.bytes() || u.Bytes == 0 || u.Free != 10<<30 || u.Total != 20<<30 || u.Blocked != "" {
		t.Errorf("usage is %+v, the files hold %d", u, l.bytes())
	}
}

type auditFile struct {
	Entries []Entry `json:"entries"`
}

// A volume that says it has room and has none: the write of an entry fails.
// The reserve is given up to it, so the action that was let through is in the
// log; nothing more is let through until a reserve can be held again.
func TestTheReserveTakesWhatTheVolumeRefused(t *testing.T) {
	l := newLog(t)
	dir := strings.TrimSuffix(l.path, ".json")
	full := true
	l.Store = NewStoreWith(l.path, Options{Now: l.clock.now, Space: func(string) (Space, error) { return l.space, nil }, Reserve: 64 << 10,
		write: func(f *os.File, line []byte) (int, error) {
			if _, err := os.Stat(filepath.Join(dir, "reserve")); err == nil && full {
				// Half of it got in before the volume ran out.
				n, _ := f.Write(line[:len(line)/2])
				return n, syscall.ENOSPC
			}
			return f.Write(line)
		}})
	if err := l.Ready(); err != nil {
		t.Fatalf("ready: %v", err)
	}
	l.Record(change(1))
	got := l.all(Query{})
	if len(got) != 1 || got[0].Name != change(1).Name {
		t.Fatalf("the entry is not in the log: %+v", got)
	}
	if full, ok := l.Get(got[0].ID); !ok || len(full.Changes) != 1 {
		t.Errorf("it is not read back whole: %+v", full)
	}
	if _, err := os.Stat(filepath.Join(dir, "reserve")); err == nil {
		t.Error("the reserve is still held")
	}
	// The volume says there is room for a line, though not for a reserve.
	l.space.Free = headroom + 1
	if err := l.Ready(); err != ErrFull || l.Usage().Blocked == "" {
		t.Errorf("ready without a reserve: %v", err)
	}
	// Space is freed.
	full = false
	l.space.Free = 10 << 30
	if err := l.Ready(); err != nil {
		t.Errorf("not ready once there is room: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "reserve")); err != nil {
		t.Error("the reserve is not held again")
	}
	l.Record(change(2))
	if got := l.all(Query{}); len(got) != 2 {
		t.Errorf("%d entries, want 2", len(got))
	}
}

func TestScrub(t *testing.T) {
	for in, want := range map[string]string{
		"plain text, 3 rules":                               "plain text, 3 rules",
		"https://registry.example.com":                      "https://registry.example.com",
		"https://user:Pa55@registry.example.com/v2/":        "https://registry.example.com/…",
		"see https://hooks.example.com/services/T0/B0/xyz.": "see https://hooks.example.com/….",
		"ldaps://dc.example.com:636":                        "ldaps://dc.example.com:636",
		"postgres://app:hunter2@db:5432/x?sslmode=require":  "postgres://db:5432/…",
		"Authorization: Bearer abcdefgh12345678":            "Authorization: " + Withheld,
		"sent Bearer abcdefgh12345678 along":                "sent Bearer " + Withheld + " along",
		"host=db user=app password=hunter2 dbname=x":        "host=db user=app password=" + Withheld + " dbname=x",
		`{"apiKey": "abc123"}`:                              `{"apiKey": "` + Withheld + `"}`,
		"connect u:hunter2@10.0.0.5:514: too many colons":   "connect " + Withheld + "@10.0.0.5:514: too many colons",
		"at 10:42:07 by root@host, port 80:443":             "at 10:42:07 by root@host, port 80:443",
		"run --token abc123 --verbose":                      "run --token " + Withheld + " --verbose",
		"-password=abc123":                                  "-password=" + Withheld,
		"X-Api-Key: abc123, Accept: text/plain":             "X-Api-Key: " + Withheld + ", Accept: text/plain",
	} {
		if got := Scrub(in, true); got != want {
			t.Errorf("Scrub(%q)\n  got  %q\n  want %q", in, got, want)
		}
	}
	// Where a path is not a credential it stays, and so does a query that
	// carries none.
	if got := Scrub("GET https://u:p@api.example.com/v1/items?page=2&k=Ab12Cd34", false); got != "GET https://api.example.com/v1/items?page=2&k="+Withheld {
		t.Errorf("with the path kept: %q", got)
	}
}

func TestLimit(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"short", 10, "short"},
		{"exactly-10", 10, "exactly-10"},
		{"longer than ten", 10, "longer tha…"},
		{"two\nlines\tand\x00more", 40, "two lines and more"},
		{"名稱很長的命名空間", 10, "名稱很…"},
		{"bad\xffbyte", 20, "bad byte"},
	} {
		got := Limit(c.in, c.max)
		if got != c.want || len(got) > c.max+len("…") {
			t.Errorf("Limit(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}
