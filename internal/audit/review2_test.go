package audit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What was done is an entry each time, on file when Record returns: the same
// change made again within the minute is not counted, and nothing waits for a
// later write. A process that is killed loses none of them.
func TestWhatWasDoneIsAnEntryEachTime(t *testing.T) {
	l := newLog(t)
	on := Entry{User: "root", Action: "Enable alert rule", Kind: "Alert rule", Verb: "Enable", Name: "a2", Method: "PUT", Path: "/api/alerts/a2", Status: 200, IP: "192.0.2.1"}
	off := on
	off.Action, off.Verb = "Disable alert rule", "Disable"
	want := []Entry{off, on, off, on, off, off, off}
	for _, e := range want {
		l.Record(e)
		l.clock.add(2 * time.Second)
	}
	// Killed: nothing is flushed. A new process reads the files.
	l.open()
	got := l.all(Query{})
	if len(got) != len(want) {
		t.Fatalf("%d changes, %d on file", len(want), len(got))
	}
	for i, e := range got {
		if w := want[len(want)-1-i]; e.Action != w.Action || e.Count != 0 {
			t.Errorf("entry %d from the end is %q (count %d), want %q", i, e.Action, e.Count, w.Action)
		}
	}
}

// What is written after the fact, the count of a refusal that came again and
// the note of what could not be written, is in the day it happened on: found
// by its date, in an export, and opened like any entry.
func TestWhatIsWrittenLateIsFoundByItsDay(t *testing.T) {
	l := newLog(t)
	l.Record(refusal("viewer", "x"))
	l.Record(refusal("viewer", "x"))
	friday := l.clock.t
	// Nothing more is sent until Saturday, when the volume cannot be written
	// for a while.
	l.clock.add(24 * time.Hour)
	l.Record(change(0))
	l.clock.add(time.Hour)
	saturday := l.clock.t
	dir := strings.TrimSuffix(l.path, ".json")
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	l.Record(change(1))
	os.Remove(dir)
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	// Monday.
	l.clock.add(48 * time.Hour)
	l.Record(change(2))

	day := func(at time.Time) Query { return Query{From: at.Add(-time.Hour), To: at.Add(time.Hour)} }
	for name, c := range map[string]struct {
		q      Query
		action string
		count  int
	}{
		"the count":     {day(friday), "Create user", 1},
		"what was lost": {day(saturday), ActionGap, 0},
	} {
		var late *Entry
		for _, e := range l.all(c.q) {
			if e.Action == c.action && e.Count > 0 {
				late = &e
			}
		}
		if late == nil {
			t.Errorf("%s is not found by its day: %+v", name, l.all(c.q))
			continue
		}
		if c.count > 0 && late.Count != c.count {
			t.Errorf("%s says %d", name, late.Count)
		}
		if full, ok := l.Get(late.ID); !ok || full.ID != late.ID {
			t.Errorf("%s (%s) cannot be opened", name, late.ID)
		}
		exported := false
		l.Each(context.Background(), c.q, func(e Entry) bool {
			exported = exported || e.ID == late.ID
			return true
		})
		if !exported {
			t.Errorf("%s is not in an export of its day", name)
		}
	}
}

func signIn(user, ip string) Entry {
	return Entry{User: user, Action: "Sign in", Kind: KindSession, Verb: "Sign in", Status: 401, IP: ip, Method: "POST", Path: "/api/auth/login", Reason: "invalid credentials"}
}

// summaries are what the log says was not listed, each with its lines
// "name: how often, from where".
func (l *testLog) summaries() map[string]string {
	out := map[string]string{}
	for _, e := range l.all(Query{Kinds: []string{KindLog}}) {
		full, _ := l.Get(e.ID)
		for _, c := range full.Changes {
			out[c.Path] = *c.After
		}
	}
	return out
}

// Sign-ins that fail from more addresses than are listed are counted in a
// summary, and the summary says which accounts were tried, how often and from
// how many addresses.
func TestASummaryNamesTheAccountsThatWereTried(t *testing.T) {
	l := newLog(t)
	// A spray: a different account from a different address each time.
	for i := 0; i < 5000; i++ {
		l.Record(signIn(fmt.Sprintf("guess-%d", i), fmt.Sprintf("203.0.%d.%d", i>>8, i&255)))
	}
	// And one account that is the target, from one address and then from many.
	for i := 0; i < 50; i++ {
		e := signIn("ceo", "198.51.100.7")
		e.Reason = fmt.Sprint("invalid credentials ", i)
		l.Record(e)
	}
	for i := 0; i < 300; i++ {
		l.Record(signIn("cfo", fmt.Sprintf("198.51.%d.%d", 101+i>>8, i&255)))
	}
	l.Flush()
	got := l.summaries()
	if got["ceo"] != "50 attempts from 1 address (198.51.100.7)" {
		t.Errorf("ceo: %q", got["ceo"])
	}
	if got["cfo"] != "300 attempts from more than 64 addresses (198.51.101.0, 198.51.101.1, 198.51.101.10, …)" {
		t.Errorf("cfo: %q", got["cfo"])
	}
	if !strings.Contains(got["(others)"], " attempts from more than 64 addresses") {
		t.Errorf("the rest of the spray: %q", got["(others)"])
	}
	if len(got) > maxNamedByAll+1 {
		t.Errorf("%d are named", len(got))
	}
	// The summary is one entry, of a size that has a bound.
	for _, e := range l.all(Query{Kinds: []string{KindLog}}) {
		if e.Count != 5350-maxSignIns {
			t.Errorf("the summary counts %d", e.Count)
		}
	}
	if l.bytes() > maxSignIns*maxFailedLine+maxSummaryLine {
		t.Errorf("the log grew to %d bytes", l.bytes())
	}
}

// What one account was refused past what is listed is summed up by what it
// tried.
func TestASummaryNamesWhatAnAccountTried(t *testing.T) {
	l := newLog(t)
	for i := 0; i < 100; i++ {
		l.Record(refusal("viewer", fmt.Sprint("u", i)))
	}
	del := refusal("viewer", "root")
	del.Action = "Delete user"
	l.Record(del)
	l.Flush()
	got := l.summaries()
	if got["Create user"] != "70 attempts from 1 address (192.0.2.9)" || got["Delete user"] != "1 attempt from 1 address (192.0.2.9)" {
		t.Errorf("the summary: %v", got)
	}
}

// What has the shape of a credential is withheld wherever it is written.
func TestScrubWithholdsWhatIsShapedLikeACredential(t *testing.T) {
	for in, gone := range map[string]string{
		"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----": "MIIEvQ",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----":                                                                                                     "MIIEow",
		"ghp_16C7e42F292c6912E7710c838347Ae178B4a":                                                     "16C7e42F",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U": "dozjgNry",
		"token is 9fK2mQ7xLp4Zt8Rw1Vb6Yc3Nd5Hs0JgAeUiOqWzX here":                                       "9fK2mQ7x",
		"access_key=AKIDEXAMPLE1":                                                                      "AKIDEXAMPLE1",
		"pin=4711":                                                                                     "4711",
		"Cookie: session=abcdef":                                                                       "abcdef",
		"curl -u admin:hunter2 http://x":                                                               "hunter2",
		"/api?access=s3cr3tvalue":                                                                      "s3cr3tvalue",
		"mysql --password hunter2 -h db":                                                               "hunter2",
		"https://u:Url-Secret@host.example":                                                            "Url-Secret",
	} {
		if out := Scrub(in, true); strings.Contains(out, gone) || !strings.Contains(out, Withheld) && !strings.HasPrefix(in, "https://") {
			t.Errorf("kept: %q", out)
		}
	}
	// A certificate is not a secret, and is kept as it is beside a key that is.
	if out := Scrub("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", true); !strings.Contains(out, "MIIB") {
		t.Errorf("a certificate: %q", out)
	}
	// A command line as a list: the word after the flag is the credential.
	changes, _ := Diff(nil, Tree(map[string]any{"spec": map[string]any{"args": []string{"run", "--password", "hunter2", "--token", "tok123", "--verbose"}}}), nil)
	if got := *changes[0].After; got != "run, --password, "+Withheld+", --token, "+Withheld+", --verbose" {
		t.Errorf("a credential after its flag: %s", got)
	}
}

// And what only reads like one is left as it is: the second review's
// examples, each of which the rules before these mangled.
func TestScrubLeavesOrdinaryTextAlone(t *testing.T) {
	for _, in := range []string{
		"object.spec.automountServiceAccountToken == false",
		"'token: ' + object.metadata.name",
		"re-authenticate now before exec",
		"nginx:1.25@sha256:feedbeef",
		"registry.io/team/app:1.2@sha256:feedbeef",
		"registry.example.com:5000/team/app@sha256:9b2a1c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809",
		"non-auth operators",
		"prod-secrets watch",
		"k8s-token-theft, other",
		"kube-auth system",
		"app.kubernetes.io/name=payments,tier in (frontend, backend)",
		"has(object.spec.template.spec.serviceAccountName) && object.spec.replicas <= 5",
		"/var/run/secrets/kubernetes.io/serviceaccount/token",
		"filter \"library/*\" is not valid: expected ',' or ']'",
		"DC=corp,DC=example,DC=com",
		"https://registry.example.com",
	} {
		if out := Scrub(in, true); out != in {
			t.Errorf("%q became %q", in, out)
		}
	}
	m := Tree(map[string]any{"spec": map[string]any{
		"endpointSelector":             map[string]any{"matchLabels": map[string]any{"token-broker": "yes", "secret-store": "vault"}},
		"kafka":                        map[string]any{"apiKey": "produce"},
		"valueFrom":                    map[string]any{"secretKeyRef": map[string]any{"name": "db", "key": "password"}},
		"automountServiceAccountToken": false,
		"secretName":                   "tls-cert",
		"imagePullSecrets":             []any{map[string]any{"name": "regcred"}},
	}})
	changes, _ := Diff(nil, m, nil)
	got := map[string]string{}
	for _, c := range changes {
		if c.Secret != "" {
			t.Errorf("%s is withheld", c.Path)
			continue
		}
		got[c.Path] = *c.After
	}
	for path, want := range map[string]string{
		"spec.endpointSelector.matchLabels.token-broker": "yes",
		"spec.endpointSelector.matchLabels.secret-store": "vault",
		"spec.kafka.apiKey":                 "produce",
		"spec.valueFrom.secretKeyRef.name":  "db",
		"spec.valueFrom.secretKeyRef.key":   "password",
		"spec.automountServiceAccountToken": "false",
		"spec.secretName":                   "tls-cert",
	} {
		if got[path] != want {
			t.Errorf("%s: %q, want %q (%v)", path, got[path], want, got)
		}
	}
	out, _ := Render(m, nil)
	for _, want := range []string{"token-broker: \"yes\"", "secret-store: vault", "apiKey: produce", "key: password", "secretName: tls-cert", "name: regcred"} {
		if !strings.Contains(out, want) {
			t.Errorf("the object whole is without %q:\n%s", want, out)
		}
	}
}

// A file of the log is a regular file named for a real day.
func TestOnlyFilesOfTheLogAreRead(t *testing.T) {
	l := newLog(t)
	l.Record(change(1))
	dir := strings.TrimSuffix(l.path, ".json")
	forged := `{"id":"2026-02-30T00:00:00Z-0","time":"2026-02-30T00:00:00Z","user":"forged","action":"a","method":"","path":"","status":200}` + "\n"
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	for _, name := range []string{"2026-99-99.jsonl", "2026-02-30.jsonl"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(forged), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(elsewhere, []byte(strings.ReplaceAll(forged, "02-30", "02-27")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(dir, "2026-02-27.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "2026-02-26.jsonl"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := l.all(Query{}); len(got) != 1 || got[0].User == "forged" {
		t.Errorf("read: %+v", got)
	}
	for _, id := range []string{"2026-02-30T00:00:00Z-0", "2026-02-27T00:00:00Z-0", "2026-99-99T00:00:00Z-0"} {
		if _, ok := l.Get(id); ok {
			t.Errorf("%s is opened", id)
		}
	}
	// Nor is one written through a link: tomorrow's file is a link to
	// somewhere else, and tomorrow's entry does not go there.
	if err := os.Symlink(elsewhere, filepath.Join(dir, "2026-03-02.jsonl")); err != nil {
		t.Fatal(err)
	}
	l.clock.add(24 * time.Hour)
	l.Record(change(2))
	if data, _ := os.ReadFile(elsewhere); strings.Contains(string(data), "root") || l.Ready() == nil {
		t.Errorf("written through a link (ready: %v): %s", l.Ready(), data)
	}
}

// Today's file taken away while Sentinel runs is noticed: the next entry is
// in a new file, and the log says that the old one went.
func TestTodaysFileTakenAwayIsNoticed(t *testing.T) {
	for name, remove := range map[string]func(path string){
		"removed":  func(path string) { os.Remove(path) },
		"moved":    func(path string) { os.Rename(path, path+".away") },
		"replaced": func(path string) { os.Remove(path); os.WriteFile(path, nil, 0600) },
	} {
		t.Run(name, func(t *testing.T) {
			l := newLog(t)
			l.Record(change(1))
			remove(filepath.Join(strings.TrimSuffix(l.path, ".json"), "2026-03-01.jsonl"))
			// Asking whether the log is ready is enough to find out.
			if err := l.Ready(); err != nil {
				t.Fatalf("not ready in a new file: %v", err)
			}
			l.Record(change(2))
			got := l.all(Query{})
			if len(got) != 2 || got[0].User != "root" || got[1].Action != ActionRemoved || got[1].Name != "2026-03-01.jsonl" {
				t.Fatalf("after it went: %+v", got)
			}
			// And a new process reads the same.
			l.open()
			if again := l.all(Query{}); len(again) != 2 {
				t.Errorf("read anew: %+v", again)
			}
		})
	}
}

// A line that is not an entry is passed over, and counted where an operator
// sees it.
func TestLinesThatAreNotEntriesAreCounted(t *testing.T) {
	l := newLog(t)
	l.Record(change(1))
	path := filepath.Join(strings.TrimSuffix(l.path, ".json"), "2026-03-01.jsonl")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("{\"id\":\"cut sho\nnot json at all\n")
	f.Close()
	// Sentinel is running meanwhile: the next entry is still found, the
	// newest, and opened by its ID, though the file is not as it left it.
	l.Record(change(2))
	for i := 0; i < 3; i++ {
		got := l.all(Query{})
		if len(got) != 2 {
			t.Fatalf("%d entries", len(got))
		}
		if full, ok := l.Get(got[0].ID); !ok || len(full.Changes) != 1 || *full.Changes[0].Before != "2" {
			t.Fatalf("the entry written after the file was changed: %+v", full)
		}
	}
	if u := l.Usage(); u.Unreadable != 2 {
		t.Errorf("%d lines counted as unreadable, want 2", u.Unreadable)
	}
}

// One account can add so much to the log and no more, until time has passed.
func TestAnAccountsWriteBudget(t *testing.T) {
	l := newLog(t)
	big := change(1)
	big.Before, big.After = strings.Repeat("a: b\n", 3000), strings.Repeat("a: c\n", 3000)
	n := 0
	for ; l.Spent("root") == nil; n++ {
		if n > 1000 {
			t.Fatal("no end to what one account may write")
		}
		big.Name = fmt.Sprint("c", n)
		l.Record(big)
	}
	if wrote := l.bytes(); wrote < budgetBurst-2*maxLine || wrote > budgetBurst {
		t.Errorf("%d entries, %d bytes, before the budget was spent", n, wrote)
	}
	if l.Spent("other") != nil {
		t.Error("another account is held to this one's budget")
	}
	// A minute gives back what a minute gives.
	l.clock.add(time.Minute)
	before := l.bytes()
	for n = 0; l.Spent("root") == nil; n++ {
		big.Name = fmt.Sprint("d", n)
		l.Record(big)
	}
	if wrote := l.bytes() - before; wrote < budgetPerMinute-2*maxLine || wrote > budgetPerMinute+maxLine {
		t.Errorf("%d bytes in the next minute", wrote)
	}
	// What it is refused then is not charged to it.
	for i := 0; i < 50; i++ {
		l.Record(refusal("root", fmt.Sprint(i)))
	}
	l.clock.add(time.Minute)
	if l.Spent("root") != nil {
		t.Error("still spent a minute later")
	}
}

// A test of a setting that reached out and failed did something all the same:
// it is not summed up with the refusals, however many of those there were, and
// it is charged to the account like a change.
func TestATestThatFailedIsNeverSummedUp(t *testing.T) {
	l := newLog(t)
	for i := 0; i < 100; i++ {
		l.Record(refusal("root", fmt.Sprint("u", i)))
	}
	for i := 0; i < 40; i++ {
		l.Record(Entry{User: "root", Action: "Test directory connection", Kind: "Directory", Verb: VerbTest, Outbound: true, Name: fmt.Sprint("dc", i), Method: "POST", Path: "/api/settings/directory/test", Status: 502, IP: "192.0.2.1", Reason: "cannot reach the directory"})
	}
	if got := l.all(Query{Verbs: []string{VerbTest}}); len(got) != 40 {
		t.Errorf("%d of 40 tests that failed are written", len(got))
	}
	for i := 0; l.Spent("root") == nil; i++ {
		if i > 20000 {
			t.Fatal("tests that fail are not charged")
		}
		l.Record(Entry{User: "root", Action: "Test directory connection", Kind: "Directory", Verb: VerbTest, Outbound: true, Name: fmt.Sprint("x", i, strings.Repeat("n", 100)), Method: "POST", Path: "/api/settings/directory/test", Status: 502, IP: "192.0.2.1", Reason: strings.Repeat("r", 200)})
	}
}

// A test that was refused before it reached out is a refusal like any other:
// counted past thirty in a minute, and charged to nobody.
func TestATestThatWasRefusedIsARefusal(t *testing.T) {
	l := newLog(t)
	for i := 0; i < 2000; i++ {
		l.Record(Entry{User: "viewer", Action: "Send test alert", Kind: "Alert rule", Verb: VerbTest, Name: fmt.Sprint("t", i, strings.Repeat("n", 100)), Method: "POST", Path: "/api/alerts/test", Status: 403, IP: "192.0.2.1", Reason: "forbidden"})
	}
	if got := l.all(Query{Verbs: []string{VerbTest}}); len(got) != maxRefusals {
		t.Errorf("%d refused tests are written, want %d", len(got), maxRefusals)
	}
	if l.Spent("viewer") != nil {
		t.Error("what it was refused is charged to it")
	}
	l.clock.add(2 * time.Minute)
	l.Flush()
	if got := l.all(Query{Kinds: []string{KindLog}}); len(got) != 1 || got[0].Count != 2000-maxRefusals {
		t.Errorf("the rest: %+v", got)
	}
}
