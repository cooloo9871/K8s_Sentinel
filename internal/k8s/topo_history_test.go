package k8s

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func histEntry(key, verdict string) CiliumTopoEntry {
	return CiliumTopoEntry{Key: key, SrcNs: "shop", SrcPod: "web", DstNs: "shop", DstPod: "api", Port: "8080", Verdict: verdict}
}

func counts(entries []CiliumTopoEntry) map[string]int {
	out := map[string]int{}
	for _, e := range entries {
		out[e.Key] = e.Count
	}
	return out
}

// Kept by the hour, added up over the hours asked for, and still there after
// a restart.
func TestTopoHistoryKeepsConnectionsByTheHour(t *testing.T) {
	dir := t.TempDir()
	h := newTopoHistory(dir)
	t0 := time.Date(2026, 12, 3, 9, 10, 0, 0, time.UTC)

	h.add(histEntry("a", "allowed"), t0)
	h.add(histEntry("a", "allowed"), t0.Add(time.Minute))
	h.add(histEntry("b", "dropped"), t0.Add(2*time.Minute))
	// The next hour.
	h.add(histEntry("a", "allowed"), t0.Add(time.Hour))
	now := t0.Add(time.Hour + time.Minute)

	// Before anything is written, from memory.
	if got := counts(h.read(t0, now)); got["a"] != 3 || got["b"] != 1 {
		t.Fatalf("before a flush: %v, want a=3 b=1", got)
	}
	h.flush(now, nil)
	if got := counts(h.read(t0, now)); got["a"] != 3 || got["b"] != 1 {
		t.Fatalf("after a flush: %v, want a=3 b=1", got)
	}
	// Only the hour asked for.
	if got := counts(h.read(t0.Add(time.Hour), now)); got["a"] != 1 || got["b"] != 0 {
		t.Errorf("the second hour alone: %v, want a=1", got)
	}

	// A restart, and more of the same hour.
	h2 := newTopoHistory(dir)
	h2.add(histEntry("a", "allowed"), now.Add(time.Minute))
	if got := counts(h2.read(t0, now.Add(2*time.Minute))); got["a"] != 4 || got["b"] != 1 {
		t.Errorf("after a restart: %v, want a=4 b=1", got)
	}
}

// What is only known while the pods exist is added as the hour is written,
// and is what a later reader gets.
func TestTopoHistorySettlesWhatIsWritten(t *testing.T) {
	dir := t.TempDir()
	h := newTopoHistory(dir)
	t0 := time.Date(2026, 12, 3, 9, 10, 0, 0, time.UTC)
	h.add(histEntry("b", "dropped"), t0)
	h.flush(t0.Add(time.Minute), func(e *CiliumTopoEntry) { e.PolicyName = "deny-all" })
	// A later flow of the same pair names no policy and does not blank it.
	h.add(histEntry("b", "dropped"), t0.Add(2*time.Minute))
	h.flush(t0.Add(3*time.Minute), nil)

	got := newTopoHistory(dir).read(t0, t0.Add(4*time.Minute))
	if len(got) != 1 || got[0].PolicyName != "deny-all" || got[0].Count != 2 {
		t.Errorf("got %+v, want one entry of 2 flows denied by deny-all", got)
	}
}

func TestTopoHistoryDropsHoursPastTheRetention(t *testing.T) {
	dir := t.TempDir()
	h := newTopoHistory(dir)
	h.days = 1
	old := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	h.add(histEntry("a", "allowed"), old)
	h.flush(old.Add(time.Minute), nil)
	h.add(histEntry("a", "allowed"), old.Add(30*time.Hour))
	h.flush(old.Add(30*time.Hour+time.Minute), nil)

	files, _ := filepath.Glob(filepath.Join(dir, "*"+topoHistoryFileSuffix))
	if len(files) != 1 || filepath.Base(files[0]) != "20261202T15"+topoHistoryFileSuffix {
		t.Errorf("files = %v, want only the recent hour", files)
	}
}

// The setting survives a restart, and one out of range is not taken.
func TestTopoHistoryConfigIsKept(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"days":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if h := newTopoHistory(dir); h.days != 3 {
		t.Errorf("days = %d, want 3", h.days)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"days":900}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if h := newTopoHistory(dir); h.days != TopoHistoryDefaultDays {
		t.Errorf("days = %d, want the default for a value out of range", h.days)
	}
}

// The first hour of a stretch is kept whole on disk, and what it holds from
// before the stretch began is not part of the stretch.
func TestTopoHistoryLeavesOutWhatEndedBeforeTheStretch(t *testing.T) {
	h := newTopoHistory(t.TempDir())
	t0 := time.Date(2026, 12, 3, 9, 5, 0, 0, time.UTC)
	h.add(histEntry("early", "allowed"), t0)
	h.add(histEntry("late", "allowed"), t0.Add(40*time.Minute))
	now := t0.Add(70 * time.Minute)

	got := counts(h.read(now.Add(-time.Hour), now))
	if _, ok := got["early"]; ok || got["late"] != 1 {
		t.Errorf("the last hour: %v, want only what was seen within it", got)
	}
}

// Hour by hour: what was never written is told apart from an hour in which
// nothing happened, and an hour that filled up is said to have.
func TestTopoHistoryEachSaysWhatThereIsOfEachHour(t *testing.T) {
	dir := t.TempDir()
	h := newTopoHistory(dir)
	t0 := time.Date(2026, 12, 3, 9, 10, 0, 0, time.UTC)
	h.add(histEntry("a", "allowed"), t0)
	h.flush(t0.Add(time.Minute), nil)
	// Two hours later, with nothing kept of the hour between; still in memory.
	h.add(histEntry("b", "allowed"), t0.Add(2*time.Hour))
	// An hour that cannot be read to its end.
	if err := os.WriteFile(h.path(t0.Add(-time.Hour)), []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	// And one that took all it could.
	full := make([]CiliumTopoEntry, topoHistoryMaxEntries)
	for i := range full {
		full[i] = histEntry("k"+strconv.Itoa(i), "allowed")
	}
	if err := h.write(t0.Add(-2*time.Hour), full); err != nil {
		t.Fatal(err)
	}

	seen := map[string]time.Time{}
	hours := h.each(context.Background(), t0.Add(-2*time.Hour), t0.Add(2*time.Hour+time.Minute), "shop", func(hour time.Time, e *CiliumTopoEntry) {
		seen[e.Key] = hour
	})
	want := []TopoHour{
		{Hour: t0.Add(-2 * time.Hour).Truncate(time.Hour), Recorded: true, Full: true, Unowned: true},
		{Hour: t0.Add(-time.Hour).Truncate(time.Hour)},
		{Hour: t0.Truncate(time.Hour), Recorded: true, Unowned: true},
		{Hour: t0.Add(time.Hour).Truncate(time.Hour)},
		{Hour: t0.Add(2 * time.Hour).Truncate(time.Hour), Recorded: true, Unowned: true},
	}
	if !reflect.DeepEqual(hours, want) {
		t.Errorf("hours\n got %+v\nwant %+v", hours, want)
	}
	if !seen["a"].Equal(want[2].Hour) || !seen["b"].Equal(want[4].Hour) || len(seen) != topoHistoryMaxEntries+2 {
		t.Errorf("a in %v, b in %v, %d entries", seen["a"], seen["b"], len(seen))
	}
}

// An hour as v0.98.0 wrote it, before owners and identities were kept, is
// read as it is; and an hour written now is read by v0.98.0, which keeps the
// fields it knows and passes over the rest.
func TestTopoHistoryFilesAreReadAcrossVersions(t *testing.T) {
	dir := t.TempDir()
	h := newTopoHistory(dir)
	hour := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)

	// Byte for byte what v0.98.0 writes for one entry.
	old := `[{"Key":"shop/web|shop/api|8080|TCP|allowed","SrcID":"shop/web","DstID":"shop/api","SrcPod":"web","SrcNs":"shop","DstPod":"api","DstNs":"shop","SrcIP":"","DstIP":"","SrcIsWorld":false,"Port":"8080","Protocol":"TCP","Verdict":"allowed","PolicyName":"","Direction":"","L7Type":"","HTTPMethod":"","HTTPURL":"","HTTPStatus":0,"DNSQuery":"","Count":4,"LastSeen":"2026-12-03T09:10:00Z","HealthProbe":false}]` + "\n"
	f, err := os.Create(h.path(hour))
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	zw.Write([]byte(old))
	zw.Close()
	f.Close()
	var got []CiliumTopoEntry
	h.each(context.Background(), hour, hour, "shop", func(_ time.Time, e *CiliumTopoEntry) { got = append(got, *e) })
	if len(got) != 1 || got[0].Count != 4 || got[0].SrcPod != "web" || got[0].SrcOwner != "" || got[0].DstEntity != "" {
		t.Fatalf("an hour of v0.98.0: %+v", got)
	}
	if read := h.read(hour, hour.Add(30*time.Minute)); len(read) != 1 || read[0].Count != 4 {
		t.Errorf("the topology's own reader: %+v", read)
	}

	// What is written now, read into the entry v0.98.0 has.
	e := histEntry("n", "allowed")
	e.SrcOwner, e.DstOwner, e.DstEntity = "Deployment/web", "Deployment/api", "world"
	next := hour.Add(time.Hour)
	if err := h.write(next, []CiliumTopoEntry{e}); err != nil {
		t.Fatal(err)
	}
	type v098 struct {
		Key           string
		SrcID, DstID  string
		SrcPod, SrcNs string
		DstPod, DstNs string
		SrcIP, DstIP  string
		SrcIsWorld    bool
		Port          string
		Protocol      string
		Verdict       string
		PolicyName    string
		Direction     string
		L7Type        string
		HTTPMethod    string
		HTTPURL       string
		HTTPStatus    uint32
		DNSQuery      string
		Count         int
		LastSeen      time.Time
		HealthProbe   bool
	}
	rf, err := os.Open(h.path(next))
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()
	zr, _ := gzip.NewReader(rf)
	var before []v098
	if err := json.NewDecoder(zr).Decode(&before); err != nil || len(before) != 1 || before[0].Key != "n" || before[0].DstPod != "api" {
		t.Errorf("v0.98.0 reading an hour written now: %v %+v", err, before)
	}
}

// A file is cut into its entries by their braces, so text that holds a brace or
// a quote must not end one early; only entries of the namespace asked for are
// handed over; and an hour says whether anything in it names an owner.
func TestTopoHistoryEachCutsEntriesAndPassesOverOtherNamespaces(t *testing.T) {
	h := newTopoHistory(t.TempDir())
	hour := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	odd := histEntry("odd", "allowed")
	odd.HTTPURL = `/a"},{"SrcNs":"shop\\"}`
	odd.DstOwner = "Deployment/api"
	other := histEntry("other", "allowed")
	other.SrcNs, other.DstNs = "bank", "bank"
	named := histEntry("named", "allowed")
	named.SrcNs, named.DstNs, named.DNSQuery = "bank", "bank", "shop" // the word, in no namespace field
	if err := h.write(hour, []CiliumTopoEntry{odd, other, named, histEntry("plain", "allowed")}); err != nil {
		t.Fatal(err)
	}
	var got []string
	hours := h.each(context.Background(), hour, hour, "shop", func(_ time.Time, e *CiliumTopoEntry) {
		got = append(got, e.Key+" "+e.HTTPURL)
	})
	if want := []string{"odd " + odd.HTTPURL, "plain "}; !reflect.DeepEqual(got, want) {
		t.Errorf("entries %q, want %q", got, want)
	}
	if len(hours) != 1 || !hours[0].Recorded || hours[0].Unowned {
		t.Errorf("the hour: %+v", hours)
	}

	// Stopped, it reports only the hours it finished.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if hours := h.each(ctx, hour, hour, "shop", func(time.Time, *CiliumTopoEntry) {}); len(hours) != 0 {
		t.Errorf("after the end: %+v", hours)
	}
	if first := h.first(); !first.Equal(hour) {
		t.Errorf("the first hour kept: %v", first)
	}
}

// An entry with no owner or identity costs nothing more on disk than before.
func TestTopoHistoryWritesNoEmptyOwner(t *testing.T) {
	raw, _ := json.Marshal(histEntry("a", "allowed"))
	for _, field := range []string{"SrcOwner", "DstOwner", "SrcEntity", "DstEntity"} {
		if strings.Contains(string(raw), field) {
			t.Errorf("%s is written when empty: %s", field, raw)
		}
	}
}

// The second review's R3: whether a connection is new is asked of one small
// file and not of every hour there is. Each hour that is over is taken into
// it, a pod as its workload; an hour written again is taken in again; and what
// the retention has passed leaves it.
func TestTopoHistoryKeepsWhenEachConnectionWasFirstSeen(t *testing.T) {
	dir := t.TempDir()
	h := newTopoHistory(dir)
	now := time.Date(2026, 12, 28, 12, 30, 0, 0, time.UTC)
	hour := func(back int) time.Time { return now.Truncate(time.Hour).Add(-time.Duration(back) * time.Hour) }
	call := func(pod, owner, dstNs, port string) CiliumTopoEntry {
		return CiliumTopoEntry{Key: pod + port, SrcNs: "shop", SrcPod: pod, SrcOwner: owner, SrcIP: "10.0.0.1",
			DstNs: dstNs, DstPod: "db-0", DstOwner: "StatefulSet/db", Port: port, Protocol: "TCP", Verdict: "allowed", Count: 4}
	}
	write := func(back int, entries ...CiliumTopoEntry) {
		t.Helper()
		if err := h.write(hour(back), entries); err != nil {
			t.Fatal(err)
		}
	}
	write(100, call("api-old-1", "Deployment/api", "shop", "5432"), call("job-1", "", "other", "9000"))
	write(30, call("api-new-7", "Deployment/api", "shop", "5432"))
	write(2, call("api-new-7", "Deployment/api", "shop", "5432"), call("api-new-7", "Deployment/api", "shop", "4444"))
	write(0, call("api-new-7", "Deployment/api", "shop", "7777")) // the hour that is not over
	h.index(context.Background(), now)

	before := func(than time.Time) (map[string]bool, map[time.Time]bool) {
		got := map[string]bool{}
		covered, over := h.seenBefore(context.Background(), "shop", than, func(e *CiliumTopoEntry) { got[e.SrcOwner+" "+e.Port] = true })
		if over {
			t.Error("said to have left connections out")
		}
		return got, covered
	}
	got, covered := before(hour(24))
	if len(got) != 2 || !got["Deployment/api 5432"] || !got[" 9000"] {
		t.Errorf("seen before the last day: %v", got)
	}
	if len(covered) != 3 || !covered[hour(100)] || !covered[hour(2)] || covered[hour(0)] {
		t.Errorf("hours taken in: %v", covered)
	}
	if got, _ = before(hour(1)); !got["Deployment/api 4444"] || got["Deployment/api 7777"] {
		t.Errorf("seen before the last hour: %v", got)
	}

	// An hour written again, as one is when it was put there by hand.
	time.Sleep(10 * time.Millisecond)
	write(30, call("api-new-7", "Deployment/api", "shop", "5432"), call("api-new-7", "Deployment/api", "shop", "6379"))
	h.index(context.Background(), now)
	if got, _ = before(hour(24)); !got["Deployment/api 6379"] {
		t.Errorf("after an hour was written again: %v", got)
	}

	// Five days on, the first hour is past the retention, and so is what was
	// only in it.
	later := now.Add(5 * 24 * time.Hour)
	h.flush(later, nil)
	h.index(context.Background(), later)
	if got, covered = before(later); got[" 9000"] || !got["Deployment/api 5432"] || covered[hour(100)] {
		t.Errorf("past the retention: %v, hours %v", got, covered)
	}
}

// The second review's R2: a port above 32767 that a pod declares is a port
// something listens on, and is kept as itself.
func TestADeclaredHighPortIsKeptAsItself(t *testing.T) {
	store := NewStore(nil, nil, nil, "")
	store.declared = map[string]bool{"demo/grpc|50051/TCP": true}
	store.updateCiliumTopo(hubbleTCP("FORWARDED", "client", "10.0.1.5", "grpc", "10.0.1.9", 41000, 50051, false, `"ACK":true`))
	store.updateCiliumTopo(hubbleTCP("FORWARDED", "client", "10.0.1.5", "grpc", "10.0.1.9", 41000, 50052, false, `"ACK":true`))
	store.updateCiliumTopo(hubbleTCP("FORWARDED", "client", "10.0.1.5", "other", "10.0.1.8", 41000, 50051, false, `"ACK":true`))
	got := map[string]bool{}
	for _, e := range store.ListCiliumTopoEntries() {
		got[e.DstPod+":"+e.Port] = true
	}
	if len(got) != 3 || !got["grpc:50051"] || !got["grpc:dynamic"] || !got["other:dynamic"] {
		t.Errorf("ports kept: %v", got)
	}
}
