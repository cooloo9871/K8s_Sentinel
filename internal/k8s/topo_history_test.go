package k8s

import (
	"os"
	"path/filepath"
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
