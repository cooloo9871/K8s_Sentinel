package eventloss

import (
	"bytes"
	"log"
	"strings"
	"sync"
	"testing"
	"time"
)

// lines collects what is logged while fn runs and for a moment after.
func lines(t *testing.T, fn func()) []string {
	t.Helper()
	var mu sync.Mutex
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}))
	defer log.SetOutput(old)
	fn()
	time.Sleep(6 * logAfter)
	mu.Lock()
	defer mu.Unlock()
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestNothingLostIsNothingToShow(t *testing.T) {
	c := New("security events not recorded")
	if got := c.Counts(); got != (Counts{}) {
		t.Fatalf("a counter nothing was added to reads %+v", got)
	}
}

func TestLossesAreCountedBySeverity(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	c := New("security events not recorded")
	c.now = func() time.Time { return now }
	c.Add("warning", 3, "more arrived than could be stored")
	now = now.Add(time.Minute)
	c.Add("critical", 2, "more arrived than could be stored")
	c.Add("", 1, "an audit event over 1 MiB")
	c.Add("critical", 0, "nothing")
	want := Counts{Critical: 2, Warning: 3, Other: 1, Since: "2026-12-29T10:00:00Z", LastAt: "2026-12-29T10:01:00Z"}
	if got := c.Counts(); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// A burst loses thousands of events in a moment. The log gets one line for
// it, with the count, not a line for each.
func TestABurstOfLossesIsOneLogLine(t *testing.T) {
	old := logAfter
	logAfter = 20 * time.Millisecond
	defer func() { logAfter = old }()

	c := New("security events not recorded")
	got := lines(t, func() {
		for i := 0; i < 1900; i++ {
			c.Add("critical", 1, "more arrived than could be stored")
		}
		c.Add("warning", 40, "more arrived than could be stored")
	})
	if len(got) != 1 {
		t.Fatalf("%d lines logged, want 1:\n%s", len(got), strings.Join(got, "\n"))
	}
	for _, part := range []string{"security events not recorded: 1900 critical", "40 warning", "more arrived than could be stored"} {
		if !strings.Contains(got[0], part) {
			t.Errorf("the line does not say %q: %s", part, got[0])
		}
	}

	// A later loss is a line of its own, with what was lost since.
	got = lines(t, func() { c.Add("critical", 5, "more arrived than could be stored") })
	if len(got) != 1 || !strings.Contains(got[0], "5 critical") || !strings.Contains(got[0], "1905 critical") {
		t.Fatalf("the later loss is logged as %v", got)
	}
}
