package security

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cooloo9871/K8s_Sentinel/internal/eventfile"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// What a process was started with has no limit that is Sentinel's. What is
// kept of it does, and the same event seen again is still the same event.
func TestArgumentsWithoutEndAreStoredCut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	s := NewStore(path)
	t.Cleanup(s.WaitForFlush)
	first, unsubscribe := s.SubscribeFirstSightings()
	defer unsubscribe()
	e := k8s.TetragonEvent{Type: "kprobe", Time: time.Now().UTC().Format(time.RFC3339Nano), Namespace: "ns", Pod: "pod",
		Binary: "/bin/sh", Action: "kill", PolicyName: "p", Function: "sys_write",
		Arguments: strings.Repeat("參數 ", 100000), FilePath: "/" + strings.Repeat("路徑/", 100000)}
	s.Add(e)
	s.Add(e)
	s.WaitForFlush()

	check := func(where string, list []Event) {
		t.Helper()
		if len(list) != 1 {
			t.Fatalf("%s: %d events", where, len(list))
		}
		for name, text := range map[string]string{"arguments": list[0].Arguments, "file path": list[0].FilePath} {
			if len(text) > maxTextBytes || len(text) < maxTextBytes-8 || !utf8.ValidString(text) || !strings.HasSuffix(text, eventfile.Cut) {
				t.Errorf("%s: the %s are %d bytes, valid %v", where, name, len(text), utf8.ValidString(text))
			}
		}
	}
	list := s.List()
	check("stored", list)
	if list[0].Count != 2 {
		t.Errorf("seen twice, counted %d times", list[0].Count)
	}
	check("read again", NewStore(path).List())
	if sent := <-first; len(sent.Arguments) > maxTextBytes {
		t.Errorf("handed on to alerts and syslog with arguments of %d bytes", len(sent.Arguments))
	}
}

func TestAFileOfLongArgumentsIsReadCut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	old := []Event{{ID: "a", Count: 1, Time: time.Now().UTC().Format(time.RFC3339), Severity: "warning", Pod: "p", Arguments: strings.Repeat("a", 200000)}}
	if err := eventfile.Write(path, old, DefaultRetentionConfig()); err != nil {
		t.Fatal(err)
	}
	list := NewStore(path).List()
	if len(list) != 1 || len(list[0].Arguments) != maxTextBytes {
		t.Fatalf("read %d events, the arguments %d bytes", len(list), len(list[0].Arguments))
	}
}

// A row is found by what makes it the same event, a file path among it. That
// key is the row's own texts, not a second copy of them.
func TestARowIsKeptOnceInMemory(t *testing.T) {
	s := newTestStore(t)
	s.SetRetention(RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 7})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	const n, size = 4000, 4000
	for i := 0; i < n; i++ {
		e := critical(i)
		e.FilePath = fmt.Sprintf("/%06d/%s", i, strings.Repeat("p", size))
		s.Add(e)
	}
	s.WaitForFlush()
	runtime.GC()
	runtime.ReadMemStats(&after)
	if kept := int64(after.HeapAlloc) - int64(before.HeapAlloc); kept > n*size*3/2 {
		t.Fatalf("%d events of %d bytes are kept in %d MiB", n, size, kept>>20)
	}
	runtime.KeepAlive(s)
}
