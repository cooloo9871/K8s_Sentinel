package security

import (
	"fmt"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// A burst of events is written to disk by one writer, not by one for each
// event with its own copy of the list: that was what ran the process out of
// memory under a flood.
func TestABurstOfEventsDoesNotStartAWriterForEach(t *testing.T) {
	old := flushPause
	flushPause = 10 * time.Millisecond
	defer func() { flushPause = old }()

	path := filepath.Join(t.TempDir(), "events.json")
	s := NewStore(path)
	before := runtime.NumGoroutine()
	most := 0
	now := time.Now().UTC()
	for i := 0; i < 20000; i++ {
		s.Add(k8s.TetragonEvent{
			Type: "kprobe", PolicyName: "p", Action: "monitor", Function: "security_file_permission",
			Namespace: "ns", Pod: "pod", Binary: "/bin/sh",
			FilePath: fmt.Sprintf("/tmp/f%d", i%50), FileOp: "write",
			Time: now.Add(time.Duration(i) * time.Microsecond).Format(time.RFC3339Nano),
		})
		if n := runtime.NumGoroutine() - before; n > most {
			most = n
		}
	}
	s.WaitForFlush()
	if most > 2 {
		t.Fatalf("%d writers were running at once", most)
	}

	// What is on disk is the list as it ended.
	again := NewStore(path)
	got, want := again.List(), s.List()
	if len(got) != len(want) || len(got) != 50 {
		t.Fatalf("%d events on disk, %d in memory, want 50", len(got), len(want))
	}
	total := 0
	for i := range got {
		if got[i].ID != want[i].ID || got[i].Count != want[i].Count {
			t.Fatalf("event %d on disk is %+v, in memory %+v", i, got[i], want[i])
		}
		total += got[i].Count
	}
	if total != 20000 {
		t.Fatalf("the rows count %d events, want 20000", total)
	}
}
