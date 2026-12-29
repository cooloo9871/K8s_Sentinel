package security

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

func critical(i int) k8s.TetragonEvent {
	return k8s.TetragonEvent{
		Type: "kprobe", PolicyName: "file-monitoring", Action: "kill", Function: "security_file_permission",
		Namespace: "ns", Pod: "pod", Binary: "/usr/bin/cat", FilePath: fmt.Sprintf("/etc/app/%06d.conf", i),
		Time: time.Now().UTC().Format(time.RFC3339Nano),
	}
}

// The defect: 2200 criticals, each of its own file, arriving as fast as they
// can be read, with the lists full at their largest. 284 of them were stored
// and the rest dropped. All of them are stored now, and 10000 are too.
func TestABurstOfCriticalsIsStoredWhole(t *testing.T) {
	for _, burst := range []int{2200, 10000} {
		cluster := k8s.NewStore(nil, nil, nil, filepath.Join(t.TempDir(), "templates.json"))
		s := NewStore(filepath.Join(t.TempDir(), "events.json"))
		s.SetRetention(RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 7})
		for i := 0; i < 10000; i++ { // full lists
			e := critical(-1 - i)
			if i%2 == 0 {
				e.Action = "monitor"
			}
			s.Add(e)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			s.Run(ctx, cluster)
			close(done)
		}()

		for i := 0; i < burst; i++ {
			cluster.QueueSecurityEvent(critical(i))
		}
		stored := func() int {
			n := 0
			for _, e := range s.List() {
				if e.Severity == "critical" && e.FilePath >= "/etc/app/0" {
					n++
				}
			}
			return n
		}
		want := min(burst, 5000) // the list keeps 5000 criticals
		for deadline := time.Now().Add(10 * time.Second); stored() < want && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		if got, lost := stored(), cluster.SecurityEventsLost(); got != want || lost.Critical != 0 || lost.Warning != 0 {
			t.Fatalf("of %d criticals the list holds %d (want %d), counted lost: %+v", burst, got, want, lost)
		}
		cancel()
		<-done
	}
}

// Stopped in the middle of a burst, Sentinel stores what it had received and
// writes the list before it ends: the next start finds every event.
func TestStoppingKeepsWhatWasReceived(t *testing.T) {
	cluster := k8s.NewStore(nil, nil, nil, filepath.Join(t.TempDir(), "templates.json"))
	path := filepath.Join(t.TempDir(), "events.json")
	s := NewStore(path)
	s.SetRetention(RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 7})

	ctx, cancel := context.WithCancel(context.Background())
	for i := 0; i < 3000; i++ {
		cluster.QueueSecurityEvent(critical(i))
	}
	cancel() // stopped before the store has taken any
	s.Run(ctx, cluster)

	if got := len(NewStore(path).List()); got != 3000 {
		t.Fatalf("the file holds %d of the 3000 events received", got)
	}
}
