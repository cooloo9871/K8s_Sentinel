package rsyslog

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
)

// lineReceiver is a syslog server over TCP that keeps the lines it is sent.
type lineReceiver struct {
	ln    net.Listener
	mu    sync.Mutex
	lines []string
}

func newLineReceiver(t *testing.T, read bool) *lineReceiver {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &lineReceiver{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			if !read {
				continue // accepted and never read: a lineReceiver that is stuck
			}
			go func() {
				sc := bufio.NewScanner(c)
				sc.Buffer(make([]byte, 64<<10), 1<<20)
				for sc.Scan() {
					r.mu.Lock()
					r.lines = append(r.lines, sc.Text())
					r.mu.Unlock()
				}
			}()
		}
	}()
	return r
}

func (r *lineReceiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lines)
}

func (r *lineReceiver) config(id string) Config {
	addr := r.ln.Addr().(*net.TCPAddr)
	return Config{
		ID: id, Name: id, Host: "127.0.0.1", Port: addr.Port, Protocol: "tcp", Facility: 16, Enabled: true,
		EventTypes: []string{"security", "admission"}, Severities: []string{"warning", "critical"},
	}
}

type scene struct {
	configs  *Store
	events   *security.Store
	admitted *admission.Store
	d        *Dispatcher
}

func newScene(t *testing.T, configs ...Config) *scene {
	t.Helper()
	dir := t.TempDir()
	s := &scene{
		configs:  NewStore(filepath.Join(dir, "rsyslog.json")),
		events:   security.NewStore(filepath.Join(dir, "security.json")),
		admitted: admission.NewStore(filepath.Join(dir, "admission.json")),
	}
	s.events.SetRetention(security.RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 7})
	s.admitted.SetRetention(admission.RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 30})
	for _, c := range configs {
		if err := s.configs.Create(c); err != nil {
			t.Fatal(err)
		}
	}
	s.d = NewDispatcher(s.configs, s.events, s.admitted)
	ctx, cancel := context.WithCancel(context.Background())
	s.d.Run(ctx)
	t.Cleanup(func() {
		cancel()
		s.events.WaitForFlush()
		s.admitted.WaitForFlush()
	})
	time.Sleep(20 * time.Millisecond) // the dispatcher has subscribed
	return s
}

func killed(i int, pad int) k8s.TetragonEvent {
	return k8s.TetragonEvent{
		Type: "kprobe", PolicyName: "file-monitoring", Action: "kill", Function: "security_file_permission",
		Namespace: "ns", Pod: "pod", Binary: "/usr/bin/cat",
		FilePath: fmt.Sprintf("/etc/app/%s%06d.conf", strings.Repeat("d/", pad), i), FileOp: "read",
		Time: time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited 20s for %s", what)
		}
	}
}

// 2200 criticals in a burst: the syslog server is sent each, in the order
// they happened. Each was sent by a goroutine of its own, in whatever order
// those ran.
func TestABurstOfCriticalsIsForwardedWholeAndInOrder(t *testing.T) {
	r := newLineReceiver(t, true)
	s := newScene(t, r.config("c1"))
	for i := 0; i < 2200; i++ {
		s.events.Add(killed(i, 0))
	}
	waitFor(t, "2200 lines", func() bool { return r.count() == 2200 })
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, line := range r.lines {
		if want := fmt.Sprintf("file_path=/etc/app/%06d.conf", i); !strings.Contains(line, want) {
			t.Fatalf("line %d is not event %d: %s", i, i, line)
		}
	}
}

// The same for refusals at admission, which reached the dispatcher through 64
// places that dropped what did not fit.
func TestABatchOfRefusalsIsForwardedWhole(t *testing.T) {
	r := newLineReceiver(t, true)
	s := newScene(t, r.config("c1"))
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for i := 0; i < 1200; i++ {
		s.admitted.Add(admission.Event{
			ID: fmt.Sprintf("a-%d", i), Time: now, Namespace: "ns", Resource: "configmaps", Name: fmt.Sprintf("cm-%d", i),
			Operation: "create", PolicyName: "p", BindingName: "b", Message: "no", Severity: "critical", Source: "audit",
		})
	}
	waitFor(t, "1200 lines", func() bool { return r.count() == 1200 })
}

// A syslog server that has stopped reading holds up neither the storing of
// events nor another server's messages, and what waits for it is bounded: it
// was a goroutine for each event, without end.
func TestAServerThatStoppedReadingHoldsUpOnlyItsOwnMessages(t *testing.T) {
	stuck, fine := newLineReceiver(t, false), newLineReceiver(t, true)
	s := newScene(t, stuck.config("stuck"), fine.config("fine"))

	before := runtime.NumGoroutine()
	start := time.Now()
	// 4 KiB each: more than the connection's buffers take.
	for i := 0; i < 4000; i++ {
		s.events.Add(killed(i, 2000))
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("storing 4000 events took %v with a syslog server that does not read", took)
	}
	waitFor(t, "4000 lines to the server that reads", func() bool { return fine.count() == 4000 })
	if n := runtime.NumGoroutine() - before; n > 10 {
		t.Fatalf("%d goroutines wait on a server that does not read", n)
	}
	if st := s.d.Delivery("stuck"); st == nil || st.Failed == 0 {
		t.Fatalf("what was given up for the server that does not read is not counted: %+v", st)
	}
	if st := s.d.Delivery("fine"); st == nil || st.Failed != 0 {
		t.Fatalf("the server that reads: %+v", st)
	}
}
