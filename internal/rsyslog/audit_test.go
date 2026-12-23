package rsyslog

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
)

// receiver is a syslog server over TCP that keeps what it was sent.
type receiver struct {
	t     *testing.T
	addr  string
	ln    net.Listener
	mu    sync.Mutex
	lines []string
	conns []net.Conn
}

func (r *receiver) listen() {
	r.t.Helper()
	var err error
	for i := 0; i < 50; i++ {
		if r.ln, err = net.Listen("tcp", r.addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	r.addr = r.ln.Addr().String()
	go func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns = append(r.conns, c)
			r.mu.Unlock()
			go func() {
				sc := bufio.NewScanner(c)
				sc.Buffer(make([]byte, 1<<20), 1<<20)
				for sc.Scan() {
					r.mu.Lock()
					r.lines = append(r.lines, sc.Text())
					r.mu.Unlock()
				}
			}()
		}
	}(r.ln)
}

// stop is the server going away: it listens no more and its connections end.
func (r *receiver) stop() {
	r.ln.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		c.Close()
	}
	r.conns = nil
}

// names is the name of the thing in each message received, in order, with
// one that arrived twice in a row named once.
func (r *receiver) names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, l := range r.lines {
		var e audit.Entry
		if i := strings.IndexByte(l, '{'); i < 0 || json.Unmarshal([]byte(l[i:]), &e) != nil {
			r.t.Errorf("not a message with an entry in it: %s", l)
			continue
		}
		if n := len(out); n == 0 || out[n-1] != e.Name {
			out = append(out, e.Name)
		}
	}
	return out
}

func (r *receiver) wait(what string, want ...string) {
	r.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Join(r.names(), ",") == strings.Join(want, ",") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	r.t.Fatalf("%s: received %v, want %v", what, r.names(), want)
}

func entry(name string) audit.Entry {
	v := "a"
	return audit.Entry{User: "root", Action: "Update syslog config", Kind: "Syslog config", Verb: "Change", Name: name, Method: "PUT", Path: "/api/rsyslog/x", Status: 200,
		Changes: []audit.Change{{Path: "host", Before: &v, After: &v}}}
}

// The Audit Log reaches a destination in the order it was written, from when
// the destination was told to take it; what was written while the
// destination was away, or while Sentinel was stopped, arrives after.
func TestTheAuditLogIsSentInOrderAndAgainAfterAnOutage(t *testing.T) {
	dir := t.TempDir()
	logs := audit.NewStoreWith(filepath.Join(dir, "audit.json"), audit.Options{NoSync: true})
	logs.Record(entry("before"))
	r := &receiver{t: t, addr: "127.0.0.1:0"}
	r.listen()
	host, port, _ := net.SplitHostPort(r.addr)
	store := NewStore(filepath.Join(dir, "rsyslog.json"))
	cfg := Config{ID: "one", Name: "siem", Host: host, Protocol: "tcp", Facility: 16, EventTypes: []string{EventAudit}, Enabled: true}
	fmt.Sscan(port, &cfg.Port)
	if err := store.Create(cfg); err != nil {
		t.Fatal(err)
	}
	disp := NewDispatcher(store, nil, nil)
	start := func() context.CancelFunc {
		ctx, stop := context.WithCancel(context.Background())
		f := NewAuditForwarder(store, logs, disp, filepath.Join(dir, "audit-forward.json"))
		done := make(chan struct{})
		go func() { f.Run(ctx); close(done) }()
		return func() { stop(); <-done }
	}
	stop := start()
	time.Sleep(1500 * time.Millisecond) // it has its place in the log
	logs.Record(entry("1"))
	logs.Record(entry("2"))
	failed := entry("3")
	failed.Status = 403
	logs.Record(failed)
	r.wait("while it listens", "1", "2", "3")
	r.mu.Lock()
	first, third := r.lines[0], r.lines[len(r.lines)-1]
	r.mu.Unlock()
	if !strings.HasPrefix(first, "<133>1 20") || !strings.Contains(first, " sentinel-audit - - - {\"id\":\"") || !strings.Contains(first, `"changes":[{"path":"host"`) {
		t.Errorf("a message is not RFC 5424 with the entry in it: %s", first)
	}
	if !strings.HasPrefix(third, "<132>1 ") {
		t.Errorf("a refused request is not a warning: %s", third)
	}
	time.Sleep(2500 * time.Millisecond) // counted as taken, and saved

	// The destination goes away, and comes back.
	r.stop()
	logs.Record(entry("4"))
	logs.Record(entry("5"))
	time.Sleep(2 * time.Second)
	r.listen()
	r.wait("after an outage", "1", "2", "3", "4", "5")
	time.Sleep(2500 * time.Millisecond)

	// Sentinel stops, entries are written, it starts again.
	stop()
	logs.Record(entry("6"))
	stop = start()
	defer stop()
	logs.Record(entry("7"))
	r.wait("after a restart", "1", "2", "3", "4", "5", "6", "7")
	if d := disp.Delivery("one"); d == nil || d.LastDeliveredAt == "" || d.Failed == 0 {
		t.Errorf("the destination's delivery does not say it failed and delivered: %+v", d)
	}
}

// Over UDP a message is one datagram of at most 2048 bytes: an entry that is
// longer is sent without the thing whole and with as many of its changes as
// fit, and says so.
func TestAnEntryTooLongForADatagramIsCut(t *testing.T) {
	e := entry("long")
	e.ID, e.Time = "2026-12-23T08:00:00Z-0", "2026-12-23T08:00:00Z"
	e.Before, e.After = strings.Repeat("a: b\n", 2000), strings.Repeat("a: c\n", 2000)
	for i := 0; i < 60; i++ {
		v := strings.Repeat("v", 100)
		e.Changes = append(e.Changes, audit.Change{Path: fmt.Sprint("spec.f", i), Before: &v, After: &v})
	}
	line, _ := json.Marshal(e)
	tcp := auditMessage(Config{Protocol: "tcp", Facility: 16}, "host", line, e)
	if !strings.HasSuffix(string(tcp), string(line)+"\n") {
		t.Errorf("over TCP the entry is not sent whole")
	}
	udp := auditMessage(Config{Protocol: "udp", Facility: 16}, "host", line, e)
	var got struct {
		audit.Entry
		Truncated bool `json:"truncated"`
	}
	if err := json.Unmarshal(udp[strings.IndexByte(string(udp), '{'):], &got); err != nil {
		t.Fatalf("what was cut is not JSON: %v\n%s", err, udp)
	}
	if len(udp) > maxUDP || !got.Truncated || got.ID != e.ID || got.Before != "" || len(got.Changes) == 0 || got.ChangesOmitted+len(got.Changes) != len(e.Changes) {
		t.Errorf("%d bytes, truncated %v, %d changes and %d left out of %d", len(udp), got.Truncated, len(got.Changes), got.ChangesOmitted, len(e.Changes))
	}
	short := entry("short")
	line, _ = json.Marshal(short)
	if udp := auditMessage(Config{Protocol: "udp"}, "host", line, short); strings.Contains(string(udp), "truncated") || udp[len(udp)-1] == '\n' {
		t.Errorf("a short entry over UDP: %s", udp)
	}
}
