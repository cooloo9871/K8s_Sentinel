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
				c.Close() // it has read to the end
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
// one that arrived more than once named where it first did.
func (r *receiver) names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	seen := map[string]bool{}
	for _, l := range r.lines {
		var e audit.Entry
		if i := strings.IndexByte(l, '{'); i < 0 || json.Unmarshal([]byte(l[i:]), &e) != nil {
			r.t.Errorf("not a message with an entry in it: %s", l)
			continue
		}
		if !seen[e.Name] {
			seen[e.Name] = true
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
	start := func() context.CancelFunc {
		ctx, stop := context.WithCancel(context.Background())
		f := NewAuditForwarder(store, logs, filepath.Join(dir, "audit-forward.json"))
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
}

// stalled is a receiver that takes connections and reads nothing.
func stalled(t *testing.T, addr string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	return ln.Addr().String(), func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	}
}

// The review's cases. A receiver that stopped reading and was started again
// had lost everything written to it meanwhile: the connection had stayed
// open, and that had counted as taken. So had what was written to a receiver
// that was gone without a word. Now only a receiver that reads to the end and
// closes in answer has taken anything.
func TestWhatAReceiverHasNotReadIsSentAgain(t *testing.T) {
	answer, lastWords = time.Second, 300*time.Millisecond
	defer func() { answer, lastWords = 5*time.Minute, 2*time.Second }()
	dir := t.TempDir()
	logs := audit.NewStoreWith(filepath.Join(dir, "audit.json"), audit.Options{NoSync: true})
	addr, kill := stalled(t, "127.0.0.1:0")
	host, port, _ := net.SplitHostPort(addr)
	store := NewStore(filepath.Join(dir, "rsyslog.json"))
	cfg := Config{ID: "one", Name: "siem", Host: host, Protocol: "tcp", Facility: 16, EventTypes: []string{EventAudit}, Enabled: true}
	fmt.Sscan(port, &cfg.Port)
	if err := store.Create(cfg); err != nil {
		t.Fatal(err)
	}
	f := NewAuditForwarder(store, logs, filepath.Join(dir, "audit-forward.json"))
	// The place is taken as the destination is made, not a moment later.
	f.Begin("one")
	var want []string
	for i := 0; i < 40; i++ {
		logs.Record(entry(fmt.Sprint(i)))
		want = append(want, fmt.Sprint(i))
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go f.Run(ctx)
	// It reads nothing, and leaves the connection open: the kernel has taken
	// every byte. Nothing counts, and the destination is shown as behind.
	time.Sleep(2500 * time.Millisecond)
	f.mu.Lock()
	at := f.places["one"]
	f.mu.Unlock()
	if s := f.State("one"); at.Off != 0 || s == nil || s.BehindSince == "" || s.Error == "" {
		t.Fatalf("a receiver that reads nothing: place %+v, state %+v", at, s)
	}
	if got := f.notSent("9999-01-01"); len(got) != 1 || !strings.HasPrefix(got[0], "siem (from ") {
		t.Errorf("who has not been sent the days that go: %v", got)
	}
	// It is killed with all of it unread, and one that reads takes its place.
	kill()
	r := &receiver{t: t, addr: addr}
	r.listen()
	r.wait("after the receiver was started again", want...)
	deadline := time.Now().Add(5 * time.Second)
	for f.State("one") != nil && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if s := f.State("one"); s != nil {
		t.Errorf("it has everything and is still shown as behind: %+v", s)
	}

	// Switched off, it is sent the entry that says so and no more; switched
	// on, what it missed.
	cfg.Enabled = false
	store.Update(cfg)
	logs.Record(entry("switched off"))
	r.wait("the entry of the switching off", append(want, "switched off")...)
	time.Sleep(1500 * time.Millisecond)
	logs.Record(entry("while off"))
	time.Sleep(1500 * time.Millisecond)
	r.wait("while it is off", append(want, "switched off")...)
	cfg.Enabled = true
	store.Update(cfg)
	want = append(want, "switched off", "while off")
	r.wait("switched on again", want...)

	// Told not to take the log any more, it gets the entry of that and has
	// no place after.
	cfg.EventTypes = []string{"security"}
	store.Update(cfg)
	logs.Record(entry("no more"))
	want = append(want, "no more")
	r.wait("the entry of the change that ended it", want...)
	time.Sleep(2500 * time.Millisecond)
	logs.Record(entry("after"))
	f.mu.Lock()
	_, has := f.places["one"]
	f.mu.Unlock()
	if has {
		t.Error("a destination that does not take the log still has a place in it")
	}
	time.Sleep(1500 * time.Millisecond)
	r.wait("after it stopped taking the log", want...)
}

// A receiver that closes its side first has not said it read anything.
func TestAReceiverThatClosesFirstHasTakenNothing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.(*net.TCPConn).CloseWrite()
			defer c.Close()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	cfg := Config{Host: host, Protocol: "tcp"}
	fmt.Sscan(port, &cfg.Port)
	time.Sleep(100 * time.Millisecond)
	msg := []byte("<133>1 - - - - - - x\n")
	for i := 0; i < 20; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		time.Sleep(5 * time.Millisecond)
		if err := deliver(context.Background(), cfg, msg, []int{len(msg)}); err == nil {
			t.Fatal("it counted as taken")
		}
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
