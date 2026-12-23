package rsyslog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
)

// EventAudit is the event type of the Audit Log, beside "security" and
// "admission".
const EventAudit = "audit"

// The Audit Log is sent on from the files it is kept in, not from memory. For
// each destination Sentinel keeps the place in the log it has sent up to, on
// the data volume. So a destination that was away gets, when it is back,
// every entry written meanwhile, in the order of the log, and one that is
// away for long costs nothing but its place: nothing is queued.
//
// Syslog has no answer to a message, and what a connection was written to
// says nothing of what the program at the other end has read: it can sit in
// the buffers of either side and go with them. So over TCP the entries are
// sent a batch to a connection, and the connection is then closed in the one
// direction. A receiver that has read to that end closes in answer. The
// batch counts as taken, and the place moves, only when that close arrives
// in order and nothing of the batch is left unacknowledged. A receiver that
// goes away with some of it unread resets the connection instead, and one
// that is not there any more answers nothing; in both cases, and in every
// other that is not the close in answer, the whole batch is sent again on a
// new connection. An entry can therefore arrive twice, and its id says so.
//
// What that leaves: an entry the receiving program had read and had not yet
// put where it keeps them when it stopped, and the same of anything between
// the two that reads on the receiver's behalf. Only a protocol with an
// answer to each message closes that. Over UDP nothing can be known, and an
// entry counts once it is sent.
const (
	// A UDP message is one datagram, and RFC 5426 asks a receiver to take
	// 2048 bytes. Over TCP an entry is sent whole.
	maxUDP = 2048
	// How much is sent to one connection before it is closed to learn that
	// it was read. It is what is sent again when it was not.
	maxBatch = 256 << 10
	// How long a batch is out before the destination is shown as behind.
	shown = 5 * time.Second
	// How often a destination with nothing to send looks for more.
	idle = time.Second
	// The longest wait before a destination that failed is tried again.
	maxWait = 30 * time.Second
)

// These are variables for the tests.
var (
	// How long a receiver has to take a write, and then to read a batch to
	// its end and close. It is long: what is sent again to a receiver that
	// reads nothing waits in its buffers beside what was sent before. One
	// that is gone is found out sooner, by the connection's keep-alive.
	answer = 5 * time.Minute
	// A destination that stops taking the log is first sent what the log
	// holds a moment later, so that the entry of the change that stopped it
	// is the last it gets; and it is not waited on for longer than this.
	lastWords = 2 * time.Second
	drainFor  = 30 * time.Second
)

// AuditState is how far behind a destination is, for the settings page.
type AuditState struct {
	// BehindSince is the time of the oldest entry it has not taken.
	BehindSince string `json:"behindSince"`
	Error       string `json:"error"`
}

type sender struct {
	stop  context.CancelFunc
	drain chan struct{} // closed: send what is left and end
	once  sync.Once
}

// AuditForwarder sends the Audit Log to the destinations that ask for it.
type AuditForwarder struct {
	store *Store
	log   *audit.Store
	path  string
	host  string

	mu      sync.Mutex
	places  map[string]audit.Pos // by config ID: the next entry to send
	saved   bool                 // places is what is on file
	running map[string]*sender
	behind  map[string]AuditState
}

// NewAuditForwarder keeps its places in the file at path.
func NewAuditForwarder(store *Store, auditLog *audit.Store, path string) *AuditForwarder {
	f := &AuditForwarder{store: store, log: auditLog, path: path, places: map[string]audit.Pos{}, running: map[string]*sender{}, behind: map[string]AuditState{}, saved: true}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &f.places)
	}
	if f.host, _ = os.Hostname(); f.host == "" {
		f.host = "-"
	}
	auditLog.Readers(f.notSent)
	return f
}

// notSent names the destinations that have not been sent the days before one.
func (f *AuditForwarder) notSent(before string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var names []string
	for id, p := range f.places {
		if p.Day < before {
			name := id
			if c, ok := f.store.Get(id); ok {
				name = c.Name
			}
			names = append(names, name+" (from "+p.Day+")")
		}
	}
	sort.Strings(names)
	return names
}

// State is how far behind a destination is; nil when it has everything, or
// is not being sent the log.
func (f *AuditForwarder) State(id string) *AuditState {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.behind[id]; ok {
		return &s
	}
	return nil
}

// Begin gives a destination its place in the log, where the log ends now,
// unless it has one. It is called as the destination is told to take the log,
// so that what is written next, the entry of that change first, is sent.
func (f *AuditForwarder) Begin(id string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.places[id]; !ok {
		f.places[id] = f.log.End()
		f.saved = false
	}
}

// Run starts and stops a sender for each destination as the configs change,
// until ctx is done.
func (f *AuditForwarder) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		f.reconcile(ctx)
		f.save()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// takes is whether a config asks for the log, and whether it is on.
func (f *AuditForwarder) takes(id string) (asks, on bool) {
	c, ok := f.store.Get(id)
	asks = ok && c.MatchesEventType(EventAudit)
	return asks, asks && c.Enabled
}

func (f *AuditForwarder) reconcile(ctx context.Context) {
	asks, on := map[string]bool{}, map[string]bool{}
	for _, c := range f.store.List() {
		if c.MatchesEventType(EventAudit) {
			asks[c.ID], on[c.ID] = true, c.Enabled
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, s := range f.running {
		if !on[id] {
			s.once.Do(func() { close(s.drain) })
		}
	}
	// A destination that is switched off keeps its place, and is sent what
	// it missed when it is switched on. One that no longer asks for the log,
	// or is gone, has no place in it.
	for id := range f.places {
		if _, sending := f.running[id]; !asks[id] && !sending {
			delete(f.places, id)
			f.saved = false
		}
	}
	for id := range on {
		if !on[id] || f.running[id] != nil {
			continue
		}
		if _, ok := f.places[id]; !ok {
			f.places[id] = f.log.End()
			f.saved = false
		}
		c, stop := context.WithCancel(ctx)
		s := &sender{stop: stop, drain: make(chan struct{})}
		f.running[id] = s
		go func() {
			f.send(c, id, s.drain)
			stop()
			f.mu.Lock()
			delete(f.running, id)
			delete(f.behind, id)
			f.mu.Unlock()
		}()
	}
}

// save puts the places on file when they have changed. A place that could
// not be saved is sent from again after a restart: an entry twice, not none.
func (f *AuditForwarder) save() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.saved {
		return
	}
	data, _ := json.Marshal(f.places)
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		os.Remove(tmp)
		return
	}
	if os.Rename(tmp, f.path) == nil {
		f.saved = true
	}
}

// took records that a destination has everything before a place.
func (f *AuditForwarder) took(id string, p audit.Pos) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.behind, id)
	if _, ok := f.places[id]; ok && f.places[id] != p {
		f.places[id] = p
		f.saved = false
	}
}

func before(a, b audit.Pos) bool { return a.Day < b.Day || a.Day == b.Day && a.Off < b.Off }

// send is one destination's sender. It reads its config anew each round, so
// an address that was changed is the one the next batch goes to.
func (f *AuditForwarder) send(ctx context.Context, id string, drain <-chan struct{}) {
	f.mu.Lock()
	next := f.places[id]
	f.mu.Unlock()
	var (
		cfg   Config
		until *audit.Pos // set when draining: where to stop
		limit time.Time
		wait  = time.Second
	)
	// sleep is false when there is no more waiting to do.
	sleep := func(d time.Duration, wake <-chan struct{}) bool {
		if until != nil {
			if left := time.Until(limit); left < d {
				d = left
			}
			wake = nil
		}
		select {
		case <-ctx.Done():
			return false
		case <-wake:
		case <-time.After(d):
		}
		return until == nil || time.Now().Before(limit)
	}
	for ctx.Err() == nil {
		if until == nil {
			select {
			case <-drain:
				select {
				case <-ctx.Done():
					return
				case <-time.After(lastWords):
				}
				end := f.log.End()
				until, limit = &end, time.Now().Add(drainFor)
			default:
			}
		}
		// The config it last had while it took the log is the one what is
		// left goes to: the address may be part of what was changed.
		if c, ok := f.store.Get(id); ok && c.Enabled && c.MatchesEventType(EventAudit) && until == nil {
			cfg = c
		} else if cfg.ID == "" {
			return
		}
		if until != nil && !before(next, *until) {
			return
		}
		var (
			msgs  []byte
			sizes []int
			end   = next
			first audit.Entry
		)
		for len(msgs) < maxBatch && (until == nil || before(end, *until)) {
			line, e, after, ok := f.log.Next(end)
			end = after
			if !ok {
				break
			}
			if len(sizes) == 0 {
				first = e
			}
			msg := auditMessage(cfg, f.host, line, e)
			msgs, sizes = append(msgs, msg...), append(sizes, len(msg))
		}
		if len(sizes) == 0 {
			// Past the days that are gone and the lines that are no entries.
			f.took(id, end)
			next = end
			if !sleep(idle, drain) {
				return
			}
			continue
		}
		target := cfg.Protocol + "://" + net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port))
		within, done := ctx, context.CancelFunc(func() {})
		if until != nil {
			within, done = context.WithDeadline(ctx, limit)
		}
		// A receiver that takes its time is shown as behind before it is
		// given up on.
		over := false
		slow := time.AfterFunc(shown, func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			if _, ok := f.running[id]; ok && !over {
				f.behind[id] = AuditState{BehindSince: first.Time, Error: "the receiver has not read what it was sent"}
			}
		})
		err := deliver(within, cfg, msgs, sizes)
		slow.Stop()
		f.mu.Lock()
		over = true
		f.mu.Unlock()
		done()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("rsyslog: audit log to %s: %v; the entries from %s on are sent again", target, err, first.ID)
			f.mu.Lock()
			f.behind[id] = AuditState{BehindSince: first.Time, Error: err.Error()}
			f.mu.Unlock()
			if !sleep(wait, nil) {
				return
			}
			if wait *= 2; wait > maxWait {
				wait = maxWait
			}
			continue
		}
		wait = time.Second
		f.took(id, end)
		next = end
	}
}

// deliver sends a batch, and over TCP returns nil only when the receiver has
// read all of it.
func deliver(ctx context.Context, cfg Config, msgs []byte, sizes []int) error {
	dial := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dial.DialContext(ctx, cfg.Protocol, net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	_ = conn.SetWriteDeadline(time.Now().Add(answer))
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		for _, n := range sizes {
			if _, err := conn.Write(msgs[:n]); err != nil {
				return err
			}
			msgs = msgs[n:]
		}
		return nil
	}
	if _, err := conn.Write(msgs); err != nil {
		return err
	}
	// A receiver that has closed already did not do so in answer.
	_ = conn.SetReadDeadline(time.Now().Add(time.Millisecond))
	if _, err := conn.Read(make([]byte, 1)); err == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("the receiver closed the connection before it was sent the end")
	}
	if err := tcp.CloseWrite(); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(answer))
	for buf := make([]byte, 512); ; {
		_, err := conn.Read(buf)
		if err == io.EOF {
			break
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("the receiver has not read what it was sent %s ago", answer)
		}
		if err != nil {
			return err
		}
	}
	if left, err := unacknowledged(tcp); err != nil || left > 0 {
		return fmt.Errorf("the receiver closed the connection with %d bytes not taken (%v)", left, err)
	}
	return nil
}

// auditMessage is an entry as one RFC 5424 message. What it says is the entry
// as the log has it, in JSON: nothing is in it that the log withheld. Over
// TCP a message ends with a line feed, as the other messages do.
func auditMessage(cfg Config, host string, line []byte, e audit.Entry) []byte {
	severity := 5 // notice
	if e.Status >= 400 {
		severity = 4 // warning: it was refused, or it failed
	}
	head := fmt.Sprintf("<%d>1 %s %s sentinel-audit - - - ", cfg.Facility*8+severity, e.Time, host)
	if cfg.Protocol == "udp" && len(head)+len(line) > maxUDP {
		line = shortened(e, maxUDP-len(head))
	}
	msg := append([]byte(head), line...)
	if cfg.Protocol == "tcp" {
		msg = append(msg, '\n')
	}
	return msg
}

// shortened is an entry cut down to fit one datagram: without the thing
// whole, then with fewer of its changes, then with none of its longer texts.
// It says that it was cut, and the log has the rest under the same id.
func shortened(e audit.Entry, max int) []byte {
	cut := struct {
		audit.Entry
		Truncated bool `json:"truncated"`
	}{e, true}
	cut.Before, cut.After = "", ""
	for {
		line, _ := json.Marshal(cut)
		if len(line) <= max {
			return line
		}
		switch {
		case len(cut.Changes) > 0:
			keep := len(cut.Changes) / 2
			cut.ChangesOmitted += len(cut.Changes) - keep
			cut.Changes = cut.Changes[:keep]
		case cut.Reason != "" || cut.Target != "":
			cut.Reason, cut.Target = "", ""
		default:
			cut.Path, cut.Name, cut.Namespace = audit.Limit(cut.Path, 64), audit.Limit(cut.Name, 64), audit.Limit(cut.Namespace, 64)
			line, _ = json.Marshal(cut)
			return line
		}
	}
}
