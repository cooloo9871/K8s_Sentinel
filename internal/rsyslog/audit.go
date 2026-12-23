package rsyslog

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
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
// Syslog has no answer to a message. Over TCP an entry counts as taken when
// the connection it was written to is still open a moment later (settled);
// when the connection breaks, sending starts again from the last entry that
// counted. Over UDP nothing can be known, and an entry counts once it is
// sent. An entry can therefore arrive twice, and its id says so.
const (
	settled = time.Second
	// A UDP message is one datagram, and RFC 5426 asks a receiver to take
	// 2048 bytes. Over TCP an entry is sent whole.
	maxUDP = 2048
	// How often a destination with nothing to send looks for more.
	idle = time.Second
	// The longest wait before a destination that failed is tried again.
	maxWait = 30 * time.Second
)

// AuditForwarder sends the Audit Log to the destinations that ask for it.
type AuditForwarder struct {
	store *Store
	log   *audit.Store
	path  string
	disp  *Dispatcher
	host  string

	mu      sync.Mutex
	places  map[string]audit.Pos // by config ID: the next entry to send
	saved   bool                 // places is what is on file
	running map[string]context.CancelFunc
}

// NewAuditForwarder keeps its places in the file at path.
func NewAuditForwarder(store *Store, auditLog *audit.Store, disp *Dispatcher, path string) *AuditForwarder {
	f := &AuditForwarder{store: store, log: auditLog, path: path, disp: disp, places: map[string]audit.Pos{}, running: map[string]context.CancelFunc{}, saved: true}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &f.places)
	}
	if f.host, _ = os.Hostname(); f.host == "" {
		f.host = "-"
	}
	return f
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

func (f *AuditForwarder) reconcile(ctx context.Context) {
	want := map[string]Config{}
	for _, c := range f.store.EnabledConfigs() {
		if c.MatchesEventType(EventAudit) {
			want[c.ID] = c
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, stop := range f.running {
		if _, ok := want[id]; !ok {
			stop()
			delete(f.running, id)
		}
	}
	// A destination that no longer takes the log has no place in it: one that
	// is switched on again starts from then.
	for id := range f.places {
		if _, ok := want[id]; !ok {
			delete(f.places, id)
			f.saved = false
		}
	}
	for id := range want {
		if _, ok := f.running[id]; ok {
			continue
		}
		if _, ok := f.places[id]; !ok {
			f.places[id] = f.log.End()
			f.saved = false
		}
		c, stop := context.WithCancel(ctx)
		f.running[id] = stop
		go f.send(c, id)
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
	if _, ok := f.places[id]; ok && f.places[id] != p {
		f.places[id] = p
		f.saved = false
	}
}

// send is one destination's sender. It reads its config anew each round, so
// an address that was changed is the one the next entry goes to.
func (f *AuditForwarder) send(ctx context.Context, id string) {
	f.mu.Lock()
	next := f.places[id]
	f.mu.Unlock()
	var (
		conn    net.Conn
		target  string
		broken  chan struct{}
		pending []sentAt // written, and not yet counted as taken
		wait    = time.Second
	)
	hangUp := func() {
		if conn != nil {
			conn.Close()
			conn = nil
		}
	}
	defer hangUp()
	for {
		cfg, ok := f.store.Get(id)
		if !ok || ctx.Err() != nil {
			return
		}
		addr := net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port))
		if t := cfg.Protocol + "://" + addr; t != target {
			hangUp()
			target = t
		}
		failed := func(err error) {
			log.Printf("rsyslog: audit log to %s: %v", target, err)
			f.disp.health.Failed(id, err.Error())
			hangUp()
			// What was written to the connection that broke may not have
			// arrived: it is sent again.
			if len(pending) > 0 {
				next, pending = pending[0].from, nil
			}
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
			if wait *= 2; wait > maxWait {
				wait = maxWait
			}
		}
		if conn == nil {
			c, err := net.DialTimeout(cfg.Protocol, addr, 5*time.Second)
			if err != nil {
				failed(err)
				continue
			}
			conn, broken = c, make(chan struct{})
			if cfg.Protocol == "tcp" {
				// A syslog server sends nothing: a read that returns means
				// the connection is over.
				go func(c net.Conn, broken chan struct{}) {
					_, _ = c.Read(make([]byte, 1))
					close(broken)
				}(c, broken)
			}
		}
		select {
		case <-broken:
			failed(fmt.Errorf("the connection was closed"))
			continue
		default:
		}
		for len(pending) > 0 && time.Since(pending[0].at) >= settled {
			f.took(id, pending[0].to)
			pending = pending[1:]
		}
		line, e, after, ok := f.log.Next(next)
		if !ok {
			// Past the days that are gone and the lines that are no entries.
			if next = after; len(pending) == 0 {
				f.took(id, after)
			}
			select {
			case <-ctx.Done():
				return
			case <-broken:
			case <-time.After(idle):
			}
			continue
		}
		msg := auditMessage(cfg, f.host, line, e)
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(msg); err != nil {
			failed(err)
			continue
		}
		wait = time.Second
		f.disp.health.Delivered(id)
		if cfg.Protocol == "tcp" {
			pending = append(pending, sentAt{from: next, to: after, at: time.Now()})
		} else {
			f.took(id, after)
		}
		next = after
	}
}

type sentAt struct {
	from, to audit.Pos
	at       time.Time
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
