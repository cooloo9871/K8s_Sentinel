// Package audit records the administrative actions taken through Sentinel —
// who quarantined a pod, who changed Protect mode, who deleted a policy — so a
// security console can answer "who did what, when" about its own use. Every
// state-changing admin request is recorded by middleware, not per-handler, so
// a new write route cannot be forgotten.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Entry is one recorded admin action.
//
// The order of the fields is the order they are written in, and reading relies
// on it: what a list shows comes before Changes, so a list never reads what
// only the detail shows.
type Entry struct {
	ID   string `json:"id"`
	Time string `json:"time"`
	User string `json:"user"`
	// "ad" when the account is one from Active Directory; empty for a local one.
	Source string `json:"source,omitempty"`
	Action string `json:"action"` // human-readable, e.g. "Quarantine pod"
	Target string `json:"target,omitempty"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`

	// What follows is not in an entry written before v0.96.

	// The address the request came from.
	IP string `json:"ip,omitempty"`
	// The kind of thing acted on ("Network policy") and what was done to it
	// ("Change"), apart from each other so the log can be filtered by either.
	Kind string `json:"kind,omitempty"`
	Verb string `json:"verb,omitempty"`
	// Which one: its name, and its namespace when it has one.
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	// Why it was refused or failed, as the account was told.
	Reason string `json:"reason,omitempty"`
	// How many requests the entry stands for when that is more than one, and
	// when the last of them was: the same request sent again and again is
	// written once more, with its count, not once each.
	Count int    `json:"count,omitempty"`
	Until string `json:"until,omitempty"`
	// Each field the action changed, and how many more there were than fit.
	Changes        []Change `json:"changes,omitempty"`
	ChangesOmitted int      `json:"changesOmitted,omitempty"`
	// The thing whole, as YAML, as it was and as it became.
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	// "kept" when Before or After is on file, "too large" when the thing was
	// larger than an entry holds and only its changes were kept, "not read"
	// when it could not be read back after it was changed.
	Objects string `json:"objects,omitempty"`
}

const (
	ObjectsKept     = "kept"
	ObjectsTooLarge = "too large"
	ObjectsUnread   = "not read"
)

// KindSession is the kind of a sign-in or sign-out. One that failed was sent
// by nobody the log can name: the account in it is what was typed.
const KindSession = "Session"

// What Sentinel writes about the log itself.
const (
	KindLog       = "Audit log"
	ActionRefused = "Refused requests, not listed"
	ActionGap     = "Entries not written"
	system        = "(Sentinel)"
)

func (e Entry) failed() bool { return e.Status >= 400 }

// The log is never trimmed: no entry is dropped to make room for another. What
// keeps it from being filled by whoever likes is what one request may add to
// it.
const (
	// An entry, whole, in the file.
	maxLine = 128 << 10
	// An attempt that was refused or failed. It changed nothing, so it has
	// nothing to list: who, what, which one, why.
	maxFailedLine = 2 << 10
	// The same entry from the same account and address within this long is
	// counted, and written once more when it ends with how many there were.
	window = time.Minute
	// How many different refused requests of one account are written within
	// the window. Past it they are counted and one entry says how many: a
	// read-only account can be refused as often as it can send, and each
	// refusal with a new name in it would otherwise be a new line.
	maxRefusals = 30
	// And how many sign-ins that failed, from every address together.
	maxSignIns   = 120
	everyAddress = "every address"
	theRest      = "the rest"
	// How many accounts and addresses are followed at once.
	maxFollowed = 4096
	// How much of the volume must be free for the log to be ready (see Ready):
	// it stops short of full, so that what is still allowed then can be
	// written.
	headroom = 64 << 20
	// A file the log keeps beside its days, of this size, for no other use
	// than to be given up when a write finds the volume full: the free space
	// a volume reports is not always what it has (a node's disk under an
	// emptyDir, a quota, NFS), and this is space the log already holds.
	reserve = 16 << 20
)

// Store is the audit log: append-only, one file a day.
//
// It is a directory beside the file earlier versions kept (path, one JSON
// document). A day's entries are one file of one JSON object a line,
// 2026-12-22.jsonl, appended to and never rewritten. Nothing about an entry is
// held in memory: a list is read from the files, newest first, a page at a
// time.
//
// The file of earlier versions, and the audit.jsonl beside it that an
// unreleased version wrote, are read and never written: their entries are
// copied into days of their own (2026-12-01.old.jsonl) the first time they
// are seen.
//
// A day that is over is not touched again. Its file can be copied away while
// Sentinel runs, and taken away once it is: the log is then without that day,
// and has it again when the file is put back.
type Store struct {
	mu   sync.Mutex
	path string // of the file of earlier versions
	dir  string
	opts Options

	day  string // of the file being appended to
	file *os.File
	size int64

	used      int64 // bytes of all the days
	usedAt    time.Time
	accounts  map[string]bool
	reserved  bool  // the reserve file is held
	fault     error // why the last write failed; nil when it did not
	faultAt   time.Time
	gap       gap
	repeats   map[[sha256.Size]byte]*repeat
	followed  map[string]*follow
	lastSweep time.Time
}

// Options are what a Store is made with besides where it is.
type Options struct {
	// Old fills in, for an entry of an earlier version, what such an entry did
	// not carry: its kind and what was done.
	Old func(*Entry)
	// Now and Space are the clock and the volume, for a test to stand in for.
	Now   func() time.Time
	Space func(dir string) (Space, error)
	// Headroom and Reserve are the constants of those names, for a test on a
	// small volume.
	Headroom, Reserve int64
	// write stands in for the write of a line, for a test of one that fails.
	write func(f *os.File, line []byte) (int, error)
}

// Space is the room on the volume the log is on.
type Space struct {
	Free, Total uint64
	ReadOnly    bool
}

// Usage is how much the log takes and how much room there is.
type Usage struct {
	Bytes int64  `json:"bytes"`
	Free  uint64 `json:"free"`
	Total uint64 `json:"total"`
	// Why the log cannot take an entry now; empty when it can.
	Blocked string `json:"blocked,omitempty"`
}

type gap struct {
	count       int
	first, last time.Time
	why         string
}

// repeat is an entry that has been written, and how often it has come again.
type repeat struct {
	entry       Entry
	since       time.Time
	count       int
	first, last time.Time
}

// follow is what one account, or one address without one, has been refused.
type follow struct {
	since       time.Time
	written     int
	limit       int
	entry       Entry // the first that was not written
	count       int
	first, last time.Time
}

func NewStore(path string) *Store { return NewStoreWith(path, Options{}) }

func NewStoreWith(path string, opts Options) *Store {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Space == nil {
		opts.Space = volume
	}
	if opts.Headroom == 0 {
		opts.Headroom = headroom
	}
	if opts.Reserve == 0 {
		opts.Reserve = reserve
	}
	if opts.write == nil {
		opts.write = (*os.File).Write
	}
	s := &Store{
		path: path, dir: strings.TrimSuffix(path, ".json"), opts: opts,
		accounts: map[string]bool{}, repeats: map[[sha256.Size]byte]*repeat{}, followed: map[string]*follow{},
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		log.Printf("audit: %v", err)
	}
	s.loadAccounts()
	s.adopt()
	if info, err := os.Stat(s.reservePath()); err == nil && info.Size() >= s.opts.Reserve {
		s.reserved = true
	} else if sp, err := s.opts.Space(s.dir); err != nil || !sp.ReadOnly && sp.Free >= uint64(s.opts.Headroom+s.opts.Reserve) {
		s.hold()
	}
	s.measure()
	return s
}

// A day's file, and the file of what an earlier version wrote that day.
var segmentName = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})(\.old)?\.jsonl$`)

type segment struct {
	day string
	old bool
}

func (g segment) name() string {
	if g.old {
		return g.day + ".old.jsonl"
	}
	return g.day + ".jsonl"
}

// segments lists the days on file, newest first. The directory is read each
// time: a file an operator took away or put back is seen at once.
func (s *Store) segments() []segment {
	names, _ := os.ReadDir(s.dir)
	var out []segment
	for _, n := range names {
		if m := segmentName.FindStringSubmatch(n.Name()); m != nil {
			out = append(out, segment{day: m[1], old: m[2] != ""})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].day != out[j].day {
			return out[i].day > out[j].day
		}
		// What an earlier version wrote on a day came before what this one did.
		return !out[i].old && out[j].old
	})
	return out
}

func (s *Store) measure() {
	var used int64
	names, _ := os.ReadDir(s.dir)
	for _, n := range names {
		// The reserve is not the log's: it is room kept free for it.
		if info, err := n.Info(); err == nil && !info.IsDir() && n.Name() != "reserve" {
			used += info.Size()
		}
	}
	s.used, s.usedAt = used, s.opts.Now()
}

// Usage is how much the log takes and how much room is left for it.
func (s *Store) Usage() Usage {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.opts.Now().Sub(s.usedAt) > 30*time.Second || s.usedAt.IsZero() {
		s.measure()
	}
	u := Usage{Bytes: s.used}
	if sp, err := s.opts.Space(s.dir); err == nil {
		u.Free, u.Total = sp.Free, sp.Total
	}
	if err := s.ready(); err != nil {
		u.Blocked = err.Error()
	}
	return u
}

// ErrFull and ErrReadOnly are why the log cannot take an entry.
var (
	ErrFull     = errors.New("the data volume is full")
	ErrReadOnly = errors.New("the data volume is read-only")
)

// Ready reports whether the log can take an entry: nil when it can. It is
// asked before something is done that must be written down, so that it is not
// done when it could not be.
func (s *Store) Ready() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready()
}

func (s *Store) ready() error {
	now := s.opts.Now()
	if s.fault != nil {
		// A write failed. Whether one would now is found out by writing, which
		// is tried again every few seconds, with what could not be written.
		if now.Sub(s.faultAt) < 5*time.Second {
			return s.fault
		}
		s.faultAt = now
		if err := s.closeGap(); err != nil {
			return s.fault
		}
	}
	sp, err := s.opts.Space(s.dir)
	known := err == nil && sp.Total > 0
	if known && sp.ReadOnly {
		return ErrReadOnly
	}
	if !s.reserved {
		// The reserve was given up to a write that found the volume full. The
		// log is ready again once there is room to hold it anew.
		if known && sp.Free < uint64(s.opts.Headroom+s.opts.Reserve) || !s.hold() {
			return ErrFull
		}
	}
	if known && sp.Free < uint64(s.opts.Headroom) {
		return ErrFull
	}
	// What a volume says about itself is not the last word: a write is. One
	// byte of the reserve is written in place, which needs no room and fails
	// when the volume cannot be written.
	f, err := os.OpenFile(s.reservePath(), os.O_WRONLY, 0600)
	if err == nil {
		_, err = f.WriteAt([]byte{0}, 0)
		f.Close()
	}
	if err != nil {
		if os.IsNotExist(err) {
			s.reserved = false
			return ErrFull
		}
		return err
	}
	return nil
}

func (s *Store) reservePath() string { return filepath.Join(s.dir, "reserve") }

// hold writes the reserve file. It is written out, not just sized: a file
// with nothing written to it takes no room.
func (s *Store) hold() bool {
	f, err := os.OpenFile(s.reservePath(), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	block := make([]byte, 64<<10)
	x := uint32(2463534242)
	for i := range block {
		// Not all one byte, which a volume that compresses would not store.
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		block[i] = byte(x)
	}
	for left := s.opts.Reserve; left > 0 && err == nil; left -= int64(len(block)) {
		_, err = f.Write(block[:min(int64(len(block)), left)])
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(s.reservePath())
		return false
	}
	s.reserved = true
	s.usedAt = time.Time{}
	return true
}

// release gives the reserve up, to the write that needs it.
func (s *Store) release() {
	os.Remove(s.reservePath())
	s.reserved = false
	s.usedAt = time.Time{}
}

// Record writes an entry, stamping it with the time and an ID.
//
// What is written is cut to what an entry may hold, whatever the request
// carried: see limit. An entry the same as one just written is counted
// instead, and a refusal past what one account is written in a minute is
// counted too: see window and maxRefusals.
func (s *Store) Record(e Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opts.Now().UTC()
	s.sweep(now)
	limit(&e)

	e.ID, e.Time, e.Count, e.Until = "", "", 0, ""
	same, _ := json.Marshal(e)
	key := sha256.Sum256(same)
	if r, ok := s.repeats[key]; ok {
		if r.count == 0 {
			r.first = now
		}
		r.count, r.last = r.count+1, now
		return
	}
	if e.failed() {
		who := []string{"account " + e.User}
		if e.Kind == KindSession {
			// A sign-in that failed has no account, only where it came from,
			// and that can be made up where a proxy's word is taken for it.
			who = []string{"address " + e.IP, everyAddress}
		}
		var over *follow
		for i, key := range who {
			f := s.followed[key]
			if f == nil && len(s.followed) >= maxFollowed && key != everyAddress {
				// More than are followed one by one: the rest are followed
				// as one.
				key = theRest
				who[i] = key
				f = s.followed[key]
			}
			if f == nil {
				f = &follow{since: now, limit: maxRefusals}
				if key == everyAddress {
					f.limit = maxSignIns
				}
				s.followed[key] = f
			}
			if over == nil && f.written >= f.limit {
				over = f
			}
		}
		if over != nil {
			if over.count == 0 {
				over.entry, over.first = e, now
			}
			over.count, over.last = over.count+1, now
			return
		}
		for _, key := range who {
			s.followed[key].written++
		}
	}
	if len(s.repeats) >= maxFollowed {
		// What was refused goes on being counted as it was.
		s.sweepOlder(now, now.Add(time.Hour), false)
	}
	light := e
	light.Changes, light.ChangesOmitted, light.Before, light.After, light.Objects = nil, 0, "", "", ""
	s.repeats[key] = &repeat{entry: light, since: now}
	s.write(e, now)
}

// sweep writes what was counted in the windows that are over.
func (s *Store) sweep(now time.Time) {
	if now.Sub(s.lastSweep) < time.Second {
		return
	}
	s.lastSweep = now
	s.sweepOlder(now, now.Add(-window), true)
}

func (s *Store) sweepAll(now time.Time) { s.sweepOlder(now, now.Add(time.Hour), true) }

func (s *Store) sweepOlder(now, than time.Time, refusals bool) {
	var due []Entry
	for k, r := range s.repeats {
		if r.since.After(than) {
			continue
		}
		delete(s.repeats, k)
		if r.count > 0 {
			e := r.entry
			e.Time, e.Count = stamp(r.first), r.count
			if r.count > 1 {
				e.Until = stamp(r.last)
			}
			due = append(due, e)
		}
	}
	for k, f := range s.followed {
		if !refusals || f.since.After(than) {
			continue
		}
		delete(s.followed, k)
		if f.count > 0 {
			e := Entry{
				Time: stamp(f.first), Until: stamp(f.last), Count: f.count,
				User: f.entry.User, Source: f.entry.Source, IP: f.entry.IP,
				Action: ActionRefused, Kind: KindLog, Status: 429,
				Reason: fmt.Sprintf("more than %d different refused requests in a minute", f.limit),
			}
			if f.entry.Kind == KindSession {
				e.User = ""
			}
			if k == theRest {
				e.User, e.Source, e.IP = "", "", ""
			}
			if k == everyAddress {
				e.IP, e.Reason = "", fmt.Sprintf("more than %d sign-ins that failed in a minute, from many addresses", f.limit)
			}
			due = append(due, e)
		}
	}
	sort.Slice(due, func(i, j int) bool { return due[i].Time < due[j].Time })
	for _, e := range due {
		at, _ := time.Parse(time.RFC3339, e.Time)
		e.Time = ""
		s.write(e, at)
	}
	_ = now
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Flush writes what has been counted and not yet written. It is for when
// Sentinel stops.
func (s *Store) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepAll(s.opts.Now().UTC())
}

// write appends an entry to its day. at is when it happened; the file is
// today's.
func (s *Store) write(e Entry, at time.Time) {
	now := s.opts.Now().UTC()
	if s.gap.count > 0 {
		// First what the log is without, then what it has again.
		if err := s.closeGap(); err != nil {
			s.missed(e, now, err)
			return
		}
	}
	e.Time = stamp(at)
	if e.Before != "" || e.After != "" {
		e.Objects = ObjectsKept
	}
	if err := s.open(now.Format("2006-01-02")); err != nil {
		s.missed(e, now, err)
		return
	}
	line := s.line(&e)
	if err := s.append(line); err != nil {
		s.missed(e, now, err)
		return
	}
	if e.User != "" && !(e.Kind == KindSession && e.failed()) && e.Kind != KindLog {
		s.account(e.User)
	}
}

// line is an entry as it is written, cut down until it is no longer than an
// entry may be. Its ID says where it is: its time, and the byte it starts at
// in its day's file.
func (s *Store) line(e *Entry) []byte {
	e.ID = e.Time + "-" + strconv.FormatInt(s.size, 10)
	max := maxLine
	if e.failed() {
		max = maxFailedLine
	}
	for {
		line, err := json.Marshal(e)
		if err == nil && len(line) < max {
			return append(line, '\n')
		}
		switch {
		case e.Before != "" || e.After != "":
			e.Before, e.After, e.Objects = "", "", ObjectsTooLarge
		case len(e.Changes) > 0:
			keep := len(e.Changes) / 2
			e.ChangesOmitted += len(e.Changes) - keep
			e.Changes = e.Changes[:keep]
		default:
			// Nothing an entry is made of gets here: every text in it is cut
			// before this. It is written rather than lost.
			e.Reason, e.Name, e.Namespace, e.Target, e.Path = "", Limit(e.Name, 64), Limit(e.Namespace, 64), "", Limit(e.Path, 64)
			line, _ = json.Marshal(e)
			return append(line, '\n')
		}
	}
}

func (s *Store) open(day string) error {
	if s.file != nil && s.day == day {
		return nil
	}
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
	f, err := os.OpenFile(filepath.Join(s.dir, day+".jsonl"), os.O_APPEND|os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	s.file, s.day, s.size = f, day, info.Size()
	// A line cut short by a stop mid-write: the next entry starts on a line of
	// its own.
	if s.size > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, s.size-1); err == nil && last[0] != '\n' {
			if _, err := f.Write([]byte("\n")); err == nil {
				s.size++
				s.used++
			}
		}
	}
	return nil
}

// append writes one line, whole or not at all: what a failed write left is
// taken off again, so that what was written before it stays as it was.
func (s *Store) append(line []byte) error {
	n, err := s.opts.write(s.file, line)
	if err == nil && n == len(line) {
		s.size += int64(n)
		s.used += int64(n)
		s.fault = nil
		return nil
	}
	if err == nil {
		err = errors.New("short write")
	}
	if n > 0 && s.file.Truncate(s.size) != nil {
		// It could not be taken off: the file is opened anew for the next
		// write, which puts a newline after a line cut short.
		s.file.Close()
		s.file = nil
		return err
	}
	if s.reserved {
		// The volume is full, whatever it said. The reserve is given up, and
		// what was being written is written with it. The log is not ready
		// again until there is room to hold a reserve anew: see ready.
		s.release()
		if n, rerr := s.opts.write(s.file, line); rerr == nil && n == len(line) {
			s.size += int64(n)
			s.used += int64(n)
			return nil
		} else if n > 0 {
			_ = s.file.Truncate(s.size)
		}
	}
	return err
}

// missed is an entry that could not be written. It is printed, which is the
// one place left to keep it, and counted: when the log can be written again
// it says how many it is without.
func (s *Store) missed(e Entry, now time.Time, err error) {
	s.fault, s.faultAt = err, now
	if s.gap.count == 0 {
		s.gap.first = now
	}
	s.gap.count, s.gap.last, s.gap.why = s.gap.count+1, now, err.Error()
	e.ID = ""
	if e.Time == "" {
		e.Time = stamp(now)
	}
	if data, merr := json.Marshal(e); merr == nil {
		log.Printf("audit: not written (%v): %s", err, data)
	}
}

// closeGap writes, once the log can be written again, how many entries it is
// without.
func (s *Store) closeGap() error {
	now := s.opts.Now().UTC()
	if err := s.open(now.Format("2006-01-02")); err != nil {
		return err
	}
	e := Entry{
		Time: stamp(s.gap.first), Until: stamp(s.gap.last), Count: s.gap.count,
		User: system, Action: ActionGap, Kind: KindLog, Status: 507,
		Reason: Limit("the audit log could not be written ("+s.gap.why+"); what is missing was printed to Sentinel's own log", 300),
	}
	if err := s.append(s.line(&e)); err != nil {
		return err
	}
	s.gap, s.fault = gap{}, nil
	return nil
}

// limit cuts every text of an entry to what one may hold. It is here, where
// an entry is stored, and not where one is made, so that nothing a request
// carries reaches the file by a way that forgot to.
func limit(e *Entry) {
	name, path, reason := 253, 512, 300
	if e.failed() {
		// A refusal is a small, fixed thing: it cannot be made large by what
		// was sent to be refused.
		name, path, reason = 128, 256, 200
		e.Before, e.After, e.Objects = "", "", ""
		if len(e.Changes) > 12 {
			e.ChangesOmitted += len(e.Changes) - 12
			e.Changes = e.Changes[:12]
		}
	}
	e.User = Limit(e.User, 128)
	e.Source = Limit(e.Source, 16)
	e.Action = Limit(e.Action, 128)
	e.Method = Limit(e.Method, 16)
	e.Path = Limit(e.Path, path)
	e.IP = Limit(e.IP, 64)
	e.Kind = Limit(e.Kind, 64)
	e.Verb = Limit(e.Verb, 32)
	e.Namespace = Limit(e.Namespace, name)
	e.Name = Limit(e.Name, name)
	e.Reason = Limit(Scrub(e.Reason, true), reason)
	e.Objects = Limit(e.Objects, 16)
	// A sign-in's target is the address it came from, which earlier versions
	// showed there.
	switch {
	case e.Kind == KindSession || e.Name == "":
		e.Target = Limit(e.Target, 64)
	case e.Namespace != "":
		e.Target = e.Namespace + "/" + e.Name
	default:
		e.Target = e.Name
	}
	if len(e.Changes) > MaxChanges {
		e.ChangesOmitted += len(e.Changes) - MaxChanges
		e.Changes = e.Changes[:MaxChanges]
	}
	for i := range e.Changes {
		c := &e.Changes[i]
		c.Path = Limit(c.Path, MaxValue)
		c.Secret = Limit(c.Secret, 16)
		if c.Before != nil {
			c.Before = cut(*c.Before)
		}
		if c.After != nil {
			c.After = cut(*c.After)
		}
	}
	if len(e.Before) > MaxObject || len(e.After) > MaxObject {
		e.Before, e.After, e.Objects = "", "", ObjectsTooLarge
	}
}

// Accounts are the accounts that have an entry, for a list to be filtered by.
// Only ones that signed in: what was typed into a sign-in that failed is not
// an account.
func (s *Store) Accounts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.accounts))
	for a := range s.accounts {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

const maxAccounts = 10000

func (s *Store) accountsPath() string { return filepath.Join(s.dir, "accounts") }

func (s *Store) loadAccounts() {
	f, err := os.Open(s.accountsPath())
	if err != nil {
		return
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan() && len(s.accounts) < maxAccounts; {
		var name string
		if json.Unmarshal(sc.Bytes(), &name) == nil && name != "" {
			s.accounts[name] = true
		}
	}
}

func (s *Store) account(name string) {
	if s.accounts[name] || len(s.accounts) >= maxAccounts {
		return
	}
	s.accounts[name] = true
	line, _ := json.Marshal(name)
	if f, err := os.OpenFile(s.accountsPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
		if n, err := f.Write(append(line, '\n')); err == nil {
			s.used += int64(n)
		}
		f.Close()
	}
}

// adopt copies the entries of the files earlier versions wrote into days of
// their own. The files are not changed, and an entry that was copied before is
// not copied again, so this is safe to do on every start; it is done when a
// file is not as it was the last time.
func (s *Store) adopt() {
	seenPath := filepath.Join(s.dir, "adopted")
	seen := map[string]string{}
	if data, err := os.ReadFile(seenPath); err == nil {
		_ = json.Unmarshal(data, &seen)
	}
	changed := false
	for _, path := range []string{s.path, s.path + "l"} {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		mark := fmt.Sprintf("%d %d", info.Size(), info.ModTime().UnixNano())
		if seen[filepath.Base(path)] == mark {
			continue
		}
		if err := s.adoptFile(path); err != nil {
			log.Printf("audit: %s was not read (%v); it is left as it is", path, err)
			continue
		}
		seen[filepath.Base(path)], changed = mark, true
	}
	if changed {
		data, _ := json.Marshal(seen)
		_ = os.WriteFile(seenPath, data, 0600)
	}
}

func (s *Store) adoptFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	days := map[string]*adopting{}
	defer func() {
		for _, d := range days {
			d.w.Flush()
			d.f.Close()
		}
	}()
	take := func(e Entry) error {
		if e.ID == "" {
			return nil
		}
		day := "1970-01-01"
		if t, err := time.Parse(time.RFC3339, e.Time); err == nil {
			day = t.UTC().Format("2006-01-02")
		}
		d := days[day]
		if d == nil {
			name := filepath.Join(s.dir, day+".old.jsonl")
			d = &adopting{ids: map[string]bool{}}
			if old, err := os.Open(name); err == nil {
				forward(old, func(line []byte) {
					var have struct {
						ID string `json:"id"`
					}
					if json.Unmarshal(head(line), &have) == nil {
						d.ids[have.ID] = true
					}
				})
				old.Close()
			}
			if d.f, err = os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err != nil {
				return err
			}
			d.w = bufio.NewWriter(d.f)
			days[day] = d
		}
		if d.ids[e.ID] {
			return nil
		}
		d.ids[e.ID] = true
		id, at := e.ID, e.Time
		if s.opts.Old != nil && e.Kind == "" {
			s.opts.Old(&e)
		}
		limit(&e)
		e.ID, e.Time = Limit(id, 64), Limit(at, 40)
		if e.User != "" && !(e.Action == "Sign in" && e.failed()) {
			s.account(e.User)
		}
		line, err := json.Marshal(e)
		if err != nil {
			return nil
		}
		if len(line) >= maxLine {
			e.Before, e.After, e.Changes, e.Objects = "", "", nil, ObjectsTooLarge
			line, _ = json.Marshal(e)
		}
		_, err = d.w.Write(append(line, '\n'))
		return err
	}
	if strings.HasSuffix(path, ".jsonl") {
		var failed error
		forward(f, func(line []byte) {
			var e Entry
			if failed == nil && json.Unmarshal(line, &e) == nil {
				failed = take(e)
			}
		})
		return failed
	}
	var doc struct {
		Entries []Entry `json:"entries"`
	}
	if err := json.NewDecoder(f).Decode(&doc); err != nil {
		return err
	}
	for _, e := range doc.Entries {
		if err := take(e); err != nil {
			return err
		}
	}
	return nil
}

type adopting struct {
	f   *os.File
	w   *bufio.Writer
	ids map[string]bool
}

// forward reads a file a line at a time, whatever the length of a line.
func forward(f *os.File, fn func(line []byte)) {
	r := bufio.NewReaderSize(f, 1<<20)
	for {
		line, err := r.ReadBytes('\n')
		if line = bytes.TrimSpace(line); len(line) > 0 {
			fn(line)
		}
		if err != nil {
			return
		}
	}
}
