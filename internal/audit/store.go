// Package audit records the administrative actions taken through Sentinel —
// who quarantined a pod, who changed Protect mode, who deleted a policy — so a
// security console can answer "who did what, when" about its own use. Every
// state-changing admin request is recorded by middleware, not per-handler, so
// a new write route cannot be forgotten.
package audit

import (
	"bufio"
	"bytes"
	"context"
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
	// when the last of them was: the same request refused again and again is
	// written once more, with its count, not once each. Only what was refused
	// or failed is ever counted so: what was done is an entry each time.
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
	// The resourceVersion the cluster gave an object in it: after a change the
	// one the change produced, of a delete the last it had. Entries about one
	// object are in the order Sentinel changed it; where this is not the one
	// the entry before says, something else changed the object in between.
	ResourceVersion string `json:"resourceVersion,omitempty"`

	// How a change that was made behind a temporary policy went. Not in an
	// entry written before v0.100.
	Bridge *Bridge `json:"bridge,omitempty"`
	// ChangeID is on the entry that says how such a change ended, and is the
	// change's own: there is one such entry for a change.
	ChangeID string `json:"changeId,omitempty"`

	// Outbound says a test got as far as reaching out: a bind to the directory,
	// a connection to a registry or a webhook. It is not written: see Record.
	Outbound bool `json:"-"`
	// Reserved says room for the entry was set aside when the request was
	// admitted, and Apart that it was set aside of the account's budget only
	// (see Reserve). They are not written.
	Reserved bool `json:"-"`
	Apart    bool `json:"-"`
}

// Bridge is what a change made behind a temporary policy waited for: how long
// it took, the nodes whose agent has the change, the nodes that were not
// waited for because they were not Ready, and the nodes that had not said
// they have it when the temporary policy was removed.
type Bridge struct {
	Seconds      float64  `json:"seconds"`
	Nodes        []string `json:"nodes,omitempty"`
	NotReady     []string `json:"notReady,omitempty"`
	NotConfirmed []string `json:"notConfirmed,omitempty"`
}

const (
	ObjectsKept     = "kept"
	ObjectsTooLarge = "too large"
	ObjectsUnread   = "not read"
)

// VerbTest is what was done when a setting was tried out: a connection to a
// registry, a directory, a webhook. One that failed after it had reached out
// (Entry.Outbound) is never summed up with the refusals: see Record.
const VerbTest = "Test"

// KindSession is the kind of a sign-in or sign-out. One that failed was sent
// by nobody the log can name: the account in it is what was typed.
const KindSession = "Session"

// What Sentinel writes about the log itself.
const (
	KindLog       = "Audit log"
	ActionRefused = "Refused requests, not listed"
	ActionGap     = "Entries not written"
	ActionRemoved = "Log file removed"
	ActionCeiling = "Changes refused, too much written"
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
	// What the log writes about itself: a summary names who was refused what.
	maxSummaryLine = 32 << 10
	// The same refusal or failure from the same account and address within
	// this long is counted, and written once more when it ends with how many
	// there were. What succeeded is never counted: it is written each time,
	// before it is answered.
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
	// How many accounts (or actions) a summary of what was not listed names,
	// for one address or account and for all of them together, and how many
	// addresses it keeps apart for each.
	maxNamed, maxNamedByAll, maxFrom = 20, 200, 64
	// What one account may add to the log: this much at once, and this much
	// more each minute. An entry of what was done can be 128 KB when it holds
	// a large policy before and after, and a role that may change things could
	// otherwise fill the volume by changing them over and over. Ordinary work
	// is nowhere near: 8 MiB is some hundreds of changes at once, and half a
	// megabyte a minute is 720 MiB a day. Room for an entry is set aside before
	// the request is carried out, so requests sent at once cannot write past
	// it either. See Reserve.
	budgetBurst     = 8 << 20
	budgetPerMinute = 512 << 10
	// What all accounts together may add to it. An account that may manage
	// accounts can make as many as it likes, each with a budget of its own;
	// this is what they cannot write past, however many they are. It is three
	// accounts' worth, so that no one account, and no two, can reach it and
	// hold up the others. When it is reached every change is refused until
	// there is room again, except what cannot wait, and the log says so: see
	// Reserve.
	ceilingBurst     = 3 * budgetBurst
	ceilingPerMinute = 3 * budgetPerMinute
	// What administrators together may add on top of that by deleting users
	// and setting their roles and passwords, which the ceiling does not
	// refuse: see Reserve. An entry of one of these is a few hundred bytes, so
	// this is some ten thousand of them at once and a thousand more a minute:
	// far more than stopping misused accounts takes, and an end to what
	// accounts that make each other administrators could otherwise write.
	apartBurst     = budgetBurst
	apartPerMinute = budgetPerMinute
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
	unsynced  bool  // what was appended since the file was last put on disk
	fault     error // why the last write failed; nil when it did not
	faultAt   time.Time
	gaps      []gap
	repeats   map[[sha256.Size]byte]*repeat
	followed  map[string]*follow
	budgets   map[string]*budget
	all       budget // of every account together: see ceilingBurst
	held      bool   // the ceiling was reached, and the log has said so
	apart     budget // of what the ceiling does not refuse: see apartBurst
	heldApart bool   // that was reached, and the log has said so
	// When each last refused something: see Usage.
	refused, refusedApart time.Time
	lastSweep             time.Time
	// For how many days a day is kept, 0 for ever: see Expire.
	retention int
	// Held while days are removed: one removal at a time.
	removal sync.Mutex
	// Who has not read which days yet, asked when days are removed: see
	// Readers.
	readers func(before string) []string
	// The lines that were not sent on and have been written down: see Next.
	passedOver map[Pos]bool
	// The lines found on file that are not entries, by where they are.
	unreadable map[string]bool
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
	// NoSync leaves what was written to the system to put on the disk, for a
	// test that writes a great many entries.
	NoSync bool
	// write stands in for the write of a line, for a test of one that fails.
	write func(f *os.File, line []byte) (int, error)
	// sync stands in for putting the file on the disk, for a test of a slow one.
	sync func(f *os.File) error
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
	// How many lines on file were passed over because they are not entries.
	// Each is named in Sentinel's own log.
	Unreadable int `json:"unreadable,omitempty"`
	// All accounts together have written more than the log takes in so short
	// a time, and changes are refused for now: see ErrCeiling.
	Ceiling bool `json:"ceiling,omitempty"`
	// Administrators together have written more, by what the ceiling does not
	// refuse, than the log takes of that: see ErrApart.
	Apart bool `json:"apart,omitempty"`
}

// gap is the entries of one day that could not be written.
type gap struct {
	day         string
	count       int
	first, last time.Time
	why         string
}

// budget is what an account may still add to the log, as of a moment.
type budget struct {
	left float64
	at   time.Time
}

// repeat is a refusal that has been written, and how often it has come again.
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
	// Who or what the ones not written were about, and from where.
	named map[string]*named
	seq   int
	other named
}

// named is the attempts on one account (or of one action) that were not
// listed, and the addresses they came from.
type named struct {
	count int
	from  map[string]bool
	more  bool // from more addresses than are kept apart
	seq   int
}

func (n *named) add(ip string) {
	n.count++
	n.addr(ip)
}

func (n *named) addr(ip string) {
	if n.from == nil {
		n.from = map[string]bool{}
	}
	if ip == "" || n.from[ip] {
		return
	}
	if len(n.from) >= maxFrom {
		n.more = true
		return
	}
	n.from[ip] = true
}

func (n *named) String() string {
	from := make([]string, 0, len(n.from))
	for ip := range n.from {
		from = append(from, ip)
	}
	sort.Strings(from)
	s := strconv.Itoa(n.count) + " attempt"
	if n.count != 1 {
		s += "s"
	}
	if len(from) == 0 {
		return s
	}
	count := strconv.Itoa(len(from))
	if n.more {
		count = "more than " + count
	}
	s += " from " + count + " address"
	if len(from) != 1 || n.more {
		s += "es"
	}
	shown := from
	if len(shown) > 3 {
		shown = shown[:3]
	}
	s += " (" + strings.Join(shown, ", ")
	if len(shown) < len(from) || n.more {
		s += ", …"
	}
	return s + ")"
}

// note counts an attempt that is not written under what it was about. When
// more are named than a summary holds, the one with the fewest attempts gives
// its place up and is counted with the others: an account tried fifty times is
// still named after thousands tried once.
func (f *follow) note(name, ip string, max int) {
	if name == "" {
		name = "(none)"
	}
	if f.named == nil {
		f.named = map[string]*named{}
	}
	n := f.named[name]
	if n == nil {
		if len(f.named) >= max {
			least := ""
			for k, v := range f.named {
				if l := f.named[least]; l == nil || v.count < l.count || v.count == l.count && v.seq < l.seq {
					least = k
				}
			}
			l := f.named[least]
			f.other.count += l.count
			for from := range l.from {
				f.other.addr(from)
			}
			f.other.more = f.other.more || l.more
			delete(f.named, least)
		}
		f.seq++
		n = &named{seq: f.seq}
		f.named[name] = n
	}
	n.add(ip)
}

// summary is what was not listed, as the changes of the entry that says so:
// each account (or action), how often, and from how many addresses.
func (f *follow) summary() []Change {
	names := make([]string, 0, len(f.named))
	for k := range f.named {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := f.named[names[i]], f.named[names[j]]
		if a.count != b.count {
			return a.count > b.count
		}
		return names[i] < names[j]
	})
	out := make([]Change, 0, len(names)+1)
	for _, k := range names {
		text := f.named[k].String()
		out = append(out, Change{Path: Limit(k, 96), After: &text})
	}
	if f.other.count > 0 {
		text := f.other.String()
		out = append(out, Change{Path: "(others)", After: &text})
	}
	return out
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
	if opts.sync == nil {
		opts.sync = (*os.File).Sync
	}
	s := &Store{
		path: path, dir: strings.TrimSuffix(path, ".json"), opts: opts,
		accounts: map[string]bool{}, repeats: map[[sha256.Size]byte]*repeat{}, followed: map[string]*follow{},
		budgets: map[string]*budget{}, unreadable: map[string]bool{},
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		log.Printf("audit: %v", err)
	}
	s.loadAccounts()
	s.loadRetention()
	s.adopt()
	if info, err := os.Lstat(s.reservePath()); err == nil && info.Mode().IsRegular() && info.Size() >= s.opts.Reserve {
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

// validDay reports whether a text is a date: 2026-99-99 has the shape of one
// and is none.
func validDay(day string) bool {
	_, err := time.Parse("2006-01-02", day)
	return err == nil
}

// openFile opens a file of the log, which is a regular file and nothing else:
// not a link to one elsewhere, not a pipe that would never be read to its end.
func openFile(path string, flag int) (*os.File, error) {
	before, err := os.Lstat(path)
	if err == nil && !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	f, err := os.OpenFile(path, flag, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && (!info.Mode().IsRegular() || before != nil && !os.SameFile(before, info)) {
		err = fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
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
		if m := segmentName.FindStringSubmatch(n.Name()); m != nil && validDay(m[1]) && n.Type().IsRegular() {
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
	// A limit is shown for a minute after it last refused something: under
	// load there is room for an entry, and none, many times a second.
	now := s.opts.Now()
	u := Usage{Bytes: s.used, Unreadable: len(s.unreadable)}
	u.Ceiling = s.over(now) || now.Sub(s.refused) < time.Minute
	u.Apart = s.overApart(now) || now.Sub(s.refusedApart) < time.Minute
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
	s.check(now.UTC())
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
	f, err := openFile(s.reservePath(), os.O_WRONLY)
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
	f, err := openFile(s.reservePath(), os.O_CREATE|os.O_TRUNC|os.O_WRONLY)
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
// What was done is written at once, as an entry of its own, and is on the
// disk when Record returns. Nothing that succeeded is counted or kept for
// later. The disk is waited for after the log is let go of: a slow one holds
// up who is waiting for this entry, not who reads the log or writes the next.
//
// What was refused or failed changed nothing, and can be sent as often as
// whoever sends it likes. One the same as one just written is counted
// instead, and a refusal past what one account is written in a minute is
// counted too, under what it was about: see window and maxRefusals. A test
// that reached out and failed is not among those: see VerbTest. One that was
// refused before it did (a role, the budget, a full volume, a form that is not
// valid) is a refusal like any other.
//
// What is written is cut to what an entry may hold, whatever the request
// carried: see limit.
func (s *Store) Record(e Entry) {
	s.mu.Lock()
	s.record(e)
	var f *os.File
	if s.unsynced && s.file != nil {
		f, s.unsynced = s.file, false
	}
	s.mu.Unlock()
	if f == nil {
		return
	}
	// A file that was closed meanwhile was put on disk by what closed it.
	if err := s.opts.sync(f); err != nil && !errors.Is(err, os.ErrClosed) {
		log.Printf("audit: %v", err)
		s.mu.Lock()
		s.fault, s.faultAt = err, s.opts.Now()
		s.mu.Unlock()
	}
}

func (s *Store) record(e Entry) {
	now := s.opts.Now().UTC()
	if e.Reserved {
		// What was set aside for it is given back; what it takes is charged
		// when it is written.
		s.giveBack(e.User, e.Apart, now)
	}
	s.sweep(now)
	limit(&e)

	e.ID, e.Time, e.Count, e.Until = "", "", 0, ""
	if !e.failed() {
		s.write(e, now)
		return
	}
	same, _ := json.Marshal(e)
	key := sha256.Sum256(same)
	if r, ok := s.repeats[key]; ok {
		if r.count == 0 {
			r.first = now
		}
		r.count, r.last = r.count+1, now
		return
	}
	if e.Outbound {
		// It did something, though it failed: a bind to the directory, a
		// connection out. Each different one is written, and what keeps them
		// from filling the log is what keeps changes from it: see Reserve.
		s.remember(key, e, now)
		s.write(e, now)
		return
	}
	who := []string{"account " + e.User}
	if e.Kind == KindSession {
		// A sign-in that failed has no account, only where it came from,
		// and that can be made up where a proxy's word is taken for it.
		who = []string{"address " + e.IP, everyAddress}
	}
	var over *follow
	overKey := ""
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
			over, overKey = f, key
		}
	}
	if over != nil {
		if over.count == 0 {
			over.entry, over.first = e, now
		}
		over.count, over.last = over.count+1, now
		// A sign-in is counted under the account it was for; what an account
		// was refused, under what it tried.
		name, max := e.Action, maxNamed
		if e.Kind == KindSession || overKey == theRest {
			name = e.User
		}
		if overKey == everyAddress || overKey == theRest {
			max = maxNamedByAll
		}
		over.note(name, e.IP, max)
		return
	}
	for _, key := range who {
		s.followed[key].written++
	}
	s.remember(key, e, now)
	s.write(e, now)
}

// remember keeps a refusal that is about to be written, so that the same one
// again is counted.
func (s *Store) remember(key [sha256.Size]byte, e Entry, now time.Time) {
	if len(s.repeats) >= maxFollowed {
		// What was refused goes on being counted as it was.
		s.sweepOlder(now.Add(time.Hour), false)
	}
	s.repeats[key] = &repeat{entry: e, since: now}
}

// ErrBudget is why an account's next change is refused: see Reserve.
var ErrBudget = errors.New("this account has written more to the audit log than one account may in so short a time")

// ErrCeiling is why any account's next change is refused: all of them together
// have written more than the log takes in so short a time.
var ErrCeiling = errors.New("more has been written to the audit log, by all accounts together, than it takes in so short a time")

// ErrApart is why an administrator's deleting a user, or setting a user's role
// or password, is refused: administrators together have written more of these
// than the log takes in so short a time.
var ErrApart = errors.New("more users have been deleted or given a role or a password than the audit log takes in so short a time")

// Reserve sets aside, for a request that is about to be carried out, the room
// its entry may take: of what the account may add to the log, and of what all
// accounts together may. It is asked before something is done that would be
// written down, as Ready is, and refuses with ErrBudget or ErrCeiling when
// there is not room for one more entry. Because the room is taken here and not
// when the entry is written, requests under way at once cannot together write
// more than there is: the two limits are never passed by what is refused at
// them. The entry gives back what it did not use: see Entry.Reserved.
//
// apart is for what is not refused at the ceiling of all accounts: an
// administrator taking an account away. It has room of its own, apartBurst,
// which all administrators share and which nothing else is written from, and
// is refused with ErrApart when that is used up. So what is written on top of
// the ceiling by these has a limit too, however many administrators there
// are and whoever made them. What is never refused at all (a quarantine, a
// sign-in) takes from the room that is left under the ceiling, and where none
// is left it is not owed afterwards.
//
// The first time either limit is found reached, the log says so in an entry
// of its own that names the accounts that wrote the most, and so does
// Sentinel's own log. It says so again only after the log has had some
// minutes of room in between.
func (s *Store) Reserve(user string, apart bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opts.Now()
	b := s.budgetOf(user, now)
	if b.left < maxLine {
		return ErrBudget
	}
	if apart {
		if s.overApart(now) {
			if !s.heldApart {
				s.heldApart = true
				log.Printf("audit: %v; these are refused until there is room again", ErrApart)
				s.write(Entry{
					User: system, Action: ActionCeiling, Kind: KindLog, Status: 429,
					Reason:  fmt.Sprintf("administrators together wrote more than %d MiB of entries, in so short a time, by deleting users and setting their roles and passwords; these are refused until there is room again", apartBurst>>20),
					Changes: s.writers(now),
				}, now.UTC())
			}
			s.refusedApart = now
			return ErrApart
		}
		b.left -= maxLine
		s.apart.left -= maxLine
		return nil
	}
	if s.over(now) {
		if !s.held {
			s.held = true
			log.Printf("audit: %v; changes are refused until there is room again", ErrCeiling)
			s.write(Entry{
				User: system, Action: ActionCeiling, Kind: KindLog, Status: 429,
				Reason:  fmt.Sprintf("all accounts together wrote more than %d MiB of entries in so short a time; changes are refused until there is room again, except to quarantine and release a pod", ceilingBurst>>20),
				Changes: s.writers(now),
			}, now.UTC())
		}
		s.refused = now
		return ErrCeiling
	}
	b.left -= maxLine
	s.all.left -= maxLine
	return nil
}

// budgetOf is what an account may still add, as of now.
func (s *Store) budgetOf(user string, now time.Time) *budget {
	b := s.budgets[user]
	if b == nil {
		b = &budget{left: budgetBurst, at: now}
		s.budgets[user] = b
	}
	refill(b, now, budgetBurst, budgetPerMinute)
	if s.all.at.IsZero() {
		s.all = budget{left: ceilingBurst, at: now}
	}
	refill(&s.all, now, ceilingBurst, ceilingPerMinute)
	if s.apart.at.IsZero() {
		s.apart = budget{left: apartBurst, at: now}
	}
	refill(&s.apart, now, apartBurst, apartPerMinute)
	return b
}

// over reports whether the ceiling of all accounts is reached: there is not
// room under it for one more entry.
func (s *Store) over(now time.Time) bool {
	return !s.all.at.IsZero() && refill(&s.all, now, ceilingBurst, ceilingPerMinute) < maxLine
}

// overApart is over for what the ceiling does not refuse.
func (s *Store) overApart(now time.Time) bool {
	return !s.apart.at.IsZero() && refill(&s.apart, now, apartBurst, apartPerMinute) < maxLine
}

// writers are the accounts that have written the most of late, and how much
// of their own budget each has used.
func (s *Store) writers(now time.Time) []Change {
	type writer struct {
		name string
		used float64
	}
	var all []writer
	for name, b := range s.budgets {
		if used := budgetBurst - refill(b, now, budgetBurst, budgetPerMinute); used > 0 {
			all = append(all, writer{name, used})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].used != all[j].used {
			return all[i].used > all[j].used
		}
		return all[i].name < all[j].name
	})
	if len(all) > maxNamed {
		all = all[:maxNamed]
	}
	out := make([]Change, 0, len(all))
	for _, w := range all {
		text := fmt.Sprintf("%.1f MiB of entries not yet made up for", w.used/(1<<20))
		out = append(out, Change{Path: Limit(w.name, 96), After: &text})
	}
	return out
}

func refill(b *budget, now time.Time, burst, perMinute float64) float64 {
	if d := now.Sub(b.at); d > 0 {
		b.left = min(burst, b.left+d.Minutes()*perMinute)
		b.at = now
	}
	return b.left
}

// charge takes what an entry was written with from the account's budget and
// from the room it was set aside of.
func (s *Store) charge(user string, apart bool, n int, now time.Time) {
	s.budgetOf(user, now).left -= float64(n)
	if apart {
		s.apart.left = max(0, s.apart.left-float64(n))
		return
	}
	s.all.left = max(0, s.all.left-float64(n))
}

// giveBack returns what Reserve set aside.
func (s *Store) giveBack(user string, apart bool, now time.Time) {
	s.budgetOf(user, now).left += maxLine
	if apart {
		s.apart.left += maxLine
		return
	}
	s.all.left += maxLine
}

// Keep does, every few seconds until ctx is done, what otherwise waits for
// the next entry: it writes what was counted once its minute is over, and
// finds out whether the log can be written.
func (s *Store) Keep(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	var expired time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if now := s.opts.Now(); now.Sub(expired) >= time.Hour {
				expired = now
				s.Expire()
			}
			s.mu.Lock()
			s.sweep(s.opts.Now().UTC())
			_ = s.ready()
			s.mu.Unlock()
		}
	}
}

// sweep writes what was counted in the windows that are over.
func (s *Store) sweep(now time.Time) {
	if now.Sub(s.lastSweep) < time.Second {
		return
	}
	s.lastSweep = now
	s.sweepOlder(now.Add(-window), true)
	for user, b := range s.budgets {
		if refill(b, now, budgetBurst, budgetPerMinute) >= budgetBurst {
			delete(s.budgets, user)
		}
	}
	if s.held && refill(&s.all, now, ceilingBurst, ceilingPerMinute) >= ceilingBurst/4 {
		s.held = false
	}
	if s.heldApart && refill(&s.apart, now, apartBurst, apartPerMinute) >= apartBurst/4 {
		s.heldApart = false
	}
}

func (s *Store) sweepAll(now time.Time) { s.sweepOlder(now.Add(time.Hour), true) }

// sweepOlder writes what was counted since before a moment. Each is written
// into the day it happened on, like any entry: it is found by its date.
func (s *Store) sweepOlder(than time.Time, refusals bool) {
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
				Reason:  fmt.Sprintf("more than %d different refused requests in a minute", f.limit),
				Changes: f.summary(),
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
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Flush writes what has been counted and not yet written. It is for when
// Sentinel stops.
func (s *Store) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepAll(s.opts.Now().UTC())
}

// write appends an entry to the file of the day it happened on.
func (s *Store) write(e Entry, at time.Time) {
	now := s.opts.Now().UTC()
	s.check(now)
	if len(s.gaps) > 0 {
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
	if err := s.open(at.Format("2006-01-02")); err != nil {
		s.missed(e, now, err)
		return
	}
	line := s.line(&e)
	if err := s.append(line); err != nil {
		s.missed(e, now, err)
		return
	}
	if !e.failed() && !s.opts.NoSync {
		s.unsynced = true
	}
	if (!e.failed() || e.Outbound) && e.User != "" && e.Kind != KindLog {
		s.charge(e.User, e.Apart, len(line), now)
	}
	if e.User != "" && !(e.Kind == KindSession && e.failed()) && e.Kind != KindLog {
		s.account(e.User)
	}
}

// check finds out whether the file being appended to is still where it was.
// One that was removed or put aside goes on taking what is written to it, and
// nothing written to it is in the log: it is let go, and the log says so.
func (s *Store) check(now time.Time) {
	if s.file == nil {
		return
	}
	name := s.day + ".jsonl"
	at, err := os.Lstat(filepath.Join(s.dir, name))
	if err == nil {
		if mine, merr := s.file.Stat(); merr == nil && os.SameFile(at, mine) {
			if mine.Size() != s.size {
				// Something else wrote to it or cut it. Where the next entry
				// starts is found out anew.
				log.Printf("audit: %s is %d bytes and was left at %d: it was changed by something other than Sentinel", name, mine.Size(), s.size)
				s.close()
				s.usedAt = time.Time{}
			}
			return
		}
	}
	log.Printf("audit: %s was removed or replaced while Sentinel was running; what it held is no longer in the log", name)
	s.close()
	s.usedAt = time.Time{}
	s.write(Entry{
		User: system, Action: ActionRemoved, Kind: KindLog, Name: name, Target: name, Status: 500,
		Reason: "the file was removed or replaced while Sentinel was running; the entries it held are no longer in the log",
	}, now)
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
	if e.Kind == KindLog {
		max = maxSummaryLine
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

// close lets the file being appended to go, with what was appended to it on
// the disk.
func (s *Store) close() {
	if s.unsynced {
		_ = s.opts.sync(s.file)
		s.unsynced = false
	}
	s.file.Close()
	s.file = nil
}

func (s *Store) open(day string) error {
	if s.file != nil && s.day == day {
		return nil
	}
	if s.file != nil {
		s.close()
	}
	f, err := openFile(filepath.Join(s.dir, day+".jsonl"), os.O_APPEND|os.O_CREATE|os.O_RDWR)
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
	day := now.Format("2006-01-02")
	if n := len(s.gaps); n == 0 || s.gaps[n-1].day != day {
		s.gaps = append(s.gaps, gap{day: day, first: now})
	}
	g := &s.gaps[len(s.gaps)-1]
	g.count, g.last, g.why = g.count+1, now, err.Error()
	e.ID = ""
	if e.Time == "" {
		e.Time = stamp(now)
	}
	if data, merr := json.Marshal(e); merr == nil {
		log.Printf("audit: not written (%v): %s", err, data)
	}
}

// closeGap writes, once the log can be written again, how many entries it is
// without: an entry for each day it was without some, in that day.
func (s *Store) closeGap() error {
	for len(s.gaps) > 0 {
		g := s.gaps[0]
		if err := s.open(g.day); err != nil {
			return err
		}
		e := Entry{
			Time: stamp(g.first), Until: stamp(g.last), Count: g.count,
			User: system, Action: ActionGap, Kind: KindLog, Status: 507,
			Reason: Limit("the audit log could not be written ("+g.why+"); what is missing was printed to Sentinel's own log", 300),
		}
		if err := s.append(s.line(&e)); err != nil {
			return err
		}
		s.gaps = s.gaps[1:]
	}
	s.fault = nil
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
	e.ResourceVersion = Limit(e.ResourceVersion, 64)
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
	f, err := openFile(s.accountsPath(), os.O_RDONLY)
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
	if f, err := openFile(s.accountsPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY); err == nil {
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
	f, err := openFile(path, os.O_RDONLY)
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
			if old, err := openFile(name, os.O_RDONLY); err == nil {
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
			if d.f, err = openFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY); err != nil {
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
		// What the version that wrote it let through is not carried over.
		for i := range e.Changes {
			c := &e.Changes[i]
			if c.Before != nil {
				c.Before = cut(Scrub(*c.Before, true))
			}
			if c.After != nil {
				c.After = cut(Scrub(*c.After, true))
			}
		}
		e.Before, e.After = Scrub(e.Before, true), Scrub(e.After, true)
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
