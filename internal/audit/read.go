package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Query is what a list of entries is asked for: which ones, how many, and
// from where on.
type Query struct {
	// Any of these; none means all. An account is named exactly.
	Users, Kinds, Verbs, Namespaces []string
	// "ok" for what succeeded, "failed" for what was refused or failed.
	Result string
	// Not before From, and before To. Zero means no bound.
	From, To time.Time
	// Text that the account, the action or the target contains, whatever its
	// case.
	Search string
	Limit  int
	// Where the list before this one ended; empty for the newest.
	Cursor string
}

// Page is some entries, newest first, and where the next ones start: empty
// when there are no more. A page can hold fewer than were asked for, or none,
// and still have a next: the search stops after so much reading, and goes on
// from there when asked.
type Page struct {
	Entries []Entry `json:"entries"`
	Next    string  `json:"next,omitempty"`
}

// How much one request reads before it answers with what it has.
const (
	scanBytes = 256 << 20
	scanTime  = 2 * time.Second
	chunk     = 256 << 10
)

// What follows in a line is only in the detail: see Entry.
var detailStarts = [][]byte{[]byte(`,"changes":[`), []byte(`,"before":"`), []byte(`,"after":"`)}

// head is the start of a line, up to what only the detail shows, as an entry
// of its own. It keeps a list from reading the changes of every entry it
// passes.
func head(line []byte) []byte {
	cut := -1
	for _, d := range detailStarts {
		if i := bytes.Index(line, d); i >= 0 && (cut < 0 || i < cut) {
			cut = i
		}
	}
	if cut < 0 {
		return line
	}
	out := make([]byte, 0, cut+1)
	return append(append(out, line[:cut]...), '}')
}

// matcher is a query made ready to be put to many lines.
type matcher struct {
	q        Query
	search   string
	needle   []byte // lower case; nil when the line cannot be asked before it is read
	user     []byte
	from, to string
}

func (q Query) matcher() *matcher {
	m := &matcher{q: q, search: strings.ToLower(strings.TrimSpace(q.Search))}
	if m.search != "" {
		ascii := true
		for i := 0; i < len(m.search); i++ {
			if c := m.search[i]; c < 0x20 || c > 0x7e || strings.IndexByte(`"\<>&`, c) >= 0 {
				ascii = false
			}
		}
		if ascii {
			m.needle = []byte(m.search)
		}
	}
	if len(q.Users) == 1 {
		name, _ := json.Marshal(q.Users[0])
		m.user = append([]byte(`"user":`), name...)
	}
	if !q.From.IsZero() {
		m.from = stamp(q.From)
	}
	if !q.To.IsZero() {
		m.to = stamp(q.To)
	}
	return m
}

func oneOf(list []string, v string) bool {
	if len(list) == 0 {
		return true
	}
	for _, l := range list {
		if l == v {
			return true
		}
	}
	return false
}

// match reads a line as far as a list shows it, and says whether it is asked
// for.
func (m *matcher) match(line []byte) (Entry, bool) {
	var e Entry
	// A line cut short by a stop mid-write is not an entry.
	if len(line) == 0 || line[len(line)-1] != '}' {
		return e, false
	}
	h := head(line)
	if m.user != nil && !bytes.Contains(h, m.user) {
		return e, false
	}
	if m.needle != nil && !containsFold(h, m.needle) {
		return e, false
	}
	if json.Unmarshal(h, &e) != nil || e.ID == "" {
		return e, false
	}
	q := m.q
	switch {
	case !oneOf(q.Users, e.User),
		!oneOf(q.Kinds, e.Kind), !oneOf(q.Verbs, e.Verb), !oneOf(q.Namespaces, e.Namespace),
		q.Result == "ok" && e.failed(), q.Result == "failed" && !e.failed(),
		m.from != "" && e.Time < m.from, m.to != "" && e.Time >= m.to:
		return e, false
	}
	if m.search != "" {
		found := false
		for _, text := range []string{e.User, e.Action, e.Target, e.Namespace, e.Name} {
			found = found || strings.Contains(strings.ToLower(text), m.search)
		}
		if !found {
			return e, false
		}
	}
	return e, true
}

// containsFold reports whether b holds the lower-case ASCII text, whatever
// b's case.
func containsFold(b, lower []byte) bool {
	n := len(lower)
	if n == 0 {
		return true
	}
	first := lower[0]
	for i := 0; i+n <= len(b); i++ {
		c := b[i]
		if c != first && c|0x20 != first {
			continue
		}
		j := 1
		for ; j < n; j++ {
			c := b[i+j]
			if 'A' <= c && c <= 'Z' {
				c |= 0x20
			}
			if c != lower[j] {
				break
			}
		}
		if j == n {
			return true
		}
	}
	return false
}

// scan puts to fn the entries that match a query, newest first, from a cursor
// on, until fn says stop or, when bounded, the request has read enough. It
// returns a cursor for what is older than where it stopped; "" at the end of
// the log. whole says whether fn is given an entry whole or as a list shows
// it.
func (s *Store) scan(q Query, whole bool, bounded bool, fn func(Entry) bool) string {
	m := q.matcher()
	s.mu.Lock()
	s.sweep(s.opts.Now().UTC())
	today, size := s.day, s.size
	s.mu.Unlock()

	at, offset := segment{}, int64(-1)
	if name, off, ok := strings.Cut(q.Cursor, "@"); ok {
		if sm := segmentName.FindStringSubmatch(name); sm != nil {
			at = segment{day: sm[1], old: sm[2] != ""}
			offset, _ = strconv.ParseInt(off, 10, 64)
		}
	}
	fromDay, toDay := "", ""
	if !q.From.IsZero() {
		fromDay = q.From.UTC().Format("2006-01-02")
	}
	if !q.To.IsZero() {
		toDay = q.To.UTC().Format("2006-01-02")
	}
	started, read := time.Now(), int64(0)
	for _, g := range s.segments() {
		// What an earlier version wrote on a day is dated by the entry, which
		// the day was taken from; what this one wrote can be a minute older
		// than its day, when it was counted first (see Record).
		if toDay != "" && g.day > toDay && !(g.day == nextDay(toDay)) {
			continue
		}
		if fromDay != "" && g.day < fromDay {
			break
		}
		end := int64(-1)
		if at.day != "" {
			if g.day > at.day || (g.day == at.day && !g.old && at.old) {
				continue
			}
			if g == at {
				end = offset
			}
		}
		f, err := os.Open(filepath.Join(s.dir, g.name()))
		if err != nil {
			continue
		}
		if end < 0 {
			if info, err := f.Stat(); err == nil {
				end = info.Size()
			}
			// A line being written now is not read half.
			if !g.old && g.day == today && size < end {
				end = size
			}
		}
		stop, more := "", false
		backward(f, end, func(line []byte, off int64) bool {
			read += int64(len(line))
			var e Entry
			ok := false
			if e, ok = m.match(line); ok && whole {
				ok = json.Unmarshal(line, &e) == nil
			}
			if ok && !fn(e) {
				stop, more = g.name()+"@"+strconv.FormatInt(off, 10), true
				return false
			}
			if bounded && (read > scanBytes || time.Since(started) > scanTime) {
				stop, more = g.name()+"@"+strconv.FormatInt(off, 10), true
				return false
			}
			return true
		})
		f.Close()
		if more {
			return stop
		}
	}
	return ""
}

func nextDay(day string) string {
	t, err := time.Parse("2006-01-02", day)
	if err != nil {
		return ""
	}
	return t.AddDate(0, 0, 1).Format("2006-01-02")
}

// backward puts to fn the lines of a file that end before a byte, last first,
// with where each starts, until fn says stop.
func backward(f *os.File, end int64, fn func(line []byte, off int64) bool) {
	var tail []byte // the start of a line whose end has been read
	for hi := end; hi > 0; {
		lo := hi - chunk
		if lo < 0 {
			lo = 0
		}
		buf := make([]byte, hi-lo, int(hi-lo)+len(tail))
		if _, err := f.ReadAt(buf, lo); err != nil {
			return
		}
		buf = append(buf, tail...)
		tail = nil
		for stop := len(buf); ; {
			e := stop
			if e > 0 && buf[e-1] == '\n' {
				e--
			}
			i := bytes.LastIndexByte(buf[:e], '\n')
			if i < 0 && lo > 0 {
				// The line starts before what has been read.
				tail = append(tail, buf[:stop]...)
				break
			}
			if e > i+1 && !fn(buf[i+1:e], lo+int64(i+1)) {
				return
			}
			if i < 0 {
				break
			}
			stop = i + 1
		}
		hi = lo
	}
}

// Page returns a page of the log, newest first, as a list shows it: without
// what an entry changed.
func (s *Store) Page(q Query) Page {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	p := Page{Entries: []Entry{}}
	p.Next = s.scan(q, false, true, func(e Entry) bool {
		p.Entries = append(p.Entries, e)
		return len(p.Entries) < q.Limit
	})
	return p
}

// Each puts every entry that matches a query to fn, whole, newest first, until
// fn says stop. It is for an export, which is as long as the log.
func (s *Store) Each(q Query, fn func(Entry) bool) {
	q.Cursor = ""
	s.scan(q, true, false, fn)
}

// Get returns one entry in full. Its ID says where it is.
func (s *Store) Get(id string) (Entry, bool) {
	if len(id) < 10 || len(id) > 64 || !segmentName.MatchString(id[:10]+".jsonl") {
		return Entry{}, false
	}
	s.mu.Lock()
	s.sweep(s.opts.Now().UTC())
	s.mu.Unlock()
	day := id[:10]
	prefix := append([]byte(`{"id":`), mustJSON(id)...)
	if i := strings.LastIndexByte(id, '-'); i >= 0 {
		if off, err := strconv.ParseInt(id[i+1:], 10, 64); err == nil && off >= 0 {
			if f, err := os.Open(filepath.Join(s.dir, day+".jsonl")); err == nil {
				defer f.Close()
				buf := make([]byte, maxLine+1)
				n, _ := f.ReadAt(buf, off)
				if line, _, ok := bytes.Cut(buf[:n], []byte("\n")); ok && bytes.HasPrefix(line, prefix) {
					var e Entry
					if json.Unmarshal(line, &e) == nil && e.ID == id {
						return e, true
					}
				}
			}
		}
	}
	// One that an earlier version wrote: its ID is not a place. The entry's
	// day is where it is looked for.
	for _, name := range []string{day + ".old.jsonl", day + ".jsonl"} {
		f, err := os.Open(filepath.Join(s.dir, name))
		if err != nil {
			continue
		}
		var found *Entry
		forward(f, func(line []byte) {
			if found == nil && bytes.HasPrefix(line, prefix) {
				var e Entry
				if json.Unmarshal(line, &e) == nil && e.ID == id {
					found = &e
				}
			}
		})
		f.Close()
		if found != nil {
			return *found, true
		}
	}
	return Entry{}, false
}

func mustJSON(v any) []byte {
	data, _ := json.Marshal(v)
	return data
}

// List is the whole log, newest first, as a list shows it. It is as long as
// the log, which is what a test wants and a request must not have: Page is
// what a request is answered with.
func (s *Store) List() []Entry {
	out := []Entry{}
	s.scan(Query{}, false, false, func(e Entry) bool {
		out = append(out, e)
		return true
	})
	return out
}
