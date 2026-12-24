package audit

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Pos is a place in the log: a day, and a byte in that day's file. It is
// where an entry starts, or where the next one will.
type Pos struct {
	Day string `json:"day"`
	Off int64  `json:"off"`
}

// A day's file takes entries for a little after the day is over: what was
// counted in its last minute is written when that minute ends, into the day it
// happened on. Whoever reads the log in order waits this long before leaving a
// day for the next.
const closes = 2 * window

// End is where the next entry will be written.
func (s *Store) End() Pos {
	s.mu.Lock()
	defer s.mu.Unlock()
	day := s.opts.Now().UTC().Format("2006-01-02")
	if s.file != nil && s.day == day {
		return Pos{day, s.size}
	}
	if info, err := os.Lstat(filepath.Join(s.dir, day+".jsonl")); err == nil {
		return Pos{day, info.Size()}
	}
	return Pos{day, 0}
}

// ActionPassed is the entry that says a line of the log was not sent on.
const ActionPassed = "Line passed over, not an entry"

// Next is the entry at a place in the log, as it is on file, and the place
// after it. There is none when everything written so far comes before the
// place. A day that is no longer on file is passed over. So is a line that is
// not an entry, and what a day that is over ends with when that is half a
// line: nothing will end it now, and whoever reads on must not wait there for
// good. Each is written down once. Entries an earlier version wrote are not
// read: they were there before anything could ask for what comes next.
func (s *Store) Next(p Pos) (line []byte, e Entry, next Pos, ok bool) {
	now := s.opts.Now().UTC()
	today := now.Format("2006-01-02")
	if p.Day > today {
		// The clock was set back, or the place is not one of this log: what
		// is written now is before it, and would never be reached.
		log.Printf("audit: a place in %s is after today, %s; reading goes on from now", p.Day, today)
		p = s.End()
	}
	for {
		day, err := time.Parse("2006-01-02", p.Day)
		over := err != nil || !now.Before(day.Add(24*time.Hour+closes))
		if f, err := openFile(filepath.Join(s.dir, p.Day+".jsonl"), os.O_RDONLY); err == nil {
			buf := make([]byte, maxLine+1)
			n, _ := f.ReadAt(buf, p.Off)
			f.Close()
			if at := bytes.IndexByte(buf[:n], '\n'); at >= 0 {
				from := p
				line, p.Off = bytes.TrimSpace(buf[:at]), p.Off+int64(at)+1
				if len(line) > 0 && json.Unmarshal(line, &e) == nil {
					return line, e, p, true
				}
				if len(line) > 0 {
					s.passed(from, at, "it cannot be read as an entry")
				}
				continue
			}
			if n == len(buf) {
				// Longer than an entry is: not one Sentinel wrote.
				s.passed(p, n, "it is longer than an entry")
				p.Off += int64(n)
				continue
			}
			if n > 0 && !over {
				// A line that is being written, or one cut short that the
				// next write will end.
				return nil, Entry{}, p, false
			}
			if n > 0 {
				s.passed(p, n, "the day ends with it and it has no end")
				p.Off += int64(n)
			}
		}
		// Nothing more in that day: on to the next there is, once the day
		// takes no more. Never to a day after today: a file with such a
		// name is not one the log writes to.
		if !over {
			return nil, Entry{}, p, false
		}
		later := ""
		for _, g := range s.segments() {
			if !g.old && g.day > p.Day && g.day <= today {
				later = g.day
			}
		}
		if later == "" {
			return nil, Entry{}, p, false
		}
		p = Pos{later, 0}
	}
}

// passed writes down, once, that a line was not sent on.
func (s *Store) passed(at Pos, length int, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.passedOver[at] {
		return
	}
	if s.passedOver == nil {
		s.passedOver = map[Pos]bool{}
	}
	s.passedOver[at] = true
	log.Printf("audit: %d bytes at %d of %s.jsonl are not sent on: %s", length, at.Off, at.Day, why)
	text := func(v string) *string { return &v }
	s.write(Entry{
		User: system, Action: ActionPassed, Kind: KindLog, Name: at.Day, Target: at.Day, Status: 500,
		Reason: "a line of the log is not sent on to syslog: " + why,
		Changes: []Change{
			{Path: "day", Before: text(at.Day)},
			{Path: "offset", Before: text(strconv.FormatInt(at.Off, 10))},
			{Path: "bytes", Before: text(strconv.Itoa(length))},
		},
	}, s.opts.Now().UTC())
}
