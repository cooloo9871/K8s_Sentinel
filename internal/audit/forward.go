package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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

// Next is the entry at a place in the log, as it is on file, and the place
// after it. There is none when everything written so far comes before the
// place. A day that is no longer on file is passed over, as is a line that is
// not an entry. Entries an earlier version wrote are not read: they were
// there before anything could ask for what comes next.
func (s *Store) Next(p Pos) (line []byte, e Entry, next Pos, ok bool) {
	for {
		if f, err := openFile(filepath.Join(s.dir, p.Day+".jsonl"), os.O_RDONLY); err == nil {
			buf := make([]byte, maxLine+1)
			n, _ := f.ReadAt(buf, p.Off)
			f.Close()
			if at := bytes.IndexByte(buf[:n], '\n'); at >= 0 {
				line, p.Off = bytes.TrimSpace(buf[:at]), p.Off+int64(at)+1
				if len(line) > 0 && json.Unmarshal(line, &e) == nil {
					return line, e, p, true
				}
				continue
			}
			if n == len(buf) {
				// Longer than an entry is: not one Sentinel wrote.
				p.Off += int64(n)
				continue
			}
			if n > 0 {
				// A line that is being written, or one cut short that the
				// next write will end.
				return nil, Entry{}, p, false
			}
		}
		// Nothing more in that day: on to the next there is, once the day
		// takes no more.
		day, err := time.Parse("2006-01-02", p.Day)
		if err != nil || s.opts.Now().UTC().Before(day.Add(24*time.Hour+closes)) {
			return nil, Entry{}, p, false
		}
		later := ""
		for _, g := range s.segments() {
			if !g.old && g.day > p.Day {
				later = g.day
			}
		}
		if later == "" {
			return nil, Entry{}, p, false
		}
		p = Pos{later, 0}
	}
}
