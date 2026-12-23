package audit

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// MinRetentionDays is the shortest the log may be told to keep a day for.
const MinRetentionDays = 180

// ActionExpired is the entry that says which days the retention period took.
const ActionExpired = "Days removed, older than the retention period"

func (s *Store) retentionPath() string { return filepath.Join(s.dir, "retention") }

func (s *Store) loadRetention() {
	data, err := os.ReadFile(s.retentionPath())
	if err != nil {
		return
	}
	if days, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && days >= MinRetentionDays {
		s.retention = days
	}
}

// Retention is for how many days a day of the log is kept; 0 is for ever.
func (s *Store) Retention() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.retention
}

// SetRetention sets it, and removes at once the days that are now too old:
// on a full volume that is what makes room. When no day was old enough and
// the volume is full, the setting is saved in the room of the reserve, as an
// entry is.
func (s *Store) SetRetention(days int) error {
	if days != 0 && days < MinRetentionDays {
		return fmt.Errorf("the retention period is at least %d days, or 0 to keep the log for ever", MinRetentionDays)
	}
	s.mu.Lock()
	s.retention = days
	s.mu.Unlock()
	s.Expire()
	err := s.saveRetention(days)
	if err != nil {
		s.mu.Lock()
		held := s.reserved
		if held {
			s.release()
		}
		s.mu.Unlock()
		if held {
			err = s.saveRetention(days)
		}
	}
	return err
}

func (s *Store) saveRetention(days int) error {
	tmp := s.retentionPath() + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(days)+"\n"), 0600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, s.retentionPath())
}

// Expire removes the days that are older than the retention period, whole
// files of days that are over, and writes down which and how many entries
// they held.
func (s *Store) Expire() {
	s.mu.Lock()
	days, now := s.retention, s.opts.Now().UTC()
	s.mu.Unlock()
	if days == 0 {
		return
	}
	oldest := now.AddDate(0, 0, -days).Format("2006-01-02")
	var first, last string
	var files, entries int
	for _, g := range s.segments() { // newest first
		if g.day >= oldest {
			continue
		}
		path := filepath.Join(s.dir, g.name())
		n := countLines(path)
		if err := os.Remove(path); err != nil {
			log.Printf("audit: %s is older than the retention period and could not be removed: %v", g.name(), err)
			continue
		}
		if last == "" {
			last = g.day
		}
		first = g.day
		files++
		entries += n
	}
	if files == 0 {
		return
	}
	span := first
	if last != first {
		span = first + " to " + last
	}
	text := func(v string) *string { return &v }
	s.mu.Lock()
	defer s.mu.Unlock()
	s.usedAt = time.Time{}
	s.write(Entry{
		User: system, Action: ActionExpired, Kind: KindLog, Verb: "Delete", Name: span, Target: span, Status: 200,
		Changes: []Change{
			{Path: "days", Before: text(span)},
			{Path: "files", Before: text(strconv.Itoa(files))},
			{Path: "entries", Before: text(strconv.Itoa(entries))},
			{Path: "retentionDays", After: text(strconv.Itoa(days))},
		},
	}, s.opts.Now().UTC())
}

// countLines is how many entries a day's file holds.
func countLines(path string) int {
	f, err := openFile(path, os.O_RDONLY)
	if err != nil {
		return 0
	}
	defer f.Close()
	buf := make([]byte, 1<<20)
	n := 0
	for {
		got, err := f.Read(buf)
		n += bytes.Count(buf[:got], []byte("\n"))
		if err == io.EOF || err != nil {
			return n
		}
	}
}
