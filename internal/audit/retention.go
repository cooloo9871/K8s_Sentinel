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

// ActionExpiredLate is the entry that says such a removal was cut short and
// has been finished.
const ActionExpiredLate = "Removal of days finished after a restart"

func (s *Store) retentionPath() string { return filepath.Join(s.dir, "retention") }

func (s *Store) loadRetention() { s.retention = s.storedRetention() }

// Retention is for how many days a day of the log is kept; 0 is for ever.
func (s *Store) Retention() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.retention
}

// SetRetention sets it, and removes at once the days that are now too old.
// The setting is on file before anything is removed: what a removal goes by
// is what a restart will find. On a full volume it is saved in the room of
// the reserve, as an entry is, and the removal then makes room. by is the
// account that asked, written into the entry of what is removed: the entry of
// the change itself is written when the request is answered, and a removal
// can be cut short before that.
func (s *Store) SetRetention(days int, by string) error {
	if days != 0 && days < MinRetentionDays {
		return fmt.Errorf("the retention period is at least %d days, or 0 to keep the log for ever", MinRetentionDays)
	}
	err := s.saveRetention(days, by)
	if err != nil {
		s.mu.Lock()
		held := s.reserved
		if held {
			s.release()
		}
		s.mu.Unlock()
		if held {
			err = s.saveRetention(days, by)
		}
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.retention = days
	s.mu.Unlock()
	s.expire(by)
	return nil
}

// saveRetention writes the period and, on a second line, who set it: a
// removal that is done later, by the hour or after a restart, names them too.
func (s *Store) saveRetention(days int, by string) error {
	tmp := s.retentionPath() + ".tmp"
	by = strings.NewReplacer("\n", " ", "\r", " ").Replace(by)
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(days)+"\n"+by+"\n"), 0600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, s.retentionPath())
}

// Readers tells the log whom to ask, when days are removed, who has not read
// them yet: the entry of the removal names them.
func (s *Store) Readers(notRead func(before string) []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readers = notRead
}

// removingPath is where a removal that is under way says up to which day it
// removes. It is written after the entry of the removal and before the first
// file goes, and taken away after the last: found at start, the removal was
// cut short, and is finished. Its entry is in the log already.
func (s *Store) removingPath() string { return filepath.Join(s.dir, "removing") }

// finishRemoval finishes a removal that Sentinel was stopped in the middle
// of. The days it removes were named, with how many entries they held, by the
// entry written before the first of them went.
func (s *Store) finishRemoval() {
	data, err := os.ReadFile(s.removingPath())
	if err != nil {
		return
	}
	oldest := strings.TrimSpace(string(data))
	if _, err := time.Parse("2006-01-02", oldest); err != nil {
		os.Remove(s.removingPath())
		return
	}
	if days, _ := s.stored(); days == 0 {
		// The setting on file says for ever: nothing more goes.
		os.Remove(s.removingPath())
		log.Printf("audit: a removal of the days before %s was cut short, and the retention period on file is for ever: it is not finished", oldest)
		return
	}
	files := 0
	for _, g := range s.segments() {
		if g.day < oldest && os.Remove(filepath.Join(s.dir, g.name())) == nil {
			files++
		}
	}
	os.Remove(s.removingPath())
	log.Printf("audit: a removal of the days before %s was cut short; it is finished now, %d more files removed", oldest, files)
	text := func(v string) *string { return &v }
	s.mu.Lock()
	defer s.mu.Unlock()
	s.usedAt = time.Time{}
	s.write(Entry{
		User: system, Action: ActionExpiredLate, Kind: KindLog, Verb: "Delete", Name: "before " + oldest, Target: "before " + oldest, Status: 200,
		Reason:  "Sentinel was stopped while it removed these days; the entry before this one that says which days were removed counts all of them",
		Changes: []Change{{Path: "files", Before: text(strconv.Itoa(files))}},
	}, s.opts.Now().UTC())
}

// Expire removes the days that are older than the retention period, whole
// files of days that are over.
func (s *Store) Expire() { s.expire("") }

// expire writes down which days go and how many entries they hold, and only
// then removes them: a removal that is cut short has its entry. It goes by
// the period on file, not the one in memory: nothing is removed while the
// file says for ever.
func (s *Store) expire(by string) {
	s.removal.Lock()
	defer s.removal.Unlock()
	s.finishRemoval()
	s.mu.Lock()
	days, now, readers := s.retention, s.opts.Now().UTC(), s.readers
	s.mu.Unlock()
	stored, setter := s.stored()
	if days == 0 || days < MinRetentionDays || stored != days {
		return
	}
	if by == "" {
		by = setter
	}
	oldest := now.AddDate(0, 0, -days).Format("2006-01-02")
	var going []segment
	var first, last string
	entries := 0
	for _, g := range s.segments() { // newest first
		if g.day >= oldest {
			continue
		}
		going = append(going, g)
		if last == "" {
			last = g.day
		}
		first = g.day
		entries += countLines(filepath.Join(s.dir, g.name()))
	}
	if len(going) == 0 {
		return
	}
	span := first
	if last != first {
		span = first + " to " + last
	}
	text := func(v string) *string { return &v }
	changes := []Change{
		{Path: "days", Before: text(span)},
		{Path: "files", Before: text(strconv.Itoa(len(going)))},
		{Path: "entries", Before: text(strconv.Itoa(entries))},
		{Path: "retentionDays", After: text(strconv.Itoa(days))},
	}
	if by != "" {
		changes = append(changes, Change{Path: "setBy", After: text(by)})
	}
	if readers != nil {
		if behind := readers(oldest); len(behind) > 0 {
			changes = append(changes, Change{Path: "notSentTo", Before: text(strings.Join(behind, ", "))})
		}
	}
	missed := func() (n int) {
		for _, g := range s.gaps {
			n += g.count
		}
		return n
	}
	s.mu.Lock()
	before := missed()
	s.write(Entry{
		User: system, Action: ActionExpired, Kind: KindLog, Verb: "Delete", Name: span, Target: span, Status: 200,
		Changes: changes,
	}, s.opts.Now().UTC())
	wrote := missed() == before
	s.mu.Unlock()
	if !wrote {
		// Not without its entry. On a full volume the entry is written in the
		// room of the reserve; when that is gone too, room has to be made
		// some other way first.
		log.Printf("audit: the days %s are older than the retention period and stay: the entry that says they are removed could not be written", span)
		return
	}
	if err := os.WriteFile(s.removingPath(), []byte(oldest+"\n"), 0600); err != nil {
		// The file is a few bytes, and there may be no room for them: that
		// is what the removal is for. The entry is written; the removal
		// goes on, and one that is cut short is done again by the next.
		log.Printf("audit: %v; the removal goes on without it", err)
	}
	for _, g := range going {
		if err := os.Remove(filepath.Join(s.dir, g.name())); err != nil {
			log.Printf("audit: %s is older than the retention period and could not be removed: %v", g.name(), err)
		}
	}
	os.Remove(s.removingPath())
	s.mu.Lock()
	s.usedAt = time.Time{}
	s.mu.Unlock()
}

// storedRetention is the period as the file has it now.
func (s *Store) storedRetention() int {
	days, _ := s.stored()
	return days
}

// stored is the period as the file has it now, and who set it.
func (s *Store) stored() (days int, by string) {
	data, err := os.ReadFile(s.retentionPath())
	if err != nil {
		return 0, ""
	}
	first, rest, _ := strings.Cut(string(data), "\n")
	days, err = strconv.Atoi(strings.TrimSpace(first))
	if err != nil || days < MinRetentionDays {
		return 0, ""
	}
	return days, strings.TrimSpace(rest)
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
