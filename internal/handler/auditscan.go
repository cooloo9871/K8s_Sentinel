package handler

import (
	"bufio"
	"errors"
	"io"
)

var (
	errAuditBodyCutOff = errors.New("the body ends in the middle of an event or a list")
	errAuditNotEvents  = errors.New("the body is not audit events")
)

// scanAuditEvents reads the audit events out of a request body, however the
// sender batches them, and hands each to event as it is found. The
// kube-apiserver sends an EventList, with the events under "items". A log
// forwarder reading the audit log (OpenShift's, where the API server's own
// webhook is the platform's to set) sends the events themselves: as a JSON
// array, or one to a line.
//
// The body is not held: the API server puts up to 400 events in a batch and
// no limit on its bytes, and a batch was refused whole when it passed 4 MiB.
// What is in memory here is one event, up to max bytes. An event longer than
// that is passed over and its size given to tooLarge. room is asked before
// the memory for an event grows by n bytes, and is not told when the reading
// is over. An error from room or from event ends the reading and is returned.
//
// Only where one event ends and the next begins is looked for. Whether an
// event is sound is for whoever is handed it: raw is the event's bytes and is
// overwritten by the next.
func scanAuditEvents(r io.Reader, max int, room func(n int) error, event func(raw []byte) error, tooLarge func(size int)) error {
	in := bufio.NewReaderSize(r, 64<<10)
	var (
		depth       int  // of objects and lists open
		inStr, esc  bool // inside a string; after a backslash in one
		list        = -1 // the depth the events of the list being read are at
		capturing   bool // an event is being gathered
		buf         []byte
		size        int
		alone       bool   // the value at the top may be one event by itself
		str, key    []byte // in such a value: its last string, and its last key
		afterString bool
		stopped     error // room or event said to stop
	)
	keep := func(c byte) {
		if size++; len(buf) < max {
			if len(buf) == cap(buf) {
				more := cap(buf) + 4<<10 // to more than twice, up to max
				if cap(buf)+more > max {
					more = max - cap(buf)
				}
				if stopped = room(more); stopped != nil {
					return
				}
				buf = append(make([]byte, 0, cap(buf)+more), buf...)
			}
			buf = append(buf, c)
		}
	}
	done := func() {
		if size > max {
			tooLarge(size)
		} else {
			stopped = event(buf)
		}
		capturing, alone = false, false
	}
	for {
		if stopped != nil {
			return stopped
		}
		c, err := in.ReadByte()
		if err == io.EOF {
			if depth != 0 || inStr {
				return errAuditBodyCutOff
			}
			return nil
		} else if err != nil {
			return err
		}
		if capturing {
			keep(c)
		}
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr, afterString = false, true
			}
			if inStr && alone && depth == 1 && len(str) < 8 {
				str = append(str, c)
			}
			continue
		}
		if depth == 0 && c != '{' && c != '[' && c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			return errAuditNotEvents
		}
		switch c {
		case '"':
			inStr, str = true, str[:0]
		case ':':
			// The key of a member of the value at the top: "items" is where
			// an EventList has its events.
			if alone && depth == 1 && afterString {
				key = append(key[:0], str...)
			}
		case ',':
			if alone && depth == 1 {
				key = key[:0]
			}
		case '{':
			if !capturing && (depth == 0 || depth == list) {
				capturing, buf, size = true, buf[:0], 0
				keep(c)
				// At the top it may yet turn out to be a list of events.
				alone, key = depth == 0, key[:0]
			}
			depth++
		case '[':
			switch {
			case depth == 0:
				list = 1
			case alone && depth == 1 && string(key) == "items":
				// An EventList: its events are what is wanted, not itself.
				list, capturing, alone = 2, false, false
			}
			depth++
		case '}', ']':
			depth--
			switch {
			case capturing && c == '}' && (depth == 0 || depth == list):
				done()
			case c == ']' && depth == list-1:
				list = -1
			}
		}
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			afterString = false
		}
	}
}
