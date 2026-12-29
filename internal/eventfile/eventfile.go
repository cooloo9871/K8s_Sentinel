// Package eventfile reads and writes the file an events list is kept in: one
// JSON object, {"events":[...],"retention":{...}}, as every version has written
// it. It is read and written an event at a time. Encoding the whole list in
// one piece, and reading the whole file before decoding it, took twice the
// file in memory on every write and at every start.
package eventfile

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
)

var errNotAnEventsFile = errors.New("not an events file")

// Read returns the events of the file at path and fills in retention where the
// file has one. A file that cannot be read to its end gives no events.
func Read[E any](path string, retention any) ([]E, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(bufio.NewReaderSize(f, 64<<10))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errNotAnEventsFile
	}
	var events []E
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch key {
		case "events":
			t, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if t == nil {
				continue // "events": null
			}
			if t != json.Delim('[') {
				return nil, errNotAnEventsFile
			}
			for dec.More() {
				var e E
				if err := dec.Decode(&e); err != nil {
					return nil, err
				}
				events = append(events, e)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
		case "retention":
			if retention == nil {
				retention = new(json.RawMessage)
			}
			if err := dec.Decode(retention); err != nil {
				return nil, err
			}
		default:
			var skipped json.RawMessage
			if err := dec.Decode(&skipped); err != nil {
				return nil, err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errNotAnEventsFile
	}
	return events, nil
}

// Write replaces the file at path with these events and this retention. It is
// written beside the file and renamed over it, so a reader finds either the
// list as it was or the list as it is.
func Write[E any](path string, events []E, retention any) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 64<<10)
	enc := json.NewEncoder(w)
	w.WriteString(`{"events":[`)
	for i := range events {
		if i > 0 {
			w.WriteByte(',')
		}
		if err = enc.Encode(&events[i]); err != nil {
			break
		}
	}
	if err == nil {
		w.WriteString(`],"retention":`)
		err = enc.Encode(retention)
	}
	if err == nil {
		w.WriteByte('}')
		err = w.Flush()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
