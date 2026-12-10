package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLogTailFollowsAppendsAndRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	write := func(name, text string) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	tail := &logTail{path: path, fromEnd: true}
	read := func() {
		t.Helper()
		if err := tail.read(func(line []byte) { got = append(got, string(line)) }); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(want ...string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	}

	// Not there yet: said, and tried again.
	if err := tail.read(func([]byte) {}); err == nil {
		t.Fatal("a log that is not there read without error")
	}

	write("audit.log", "old 1\nold 2\n")
	read()
	expect() // what was there before is not sent

	write("audit.log", "a\nb")
	read()
	expect("a") // "b" is half a line

	write("audit.log", " rest\n")
	read()
	expect("a", "b rest")

	// Rotated: the last lines of the old file, then the new one from its start.
	write("audit.log", "last of old\n")
	if err := os.Rename(path, filepath.Join(dir, "audit-1.log")); err != nil {
		t.Fatal(err)
	}
	write("audit.log", "first of new\n")
	read()
	expect("a", "b rest", "last of old", "first of new")

	write("audit.log", "c\n")
	read()
	expect("a", "b rest", "last of old", "first of new", "c")
}

func TestAuditLineMatters(t *testing.T) {
	for line, want := range map[string]bool{
		`{"verb":"create","responseStatus":{"code":422,"message":"pods \"x\" is forbidden: ValidatingAdmissionPolicy 'p' with binding 'b' denied request: no"}}`: true,
		`{"verb":"create","annotations":{"validation.policy.admission.k8s.io/validation_failure":"[{}]"}}`:                                                       true,
		`{"verb":"get","requestURI":"/api/v1/pods","responseStatus":{"code":200}}`:                                                                               false,
		`{"verb":"create","responseStatus":{"code":403,"message":"forbidden: User cannot create"}}`:                                                              false,
	} {
		if got := auditLineMatters([]byte(line)); got != want {
			t.Errorf("%s = %v, want %v", line, got, want)
		}
	}
}

func TestAnAuditEventsTimeIsReadFromItsLine(t *testing.T) {
	line := []byte(`{"kind":"Event","auditID":"a","stage":"ResponseComplete","requestReceivedTimestamp":"2026-12-10T06:31:29.100000Z","stageTimestamp":"2026-12-10T06:31:29.603513Z"}`)
	if got := auditLineStamp(line); got != "2026-12-10T06:31:29.603513Z" {
		t.Fatalf("stamp = %q", got)
	}
	if got := auditLineStamp([]byte(`not an event`)); got != "" {
		t.Fatalf("stamp of a line without one = %q", got)
	}
}
