package admission

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cooloo9871/K8s_Sentinel/internal/eventfile"
)

// A policy's message has no limit of its own. What is kept of it does.
func TestAMessageWithoutEndIsStoredCut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	s := NewStore(path)
	long := strings.Repeat("政策訊息 ", 100000)
	s.Add(Event{ID: "a", Time: time.Now().UTC().Format(time.RFC3339), Severity: "critical", Source: "audit",
		Message: long, RawMessage: long, Username: strings.Repeat("u", 100000), Name: "pod"})
	s.WaitForFlush()

	check := func(where string, list []Event) {
		t.Helper()
		if len(list) != 1 {
			t.Fatalf("%s: %d events", where, len(list))
		}
		e := list[0]
		for name, text := range map[string]string{"message": e.Message, "raw message": e.RawMessage} {
			if len(text) > maxMessageBytes || len(text) < maxMessageBytes-8 || !utf8.ValidString(text) || !strings.HasSuffix(text, eventfile.Cut) {
				t.Errorf("%s: the %s is %d bytes, valid %v, ends %q", where, name, len(text), utf8.ValidString(text), text[len(text)-20:])
			}
		}
		if len(e.Username) > maxNameBytes || e.Name != "pod" {
			t.Errorf("%s: the user name is %d bytes, the name %q", where, len(e.Username), e.Name)
		}
	}
	check("stored", s.List())
	check("read again", NewStore(path).List())
}

// A file written before there was a limit is read, and what it holds is cut
// the same.
func TestAFileOfLongMessagesIsReadCut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	long := strings.Repeat("m", 200000)
	old := []Event{{ID: "a", Count: 1, Time: time.Now().UTC().Format(time.RFC3339), Severity: "warning", Source: "audit", Message: long}}
	if err := eventfile.Write(path, old, stored(DefaultRetentionConfig())); err != nil {
		t.Fatal(err)
	}
	list := NewStore(path).List()
	if len(list) != 1 || len(list[0].Message) != maxMessageBytes {
		t.Fatalf("read %d events, the message %d bytes", len(list), len(list[0].Message))
	}
}
