package eventfile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

type event struct {
	ID      string `json:"id"`
	Message string `json:"message,omitempty"`
}

type retention struct {
	Max int `json:"max"`
}

// The file is what v0.98.0 wrote and reads: one object, the events under
// "events" and the retention under "retention". A downgrade reads it whole
// with encoding/json, so that is how it is checked here.
func TestAFileWrittenHereIsReadByTheVersionBefore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	events := []event{{ID: "a", Message: "<b> & \u2028 \"quoted\"\n"}, {ID: "b"}}
	if err := Write(path, events, &retention{Max: 7}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var old struct {
		Events    []event    `json:"events"`
		Retention *retention `json:"retention,omitempty"`
	}
	if err := json.Unmarshal(data, &old); err != nil {
		t.Fatalf("the version before cannot read it: %v\n%s", err, data)
	}
	if !reflect.DeepEqual(old.Events, events) || old.Retention == nil || old.Retention.Max != 7 {
		t.Fatalf("the version before reads %+v, %+v", old.Events, old.Retention)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("the temporary file is left behind: %v", err)
	}
}

func TestAnEmptyListIsWrittenAsAList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	if err := Write(path, []event(nil), &retention{Max: 1}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"events":[]`) {
		t.Fatalf("written as %s", data)
	}
}

func TestAFileOfTheVersionBeforeIsRead(t *testing.T) {
	for name, tc := range map[string]struct {
		file   string
		events []event
		max    int
	}{
		"as v0.98.0 writes it":     {`{"events":[{"id":"a","message":"m"},{"id":"b"}],"retention":{"max":3}}`, []event{{ID: "a", Message: "m"}, {ID: "b"}}, 3},
		"retention first":          {`{"retention":{"max":3},"events":[{"id":"a"}]}`, []event{{ID: "a"}}, 3},
		"no retention":             {`{"events":[{"id":"a"}]}`, []event{{ID: "a"}}, 0},
		"no events":                {`{"events":null,"retention":{"max":2}}`, nil, 2},
		"a field it does not know": {` {"version":{"n":[1,2]},"events":[{"id":"a","new":{"x":1}}],"retention":{"max":3,"other":true}} `, []event{{ID: "a"}}, 3},
	} {
		path := filepath.Join(t.TempDir(), "events.json")
		os.WriteFile(path, []byte(tc.file), 0600)
		var r retention
		got, err := Read[event](path, &r)
		if err != nil || !reflect.DeepEqual(got, tc.events) || r.Max != tc.max {
			t.Errorf("%s: read %+v, retention %+v, error %v", name, got, r, err)
		}
	}
}

// A file that is not whole gives nothing, as it did: half a list read as the
// list would then be written over the file.
func TestAFileThatIsNotWholeIsNotRead(t *testing.T) {
	for _, file := range []string{``, `[]`, `{"events":[{"id":"a"},`, `{"events":[{"id":"a"}],"retention":{"max":3}`, `{"events":{"id":"a"}}`, `{"events":[{"id":"a"}]} trailing`} {
		path := filepath.Join(t.TempDir(), "events.json")
		os.WriteFile(path, []byte(file), 0600)
		var r retention
		if got, err := Read[event](path, &r); err == nil || got != nil {
			t.Errorf("%q: read %+v, error %v", file, got, err)
		}
	}
	if _, err := Read[event](filepath.Join(t.TempDir(), "none.json"), nil); !os.IsNotExist(err) {
		t.Errorf("a file that is not there: %v", err)
	}
}

func TestShortenCutsOnACharacterAndSaysSo(t *testing.T) {
	if got := Shorten("short", 100); got != "short" {
		t.Fatalf("a text under the limit came back as %q", got)
	}
	exact := strings.Repeat("字", 10) // 30 bytes
	if got := Shorten(exact, 30); got != exact {
		t.Fatalf("a text at the limit was cut: %q", got)
	}
	for _, text := range []string{strings.Repeat("a", 1000), strings.Repeat("字", 1000), "a" + strings.Repeat("字", 1000), strings.Repeat("😀", 1000)} {
		for max := 40; max < 60; max++ {
			got := Shorten(text, max)
			if len(got) > max || !utf8.ValidString(got) || !strings.HasSuffix(got, Cut) {
				t.Fatalf("limit %d: %d bytes, valid %v: %q", max, len(got), utf8.ValidString(got), got)
			}
			if kept := strings.TrimSuffix(got, Cut); !strings.HasPrefix(text, kept) || len(kept) < max-len(Cut)-3 {
				t.Fatalf("limit %d: kept %q", max, kept)
			}
		}
	}
}

func TestShortenAll(t *testing.T) {
	a, b := strings.Repeat("a", 100), "b"
	ShortenAll(50, &a, &b)
	if len(a) != 50 || b != "b" {
		t.Fatalf("got %d bytes and %q", len(a), b)
	}
}
