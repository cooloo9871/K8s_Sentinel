package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// auditItemsAsBefore is how a request body was read up to v0.98.0: whole, in
// memory. Every event it found has to be found now, in the same order.
func auditItemsAsBefore(body []byte) ([]auditItem, error) {
	var items []auditItem
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err == io.EOF {
			return items, nil
		} else if err != nil {
			return nil, err
		}
		if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && trimmed[0] == '[' {
			var batch []auditItem
			if err := json.Unmarshal(raw, &batch); err != nil {
				return nil, err
			}
			items = append(items, batch...)
			continue
		}
		var one struct {
			Items *[]auditItem `json:"items"`
			auditItem
		}
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, err
		}
		if one.Items != nil {
			items = append(items, *one.Items...)
		} else {
			items = append(items, one.auditItem)
		}
	}
}

// scanned reads a body as it is read now.
func scanned(t *testing.T, body string, max int) (items []auditItem, tooLarge []int, err error) {
	t.Helper()
	err = scanAuditEvents(strings.NewReader(body), max, func(int) error { return nil }, func(raw []byte) error {
		var item auditItem
		if uerr := json.Unmarshal(raw, &item); uerr != nil {
			t.Fatalf("handed something that is not an event: %v: %s", uerr, raw)
		}
		items = append(items, item)
		return nil
	}, func(size int) { tooLarge = append(tooLarge, size) })
	return
}

// A message full of what would end a string, an object or a list if it were
// not inside a string.
const awkward = `a } ] \" { [ \\ , : \u007d items \"items\":[ {\"auditID\":\"no\"} `

func auditEvent(id, message string) string {
	return fmt.Sprintf(`{"auditID":%q,"verb":"create","annotations":{"items":"[{]","k":"v"},"objectRef":{"resource":"configmaps","name":"cm","namespace":"ns"},"responseStatus":{"code":422,"message":"%s"}}`, id, message)
}

func TestEveryEventOfABodyIsFoundWhateverItsForm(t *testing.T) {
	a, b, c := auditEvent("a", awkward), auditEvent("b", "plain"), auditEvent("c", `nested [[1,2],{x:[3]}]`)
	for name, body := range map[string]string{
		"the API server's EventList":           `{"kind":"EventList","apiVersion":"audit.k8s.io/v1","metadata":{"items":["x"]},"items":[` + a + `,` + b + `, ` + c + `]}`,
		"an EventList, items first":            `{"items":[` + a + "\n,\n" + b + `],"kind":"EventList"}`,
		"an EventList of none":                 `{"kind":"EventList","items":[]}`,
		"an EventList with null items":         `{"kind":"EventList","items":null}`,
		"a list":                               ` [` + a + `,` + b + `,` + c + `] `,
		"one to a line":                        a + "\n" + b + "\n" + c + "\n",
		"one event":                            a,
		"lists and events one after the other": `[` + a + `]` + b + `{"items":[` + c + `]}` + "\n" + `[]` + a,
		"nothing":                              ``,
	} {
		want, err := auditItemsAsBefore([]byte(body))
		if err != nil {
			t.Fatalf("%s: the test's body is not JSON: %v", name, err)
		}
		got, tooLarge, err := scanned(t, body, 1<<20)
		if err != nil || len(tooLarge) != 0 || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: found %d events (error %v, too large %v), before this change %d\n got %+v\nwant %+v", name, len(got), err, tooLarge, len(want), got, want)
		}
	}
}

func TestEveryEventIsFoundInBodiesMadeAtRandom(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	text := func() string {
		parts := []string{`}`, `]`, `{`, `[`, `\"`, `\\`, `,`, `:`, ` `, `x`, `items`, `\n`, `\u00e9`, `事件`}
		var b strings.Builder
		for n := rnd.Intn(12); n > 0; n-- {
			b.WriteString(parts[rnd.Intn(len(parts))])
		}
		return b.String()
	}
	for i := 0; i < 2000; i++ {
		var body strings.Builder
		for n := rnd.Intn(5); n > 0; n-- {
			var events []string
			for m := rnd.Intn(4); m > 0; m-- {
				events = append(events, auditEvent(text(), text()))
			}
			switch rnd.Intn(3) {
			case 0:
				body.WriteString(`{"kind":"EventList","items":[` + strings.Join(events, ",") + `]}`)
			case 1:
				body.WriteString(`[` + strings.Join(events, " , ") + `]`)
			default:
				body.WriteString(strings.Join(events, "\n"))
			}
			body.WriteString("\n")
		}
		want, err := auditItemsAsBefore([]byte(body.String()))
		if err != nil {
			t.Fatalf("body %d is not JSON: %v\n%s", i, err, body.String())
		}
		got, _, err := scanned(t, body.String(), 1<<20)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("body %d: found %d events (error %v), before this change %d\n%s", i, len(got), err, len(want), body.String())
		}
	}
}

// An event may have a member "items" of its own that is no list of events.
func TestAnEventWithItemsOfItsOwnIsOneEvent(t *testing.T) {
	got, _, err := scanned(t, `{"auditID":"a","items":"not a list","verb":"create"}`+"\n"+`{"auditID":"b","user":{"items":[{"auditID":"no"}]}}`, 1<<20)
	if err != nil || len(got) != 2 || got[0].AuditID != "a" || got[0].Verb != "create" || got[1].AuditID != "b" {
		t.Fatalf("found %+v, error %v", got, err)
	}
}

// An event over the limit is passed over, with its size, and the events
// around it are taken: one refusal with a message of megabytes no longer has
// the whole batch refused.
func TestAnEventOverTheLimitIsPassedOverAndTheOthersTaken(t *testing.T) {
	big := auditEvent("big", strings.Repeat("m", 5000))
	body := `{"kind":"EventList","items":[` + auditEvent("a", "x") + `,` + big + `,` + auditEvent("b", "y") + `]}`
	got, tooLarge, err := scanned(t, body, 1000)
	if err != nil || len(got) != 2 || got[0].AuditID != "a" || got[1].AuditID != "b" {
		t.Fatalf("found %+v, error %v", got, err)
	}
	if len(tooLarge) != 1 || tooLarge[0] != len(big) {
		t.Fatalf("passed over %v, want one event of %d bytes", tooLarge, len(big))
	}
}

// A body that ends in the middle gives what came before, and says so.
func TestABodyCutOffGivesWhatCameBefore(t *testing.T) {
	a, b := auditEvent("a", "x"), auditEvent("b", "y")
	for name, body := range map[string]string{
		"in an event":    `{"kind":"EventList","items":[` + a + `,` + b[:40],
		"in a string":    `[` + a + `,{"auditID":"b","verb":"cre`,
		"before the end": `{"kind":"EventList","items":[` + a + `]`,
		"closed twice":   `[` + a + `]]`,
	} {
		got, _, err := scanned(t, body, 1<<20)
		if err == nil || len(got) != 1 || got[0].AuditID != "a" {
			t.Errorf("%s: found %+v, error %v; want event a and an error", name, got, err)
		}
	}
}

// endless is a body of n events that is never in memory as a whole.
type endless struct {
	n, i int
	rest []byte
	one  []byte
}

func (e *endless) Read(p []byte) (int, error) {
	if len(e.rest) == 0 {
		switch {
		case e.i == 0:
			e.rest = []byte(`{"kind":"EventList","items":[`)
		case e.i <= e.n:
			e.rest = e.one
		case e.i == e.n+1:
			e.rest = []byte(`{"auditID":"last"}]}`)
		default:
			return 0, io.EOF
		}
		e.i++
	}
	n := copy(p, e.rest)
	e.rest = e.rest[n:]
	return n, nil
}

// A batch of 400 refusals of 300 KB each is 120 MB. It is read an event at a
// time: what is in memory is one event, not the batch.
func TestABatchIsReadAnEventAtATime(t *testing.T) {
	body := &endless{n: 400, one: []byte(auditEvent("e", strings.Repeat("m", 300000)) + ",")}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	found, most := 0, uint64(0)
	err := scanAuditEvents(body, 1<<20, func(int) error { return nil }, func(raw []byte) error {
		if found++; found%50 == 0 {
			runtime.ReadMemStats(&after)
			most = max(most, after.HeapAlloc)
		}
		return nil
	}, func(int) { t.Fatal("an event of 300 KB was passed over") })
	if err != nil || found != 401 {
		t.Fatalf("found %d of 401 events, error %v", found, err)
	}
	if grown := int64(most) - int64(before.HeapAlloc); grown > 8<<20 {
		t.Fatalf("reading a body of 120 MB took %d MiB", grown>>20)
	}
}
