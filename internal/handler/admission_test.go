package handler

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
)

func postAudit(store *admission.Store, body io.Reader) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	admissionWebhook(store, "")(w, httptest.NewRequest("POST", "/api/admission-events/webhook", body))
	return w
}

func auditStore(t *testing.T) *admission.Store {
	store := admission.NewStore(filepath.Join(t.TempDir(), "admission-events.json"))
	t.Cleanup(store.WaitForFlush)
	return store
}

func lostCount(store *admission.Store) uint64 {
	lost := store.Lost()
	return lost.Critical + lost.Warning + lost.Other
}

// refusal is the audit event of a request a ValidatingAdmissionPolicy refused.
func vapRefusal(i int, message string) string {
	return fmt.Sprintf(`{"auditID":"id-%d","verb":"create","requestReceivedTimestamp":"2026-12-29T10:00:00Z","objectRef":{"resource":"pods","name":"pod-%d","namespace":"ns"},"responseStatus":{"code":422,"message":"ValidatingAdmissionPolicy 'p' with binding 'b' denied request: %s"}}`, i, i, message)
}

// The same two events, batched each way a sender does it.
func TestTheWebhookReadsEveryBatching(t *testing.T) {
	a := vapRefusal(1, "no")
	b := `{"auditID":"b","verb":"patch","objectRef":{"resource":"pods","name":"x","namespace":"ns"},"annotations":{"validation.policy.admission.k8s.io/validation_failure":"[{\"message\":\"m\",\"policy\":\"p\",\"binding\":\"b\"}]"}}`
	for name, body := range map[string]string{
		"the kube-apiserver's EventList": `{"kind":"EventList","apiVersion":"audit.k8s.io/v1","items":[` + a + `,` + b + `]}`,
		"a JSON array":                   `[` + a + `,` + b + `]`,
		"one to a line":                  a + "\n" + b + "\n",
		"an empty line between":          a + "\n\n" + b,
	} {
		store := auditStore(t)
		w := postAudit(store, strings.NewReader(body))
		list := store.List()
		if w.Code != http.StatusOK || len(list) != 2 || lostCount(store) != 0 {
			t.Errorf("%s: answered %d, stored %+v, lost %+v", name, w.Code, list, store.Lost())
			continue
		}
		crit, warn := list[0], list[1]
		if crit.Severity != "critical" {
			crit, warn = warn, crit
		}
		if crit.Name != "pod-1" || crit.Operation != "create" || warn.Name != "x" || warn.Operation != "update" || warn.Message != "m" {
			t.Errorf("%s: stored %+v", name, list)
		}
	}
}

// The API server puts up to 400 events in a batch and has no limit on its
// bytes. A batch over 4 MiB was refused whole, with HTTP 400 and no trace.
func TestABatchOverFourMebibytesIsStored(t *testing.T) {
	long := strings.Repeat("m", 20000)
	events := make([]string, 400)
	for i := range events {
		events[i] = vapRefusal(i, long)
	}
	body := `{"kind":"EventList","apiVersion":"audit.k8s.io/v1","items":[` + strings.Join(events, ",") + `]}`
	if len(body) <= 4<<20 {
		t.Fatalf("the batch is only %d bytes", len(body))
	}
	store := auditStore(t)
	w := postAudit(store, strings.NewReader(body))
	if got := len(store.List()); w.Code != http.StatusOK || got != 400 {
		t.Fatalf("answered %d, stored %d of 400 refusals", w.Code, got)
	}
	if lost := store.Lost(); lostCount(store) != 0 {
		t.Fatalf("counted as lost: %+v", lost)
	}
}

// What must still be refused is one event, not the batch it came in: it is
// counted, and the answer is not one that has the sender send it again.
func TestAnEventTooLargeIsCountedAndTheBatchTaken(t *testing.T) {
	body := `{"kind":"EventList","items":[` + vapRefusal(1, "a") + `,` + vapRefusal(2, strings.Repeat("m", maxAuditEventBytes)) + `,` + vapRefusal(3, "c") + `]}`
	store := auditStore(t)
	w := postAudit(store, strings.NewReader(body))
	if got := len(store.List()); w.Code != http.StatusOK || got != 2 {
		t.Fatalf("answered %d, stored %d of the 2 events that fit", w.Code, got)
	}
	if lost := store.Lost(); lost.Other != 1 || lost.Critical+lost.Warning != 0 {
		t.Fatalf("counted as lost: %+v, want the one event", lost)
	}
}

// A body that cannot be read to its end as events: what came before is
// stored, the rest counted. Any other answer than 200 has Sentinel's own
// audit forwarder send the same lines again every second, without end.
func TestABodyThatIsNotEventsIsCountedAndNotAskedForAgain(t *testing.T) {
	for name, c := range map[string]struct {
		body   string
		stored int
	}{
		"not JSON":             {`not json`, 0},
		"cut off":              {`{"kind":"EventList","items":[` + vapRefusal(1, "a") + `,{"auditID":"b","verb":"cre`, 1},
		"an event of no sense": {vapRefusal(1, "a") + "\n" + `{"auditID":{"x":1}}` + "\n" + vapRefusal(2, "b"), 2},
	} {
		store := auditStore(t)
		w := postAudit(store, strings.NewReader(c.body))
		if got := len(store.List()); w.Code != http.StatusOK || got != c.stored {
			t.Errorf("%s: answered %d, stored %d, want 200 and %d", name, w.Code, got, c.stored)
		}
		if lost := store.Lost(); lost.Other != 1 {
			t.Errorf("%s: counted as lost: %+v, want 1", name, lost)
		}
	}
}

type brokenBody struct{ sent bool }

func (b *brokenBody) Read(p []byte) (int, error) {
	if b.sent {
		return 0, io.ErrUnexpectedEOF
	}
	b.sent = true
	return copy(p, `{"kind":"EventList","items":[`+vapRefusal(1, "a")+`,`), nil
}

// A sender that went away in the middle is not told all is well, and sends
// the batch again. Nothing of the broken one is stored, so that each of its
// events is stored once: the two that had arrived were stored twice.
func TestABatchBrokenOffAndSentAgainIsStoredOnce(t *testing.T) {
	store := auditStore(t)
	every, leave := store.SubscribeEvery()
	defer leave()
	if w := postAudit(store, &brokenBody{}); w.Code != http.StatusBadRequest {
		t.Fatalf("the broken batch was answered %d", w.Code)
	}
	if got := len(store.List()); got != 0 {
		t.Fatalf("%d events of a batch that broke off are stored", got)
	}
	whole := `{"kind":"EventList","items":[` + vapRefusal(1, "a") + `,` + vapRefusal(2, "b") + `]}`
	if w := postAudit(store, strings.NewReader(whole)); w.Code != http.StatusOK {
		t.Fatalf("the batch sent again was answered %d", w.Code)
	}
	list := store.List()
	if len(list) != 2 || list[0].Count != 1 || list[1].Count != 1 {
		t.Fatalf("stored %+v, want the two events once each", list)
	}
	if handed := len(every); handed != 2 {
		t.Fatalf("%d events were handed on to alerts and syslog, want 2", handed)
	}
	if lostCount(store) != 0 {
		t.Fatalf("counted as lost: %+v", store.Lost())
	}
}

// The count is of requests: one that held two events over the limit and a
// third that is no event is one request not read in full.
func TestARequestNotReadInFullIsCountedOnce(t *testing.T) {
	big := strings.Repeat("m", maxAuditEventBytes)
	body := `{"kind":"EventList","items":[` + vapRefusal(1, "a") + `,` + vapRefusal(2, big) + `,` + vapRefusal(3, big) + `,{"auditID":{"x":1}},` + vapRefusal(4, "d") + `]}`
	store := auditStore(t)
	w := postAudit(store, strings.NewReader(body))
	if got := len(store.List()); w.Code != http.StatusOK || got != 2 {
		t.Fatalf("answered %d, stored %d of the 2 events that could be", w.Code, got)
	}
	if lost := store.Lost(); lost.Other != 1 {
		t.Fatalf("counted %+v, want the one request", lost)
	}
}

// A request far larger than the API server sends is not held to its end: what
// is held is bounded, and the rest is stored as it is read.
func TestEventsAreHeldOnlyUpToABound(t *testing.T) {
	store := auditStore(t)
	store.SetRetention(admission.RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 30})
	events := make([]string, maxHeldAuditEvents+500)
	for i := range events {
		events[i] = vapRefusal(i, "m")
	}
	var seenWhileReading int
	body := io.MultiReader(strings.NewReader(strings.Join(events, "\n")), readerFunc(func([]byte) (int, error) {
		seenWhileReading = len(store.List())
		return 0, io.EOF
	}))
	if w := postAudit(store, body); w.Code != http.StatusOK || len(store.List()) != len(events) {
		t.Fatalf("answered %d, stored %d of %d", w.Code, len(store.List()), len(events))
	}
	if seenWhileReading < maxHeldAuditEvents {
		t.Fatalf("%d events were stored before the body ended, want at least %d", seenWhileReading, maxHeldAuditEvents)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// What is kept of a refusal with a message of 300 KB is the 5 KB that are
// shown, not the message: the names found in it are not left pointing into it.
func TestAStoredRefusalDoesNotKeepItsWholeMessage(t *testing.T) {
	store := auditStore(t)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < 400; i++ {
		if w := postAudit(store, strings.NewReader(vapRefusal(i, strings.Repeat("m", 300000)))); w.Code != http.StatusOK {
			t.Fatalf("answered %d", w.Code)
		}
	}
	if got := len(store.List()); got != 400 {
		t.Fatalf("stored %d of 400", got)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if kept := (int64(after.HeapAlloc) - int64(before.HeapAlloc)) >> 20; kept > 16 {
		t.Fatalf("400 refusals of 300 KB each are kept in %d MiB", kept)
	}
	runtime.KeepAlive(store)
}
