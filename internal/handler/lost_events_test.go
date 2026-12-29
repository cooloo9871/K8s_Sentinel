package handler

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/eventloss"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

func lostFrom(t *testing.T, h func(w *httptest.ResponseRecorder)) eventloss.Counts {
	t.Helper()
	w := httptest.NewRecorder()
	h(w)
	var got eventloss.Counts
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatalf("answered %d %s", w.Code, w.Body)
	}
	return got
}

// What the Events pages ask to know whether their list is whole: nothing while
// nothing was lost, and then how many of each severity and since when.
func TestSecurityEventsLostAreReportedBySeverity(t *testing.T) {
	cluster := k8s.NewStore(nil, nil, nil, filepath.Join(t.TempDir(), "templates.json"))
	ask := func(w *httptest.ResponseRecorder) {
		lostSecurityEvents(cluster)(w, httptest.NewRequest("GET", "/api/security-events/lost", nil))
	}
	if got := lostFrom(t, ask); got != (eventloss.Counts{}) {
		t.Fatalf("with nothing lost: %+v", got)
	}

	// More than can wait, with nothing taking them: 4 KiB each, half warnings.
	for i := 0; i < 8000; i++ {
		action := "kill"
		if i%2 == 0 {
			action = "monitor"
		}
		cluster.QueueSecurityEvent(k8s.TetragonEvent{
			Type: "kprobe", PolicyName: "p", Action: action, Namespace: "ns", Pod: "pod",
			Arguments: strings.Repeat("a", 4000), Time: "2026-12-29T10:00:00Z",
		})
	}
	got := lostFrom(t, ask)
	if got.Warning == 0 || got.Critical == 0 || got.Critical >= got.Warning || got.Since == "" || got.LastAt == "" {
		t.Fatalf("after more than can wait: %+v, want warnings lost before criticals and both counted", got)
	}
	if left := 8000 - int(got.Warning+got.Critical); len(cluster.LastSecurityEvents()) != left {
		t.Fatalf("%d counted lost of 8000, and %d do not wait", got.Warning+got.Critical, left)
	}
}

func TestAdmissionEventsRefusedAreReported(t *testing.T) {
	store := admission.NewStore(filepath.Join(t.TempDir(), "events.json"))
	ask := func(w *httptest.ResponseRecorder) {
		lostAdmissionEvents(store)(w, httptest.NewRequest("GET", "/api/admission-events/lost", nil))
	}
	if got := lostFrom(t, ask); got != (eventloss.Counts{}) {
		t.Fatalf("with nothing refused: %+v", got)
	}
	store.Refused(3, "an audit event over 1 MiB")
	if got := lostFrom(t, ask); got.Other != 3 || got.Critical != 0 || got.Warning != 0 || got.Since == "" {
		t.Fatalf("after three refused: %+v", got)
	}
}
