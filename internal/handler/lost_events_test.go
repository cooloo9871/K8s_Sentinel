package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/eventloss"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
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
	w := httptest.NewRecorder()
	ask(w)
	var got struct {
		Requests uint64 `json:"requests"`
		Since    string `json:"since"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Requests != 3 || got.Since == "" || strings.Contains(w.Body.String(), "critical") {
		t.Fatalf("after three requests not read in full: %s", w.Body)
	}
}

// lostAs asks one of the two routes as an account, through the whole handler
// tree: the same session, permissions and namespace limit the event lists are
// read with.
func lostAs(t *testing.T, h http.Handler, c *http.Cookie, path string) map[string]any {
	t.Helper()
	w := do(h, c, http.MethodGet, path, "")
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatalf("%s answered %d %s", path, w.Code, w.Body)
	}
	return got
}

// An account limited to team-a is told what was lost in team-a. The line told
// it what the whole cluster had lost: 224 criticals and 2,207 warnings beside
// a list of 176 events.
func TestALimitedAccountIsToldOnlyWhatItsNamespacesLost(t *testing.T) {
	dir := t.TempDir()
	cluster := k8s.NewStore(nil, nil, nil, filepath.Join(dir, "templates.json"))
	events := security.NewStore(filepath.Join(dir, "security.json"))
	admitted := admission.NewStore(filepath.Join(dir, "admission.json"))
	users := auth.NewUserStore(filepath.Join(dir, "users.json"))
	secret := []byte("0123456789abcdef0123456789abcdef")
	h := New(Config{Users: users, Secret: secret, Store: cluster, Security: events, Admission: admitted})
	session := func(name string, namespaces []string) *http.Cookie {
		if err := users.Create(name, "longenough", auth.RoleAdmin, namespaces); err != nil {
			t.Fatal(err)
		}
		u, _ := users.Get(name)
		token, err := auth.SignToken(secret, u, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: "sentinel_token", Value: token}
	}
	full, alice, carol := session("root", nil), session("alice", []string{"team-a"}), session("carol", []string{"team-c"})

	// More than can wait, with nothing taking them, from three namespaces and
	// from the host, which has none.
	sent := map[string]int{}
	for i := 0; i < 12000; i++ {
		e := k8s.TetragonEvent{Type: "kprobe", PolicyName: "p", Action: "kill", Pod: "pod",
			Namespace: []string{"team-a", "team-b", "team-b", ""}[i%4], Arguments: strings.Repeat("a", 4000), Time: "2026-12-29T10:00:00Z"}
		if i%3 == 0 {
			e.Action = "monitor"
		}
		sent[e.Namespace+" "+e.Severity()]++
		cluster.QueueSecurityEvent(e)
	}
	lost := map[string]int{}
	for k, n := range sent {
		lost[k] = n
	}
	for _, e := range cluster.LastSecurityEvents() {
		lost[e.Namespace+" "+e.Severity()]--
	}
	if lost["team-a warning"] == 0 || lost["team-b warning"] == 0 {
		t.Fatalf("the test lost nothing: %v", lost)
	}
	n := func(v any) int { f, _ := v.(float64); return int(f) }

	got := lostAs(t, h, alice, "/api/security-events/lost")
	if n(got["critical"]) != lost["team-a critical"] || n(got["warning"]) != lost["team-a warning"] || got["since"] == nil {
		t.Errorf("alice of team-a is told %v; team-a lost %d critical, %d warning", got, lost["team-a critical"], lost["team-a warning"])
	}
	whole := lostAs(t, h, full, "/api/security-events/lost")
	wantC := lost["team-a critical"] + lost["team-b critical"] + lost[" critical"]
	wantW := lost["team-a warning"] + lost["team-b warning"] + lost[" warning"]
	if n(whole["critical"]) != wantC || n(whole["warning"]) != wantW {
		t.Errorf("an account of the whole cluster is told %v; lost were %d critical, %d warning", whole, wantC, wantW)
	}
	// Nothing was lost in team-c: carol is not told that anything was, nor when.
	if got := lostAs(t, h, carol, "/api/security-events/lost"); n(got["critical"])+n(got["warning"])+n(got["other"]) != 0 || got["since"] != nil || got["lastAt"] != nil {
		t.Errorf("carol of team-c is told %v", got)
	}

	// What an audit request held that could not be read is of no namespace
	// Sentinel knows: only an account of the whole cluster is told.
	admitted.Refused(2, "an audit event over the limit")
	if got := lostAs(t, h, full, "/api/admission-events/lost"); n(got["requests"]) != 2 || got["since"] == nil {
		t.Errorf("an account of the whole cluster is told %v of 2 audit requests", got)
	}
	if got := lostAs(t, h, alice, "/api/admission-events/lost"); n(got["requests"]) != 0 || got["since"] != nil || got["lastAt"] != nil {
		t.Errorf("alice of team-a is told %v of audit requests", got)
	}
}
