package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
)

// The times a node's agent was not being read are listed beside the security
// events and are none of them: every account that reads the events is told, an
// account limited to namespaces too, since a period names only a node; and
// what the list of events holds, and so what it counts, is as it was.
func TestUnrecordedPeriodsAreListedBesideTheEventsAndAreNoneOfThem(t *testing.T) {
	dir := t.TempDir()
	ended := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	began, old := ended.Add(-5*time.Second), ended.AddDate(0, 0, -3)
	file, _ := json.Marshal(map[string]any{"periods": []map[string]any{
		{"node": "w0", "from": old.Add(-time.Minute), "to": old},
		{"node": "w1", "from": began, "to": ended},
		{"node": "w2", "from": ended},
	}})
	if err := os.WriteFile(filepath.Join(dir, "unrecorded.json"), file, 0600); err != nil {
		t.Fatal(err)
	}
	cluster := k8s.NewStore(nil, nil, nil, filepath.Join(dir, "templates.json"))
	cluster.LoadUnrecorded(filepath.Join(dir, "unrecorded.json"), time.Time{})
	events := security.NewStore(filepath.Join(dir, "security.json"))
	events.Add(k8s.TetragonEvent{Type: "kprobe", PolicyName: "p", Action: "kill", Namespace: "team-a", Pod: "pod",
		Time: time.Now().UTC().Format(time.RFC3339)})
	users := auth.NewUserStore(filepath.Join(dir, "users.json"))
	secret := []byte("0123456789abcdef0123456789abcdef")
	h := New(Config{Users: users, Secret: secret, Store: cluster, Security: events,
		Admission: admission.NewStore(filepath.Join(dir, "admission.json"))})
	ask := func(name string, namespaces []string, path string, into any) {
		t.Helper()
		if err := users.Create(name, "longenough", auth.RoleAdmin, namespaces); err != nil {
			t.Fatal(err)
		}
		u, _ := users.Get(name)
		token, _ := auth.SignToken(secret, u, time.Hour)
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: token})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s as %s answered %d %s", path, name, w.Code, w.Body)
		}
		if err := json.Unmarshal(w.Body.Bytes(), into); err != nil {
			t.Fatalf("%s: %v in %s", path, err, w.Body)
		}
	}

	for _, account := range []struct {
		name       string
		namespaces []string
	}{{"root", nil}, {"alice", []string{"team-a"}}} {
		var got []k8s.Unrecorded
		ask(account.name, account.namespaces, "/api/security-events/unrecorded", &got)
		if len(got) != 3 || got[0].Node != "w2" || got[0].To != nil ||
			got[1].Node != "w1" || got[1].To == nil || !got[1].To.Equal(ended) || !got[1].From.Equal(began) {
			t.Errorf("%s is told %+v, want w2 since %s and w1 from %s to %s, then w0", account.name, got, ended, began, ended)
		}
	}
	var listed []security.Event
	ask("carol", nil, "/api/security-events", &listed)
	if len(listed) != 1 {
		t.Errorf("the list holds %d events, want the one", len(listed))
	}

	// Kept as long as the events: two days from now on, and w0's ended three
	// days ago.
	cluster.KeepUnrecordedFor(func() time.Duration { return 48 * time.Hour })
	var got []k8s.Unrecorded
	ask("dave", nil, "/api/security-events/unrecorded", &got)
	if len(got) != 2 {
		t.Errorf("with events kept two days: %+v, want w2 and w1", got)
	}
}
