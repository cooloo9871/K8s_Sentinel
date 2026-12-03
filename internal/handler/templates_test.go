package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// A template is filed by what its YAML is, and is its kind of policy's to
// read and to change: a role that manages network policies and nothing else
// keeps network templates and no others.
func TestTemplatesGoByTheKindOfTheirYAML(t *testing.T) {
	dir := t.TempDir()
	users := auth.NewUserStore(filepath.Join(dir, "users.json"))
	roles := auth.NewRoleStore("")
	secret := []byte("0123456789abcdef0123456789abcdef")
	if err := roles.Create(auth.RoleDef{Name: "probe"}); err != nil {
		t.Fatal(err)
	}
	if err := users.Create("probe", "longenough", "probe", nil); err != nil {
		t.Fatal(err)
	}
	u, _ := users.Get("probe")
	token, err := auth.SignToken(secret, u, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	store := k8s.NewStore(nil, nil, nil, filepath.Join(dir, "templates.json"))
	h := New(Config{Users: users, Roles: roles, Secret: secret, Store: store})

	as := func(perms auth.Permissions) {
		t.Helper()
		if err := roles.Update("probe", perms); err != nil {
			t.Fatal(err)
		}
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: token})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	template := func(id, kind string) string {
		b, _ := json.Marshal(map[string]string{"id": id, "name": id, "yaml": "apiVersion: v1\nkind: " + kind + "\nmetadata:\n  name: x\n"})
		return string(b)
	}
	listed := func() map[string]string {
		t.Helper()
		var out struct {
			Templates []k8s.CustomTemplate `json:"templates"`
		}
		if err := json.Unmarshal(do(http.MethodGet, "/api/templates", "").Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, tpl := range out.Templates {
			got[tpl.ID] = tpl.Category
		}
		return got
	}

	network := allAt(auth.LevelNone)
	network[auth.AreaNetwork] = auth.LevelManage
	as(network)
	if w := do(http.MethodPost, "/api/templates", template("np", "NetworkPolicy")); w.Code != http.StatusCreated {
		t.Fatalf("a network template by a network manager: %d %s", w.Code, w.Body)
	}
	if w := do(http.MethodPost, "/api/templates", template("tp", "TracingPolicy")); w.Code != http.StatusForbidden {
		t.Errorf("a tracing template by a network manager: %d, want 403", w.Code)
	}
	if w := do(http.MethodPost, "/api/templates", template("dep", "Deployment")); w.Code != http.StatusBadRequest {
		t.Errorf("a template that is no policy: %d, want 400", w.Code)
	}

	as(allAt(auth.LevelManage))
	for id, kind := range map[string]string{"tp": "TracingPolicy", "vap": "ValidatingAdmissionPolicy"} {
		if w := do(http.MethodPost, "/api/templates", template(id, kind)); w.Code != http.StatusCreated {
			t.Fatalf("%s by a manager of everything: %d %s", kind, w.Code, w.Body)
		}
	}
	if got := listed(); got["np"] != "network" || got["tp"] != "tracing" || got["vap"] != "admission" {
		t.Errorf("categories = %v", got)
	}

	// Back to the network manager: it sees its own kind, and can neither turn
	// its template into another kind nor delete one of another kind.
	as(network)
	if got := listed(); len(got) != 1 || got["np"] != "network" {
		t.Errorf("a network manager is shown %v, want the network template alone", got)
	}
	if w := do(http.MethodPut, "/api/templates/np", template("np", "TracingPolicy")); w.Code != http.StatusForbidden {
		t.Errorf("turning a network template into a tracing one: %d, want 403", w.Code)
	}
	if w := do(http.MethodDelete, "/api/templates/tp", ""); w.Code != http.StatusForbidden {
		t.Errorf("deleting a tracing template: %d, want 403", w.Code)
	}
	if w := do(http.MethodDelete, "/api/templates/np", ""); w.Code != http.StatusNoContent {
		t.Errorf("deleting its own template: %d, want 204", w.Code)
	}
}
