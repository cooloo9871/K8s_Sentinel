package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
)

// lostServer is a cluster of two teams' namespaces, each with a StatefulSet
// web of two pods and a policy for it, and a policy for both. The pods'
// labels can be changed, and Sentinel made to look.
type lostServer struct {
	t       *testing.T
	h       http.Handler
	store   *k8s.Store
	log     *audit.Store
	events  *security.Store
	whole   *http.Cookie // an administrator of the whole cluster
	limited *http.Cookie // an administrator of team-a
	viewer  *http.Cookie // somebody who may only look, in the whole cluster

	mu   sync.Mutex
	pods []*corev1.Pod
	now  time.Time
	dyn  *dynfake.FakeDynamicClient
}

func lostGVR(namespace string) schema.GroupVersionResource {
	resource := "tracingpolicies"
	if namespace != "" {
		resource = "tracingpoliciesnamespaced"
	}
	return schema.GroupVersionResource{Group: "cilium.io", Version: "v1alpha1", Resource: resource}
}

func lostManifest(namespace, name, app string) string {
	kind, ns := "TracingPolicy", ""
	if namespace != "" {
		kind, ns = "TracingPolicyNamespaced", "\n  namespace: "+namespace
	}
	return fmt.Sprintf(`apiVersion: cilium.io/v1alpha1
kind: %s
metadata:
  name: %s%s
spec:
  podSelector:
    matchLabels:
      app: %s
  kprobes:
  - call: sys_openat
    syscall: true
`, kind, name, ns, app)
}

func newLostServer(t *testing.T) *lostServer {
	t.Helper()
	s := &lostServer{t: t, now: time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)}
	yes := true
	for _, ns := range []string{"team-a", "team-b"} {
		for i := 0; i < 2; i++ {
			s.pods = append(s.pods, &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: ns, Name: fmt.Sprintf("web-%d", i), UID: types.UID(fmt.Sprintf("%s-web-%d", ns, i)), Labels: map[string]string{"app": "web"},
					OwnerReferences: []metav1.OwnerReference{{Kind: "StatefulSet", Name: "web", Controller: &yes}},
				},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
				Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
					Name: "app", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
				}}},
			})
		}
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		list := map[string]any{"kind": "List", "apiVersion": "v1", "items": []any{}}
		if strings.HasSuffix(r.URL.Path, "/pods") {
			s.mu.Lock()
			list["items"] = s.pods
			defer s.mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	}))
	t.Cleanup(api.Close)
	typed, err := kubernetes.NewForConfig(&rest.Config{Host: api.URL})
	if err != nil {
		t.Fatal(err)
	}
	s.dyn = dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		lostGVR(""): "TracingPolicyList", lostGVR("x"): "TracingPolicyNamespacedList",
	})
	for _, p := range []struct{ ns, name string }{{"team-a", "web-allow"}, {"team-b", "web-allow"}, {"", "every-web"}} {
		s.outside(p.ns, p.name, "web", true)
	}
	dir := t.TempDir()
	users := auth.NewUserStore(filepath.Join(dir, "users.json"))
	secret := []byte("0123456789abcdef0123456789abcdef")
	session := func(name string, role auth.Role, namespaces []string) *http.Cookie {
		if err := users.Create(name, "longenough", role, namespaces); err != nil {
			t.Fatal(err)
		}
		u, _ := users.Get(name)
		token, err := auth.SignToken(secret, u, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: "sentinel_token", Value: token}
	}
	s.store = k8s.NewStore(s.dyn, typed, nil, "")
	s.log = audit.NewStore(filepath.Join(dir, "audit.json"))
	s.events = security.NewStore(filepath.Join(dir, "events.json"))
	s.h = New(Config{Users: users, Secret: secret, Store: s.store, Audit: s.log, Security: s.events})
	s.whole, s.limited, s.viewer = session("root", auth.RoleAdmin, nil), session("alice", auth.RoleAdmin, []string{"team-a"}), session("vera", auth.RoleViewer, nil)
	s.look(2)
	return s
}

// outside writes a policy as kubectl would: not through Sentinel.
func (s *lostServer) outside(namespace, name, app string, create bool) {
	s.t.Helper()
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy",
		"metadata": map[string]any{"name": name},
		"spec":     map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": app}}},
	}}
	if namespace != "" {
		obj.SetKind("TracingPolicyNamespaced")
		obj.SetNamespace(namespace)
	}
	ri := s.dyn.Resource(lostGVR(namespace)).Namespace(namespace)
	var err error
	if create {
		_, err = ri.Create(context.Background(), obj, metav1.CreateOptions{})
	} else {
		_, err = ri.Update(context.Background(), obj, metav1.UpdateOptions{})
	}
	if err != nil {
		s.t.Fatal(err)
	}
}

// relabel gives the pods of web in a namespace another label, as a new
// version of the workload would.
func (s *lostServer) relabel(namespace, app string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.pods {
		if p.Namespace == namespace {
			p = p.DeepCopy()
			p.Labels = map[string]string{"app": app}
			s.pods[i] = p
		}
	}
}

// look is that many readings of the pods, a quarter of a minute apart.
func (s *lostServer) look(times int) {
	for i := 0; i < times; i++ {
		s.now = s.now.Add(15 * time.Second)
		s.store.LookAtCoverageForTest(context.Background(), s.now)
	}
}

// reported is the workloads reported as lost since it was last asked.
func (s *lostServer) reported() []string {
	out := []string{}
	for _, e := range s.store.LastSecurityEvents() {
		out = append(out, e.PolicyName+": "+e.Namespace+" "+e.Pod)
	}
	sort.Strings(out)
	return out
}

func (s *lostServer) standing(c *http.Cookie) []string {
	s.t.Helper()
	w := do(s.h, c, http.MethodGet, "/api/protection-lost", "")
	if w.Code != http.StatusOK {
		s.t.Fatalf("protection lost = %d %s", w.Code, w.Body)
	}
	var lost []k8s.ProtectionLost
	if err := json.Unmarshal(w.Body.Bytes(), &lost); err != nil {
		s.t.Fatal(err)
	}
	out := []string{}
	for _, l := range lost {
		out = append(out, fmt.Sprintf("%s/%s: %s %d of %d", l.PolicyNamespace, l.Policy, l.LostWorkload, l.NotSelected, l.Of))
	}
	return out
}

func (s *lostServer) lastEntry() *audit.Entry {
	entries := s.log.List()
	if len(entries) == 0 {
		return nil
	}
	latest := entries[0]
	for _, e := range entries {
		if e.Time > latest.Time {
			latest = e
		}
	}
	return &latest
}

func sameStrings(t *testing.T, what string, got, want []string) {
	t.Helper()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\n got  %q\n want %q", what, got, want)
	}
}

// What a policy no longer selects is on its row in the list, in the numbers
// an open list asks for, and in the list of what is lost: for an account
// limited to namespaces, only the workloads of its namespaces.
func TestWhatAPolicyNoLongerSelectsIsListed(t *testing.T) {
	s := newLostServer(t)
	sameStrings(t, "before anything changed", s.standing(s.whole), nil)
	s.relabel("team-a", "web-v2")
	s.relabel("team-b", "web-v2")
	s.look(3)
	// The policy of the cluster lost both at once, and says so in one event.
	sameStrings(t, "reported", s.reported(), []string{
		"every-web:  2 workloads", "web-allow: team-a StatefulSet/web", "web-allow: team-b StatefulSet/web",
	})
	sameStrings(t, "the whole cluster", s.standing(s.whole), []string{
		"/every-web: StatefulSet team-a/web 2 of 2", "/every-web: StatefulSet team-b/web 2 of 2",
		"team-a/web-allow: StatefulSet team-a/web 2 of 2", "team-b/web-allow: StatefulSet team-b/web 2 of 2",
	})
	sameStrings(t, "team-a", s.standing(s.limited), []string{
		"/every-web: StatefulSet team-a/web 2 of 2", "team-a/web-allow: StatefulSet team-a/web 2 of 2",
	})

	type row struct {
		Name      string             `json:"name"`
		Namespace string             `json:"namespace"`
		Lost      []k8s.LostWorkload `json:"lost"`
	}
	rows := func(c *http.Cookie, path string) map[string]string {
		t.Helper()
		w := do(s.h, c, http.MethodGet, path, "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", path, w.Code, w.Body)
		}
		var list []row
		if strings.Contains(path, "only=pods") {
			var counts struct {
				Counts []row `json:"counts"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &counts); err != nil {
				t.Fatal(err)
			}
			list = counts.Counts
		} else if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, r := range list {
			lost := []string{}
			for _, l := range r.Lost {
				lost = append(lost, fmt.Sprintf("%s %d of %d", l, l.NotSelected, l.Of))
			}
			out[r.Namespace+"/"+r.Name] = strings.Join(lost, ", ")
		}
		return out
	}
	everywhere := map[string]string{
		"/every-web":       "StatefulSet team-a/web 2 of 2, StatefulSet team-b/web 2 of 2",
		"team-a/web-allow": "StatefulSet team-a/web 2 of 2",
		"team-b/web-allow": "StatefulSet team-b/web 2 of 2",
	}
	inTeamA := map[string]string{"team-a/web-allow": "StatefulSet team-a/web 2 of 2"}
	for _, path := range []string{"/api/policies", "/api/policies?only=pods"} {
		if got := rows(s.whole, path); !reflect.DeepEqual(got, everywhere) {
			t.Errorf("%s for the whole cluster = %v, want %v", path, got, everywhere)
		}
		if got := rows(s.limited, path); !reflect.DeepEqual(got, inTeamA) {
			t.Errorf("%s for team-a = %v, want %v", path, got, inTeamA)
		}
	}
}

// Dismiss makes Sentinel forget the workload for that policy. It takes the
// right to manage Tracing Policies and the workload's namespace, is written
// in the audit log, and a warning that has ended says so.
func TestDismissForgetsTheWorkload(t *testing.T) {
	s := newLostServer(t)
	s.relabel("team-a", "web-v2")
	s.relabel("team-b", "web-v2")
	s.look(3)
	for _, e := range s.store.LastSecurityEvents() {
		s.events.Add(e)
	}
	if got := len(s.events.LostRecalled()); got != 4 {
		t.Fatalf("%d losses in the stored events, want 4", got)
	}
	body := func(policyNs, policy, ns string) string {
		return fmt.Sprintf(`{"policy":%q,"policyNamespace":%q,"kind":"StatefulSet","name":"web","namespace":%q}`, policy, policyNs, ns)
	}
	if w := do(s.h, s.viewer, http.MethodPost, "/api/protection-lost/dismiss", body("team-a", "web-allow", "team-a")); w.Code != http.StatusForbidden {
		t.Errorf("somebody who may only look: %d %s", w.Code, w.Body)
	}
	if w := do(s.h, s.limited, http.MethodPost, "/api/protection-lost/dismiss", body("team-b", "web-allow", "team-b")); w.Code != http.StatusForbidden {
		t.Errorf("a workload of another namespace: %d %s", w.Code, w.Body)
	}
	if w := do(s.h, s.limited, http.MethodPost, "/api/protection-lost/dismiss", body("", "every-web", "team-b")); w.Code != http.StatusForbidden {
		t.Errorf("a workload of another namespace, by a policy of the cluster: %d %s", w.Code, w.Body)
	}
	if got := len(s.standing(s.whole)); got != 4 {
		t.Fatalf("%d still lost after what was refused, want 4", got)
	}

	w := do(s.h, s.limited, http.MethodPost, "/api/protection-lost/dismiss", body("team-a", "web-allow", "team-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("dismiss = %d %s", w.Code, w.Body)
	}
	e := s.lastEntry()
	if e == nil || e.Action != "Dismiss protection warning: StatefulSet team-a/web" || e.Verb != "Dismiss" || e.Kind != "Tracing policy" ||
		e.Namespace != "team-a" || e.Name != "web-allow" || e.User != "alice" || e.Status != http.StatusOK {
		t.Errorf("entry = %+v", e)
	}
	// Its own workload, lost by a policy of the cluster.
	if w := do(s.h, s.limited, http.MethodPost, "/api/protection-lost/dismiss", body("", "every-web", "team-a")); w.Code != http.StatusOK {
		t.Errorf("dismiss of a cluster policy's = %d %s", w.Code, w.Body)
	}
	sameStrings(t, "after Dismiss", s.standing(s.whole), []string{
		"/every-web: StatefulSet team-b/web 2 of 2", "team-b/web-allow: StatefulSet team-b/web 2 of 2",
	})
	// Not reported again, however long it stays so, and the stored events
	// say that it was dismissed.
	s.look(6)
	sameStrings(t, "reported after Dismiss", s.reported(), nil)
	var recalled []string
	for _, l := range s.events.LostRecalled() {
		recalled = append(recalled, l.PolicyNamespace+"/"+l.Policy+": "+l.LostWorkload.String())
	}
	sort.Strings(recalled)
	sameStrings(t, "in the stored events after Dismiss", recalled, []string{"/every-web: StatefulSet team-b/web", "team-b/web-allow: StatefulSet team-b/web"})

	if w := do(s.h, s.limited, http.MethodPost, "/api/protection-lost/dismiss", body("team-a", "web-allow", "team-a")); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "this warning has ended") {
		t.Errorf("a warning that has ended: %d %s", w.Code, w.Body)
	}
	if w := do(s.h, s.whole, http.MethodPost, "/api/protection-lost/dismiss", `{"policy":"web-allow"}`); w.Code != http.StatusBadRequest {
		t.Errorf("half a request: %d %s", w.Code, w.Body)
	}
}

func saveBody(manifest string) string {
	b, _ := json.Marshal(map[string]string{"source": "yaml", "rawYaml": manifest})
	return string(b)
}

// Before a save, the editor asks which workloads the policy would stop
// selecting. Asking changes nothing and leaves no entry.
func TestTheEditorIsToldWhatASaveStopsSelecting(t *testing.T) {
	s := newLostServer(t)
	ask := func(c *http.Cookie, namespace, name, app string) (int, string) {
		var body map[string]any
		_ = json.Unmarshal([]byte(saveBody(lostManifest(namespace, name, app))), &body)
		body["name"], body["namespace"] = name, namespace
		b, _ := json.Marshal(body)
		w := do(s.h, c, http.MethodPost, "/api/protection-lost/check", string(b))
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	if code, body := ask(s.limited, "team-a", "web-allow", "web"); code != http.StatusOK || body != `{"stopsSelecting":[]}` {
		t.Errorf("a save that changes no selection: %d %s", code, body)
	}
	code, body := ask(s.limited, "team-a", "web-allow", "api")
	if want := `{"stopsSelecting":[{"kind":"StatefulSet","name":"web","namespace":"team-a","notSelected":2,"of":2}]}`; code != http.StatusOK || body != want {
		t.Errorf("a save that stops selecting web:\n got  %d %s\n want %s", code, body, want)
	}
	if code, body := ask(s.whole, "", "every-web", "api"); code != http.StatusOK || !strings.Contains(body, `"namespace":"team-a"`) || !strings.Contains(body, `"namespace":"team-b"`) {
		t.Errorf("a policy of the cluster: %d %s", code, body)
	}
	if code, _ := ask(s.limited, "team-b", "web-allow", "api"); code != http.StatusForbidden {
		t.Errorf("a policy of another namespace: %d", code)
	}
	if code, _ := ask(s.limited, "", "every-web", "api"); code != http.StatusForbidden {
		t.Errorf("a policy of the cluster, for an account limited to namespaces: %d", code)
	}
	if code, _ := ask(s.viewer, "team-a", "web-allow", "api"); code != http.StatusForbidden {
		t.Errorf("somebody who may only look: %d", code)
	}
	if code, body := ask(s.whole, "team-a", "no-such-policy", "api"); code != http.StatusOK || body != `{"stopsSelecting":[]}` {
		t.Errorf("a policy that is not there: %d %s", code, body)
	}
	if e := s.lastEntry(); e != nil {
		t.Errorf("asking left an entry: %+v", e)
	}
	s.look(4)
	sameStrings(t, "reported after asking", s.reported(), nil)
}

// A policy saved in Sentinel so that it stops selecting a workload: the
// entry of the save says which, and it is not reported as lost. The same
// change made outside Sentinel is.
func TestAChangeSavedInSentinelIsNotALoss(t *testing.T) {
	s := newLostServer(t)
	w := do(s.h, s.limited, http.MethodPut, "/api/policies/web-allow?namespace=team-a", saveBody(lostManifest("team-a", "web-allow", "api")))
	if w.Code != http.StatusOK {
		t.Fatalf("save = %d %s", w.Code, w.Body)
	}
	if e := s.lastEntry(); e == nil || e.Action != "Update tracing policy. No longer selects: StatefulSet team-a/web" || e.Verb != "Change" || e.Name != "web-allow" {
		t.Errorf("entry = %+v", e)
	}
	// Outside Sentinel, in the other namespace.
	s.outside("team-b", "web-allow", "api", false)
	s.look(4)
	sameStrings(t, "reported", s.reported(), []string{"web-allow: team-b StatefulSet/web"})
	sameStrings(t, "lost", s.standing(s.whole), []string{"team-b/web-allow: StatefulSet team-b/web 2 of 2"})

	// A save that changes no selection says nothing more than it did.
	w = do(s.h, s.limited, http.MethodPut, "/api/policies/web-allow?namespace=team-a", saveBody(lostManifest("team-a", "web-allow", "api")))
	if e := s.lastEntry(); w.Code != http.StatusOK || e == nil || e.Action != "Update tracing policy" {
		t.Errorf("a save that changes no selection: %d, entry %+v", w.Code, e)
	}
}

// A save that was refused changed nothing: what the policy then stops
// selecting, by another hand, is reported.
func TestASaveThatFailedDoesNotExcuseALoss(t *testing.T) {
	s := newLostServer(t)
	// The manifest names another policy: refused.
	w := do(s.h, s.whole, http.MethodPut, "/api/policies/web-allow?namespace=team-a", saveBody(lostManifest("team-a", "other-name", "api")))
	if w.Code < 400 {
		t.Fatalf("save = %d %s", w.Code, w.Body)
	}
	s.outside("team-a", "web-allow", "api", false)
	s.look(4)
	sameStrings(t, "reported", s.reported(), []string{"web-allow: team-a StatefulSet/web"})
}

// A policy deleted in Sentinel is not reported; one deleted outside is, for
// each workload it selected that still runs.
func TestAPolicyDeletedInSentinelIsNotALoss(t *testing.T) {
	s := newLostServer(t)
	if w := do(s.h, s.limited, http.MethodDelete, "/api/policies/web-allow?namespace=team-a", ""); w.Code >= 300 {
		t.Fatalf("delete = %d %s", w.Code, w.Body)
	}
	if err := s.dyn.Resource(lostGVR("x")).Namespace("team-b").Delete(context.Background(), "web-allow", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	s.look(4)
	sameStrings(t, "reported", s.reported(), []string{"web-allow: team-b StatefulSet/web"})
}

// An event of several workloads a policy lost at once is shown to an account
// limited to some namespaces with the workloads of those, and not at all when
// none is.
func TestAnEventOfSeveralWorkloadsIsShownByNamespace(t *testing.T) {
	e := security.Event{Namespace: "", Pod: "3 workloads", PolicyName: "all", Lost: &k8s.LostDetail{
		Mode: "Protect", NotSelected: 5, Of: 6, Count: 3, Since: "2026-12-30T10:00:00Z",
		Workloads: []k8s.LostWorkload{
			{Kind: "Deployment", Name: "api", Namespace: "team-a", NotSelected: 1, Of: 2},
			{Kind: "Deployment", Name: "web", Namespace: "team-a", NotSelected: 2, Of: 2},
			{Kind: "StatefulSet", Name: "db", Namespace: "team-b", NotSelected: 2, Of: 2},
		},
		Dismissed: []string{"team-a/Deployment/api", "team-b/StatefulSet/db"},
	}}
	if got, ok := eventFor(nil, e); !ok || !reflect.DeepEqual(got, e) {
		t.Errorf("the whole cluster: %+v %v", got, ok)
	}
	got, ok := eventFor(scope{"team-a", "team-c"}, e)
	if !ok || got.Namespace != "team-a" || got.Pod != "2 workloads" || got.Lost.Count != 2 || len(got.Lost.Workloads) != 2 ||
		got.Lost.NotSelected != 3 || got.Lost.Of != 4 || !reflect.DeepEqual(got.Lost.Dismissed, []string{"team-a/Deployment/api"}) {
		t.Errorf("team-a: %+v %+v %v", got, got.Lost, ok)
	}
	got, ok = eventFor(scope{"team-b"}, e)
	if !ok || got.Namespace != "team-b" || got.Pod != "StatefulSet/db" || got.Lost.Count != 0 || got.Lost.Workloads != nil ||
		got.Lost.Kind != "StatefulSet" || got.Lost.Name != "db" || got.Lost.NotSelected != 2 || got.Lost.Of != 2 {
		t.Errorf("team-b: %+v %+v %v", got, got.Lost, ok)
	}
	if _, ok := eventFor(scope{"team-c"}, e); ok {
		t.Error("shown to an account of another namespace")
	}
	if e.Lost.Count != 3 || len(e.Lost.Workloads) != 3 || e.Pod != "3 workloads" {
		t.Errorf("the stored event was changed: %+v", e.Lost)
	}
	if got := eventsFor(scope{"team-b"}, []security.Event{e, {Namespace: "team-a", Pod: "web-0"}, {Namespace: "team-b", Pod: "web-1"}}); len(got) != 2 || got[1].Pod != "web-1" {
		t.Errorf("a list: %+v", got)
	}
}
