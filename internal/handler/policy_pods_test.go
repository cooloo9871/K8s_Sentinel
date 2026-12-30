package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// podsScene is a cluster of two teams' namespaces: pods in each, a policy in
// each and one for the whole cluster. It returns the handler tree and the
// session of an account of the whole cluster and of one limited to team-a.
func podsScene(t *testing.T) (h http.Handler, whole, limited *http.Cookie) {
	t.Helper()
	running := func(ns, name, app string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: map[string]string{"app": app}},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
				Name: "app", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}}},
		}
	}
	pods := []*corev1.Pod{
		running("team-a", "web-a1", "web"), running("team-a", "web-a2", "web"), running("team-a", "db-a1", "db"),
		running("team-b", "web-b1", "web"), running("team-b", "secret-b2", "web"), running("team-b", "secret-b3", "web"),
	}
	// The pods are read over HTTP, as from the API server.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		list := map[string]any{"kind": "List", "apiVersion": "v1", "items": []any{}}
		if strings.HasSuffix(r.URL.Path, "/pods") {
			list["items"] = pods
		}
		_ = json.NewEncoder(w).Encode(list)
	}))
	t.Cleanup(api.Close)
	typed, err := kubernetes.NewForConfig(&rest.Config{Host: api.URL})
	if err != nil {
		t.Fatal(err)
	}
	gvr := func(resource string) schema.GroupVersionResource {
		return schema.GroupVersionResource{Group: "cilium.io", Version: "v1alpha1", Resource: resource}
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		gvr("tracingpolicies"):           "TracingPolicyList",
		gvr("tracingpoliciesnamespaced"): "TracingPolicyNamespacedList",
	})
	web := map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}}}
	for _, p := range []struct{ ns, name string }{{"team-a", "web-allow"}, {"team-b", "web-allow"}, {"", "every-web"}} {
		obj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy",
			"metadata": map[string]any{"name": p.name}, "spec": web,
		}}
		ri := dyn.Resource(gvr("tracingpolicies")).Namespace("")
		if p.ns != "" {
			obj.SetKind("TracingPolicyNamespaced")
			obj.SetNamespace(p.ns)
			ri = dyn.Resource(gvr("tracingpoliciesnamespaced")).Namespace(p.ns)
		}
		if _, err := ri.Create(context.Background(), obj, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	users := auth.NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	secret := []byte("0123456789abcdef0123456789abcdef")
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
	h = New(Config{Users: users, Secret: secret, Store: k8s.NewStore(dyn, typed, nil, "")})
	return h, session("root", nil), session("alice", []string{"team-a"})
}

func listedPods(t *testing.T, h http.Handler, c *http.Cookie) (map[string]int, string) {
	t.Helper()
	w := do(h, c, http.MethodGet, "/api/policies", "")
	if w.Code != http.StatusOK {
		t.Fatalf("list = %d %s", w.Code, w.Body)
	}
	var records []struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
		Pods      *int   `json:"pods"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &records); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, r := range records {
		if r.Pods == nil {
			t.Errorf("%s/%s carries no number of pods", r.Namespace, r.Name)
			continue
		}
		got[r.Namespace+"/"+r.Name] = *r.Pods
	}
	return got, w.Body.String()
}

// The list carries, for each policy, how many pods it selects now.
func TestThePolicyListCountsThePodsSelected(t *testing.T) {
	h, whole, _ := podsScene(t)
	got, _ := listedPods(t, h, whole)
	want := map[string]int{"team-a/web-allow": 2, "team-b/web-allow": 3, "/every-web": 5}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("pods = %v, want %v", got, want)
	}
}

// An account limited to namespaces gets the numbers of its own policies, and
// nothing that was counted in another namespace.
func TestThePolicyListOfALimitedAccountCountsOnlyItsOwn(t *testing.T) {
	h, _, limited := podsScene(t)
	got, body := listedPods(t, h, limited)
	if want := map[string]int{"team-a/web-allow": 2}; !reflect.DeepEqual(got, want) {
		t.Errorf("pods = %v, want %v", got, want)
	}
	for _, other := range []string{"team-b", "every-web", "secret"} {
		if strings.Contains(body, other) {
			t.Errorf("the list of an account of team-a says %q: %s", other, body)
		}
	}
}

// The form's preview is counted as the list counts: the form's own fields in,
// the pods that policy would select out.
func TestTheSelectorPreviewAnswersForTheTracingForm(t *testing.T) {
	h, whole, _ := podsScene(t)
	ask := func(body string) (int, k8s.PodsSelected) {
		w := do(h, whole, http.MethodPost, "/api/selector-preview", body)
		var got k8s.PodsSelected
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		return w.Code, got
	}
	code, got := ask(`{"namespace":"team-a","matchLabels":{"app":"web"},"tracing":{}}`)
	if code != http.StatusOK || got.Total != 2 || len(got.Pods) != 2 || got.Pods[0].Name != "web-a1" || !reflect.DeepEqual(got.Containers, []string{"app"}) {
		t.Errorf("namespaced: %d %+v", code, got)
	}
	if code, got = ask(`{"matchLabels":{"app":"web"},"tracing":{}}`); code != http.StatusOK || got.Total != 5 {
		t.Errorf("cluster-wide: %d %+v", code, got)
	}
	if code, got = ask(`{"namespace":"team-a","tracing":{}}`); code != http.StatusOK || got.Total != 3 {
		t.Errorf("no labels: %d %+v", code, got)
	}
	// A container no pod has: the policy would be in force nowhere.
	if code, got = ask(`{"namespace":"team-a","matchLabels":{"app":"web"},"tracing":{"containers":["sidecar"]}}`); code != http.StatusOK || got.Total != 0 || !reflect.DeepEqual(got.Containers, []string{"app"}) {
		t.Errorf("unknown container: %d %+v", code, got)
	}
	// What no pod can carry selects nothing, and is no error: Tetragon reads
	// a value as it is written.
	if code, got = ask(`{"namespace":"team-a","matchLabels":{"app":"web,app=db"},"tracing":{}}`); code != http.StatusOK || got.Total != 0 {
		t.Errorf("a value no label can have: %d %+v", code, got)
	}
	if code, _ = ask(`not json`); code != http.StatusBadRequest {
		t.Errorf("not JSON: %d", code)
	}
}

// A limited account asks about its own namespaces only, and no selector it
// writes there reaches a pod of another.
func TestTheTracingPreviewKeepsALimitedAccountToItsNamespaces(t *testing.T) {
	h, _, limited := podsScene(t)
	for _, body := range []string{`{"namespace":"team-b","matchLabels":{"app":"web"},"tracing":{}}`, `{"matchLabels":{"app":"web"},"tracing":{}}`, `{"tracing":{}}`} {
		if w := do(h, limited, http.MethodPost, "/api/selector-preview", body); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "secret") {
			t.Errorf("%s = %d %s, want 403", body, w.Code, w.Body)
		}
	}
	w := do(h, limited, http.MethodPost, "/api/selector-preview", `{"namespace":"team-a","tracing":{}}`)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "team-b") || strings.Contains(w.Body.String(), "secret") {
		t.Errorf("own namespace = %d %s", w.Code, w.Body)
	}
	var got k8s.PodsSelected
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if got.Total != 3 {
		t.Errorf("own namespace: %d pods, want 3", got.Total)
	}
}

// What a list left open asks for: the numbers alone, by policy, and for a
// limited account only those of its own namespaces.
func TestThePolicyListAnswersWithTheNumbersAlone(t *testing.T) {
	h, whole, limited := podsScene(t)
	ask := func(c *http.Cookie) (map[string]int, string) {
		t.Helper()
		w := do(h, c, http.MethodGet, "/api/policies?only=pods", "")
		if w.Code != http.StatusOK {
			t.Fatalf("numbers = %d %s", w.Code, w.Body)
		}
		var answer struct {
			Age    *int64         `json:"age"`
			Counts []k8s.PodCount `json:"counts"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
			t.Fatalf("%v: %s", err, w.Body)
		}
		if answer.Age == nil || *answer.Age < 0 || *answer.Age > 60_000 {
			t.Errorf("the answer does not say how old it is: %s", w.Body)
		}
		got := map[string]int{}
		for _, c := range answer.Counts {
			got[c.Scope+" "+c.Namespace+"/"+c.Name] = *c.Pods
		}
		return got, w.Body.String()
	}
	got, body := ask(whole)
	want := map[string]int{"namespaced team-a/web-allow": 2, "namespaced team-b/web-allow": 3, "cluster /every-web": 5}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("numbers = %v, want %v", got, want)
	}
	if strings.Contains(body, "rawYaml") || strings.Contains(body, "createdBy") {
		t.Errorf("more than the numbers: %s", body)
	}
	// The same answer, cut down: worked out once, whoever asks.
	got, body = ask(limited)
	if want := map[string]int{"namespaced team-a/web-allow": 2}; !reflect.DeepEqual(got, want) {
		t.Errorf("numbers of an account of team-a = %v, want %v", got, want)
	}
	for _, other := range []string{"team-b", "every-web", "secret"} {
		if strings.Contains(body, other) {
			t.Errorf("the numbers of an account of team-a say %q: %s", other, body)
		}
	}
	if got, _ = ask(whole); len(got) != 3 {
		t.Errorf("after a limited account asked, the whole cluster gets %v", got)
	}
}
