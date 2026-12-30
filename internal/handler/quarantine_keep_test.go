package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// keepScene is the Deployment web in shop with these pods of its, and a
// StatefulSet's pod db-0.
func keepScene(t *testing.T, s *auditServer, pods ...string) {
	t.Helper()
	s.typed.Resources = append(s.typed.Resources, &metav1.APIResourceList{
		GroupVersion: "cilium.io/v2", APIResources: []metav1.APIResource{{Name: "ciliumclusterwidenetworkpolicies"}},
	})
	yes := true
	by := func(kind, name string) []metav1.OwnerReference {
		return []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, Controller: &yes}}
	}
	ctx := context.Background()
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Name: "web-7c9d8f6b5", Namespace: "shop", OwnerReferences: by("Deployment", "web")},
		Spec: appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"app": "web", "pod-template-hash": "7c9d8f6b5"},
		}},
	}
	if _, err := s.typed.AppsV1().ReplicaSets("shop").Create(ctx, rs, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	made := []*corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "db-0", Namespace: "shop", OwnerReferences: by("StatefulSet", "db")}}}
	for _, name := range pods {
		made = append(made, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "shop", OwnerReferences: by("ReplicaSet", "web-7c9d8f6b5"),
			Labels: map[string]string{"app": "web", "pod-template-hash": "7c9d8f6b5"},
		}})
	}
	for _, p := range made {
		if _, err := s.typed.CoreV1().Pods("shop").Create(ctx, p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
}

func (s *auditServer) podAnnotations(name string) map[string]string {
	s.t.Helper()
	p, err := s.typed.CoreV1().Pods("shop").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		s.t.Fatal(err)
	}
	return p.Annotations
}

func (s *auditServer) podLabels(name string) map[string]string {
	s.t.Helper()
	p, err := s.typed.CoreV1().Pods("shop").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		s.t.Fatal(err)
	}
	return p.Labels
}

// Part 5 of "protection not interrupted by changes". The Audit Log says of a
// quarantine that the pod was kept and what its label was and is; of a
// release, that the pod was left outside its Deployment.
func TestAQuarantineWithKeepSaysSoInTheAuditLog(t *testing.T) {
	s := newAuditServer(t)
	keepScene(t, s, "web-1")
	e := s.do(http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": "web-1", "keep": true})
	s.want(e, kindPod, verbQuarantine, "shop", "web-1",
		"label: ∅ → sentinel.io/quarantine=true",
		"kept: ∅ → yes",
		"podTemplateHash: 7c9d8f6b5 → quarantined",
		"keptFrom: ∅ → web/7c9d8f6b5")
	if got := s.podLabels("web-1"); got["pod-template-hash"] != "quarantined" || got["app"] != "web" {
		t.Errorf("labels: %v", got)
	}
	e = s.do(http.MethodDelete, "/api/quarantine/shop/web-1", nil)
	s.want(e, kindPod, verbRelease, "shop", "web-1", "label: sentinel.io/quarantine=true → ∅")
	for _, c := range changes(e) {
		if strings.HasPrefix(c, "kept") || strings.HasPrefix(c, "podTemplateHash") {
			t.Errorf("a release says the pod went back to its Deployment: %s", c)
		}
	}
	if got := s.podLabels("web-1"); got["pod-template-hash"] != "quarantined" {
		t.Errorf("a release put the pod back: %v", got)
	}
}

// A call without the field is one from before there was keep: a script, or a
// page loaded before the upgrade. It does what it did.
func TestAQuarantineWithoutTheFieldKeepsNothing(t *testing.T) {
	s := newAuditServer(t)
	keepScene(t, s, "web-1")
	e := s.do(http.MethodPost, "/api/quarantine", map[string]string{"namespace": "shop", "pod": "web-1"})
	for _, c := range changes(e) {
		if strings.HasPrefix(c, "kept") || strings.HasPrefix(c, "podTemplateHash") {
			t.Errorf("kept unasked: %s", c)
		}
	}
	if got := s.podLabels("web-1"); got["pod-template-hash"] != "7c9d8f6b5" {
		t.Errorf("labels: %v", got)
	}
}

// Keep, later, is the same request saying that keep is all it asks, and its
// own entry. The list says what is kept and what can be.
func TestKeepLaterIsItsOwnEntry(t *testing.T) {
	s := newAuditServer(t)
	keepScene(t, s, "web-1", "web-2")
	for _, pod := range []string{"web-1", "db-0"} {
		s.do(http.MethodPost, "/api/quarantine", map[string]string{"namespace": "shop", "pod": pod})
	}
	listed := func() map[string]string {
		var list []struct {
			Pod, Deployment string
			Kept            *bool
		}
		if err := json.Unmarshal([]byte(s.get("/api/quarantine")), &list); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, p := range list {
			out[p.Pod] = "none"
			if p.Kept != nil {
				out[p.Pod] = map[bool]string{true: "kept from ", false: "in "}[*p.Kept] + p.Deployment
			}
		}
		return out
	}
	if got := listed(); got["web-1"] != "in web" || got["db-0"] != "none" {
		t.Errorf("before: %v", got)
	}
	at := s.podAnnotations("web-1")["sentinel.io/quarantined-at"]
	w, e := s.as("root", http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": "web-1", "only": "keep"})
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"kept":true}` || e == nil {
		t.Fatalf("keep later: %d %s, entry %+v", w.Code, w.Body, e)
	}
	s.want(e, kindPod, verbChange, "shop", "web-1",
		"kept: ∅ → yes",
		"podTemplateHash: 7c9d8f6b5 → quarantined",
		"keptFrom: ∅ → web/7c9d8f6b5")
	if e.Action != "Keep quarantined pod" {
		t.Errorf("action = %q", e.Action)
	}
	for _, c := range changes(e) {
		if strings.HasPrefix(c, "quarantined") || strings.HasPrefix(c, "label") {
			t.Errorf("keep later changed the quarantine: %s", c)
		}
	}
	if got := s.podAnnotations("web-1")["sentinel.io/quarantined-at"]; got != at || at == "" {
		t.Errorf("quarantined at %q, was %q", got, at)
	}
	if got := listed(); got["web-1"] != "kept from web" {
		t.Errorf("after: %v", got)
	}

	// Refused, with the reason, and nothing changed: a quarantined pod that
	// is no Deployment's.
	w, e = s.as("root", http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": "db-0", "only": "keep"})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not kept: it is not a Deployment's") ||
		e == nil || len(e.Changes) != 0 || e.Action != "Keep quarantined pod" || !strings.Contains(e.Reason, "not a Deployment's") {
		t.Errorf("keep of db-0: %d %s, entry %+v", w.Code, w.Body, e)
	}

	// The second review of pull request 27, must-fix 1. The list is as old as
	// its last load: asked to keep a pod somebody released since, or one that
	// never was quarantined, Sentinel quarantines nothing and says so.
	s.do(http.MethodPost, "/api/quarantine", map[string]string{"namespace": "shop", "pod": "web-2"})
	s.do(http.MethodDelete, "/api/quarantine/shop/web-2", nil)
	w, e = s.as("root", http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": "web-2", "only": "keep"})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not kept: it is no longer quarantined") ||
		e == nil || len(e.Changes) != 0 || e.Action != "Keep quarantined pod" || !strings.Contains(e.Reason, "no longer quarantined") {
		t.Errorf("keep of a released pod: %d %s, entry %+v", w.Code, w.Body, e)
	}
	if got := s.podAnnotations("web-2"); got["sentinel.io/quarantined-by"] != "" {
		t.Errorf("web-2: %v", got)
	}
	if w, _ := s.as("root", http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": "web-2", "only": "all"}); w.Code != http.StatusBadRequest {
		t.Errorf("only: all: %d %s", w.Code, w.Body)
	}

	// There is the one request and no other route.
	if w, _ := s.as("root", http.MethodPost, "/api/quarantine/shop/web-2/keep", nil); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Errorf("a route of its own: %d %s", w.Code, w.Body)
	}
	if got := s.podLabels("web-2"); got["pod-template-hash"] != "7c9d8f6b5" || got["sentinel.io/quarantine"] != "" {
		t.Errorf("web-2: %v", got)
	}
}

// Isolation comes first. A pod that cannot be kept is quarantined as it was
// before there was keep; the answer and the Audit Log say it is not kept, and
// why.
func TestAPodThatCannotBeKeptIsQuarantinedAndSaysSo(t *testing.T) {
	s := newAuditServer(t)
	keepScene(t, s, "web-1")
	dying, err := s.typed.CoreV1().Pods("shop").Get(context.Background(), "web-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	now := metav1.Now()
	dying.DeletionTimestamp = &now
	dying.Finalizers = []string{"example.test/hold"}
	if _, err := s.typed.CoreV1().Pods("shop").Update(context.Background(), dying, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	for pod, want := range map[string]string{
		"db-0":  `{"kept":false,"notKept":"it is not a Deployment's","notApplicable":true}`,
		"web-1": `{"kept":false,"notKept":"it is already being deleted"}`,
	} {
		w, e := s.as("root", http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": pod, "keep": true})
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want || e == nil {
			t.Fatalf("%s: %d %s, entry %+v", pod, w.Code, w.Body, e)
		}
		var said struct{ NotKept string }
		_ = json.Unmarshal(w.Body.Bytes(), &said)
		s.want(e, kindPod, verbQuarantine, "shop", pod,
			"label: ∅ → sentinel.io/quarantine=true",
			"kept: ∅ → no",
			"notKept: ∅ → "+said.NotKept)
		if e.Action != "Quarantine pod" {
			t.Errorf("%s: action = %q", pod, e.Action)
		}
		if got := s.podLabels(pod); got["sentinel.io/quarantine"] != "true" || got["pod-template-hash"] == "quarantined" {
			t.Errorf("%s: %v", pod, got)
		}
	}
}

// The second review of pull request 27, should-fix 2. A quarantine is entered
// as one whatever the pod carried: a label somebody set to another value, or
// a quarantine that was there already.
func TestAQuarantineIsEnteredAsWhatWasDone(t *testing.T) {
	s := newAuditServer(t)
	keepScene(t, s, "web-1")
	p, err := s.typed.CoreV1().Pods("shop").Get(context.Background(), "web-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p.Labels["sentinel.io/quarantine"] = "false"
	if _, err := s.typed.CoreV1().Pods("shop").Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"sentinel.io/quarantine=false", "sentinel.io/quarantine=true"} {
		e := s.do(http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": "web-1", "keep": true})
		if e.Action != "Quarantine pod" || e.Verb != verbQuarantine {
			t.Errorf("from %s: entered as %s / %s", label, e.Action, e.Verb)
		}
		quarantined := false
		for _, c := range changes(e) {
			quarantined = quarantined || strings.HasPrefix(c, "quarantinedAt") || strings.HasPrefix(c, "quarantinedBy")
		}
		if label == "sentinel.io/quarantine=false" && !quarantined {
			t.Errorf("from %s: %v", label, changes(e))
		}
	}
}

// Without keep the answer is what it was: nothing.
func TestAQuarantineWithoutKeepAnswersAsBefore(t *testing.T) {
	s := newAuditServer(t)
	keepScene(t, s, "web-1")
	w, _ := s.as("root", http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": "web-1", "keep": false})
	if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// The dialog's question waits for no list: the account's one list at a time
// may take as long as it takes, and the dialog is answered.
func TestTheDialogsQuestionWaitsForNoList(t *testing.T) {
	s := newAuditServer(t)
	keepScene(t, s, "web-1")
	lists.mu.Lock()
	lists.busy["root"] = true
	lists.mu.Unlock()
	t.Cleanup(func() {
		lists.mu.Lock()
		delete(lists.busy, "root")
		lists.changed.Broadcast()
		lists.mu.Unlock()
	})
	answered := make(chan string, 1)
	go func() { answered <- s.get("/api/quarantine/shop/web-1") }()
	select {
	case got := <-answered:
		if strings.TrimSpace(got) != `{"keepable":true}` {
			t.Errorf("answer: %s", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the dialog waits behind the account's list")
	}
}

// The dialog asks whether to offer the box.
func TestTheDialogIsToldWhetherKeepIsOffered(t *testing.T) {
	s := newAuditServer(t)
	keepScene(t, s, "web-1")
	for pod, want := range map[string]string{"web-1": `{"keepable":true}`, "db-0": `{"keepable":false}`, "gone": `{"keepable":false}`} {
		if got := strings.TrimSpace(s.get("/api/quarantine/shop/" + pod)); got != want {
			t.Errorf("%s: %s, want %s", pod, got, want)
		}
	}
}

// No new permission: keep is Quarantine: manage, in the account's namespaces.
func TestKeepNeedsWhatQuarantineNeeds(t *testing.T) {
	s := newAuditServer(t)
	keepScene(t, s, "web-1")
	if err := s.users.Create("other-ns", "longenough", auth.RoleAdmin, []string{"elsewhere"}); err != nil {
		t.Fatal(err)
	}
	s.do(http.MethodPost, "/api/quarantine", map[string]string{"namespace": "shop", "pod": "web-1"})
	for _, account := range []string{"viewer", "other-ns"} {
		if w, _ := s.as(account, http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": "web-1", "keep": true}); w.Code != http.StatusForbidden {
			t.Errorf("%s quarantines with keep: %d %s", account, w.Code, w.Body)
		}
	}
	if got := s.podLabels("web-1"); got["pod-template-hash"] != "7c9d8f6b5" {
		t.Errorf("labels: %v", got)
	}
}

// The owner's rule for a full audit volume: containing a pod and letting it
// go are never refused. With keep it is the same request, so it is not either.
func TestQuarantineWithKeepIsAllowedOnAFullVolume(t *testing.T) {
	s := newAuditServer(t)
	keepScene(t, s, "web-1", "web-2")
	s.space.Free = 1 << 20
	keep := func(pod string) {
		t.Helper()
		if w, _ := s.as("root", http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": pod, "keep": true}); w.Code != http.StatusOK {
			t.Fatalf("quarantine with keep on a full volume: %d %s", w.Code, w.Body)
		}
	}
	keep("web-1")
	if got := s.podLabels("web-1"); got["pod-template-hash"] != "quarantined" || got["sentinel.io/quarantine"] != "true" {
		t.Errorf("labels: %v", got)
	}
	if w, _ := s.as("root", http.MethodDelete, "/api/quarantine/shop/web-1", nil); w.Code != http.StatusNoContent {
		t.Errorf("release of a kept pod on a full volume: %d %s", w.Code, w.Body)
	}
	// Keep, later, is that same request.
	if w, _ := s.as("root", http.MethodPost, "/api/quarantine", map[string]string{"namespace": "shop", "pod": "web-2"}); w.Code != http.StatusNoContent {
		t.Fatalf("quarantine on a full volume: %d %s", w.Code, w.Body)
	}
	if w, _ := s.as("root", http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": "web-2", "only": "keep"}); w.Code != http.StatusOK {
		t.Fatalf("keep later on a full volume: %d %s", w.Code, w.Body)
	}
	if got := s.podLabels("web-2"); got["pod-template-hash"] != "quarantined" {
		t.Errorf("labels: %v", got)
	}
}
