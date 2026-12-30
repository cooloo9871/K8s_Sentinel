package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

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

// Keep, later, is its own entry. The list says what is kept and what can be.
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
	e := s.do(http.MethodPost, "/api/quarantine/shop/web-1/keep", nil)
	s.want(e, kindPod, verbChange, "shop", "web-1",
		"kept: ∅ → yes",
		"podTemplateHash: 7c9d8f6b5 → quarantined",
		"keptFrom: ∅ → web/7c9d8f6b5")
	if e.Action != "Keep quarantined pod" {
		t.Errorf("action = %q", e.Action)
	}
	if got := listed(); got["web-1"] != "kept from web" {
		t.Errorf("after: %v", got)
	}

	// Refused, with the reason, and nothing changed: a pod that is no
	// Deployment's, and one that is not quarantined.
	for pod, why := range map[string]string{"db-0": "not a Deployment's", "web-2": "not quarantined"} {
		w, e := s.as("root", http.MethodPost, "/api/quarantine/shop/"+pod+"/keep", nil)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), why) || e == nil || len(e.Changes) != 0 {
			t.Errorf("keep of %s: %d %s, entry %+v", pod, w.Code, w.Body, e)
		}
	}
	if got := s.podLabels("web-2"); got["pod-template-hash"] != "7c9d8f6b5" {
		t.Errorf("a pod that is not quarantined was taken out of its Deployment: %v", got)
	}
	// Keep asked for a pod that cannot be kept: not quarantined either.
	w, _ := s.as("root", http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": "db-0", "keep": true})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not a Deployment's") {
		t.Errorf("quarantine with keep of a StatefulSet's pod: %d %s", w.Code, w.Body)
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
		if w, _ := s.as(account, http.MethodPost, "/api/quarantine/shop/web-1/keep", nil); w.Code != http.StatusForbidden {
			t.Errorf("%s keeps a pod: %d %s", account, w.Code, w.Body)
		}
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
	keepScene(t, s, "web-1")
	s.space.Free = 1 << 20
	if w, _ := s.as("root", http.MethodPost, "/api/quarantine", map[string]any{"namespace": "shop", "pod": "web-1", "keep": true}); w.Code != http.StatusNoContent {
		t.Fatalf("quarantine with keep on a full volume: %d %s", w.Code, w.Body)
	}
	if got := s.podLabels("web-1"); got["pod-template-hash"] != "quarantined" || got["sentinel.io/quarantine"] != "true" {
		t.Errorf("labels: %v", got)
	}
	if w, _ := s.as("root", http.MethodDelete, "/api/quarantine/shop/web-1", nil); w.Code != http.StatusNoContent {
		t.Errorf("release of a kept pod on a full volume: %d %s", w.Code, w.Body)
	}
}
