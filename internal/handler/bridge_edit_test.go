package handler

import (
	"context"
	"net/http"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

func (s *auditServer) stored(name string) string {
	s.t.Helper()
	p, err := s.dyn.Resource(namespacedTracing).Namespace("shop").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		s.t.Fatal(err)
	}
	raw, _ := p.MarshalJSON()
	return string(raw)
}

// An edit with agents there is answered at once, as started, and is not yet
// made: its entry says what was asked for. Until it has ended nobody else
// changes the policy, and the answer says who is.
func TestAnEditIsStartedAndItsEntrySaysWhatWasAsked(t *testing.T) {
	s := newAuditServer(t)
	s.withAgent()
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	if err := s.users.Create("second", "longenough", auth.RoleAdmin, nil); err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(tracingYAML, "/bin/sh", "/bin/bash", 1)
	w, e := s.as("root", http.MethodPut, "/api/policies/watch-shells?namespace=shop", map[string]string{"source": "yaml", "rawYaml": edited})
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), "changing") {
		t.Fatalf("answer: %d %s", w.Code, w.Body)
	}
	if e == nil || e.Status != http.StatusAccepted || !strings.Contains(strings.Join(changes(e), ";"), "/bin/sh → /bin/bash") {
		t.Errorf("entry of the request: %+v, changes %v", e, changes(e))
	}
	if strings.Contains(s.stored("watch-shells"), "/bin/bash") || len(s.bridges()) != 1 {
		t.Errorf("the policy was written with the request, or no bridge: %v", s.bridges())
	}
	if list := s.policies("root"); len(list) != 1 || list[0].Change == nil {
		t.Errorf("the list: %+v", list)
	}
	for what, body := range map[string]string{"another edit": strings.Replace(tracingYAML, "/bin/sh", "/bin/zsh", 1), "an edit to what it is now": tracingYAML} {
		w, _ = s.as("second", http.MethodPut, "/api/policies/watch-shells?namespace=shop", map[string]string{"source": "yaml", "rawYaml": body})
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "root is changing this policy") {
			t.Errorf("%s: %d %s", what, w.Code, w.Body)
		}
	}
	if w, _ := s.as("second", http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Monitoring"}); w.Code != http.StatusConflict {
		t.Errorf("a switch to the mode it has, while it is being edited: %d %s", w.Code, w.Body)
	}
	if len(s.bridges()) != 1 || strings.Contains(s.stored("watch-shells"), "zsh") {
		t.Error("something of the second edit was applied")
	}
}

// Apply without bridge is for whoever may change the policy: an account of
// another namespace and a viewer are refused. It makes the change that waits
// at once, and its entry says what changed.
func TestApplyWithoutBridgeIsForWhoMayChangeThePolicy(t *testing.T) {
	s := newAuditServer(t)
	s.withAgent()
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	for name, in := range map[string][]string{"shopkeeper": {"shop"}, "elsewhere": {"other"}} {
		if err := s.users.Create(name, "longenough", auth.RoleAdmin, nil); err != nil {
			t.Fatal(err)
		}
		s.users.SetNamespaces(name, in)
	}
	const apply = "/api/policies/watch-shells/apply?namespace=shop"
	if w, _ := s.as("shopkeeper", http.MethodPost, apply, nil); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "not being changed") {
		t.Errorf("with no change to apply: %d %s", w.Code, w.Body)
	}
	edited := strings.Replace(tracingYAML, "/bin/sh", "/bin/bash", 1)
	s.as("root", http.MethodPut, "/api/policies/watch-shells?namespace=shop", map[string]string{"source": "yaml", "rawYaml": edited})
	for _, account := range []string{"elsewhere", "viewer"} {
		if w, _ := s.as(account, http.MethodPost, apply, nil); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", account, w.Code)
		}
	}
	if strings.Contains(s.stored("watch-shells"), "/bin/bash") {
		t.Fatal("applied by an account that may not")
	}
	w, e := s.as("shopkeeper", http.MethodPost, apply, nil)
	if w.Code != http.StatusOK || !strings.Contains(s.stored("watch-shells"), "/bin/bash") || len(s.bridges()) != 0 {
		t.Fatalf("answer: %d %s, bridges %v", w.Code, w.Body, s.bridges())
	}
	if e == nil || e.Action != "Apply tracing policy without bridge" || e.User != "shopkeeper" || e.Name != "watch-shells" ||
		!strings.Contains(strings.Join(changes(e), ";"), "/bin/sh → /bin/bash") {
		t.Errorf("entry: %+v, changes %v", e, changes(e))
	}
}

// How an edit ended is an entry under the edit's name, and one that was
// applied without bridge is a success that names no node.
func TestTheEndOfAnEditIsWrittenAsAnUpdate(t *testing.T) {
	s := newAuditServer(t)
	write := BridgeAudit(s.log)
	base := k8s.BridgeOutcome{ID: "c1", Namespace: "shop", Name: "web-allow", By: "alice", What: "edit", Was: "Protect", To: "Protect", Changed: true}
	bridged, unbridged := base, base
	bridged.Nodes = []string{"w1"}
	unbridged.Unbridged, unbridged.Reason = true, "Applied without bridge by bob."
	write(bridged)
	write(unbridged)
	got := s.oldestFirst()
	if e := got[0]; e.Action != "Update tracing policy" || e.Status != http.StatusOK || e.Bridge == nil || len(e.Changes) != 0 {
		t.Errorf("bridged: %+v", e)
	}
	if e := got[1]; e.Action != "Update tracing policy" || e.Status != http.StatusOK || e.Bridge != nil || e.Reason != "Applied without bridge by bob." {
		t.Errorf("without bridge: %+v", e)
	}
}

// A policy that a finalizer holds is not answered as deleted: it is still in
// the list.
func TestDeletingAHeldPolicyIsNotAnsweredAsDeleted(t *testing.T) {
	s := newAuditServer(t)
	s.uids()
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	ri := s.dyn.Resource(namespacedTracing).Namespace("shop")
	p, err := ri.Get(context.Background(), "watch-shells", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p.SetFinalizers([]string{"example.com/hold"})
	if _, err := ri.Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	// As the API server: a delete of what a finalizer holds only marks it.
	s.dyn.PrependReactor("delete", "tracingpoliciesnamespaced", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, nil
	})
	w, e := s.as("root", http.MethodDelete, "/api/policies/watch-shells?namespace=shop", nil)
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), "example.com/hold") || strings.Contains(w.Body.String(), `"deleted"`) {
		t.Errorf("answer: %d %s", w.Code, w.Body)
	}
	if e == nil || e.Status != http.StatusAccepted {
		t.Errorf("entry: %+v", e)
	}
	if len(s.policies("root")) != 1 {
		t.Error("not in the list")
	}
}
