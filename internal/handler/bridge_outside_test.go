package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// outside writes the policy as someone with kubectl does: its version moves.
func (s *auditServer) outside(version, binary string) {
	s.t.Helper()
	ri := s.dyn.Resource(namespacedTracing).Namespace("shop")
	p, err := ri.Get(context.Background(), "watch-shells", metav1.GetOptions{})
	if err != nil {
		s.t.Fatal(err)
	}
	raw, _ := p.MarshalJSON()
	if err := p.UnmarshalJSON([]byte(strings.Replace(string(raw), "/bin/sh", binary, 1))); err != nil {
		s.t.Fatal(err)
	}
	p.SetResourceVersion(version)
	if _, err := ri.Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		s.t.Fatal(err)
	}
}

// An editor that was opened before someone else changed the policy does not
// write over that change: it is told so, in both editors. What sends no
// version is taken as before.
func TestAnEditorOpenedBeforeSomeoneElsesChangeIsRefused(t *testing.T) {
	s := newAuditServer(t)
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	s.outside("7", "/bin/sh")
	const path = "/api/policies/watch-shells?namespace=shop"
	open := func() k8s.PolicyRecord {
		w, _ := s.as("root", http.MethodGet, path, nil)
		var rec struct {
			k8s.PolicyRecord
			ResourceVersion string `json:"resourceVersion"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &rec); err != nil || rec.ResourceVersion == "" {
			t.Fatalf("opened: %d %s", w.Code, w.Body)
		}
		rec.PolicyRecord.RawYAML = strings.Replace(rec.RawYAML, "/bin/sh", "/bin/mine", 1)
		return rec.PolicyRecord
	}
	opened := open()
	if !strings.Contains(opened.RawYAML, `resourceVersion: "7"`) {
		t.Fatalf("the editor's text: %s", opened.RawYAML)
	}
	s.outside("8", "/bin/theirs")

	form := func(version string) map[string]any {
		return map[string]any{"source": "form", "resourceVersion": version, "form": map[string]any{
			"name": "watch-shells", "namespace": "shop", "processMode": "blacklist", "process": []map[string]any{{"binaries": []string{"/bin/mine"}}}}}
	}
	for what, body := range map[string]any{
		"the YAML editor":     map[string]string{"source": "yaml", "rawYaml": opened.RawYAML},
		"the form":            form("7"),
		"YAML the form wrote": map[string]string{"source": "yaml", "resourceVersion": "7", "rawYaml": strings.Replace(tracingYAML, "/bin/sh", "/bin/mine", 1)},
	} {
		w, _ := s.as("root", http.MethodPut, path, body)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "changed since it was opened") {
			t.Errorf("%s: %d %s", what, w.Code, w.Body)
		}
		if now := s.stored("watch-shells"); !strings.Contains(now, "/bin/theirs") || strings.Contains(now, "/bin/mine") {
			t.Fatalf("%s wrote over their change: %s", what, now)
		}
	}

	// Refusals that are the same are one entry of the log.
	if log := s.oldestFirst(); log[len(log)-1].Status != http.StatusConflict || !strings.Contains(log[len(log)-1].Reason, "changed since it was opened") {
		t.Errorf("entry: %+v", log[len(log)-1])
	}

	// Opened again, it is taken; and so is what says no version at all.
	if w, _ := s.as("root", http.MethodPut, path, map[string]string{"source": "yaml", "rawYaml": strings.Replace(open().RawYAML, "/bin/theirs", "/bin/mine", 1)}); w.Code != http.StatusOK || !strings.Contains(s.stored("watch-shells"), "/bin/mine") {
		t.Errorf("opened again: %d %s", w.Code, w.Body)
	}
	if w, _ := s.as("root", http.MethodPut, path, map[string]string{"source": "yaml", "rawYaml": strings.Replace(tracingYAML, "/bin/sh", "/bin/noversion", 1)}); w.Code != http.StatusOK || !strings.Contains(s.stored("watch-shells"), "/bin/noversion") {
		t.Errorf("a manifest with no version: %d %s", w.Code, w.Body)
	}
	if w, _ := s.as("root", http.MethodPut, path, form("")); w.Code != http.StatusOK || !strings.Contains(s.stored("watch-shells"), "/bin/mine") {
		t.Errorf("a form with no version: %d %s", w.Code, w.Body)
	}
}

// An edit that was made, and that someone else then changed before every node
// had it, is not written as not made.
func TestAnEditMadeAndThenChangedIsNotWrittenAsNotMade(t *testing.T) {
	s := newAuditServer(t)
	BridgeAudit(s.log)(k8s.BridgeOutcome{ID: "c1", Namespace: "shop", Name: "web-allow", By: "alice", What: "edit", Was: "Protect", To: "Protect",
		Changed: true, Lost: true, Nodes: []string{"w1"}, Reason: "The policy was changed, and then changed by someone else before every node had it."})
	e := s.oldestFirst()[0]
	if e.Status != statusIncomplete || e.Action != "Update tracing policy" || !strings.Contains(e.Reason, "someone else") {
		t.Errorf("entry: %+v", e)
	}
}

// What a row offers to apply is for who may apply it.
func TestWhatARowOffersIsNotShownToWhoMayNotApplyIt(t *testing.T) {
	path := "spec"
	rows := []k8s.PolicyRecord{{Name: "web-allow", NotChanged: "why", CanApply: true, Offer: &k8s.PolicyOffer{By: "bob", Changes: []audit.Change{{Path: path}}}}}
	withoutOffers(rows)
	if r := rows[0]; r.CanApply || r.Offer != nil || r.NotChanged != "why" {
		t.Errorf("the row: %+v", r)
	}
}

// Apply without bridge of a policy that is not there is not a server error.
func TestApplyWithoutBridgeOfNoPolicy(t *testing.T) {
	s := newAuditServer(t)
	if w, _ := s.as("root", http.MethodPost, "/api/policies/nothing/apply?namespace=shop", nil); w.Code != http.StatusNotFound {
		t.Errorf("answer: %d %s", w.Code, w.Body)
	}
}
