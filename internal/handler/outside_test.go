package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/yaml"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// versions has the cluster count its versions up at every write and say when
// an object was made, as an API server does.
func (s *auditServer) versions() {
	s.uids()
	n := 0
	s.dyn.PrependReactor("*", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		switch a := action.(type) {
		case k8stesting.CreateAction: // An update is one too.
			if obj, ok := a.GetObject().(*unstructured.Unstructured); ok {
				n++
				obj.SetResourceVersion(fmt.Sprint(n))
				if action.GetVerb() == "create" {
					obj.SetCreationTimestamp(metav1.Now())
				}
			}
		}
		return false, nil, nil
	})
}

// watched starts the look for changes from outside, and gives what waits
// until it has seen what was written last.
func (s *auditServer) watched() (caughtUp func()) {
	s.t.Helper()
	s.versions()
	ctx, cancel := context.WithCancel(context.Background())
	s.t.Cleanup(cancel)
	s.cluster.StartOutside(ctx, filepath.Join(s.dir, "policies-seen.json"), OutsideAudit(s.log), OutsideAudited(s.log))
	time.Sleep(50 * time.Millisecond)
	return func() { time.Sleep(100 * time.Millisecond) }
}

func (s *auditServer) outsideEntries() []audit.Entry {
	var out []audit.Entry
	for _, e := range s.oldestFirst() {
		if e.User == outsideAccount {
			out = append(out, e)
		}
	}
	return out
}

func policyObject(t *testing.T, raw string) *unstructured.Unstructured {
	t.Helper()
	obj := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(raw), &obj.Object); err != nil {
		t.Fatal(err)
	}
	return obj
}

// What is changed through Sentinel leaves the entry of its request and
// nothing more. What is changed past it is written once, as not bridged, in
// the name the Created By column has for such a policy, with what changed.
func TestAChangeFromOutsideIsWrittenAsNotBridged(t *testing.T) {
	s := newAuditServer(t)
	caughtUp := s.watched()
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	s.do(http.MethodPut, "/api/policies/watch-shells?namespace=shop", map[string]string{"source": "yaml", "rawYaml": strings.Replace(tracingYAML, "/bin/sh", "/bin/bash", 1)})
	s.do(http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Protect"})
	caughtUp()
	if got := s.outsideEntries(); len(got) != 0 {
		t.Fatalf("Sentinel's own changes are written as changes from outside: %+v", got)
	}

	ri := s.dyn.Resource(namespacedTracing).Namespace("shop")
	p, err := ri.Get(context.Background(), "watch-shells", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := p.MarshalJSON()
	if err := p.UnmarshalJSON([]byte(strings.Replace(string(raw), "/bin/bash", "/usr/bin/curl", 1))); err != nil {
		t.Fatal(err)
	}
	p.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: "kubectl-edit", Time: &metav1.Time{Time: time.Now()}, FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{}}`)}}})
	if _, err := ri.Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	caughtUp()
	got := s.outsideEntries()
	if len(got) != 1 {
		t.Fatalf("entries of the change from outside: %d", len(got))
	}
	e := got[0]
	if e.Action != "Update tracing policy" || e.Kind != kindTracing || e.Verb != verbChange || e.Namespace != "shop" || e.Name != "watch-shells" ||
		e.Status != 203 || e.IP != "" || e.Bridge != nil {
		t.Errorf("entry: %+v", e)
	}
	if e.Reason != `Changed outside Sentinel, last written by "kubectl-edit".` {
		t.Errorf("reason: %s", e.Reason)
	}
	if lines := strings.Join(changes(&e), ";"); !strings.Contains(lines, "/bin/bash → /usr/bin/curl") || strings.Contains(lines, "sentinel.io") {
		t.Errorf("changes: %s", lines)
	}
	if !strings.Contains(e.Before, "/bin/bash") || !strings.Contains(e.After, "/usr/bin/curl") || strings.Contains(e.Before+e.After, "sentinel.io/written") || strings.Contains(e.After, "managedFields") {
		t.Errorf("before:\n%s\nafter:\n%s", e.Before, e.After)
	}
	if stored, _ := ri.Get(context.Background(), "watch-shells", metav1.GetOptions{}); e.ResourceVersion != stored.GetResourceVersion() {
		t.Errorf("version %q, stored %q", e.ResourceVersion, stored.GetResourceVersion())
	}

	// Deleted through Sentinel: the request's entry alone.
	s.do(http.MethodDelete, "/api/policies/watch-shells?namespace=shop", nil)
	caughtUp()
	if got := s.outsideEntries(); len(got) != 1 {
		t.Errorf("a deletion through Sentinel is written as one from outside: %+v", got[1:])
	}
}

func TestWhatAnEntryOfAChangeFromOutsideSays(t *testing.T) {
	s := newAuditServer(t)
	write := OutsideAudit(s.log)
	owner := &k8s.PolicyOwner{Tool: "Argo CD", Kind: "application", Name: "shop-policies"}
	changed := strings.Replace(tracingYAML, "/bin/sh", "/bin/bash", 1)
	for _, c := range []k8s.OutsideChange{
		{ID: "a", Verb: "create", Namespace: "shop", Name: "watch-shells", After: tracingYAML, By: "argocd-controller", Owner: owner},
		{ID: "b", Verb: "update", Namespace: "shop", Name: "watch-shells", Before: tracingYAML, After: changed, Times: 35, Since: time.Now().Add(-12 * time.Minute), Until: time.Now()},
		{ID: "c", Verb: "update", Namespace: "shop", Name: "watch-shells", After: changed, Times: 1, Away: true},
		{ID: "d", Verb: "delete", Namespace: "shop", Name: "watch-shells", Before: changed, Times: 1, Away: true},
		// Kept back for ten minutes: the entry's time is not the changes'.
		{ID: "held", Verb: "update", Namespace: "shop", Name: "watch-shells", Before: tracingYAML, After: changed, By: "kubectl-replace", Times: 2,
			Since: time.Now().Add(-10*time.Minute - time.Second), Until: time.Now().Add(-10 * time.Minute)},
		{ID: "late", Verb: "update", Namespace: "shop", Name: "watch-shells", Before: tracingYAML, After: changed, Times: 1,
			Since: time.Now().Add(-3 * time.Minute), Until: time.Now().Add(-3 * time.Minute)},
		// Found by reading it again after the watch had ended.
		{ID: "read", Verb: "update", Namespace: "shop", Name: "watch-shells", Before: tracingYAML, After: changed, Times: 1, Since: time.Now(), Until: time.Now(), Gap: true},
		{ID: "read-gone", Verb: "delete", Namespace: "shop", Name: "watch-shells", Before: changed, Times: 1, Since: time.Now(), Until: time.Now(), Gap: true},
		// The object names Sentinel's own client as what wrote it last.
		{ID: "own", Verb: "create", Namespace: "shop", Name: "watch-shells", After: tracingYAML, Own: true, Times: 1, Since: time.Now(), Until: time.Now()},
		{ID: "own-changed", Verb: "update", Namespace: "shop", Name: "watch-shells", Before: tracingYAML, After: changed, Own: true, Owner: owner, Times: 1, Away: true},
	} {
		if !write(c) {
			t.Fatalf("%s was not written", c.ID)
		}
	}
	got := s.outsideEntries()
	if len(got) != 10 {
		t.Fatalf("entries: %d", len(got))
	}
	for i, want := range []struct{ verb, action, reason string }{
		{verbCreate, "Create tracing policy", `Made outside Sentinel, last written by "argocd-controller". Argo CD application shop-policies owns it.`},
		{verbChange, "Update tracing policy", `Changed outside Sentinel. The policy does not say what wrote it. 35 changes in 12 min, written as one.`},
		{verbChange, "Update tracing policy", `Changed outside Sentinel. The policy does not say what wrote it. Found when Sentinel started: one change or several.`},
		{verbDelete, "Delete tracing policy", `Deleted outside Sentinel. The cluster does not keep what deleted it. Found when Sentinel started.`},
		{verbChange, "Update tracing policy", `Changed outside Sentinel, last written by "kubectl-replace". 2 changes in 1 s, written as one 10 min later.`},
		{verbChange, "Update tracing policy", `Changed outside Sentinel. The policy does not say what wrote it. Written 3 min later.`},
		{verbChange, "Update tracing policy", `Changed outside Sentinel. The policy does not say what wrote it. Found when Sentinel read the policy again: one change or several.`},
		{verbDelete, "Delete tracing policy", `Deleted outside Sentinel. The cluster does not keep what deleted it. Found when Sentinel read the policy again.`},
		{verbCreate, "Create tracing policy", `Written by a Sentinel without its mark.`},
		{verbChange, "Update tracing policy", `Written by a Sentinel without its mark. Argo CD application shop-policies owns it. Found when Sentinel started: one change or several.`},
	} {
		e := got[i]
		if e.Verb != want.verb || e.Action != want.action || e.Reason != want.reason || e.Status != 203 || e.User != "k8s-apply" {
			t.Errorf("entry %d: %s / %s / %d / %s", i, e.Verb, e.Action, e.Status, e.Reason)
		}
	}
	if e := got[0]; e.Before != "" || !strings.Contains(e.After, "/bin/sh") || len(e.Changes) == 0 {
		t.Errorf("a creation: %+v", e)
	}
	// How it was before is not known: not listed as if every field were new.
	if e := got[2]; e.Objects != audit.ObjectsUnread || len(e.Changes) != 0 {
		t.Errorf("a change of what Sentinel has no memory of: %+v", e)
	}
	if e := got[3]; e.After != "" || !strings.Contains(e.Before, "/bin/bash") {
		t.Errorf("a deletion: %+v", e)
	}
	// Each is an entry of its own, and found again by its change.
	said := OutsideAudited(s.log)
	if !said("a") || !said("d") || said("e") || said("") {
		t.Errorf("what the log says it has: a %v, d %v, e %v", said("a"), said("d"), said("e"))
	}
	// It is not a failure, and is among what was done.
	if p := s.log.Page(context.Background(), audit.Query{Result: "failed"}); len(p.Entries) != 0 {
		t.Errorf("listed as failed: %d", len(p.Entries))
	}
}

// A log that cannot be written takes no entry, and says so: the change is
// kept by what found it and offered again.
func TestAChangeFromOutsideIsNotLostToAFullVolume(t *testing.T) {
	s := newAuditServer(t)
	write := OutsideAudit(s.log)
	c := k8s.OutsideChange{ID: "a", Verb: "update", Namespace: "shop", Name: "watch-shells", Before: tracingYAML, After: strings.Replace(tracingYAML, "/bin/sh", "/bin/bash", 1)}
	s.space.Free = 1 << 20
	if write(c) {
		t.Error("said written on a full volume")
	}
	if got := s.outsideEntries(); len(got) != 0 {
		t.Errorf("entries: %d", len(got))
	}
	s.space.Free = 10 << 30
	if !write(c) || len(s.outsideEntries()) != 1 {
		t.Error("not written when there is room again")
	}
}

// Changes from outside take of the log what one account's changes may take in
// a short time, however many are found: past that they wait, and the changes
// of the accounts that sign in are not refused for them.
func TestChangesFromOutsideHaveOneAccountsShareOfTheLog(t *testing.T) {
	s := newAuditServer(t)
	for s.log.Reserve(outsideAccount, false) == nil {
	}
	if OutsideAudit(s.log)(k8s.OutsideChange{ID: "a", Verb: "create", Namespace: "shop", Name: "watch-shells", After: tracingYAML}) {
		t.Error("written past the share of one account")
	}
	if got := s.outsideEntries(); len(got) != 0 {
		t.Errorf("entries: %d", len(got))
	}
	if e := s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML}); e == nil || e.Status != http.StatusCreated {
		t.Errorf("an account's own change: %+v", e)
	}
}

// What owns a policy is on its row, for whoever may see the policy. The
// Audit Log is the cluster's: an account of some namespaces reads none of it.
func TestWhoOwnsAPolicyIsOnItsRow(t *testing.T) {
	s := newAuditServer(t)
	for name, in := range map[string][]string{"shopkeeper": {"shop"}, "elsewhere": {"other"}} {
		if err := s.users.Create(name, "longenough", auth.RoleAdmin, nil); err != nil {
			t.Fatal(err)
		}
		s.users.SetNamespaces(name, in)
	}
	p := policyObject(t, tracingYAML)
	p.SetAnnotations(map[string]string{"argocd.argoproj.io/tracking-id": "shop-policies:cilium.io/TracingPolicyNamespaced:shop/watch-shells"})
	if _, err := s.dyn.Resource(namespacedTracing).Namespace("shop").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	OutsideAudit(s.log)(k8s.OutsideChange{ID: "a", Verb: "create", Namespace: "shop", Name: "watch-shells", After: tracingYAML})

	for _, account := range []string{"root", "shopkeeper"} {
		list := s.policies(account)
		if len(list) != 1 || list[0].Owner == nil || *list[0].Owner != (k8s.PolicyOwner{Tool: "Argo CD", Kind: "application", Name: "shop-policies"}) {
			t.Errorf("%s's row: %+v", account, list)
		}
	}
	if list := s.policies("elsewhere"); len(list) != 0 {
		t.Errorf("an account of another namespace is shown it: %+v", list)
	}
	for _, account := range []string{"shopkeeper", "elsewhere", "viewer"} {
		if w, _ := s.as(account, http.MethodGet, "/api/audit", nil); w.Code != http.StatusForbidden {
			t.Errorf("%s reads the Audit Log: %d", account, w.Code)
		}
	}
	if w, _ := s.as("root", http.MethodGet, "/api/audit?user=k8s-apply", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "watch-shells") {
		t.Errorf("root's Audit Log: %d %s", w.Code, w.Body)
	}
}

// dryRuns has a fake cluster answer a write that is only asked for (a dry
// run) with what it was sent, and store nothing, as an API server does.
func dryRuns(c *dynfake.FakeDynamicClient) {
	c.PrependReactor("*", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		switch a := action.(type) {
		case k8stesting.CreateActionImpl:
			if len(a.CreateOptions.DryRun) > 0 {
				if _, err := c.Tracker().Get(a.GetResource(), a.GetNamespace(), a.GetObject().(*unstructured.Unstructured).GetName()); err == nil {
					return true, nil, k8serrors.NewAlreadyExists(a.GetResource().GroupResource(), a.GetObject().(*unstructured.Unstructured).GetName())
				}
				return true, a.GetObject(), nil
			}
		case k8stesting.UpdateActionImpl:
			if len(a.UpdateOptions.DryRun) > 0 {
				return true, a.GetObject(), nil
			}
		}
		return false, nil, nil
	})
}

// A policy that something applies from a repository is changed through
// Sentinel all the same, also over the API where nothing asks first. The
// answer and the entry name what was overruled.
func TestAChangeOfAnOwnedPolicyNamesItsOwner(t *testing.T) {
	s := newAuditServer(t)
	s.versions()
	const owns = "Argo CD application shop-policies owns it."
	make := func(name string, owned bool) {
		p := policyObject(t, strings.Replace(tracingYAML, "watch-shells", name, 1))
		if owned {
			p.SetAnnotations(map[string]string{"argocd.argoproj.io/tracking-id": "shop-policies:cilium.io/TracingPolicyNamespaced:shop/" + name})
		}
		if _, err := s.dyn.Resource(namespacedTracing).Namespace("shop").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	make("owned", true)
	make("free", false)
	// The manifest as the editor has it, with one program changed.
	edit := func(name string) map[string]string {
		p, err := s.dyn.Resource(namespacedTracing).Namespace("shop").Get(context.Background(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := yaml.Marshal(p.Object)
		return map[string]string{"source": "yaml", "rawYaml": strings.Replace(string(raw), "/bin/sh", "/bin/bash", 1)}
	}
	for _, tc := range []struct {
		what, method, path string
		body               any
	}{
		{"a switch of its mode", http.MethodPut, "/api/policies/%s/mode?namespace=shop", map[string]string{"mode": "Protect"}},
		{"an edit", http.MethodPut, "/api/policies/%s?namespace=shop", nil},
		{"its deletion", http.MethodDelete, "/api/policies/%s?namespace=shop", nil},
	} {
		for _, name := range []string{"owned", "free"} {
			body := tc.body
			if tc.what == "an edit" {
				body = edit(name)
			}
			w, e := s.as("root", tc.method, fmt.Sprintf(tc.path, name), body)
			if w.Code >= 400 || e == nil {
				t.Fatalf("%s of %s: %d %s", tc.what, name, w.Code, w.Body.String())
			}
			var said map[string]string
			_ = json.Unmarshal(w.Body.Bytes(), &said)
			wantSaid, wantReason := "", ""
			if name == "owned" {
				wantSaid, wantReason = "Argo CD application shop-policies", owns
			}
			if said["owner"] != wantSaid || e.Reason != wantReason {
				t.Errorf("%s of %s: answered %q, entry says %q", tc.what, name, w.Body.String(), e.Reason)
			}
		}
	}
	// Refused: the reason is why, as for any policy.
	make("owned", true)
	if w, e := s.as("root", http.MethodPut, "/api/policies/owned/mode?namespace=shop", map[string]string{"mode": "Off"}); w.Code != 400 || e == nil || strings.Contains(e.Reason, "owns") {
		t.Errorf("a refused change: %d %+v", w.Code, e)
	}
}
