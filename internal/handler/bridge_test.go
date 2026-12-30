package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/yaml"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

var namespacedTracing = schema.GroupVersionResource{Group: "cilium.io", Version: "v1alpha1", Resource: "tracingpoliciesnamespaced"}

// withAgent puts a Tetragon agent in the cluster, one that answers nothing:
// with an agent there, a mode is switched behind a bridge.
func (s *auditServer) withAgent() {
	s.t.Helper()
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "tetragon-a", Namespace: k8s.OwnNamespace(), Labels: map[string]string{"app.kubernetes.io/name": "tetragon"}},
		Spec:       corev1.PodSpec{NodeName: "w1"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "127.0.0.1"},
	}
	if _, err := s.typed.CoreV1().Pods(pod.Namespace).Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
		s.t.Fatal(err)
	}
	s.uids()
}

// uids has the cluster give each object a uid, as an API server does: a
// temporary policy is proven by its own.
func (s *auditServer) uids() {
	n := 0
	s.dyn.PrependReactor("create", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if obj, ok := action.(k8stesting.CreateAction).GetObject().(*unstructured.Unstructured); ok && obj.GetUID() == "" {
			n++
			obj.SetUID(types.UID(fmt.Sprintf("0000%04d-aaaa-bbbb-cccc-dddddddddddd", n)))
		}
		return false, nil, nil
	})
}

func (s *auditServer) bridges() []string {
	s.t.Helper()
	list, err := s.dyn.Resource(namespacedTracing).Namespace("").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		s.t.Fatal(err)
	}
	var out []string
	for _, p := range list.Items {
		if p.GetLabels()[k8s.BridgeLabel] == "true" {
			out = append(out, p.GetName())
		}
	}
	return out
}

func (s *auditServer) policies(account string) []k8s.PolicyRecord {
	s.t.Helper()
	w, _ := s.as(account, http.MethodGet, "/api/policies", nil)
	var out []k8s.PolicyRecord
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		s.t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	return out
}

// A mode switch with agents there is answered at once, as started; the row
// says it is changing; the bridge is in no list; and until it has ended,
// nobody else changes the policy.
func TestAModeSwitchIsStartedAndTheRowSaysSo(t *testing.T) {
	s := newAuditServer(t)
	s.withAgent()
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	for name, in := range map[string][]string{"shopkeeper": {"shop"}, "elsewhere": {"other"}, "second": nil} {
		if err := s.users.Create(name, "longenough", auth.RoleAdmin, nil); err != nil {
			t.Fatal(err)
		}
		s.users.SetNamespaces(name, in)
	}

	w, e := s.as("root", http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Protect"})
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), "changing") {
		t.Fatalf("answer: %d %s", w.Code, w.Body)
	}
	if e == nil || e.Status != http.StatusAccepted || e.Name != "watch-shells" || strings.Join(changes(e), ";") != "mode: Monitoring → Protect" {
		t.Errorf("entry of the request: %+v", e)
	}
	if len(s.bridges()) != 1 {
		t.Fatalf("bridges: %v", s.bridges())
	}

	for _, account := range []string{"root", "shopkeeper"} {
		list := s.policies(account)
		if len(list) != 1 || list[0].Name != "watch-shells" || list[0].Mode != "Monitoring" {
			t.Fatalf("%s's list: %+v", account, list)
		}
		if c := list[0].Change; c == nil || c.Mode != "Protect" || c.Loaded != 0 || c.Of != 1 {
			t.Errorf("%s's row: %+v", account, c)
		}
	}
	if list := s.policies("elsewhere"); len(list) != 0 {
		t.Errorf("an account of another namespace sees %+v", list)
	}
	if w, _ := s.as("root", http.MethodGet, "/api/policies/"+s.bridges()[0]+"?namespace=shop", nil); w.Code != http.StatusNotFound {
		t.Errorf("the bridge can be opened: %d", w.Code)
	}
	if w, _ := s.as("root", http.MethodGet, "/api/mode", nil); !strings.Contains(w.Body.String(), `"total":1`) {
		t.Errorf("the bridge is counted: %s", w.Body)
	}

	// A second account, at the same time.
	w, e = s.as("second", http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Protect"})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "root is changing this policy") || e == nil || e.Status != http.StatusConflict {
		t.Errorf("a second switch: %d %s, entry %+v", w.Code, w.Body, e)
	}
	w, _ = s.as("second", http.MethodPut, "/api/policies/watch-shells?namespace=shop", map[string]string{"source": "yaml", "rawYaml": strings.Replace(tracingYAML, "/bin/sh", "/bin/bash", 1)})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "root is changing this policy") {
		t.Errorf("an edit meanwhile: %d %s", w.Code, w.Body)
	}
	// An account of another namespace is refused as ever, and starts nothing.
	if w, _ := s.as("elsewhere", http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Protect"}); w.Code != http.StatusForbidden {
		t.Errorf("an account of another namespace: %d", w.Code)
	}
	if w, _ := s.as("viewer", http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Protect"}); w.Code != http.StatusForbidden {
		t.Errorf("a viewer: %d", w.Code)
	}

	// Deleting it meanwhile is allowed, and takes the bridge with it.
	s.do(http.MethodDelete, "/api/policies/watch-shells?namespace=shop", nil)
	if len(s.bridges()) != 0 {
		t.Errorf("bridges after the policy was deleted: %v", s.bridges())
	}
}

// With no agent nothing is loaded anywhere: the switch is made at once, as before.
func TestAModeSwitchWithNoAgentIsMadeAtOnce(t *testing.T) {
	s := newAuditServer(t)
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	w, _ := s.as("root", http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Protect"})
	if w.Code != http.StatusOK || len(s.bridges()) != 0 {
		t.Errorf("answer: %d %s, bridges %v", w.Code, w.Body, s.bridges())
	}
	if list := s.policies("root"); list[0].Mode != "Protect" || list[0].Change != nil {
		t.Errorf("row: %+v", list[0])
	}
}

// How a change ended is an entry of its own, in the name of who asked for it.
func TestHowAChangeEndedIsWritten(t *testing.T) {
	s := newAuditServer(t)
	write := BridgeAudit(s.log)
	base := k8s.BridgeOutcome{ID: "c1", Namespace: "shop", Name: "web-allow", By: "alice", What: "mode", Was: "Monitoring", To: "Protect"}

	made := base
	made.Changed, made.Took = true, 6240*time.Millisecond
	made.Nodes, made.NotReady, made.NotConfirmed = []string{"m1", "w1"}, []string{"w2"}, []string{"w3"}
	write(made)
	not := base
	not.Reason = "w2 did not load the temporary policy within 60 s. The policy was not changed."
	write(not)
	left := base
	left.Leftover, left.Reason = true, "the policy was deleted"
	write(left)

	entries := s.oldestFirst()
	if len(entries) != 3 {
		t.Fatalf("entries: %d", len(entries))
	}
	e := entries[0]
	if e.User != "alice" || e.Action != "Set tracing policy mode" || e.Kind != kindTracing || e.Verb != verbChange || e.Namespace != "shop" || e.Name != "web-allow" || e.Status != http.StatusOK {
		t.Errorf("a change that was made: %+v", e)
	}
	if strings.Join(changes(&e), ";") != "mode: Monitoring → Protect" {
		t.Errorf("changes: %v", changes(&e))
	}
	if b := e.Bridge; b == nil || b.Seconds != 6.2 || strings.Join(b.Nodes, ",") != "m1,w1" || strings.Join(b.NotReady, ",") != "w2" || strings.Join(b.NotConfirmed, ",") != "w3" {
		t.Errorf("bridge: %+v", e.Bridge)
	}
	if e.ChangeID != "c1" {
		t.Errorf("change id: %q", e.ChangeID)
	}
	e = entries[1]
	if e.User != "alice" || e.Status < 400 || e.Status >= 500 || e.Reason != not.Reason || len(e.Changes) != 0 || e.Bridge != nil {
		t.Errorf("a change that was not made: %+v", e)
	}
	e = entries[2]
	if e.User != "sentinel" || e.Action != "Remove temporary policy" || e.Verb != verbDelete || e.Name != "web-allow" || e.Status != http.StatusOK || e.Reason != "the policy was deleted" {
		t.Errorf("a bridge that was cleared away: %+v", e)
	}
}

// A change that was made and that no node has said it has is not written as
// a success.
func TestAChangeNoNodeConfirmedIsNotASuccess(t *testing.T) {
	s := newAuditServer(t)
	BridgeAudit(s.log)(k8s.BridgeOutcome{ID: "c2", Namespace: "shop", Name: "web-allow", By: "alice", Was: "Protect", To: "Monitoring",
		Changed: true, Reason: "Applied without waiting for the nodes, by bob.", NotConfirmed: []string{"w1"}})
	e := s.oldestFirst()[0]
	if e.Status == http.StatusOK || e.Status >= 400 || e.Reason == "" || e.Bridge == nil || len(e.Changes) != 1 {
		t.Errorf("entry: %+v", e)
	}
}

// The log says whether a change's end is written: a Sentinel that starts
// with the temporary policy still there asks, and writes it once.
func TestTheLogKnowsWhichChangesEnded(t *testing.T) {
	s := newAuditServer(t)
	written := BridgeAudited(s.log)
	started := time.Now()
	if written("c1", started) {
		t.Error("an empty log says a change ended")
	}
	BridgeAudit(s.log)(k8s.BridgeOutcome{ID: "c1", Namespace: "shop", Name: "web-allow", By: "alice", Started: started, Reason: "w2 did not load it"})
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	if !written("c1", started) || written("c2", started) || written("", started) {
		t.Errorf("c1 %v, c2 %v, none %v", written("c1", started), written("c2", started), written("", started))
	}
}

// Sentinel makes nothing that carries what marks a temporary policy: not from
// YAML, not from the form, not over a policy that is there. One made past
// Sentinel is a policy like any other.
func TestWhatMarksATemporaryPolicyIsRefusedAndHidesNothing(t *testing.T) {
	s := newAuditServer(t)
	s.withAgent()
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	labelled := strings.Replace(tracingYAML, "  name: watch-shells\n", "  name: watch-shells\n  labels:\n    sentinel.io/bridge: \"true\"\n", 1)
	if labelled == tracingYAML {
		t.Fatal("the YAML was not changed")
	}
	for name, send := range map[string]func() (int, string){
		"a new policy with the label": func() (int, string) {
			w, _ := s.as("root", http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": strings.Replace(labelled, "watch-shells", "looks-innocent", 1)})
			return w.Code, w.Body.String()
		},
		"the label on a policy that is there": func() (int, string) {
			w, _ := s.as("root", http.MethodPut, "/api/policies/watch-shells?namespace=shop", map[string]string{"source": "yaml", "rawYaml": labelled})
			return w.Code, w.Body.String()
		},
		"a new policy with the name, from the form": func() (int, string) {
			w, _ := s.as("root", http.MethodPost, "/api/policies", `{"source":"form","form":{"name":"sentinel-bridge-mine","namespace":"shop","processMode":"blacklist","process":[{"binaries":["/bin/sh"]}]}}`)
			return w.Code, w.Body.String()
		},
		"a new policy with the name": func() (int, string) {
			w, _ := s.as("root", http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": strings.Replace(tracingYAML, "watch-shells", "sentinel-bridge-mine", 1)})
			return w.Code, w.Body.String()
		},
	} {
		if code, body := send(); code != http.StatusBadRequest || !strings.Contains(body, "reserved for Sentinel") {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if list := s.policies("root"); len(list) != 1 {
		t.Fatalf("list: %+v", list)
	}

	// Made with kubectl, in Protect, with the label.
	pose := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(strings.Replace(strings.Replace(labelled, "watch-shells", "looks-innocent", 1), "action: Post", "action: Sigkill", 1)), &pose.Object); err != nil {
		t.Fatal(err)
	}
	if _, err := s.dyn.Resource(namespacedTracing).Namespace("shop").Create(context.Background(), pose, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	var found *k8s.PolicyRecord
	for _, p := range s.policies("root") {
		if p.Name == "looks-innocent" {
			found = &p
		}
	}
	if found == nil {
		t.Fatal("a policy with the label, made past Sentinel, is in no list")
	}
	if w, _ := s.as("root", http.MethodGet, "/api/mode", nil); !strings.Contains(w.Body.String(), `"total":2`) {
		t.Errorf("not counted: %s", w.Body)
	}
	s.do(http.MethodPut, "/api/mode", map[string]string{"mode": "Monitoring"})
	for _, p := range s.policies("root") {
		if p.Mode != "Monitoring" {
			t.Errorf("after Set all to Monitoring %s is %s", p.Name, p.Mode)
		}
	}
	s.do(http.MethodDelete, "/api/policies/looks-innocent?namespace=shop", nil)
	if list := s.policies("root"); len(list) != 1 {
		t.Errorf("after the delete: %+v", list)
	}
}

// Set all to Monitoring with a temporary policy that a finalizer keeps and
// that cannot be written: it is not answered as done. The answer and the
// entry name what is still in force, the other policies are switched, and
// the one that is left is in the list with its mode.
func TestSetAllToMonitoringIsNotDoneWhileATemporaryPolicyIsInForce(t *testing.T) {
	s := newAuditServer(t)
	s.withAgent()
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	kills := strings.Replace(strings.Replace(tracingYAML, "watch-shells", "zz-kills", 1), "action: Post", "action: Sigkill", 1)
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": kills})
	s.do(http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Protect"})
	ri := s.dyn.Resource(namespacedTracing).Namespace("shop")
	temp, err := ri.Get(context.Background(), s.bridges()[0], metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	temp.SetFinalizers([]string{"example.com/hold"})
	if _, err := ri.Update(context.Background(), temp, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	// As the API server: held by its finalizer, and nobody may write it.
	s.dyn.PrependReactor("*", "tracingpoliciesnamespaced", func(action k8stesting.Action) (bool, runtime.Object, error) {
		switch a := action.(type) {
		case k8stesting.DeleteAction:
			if a.GetName() == temp.GetName() {
				return true, nil, nil
			}
		case k8stesting.UpdateAction:
			if a.GetObject().(*unstructured.Unstructured).GetName() == temp.GetName() {
				return true, nil, fmt.Errorf("admission webhook denied the request")
			}
		}
		return false, nil, nil
	})

	w, e := s.as("root", http.MethodPut, "/api/mode", map[string]string{"mode": "Monitoring"})
	if w.Code < 400 || !strings.Contains(w.Body.String(), temp.GetName()) || !strings.Contains(w.Body.String(), "Still in Protect") {
		t.Fatalf("answer: %d %s", w.Code, w.Body)
	}
	if e == nil || e.Status < 400 || !strings.Contains(e.Reason, temp.GetName()) || strings.Join(changes(e), ";") != "shop/zz-kills: Protect → Monitoring" {
		t.Errorf("entry: %+v, changes %v", e, changes(e))
	}
	modes := map[string]string{}
	for _, p := range s.policies("root") {
		modes[p.Name] = p.Mode
	}
	if modes[temp.GetName()] != "Protect" || modes["zz-kills"] != "Monitoring" || modes["watch-shells"] != "Monitoring" {
		t.Errorf("list: %v", modes)
	}
}

// Set all to Monitoring with a temporary policy that a finalizer keeps: it
// is set to Monitoring, and the answer and the entry name it.
func TestSetAllToMonitoringNamesTheTemporaryPolicyItCouldNotRemove(t *testing.T) {
	s := newAuditServer(t)
	s.withAgent()
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	s.do(http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Protect"})
	ri := s.dyn.Resource(namespacedTracing).Namespace("shop")
	temp, err := ri.Get(context.Background(), s.bridges()[0], metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	temp.SetFinalizers([]string{"example.com/hold"})
	if _, err := ri.Update(context.Background(), temp, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	s.dyn.PrependReactor("delete", "tracingpoliciesnamespaced", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return action.(k8stesting.DeleteAction).GetName() == temp.GetName(), nil, nil
	})
	w, e := s.as("root", http.MethodPut, "/api/mode", map[string]string{"mode": "Monitoring"})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"left":["shop/`+temp.GetName()+`"]`) {
		t.Fatalf("answer: %d %s", w.Code, w.Body)
	}
	if e == nil || strings.Join(changes(e), ";") != "shop/"+temp.GetName()+": Protect → Monitoring" {
		t.Errorf("entry: %+v, changes %v", e, changes(e))
	}
	for _, p := range s.policies("root") {
		if p.Mode != "Monitoring" {
			t.Errorf("%s is %s", p.Name, p.Mode)
		}
	}
}

// What is left of a temporary policy, and a change that was not followed to
// its end, are not written as a success.
func TestWhatIsLeftOfAChangeIsNotASuccess(t *testing.T) {
	s := newAuditServer(t)
	write := BridgeAudit(s.log)
	left := "The temporary policy shop/sentinel-bridge-x could not be removed (held by the finalizer example.com/hold). It is set to Monitoring and listed as a policy."
	base := k8s.BridgeOutcome{ID: "c1", Namespace: "shop", Name: "web-allow", By: "alice", Was: "Monitoring", To: "Protect"}
	changed, lost, second := base, base, base
	changed.Changed, changed.Nodes, changed.Left = true, []string{"w1"}, left
	lost.Lost, lost.Left = true, "The temporary policy shop/sentinel-bridge-x could no longer be verified, so this change was not followed to its end. The policy was not changed."
	second.Leftover, second.Left = true, left
	notChanged := base
	notChanged.Reason, notChanged.Left = "ended by Set all to Monitoring", left
	for _, o := range []k8s.BridgeOutcome{changed, lost, second, notChanged} {
		write(o)
	}
	got := s.oldestFirst()
	for i, e := range got[:3] {
		if e.Status != http.StatusMultiStatus || !strings.Contains(e.Reason, "sentinel-bridge-x") {
			t.Errorf("entry %d: %d %q", i, e.Status, e.Reason)
		}
	}
	if e := got[3]; e.Status != statusNotChanged || e.Reason != "ended by Set all to Monitoring. "+left {
		t.Errorf("not changed, and left: %d %q", e.Status, e.Reason)
	}
}
