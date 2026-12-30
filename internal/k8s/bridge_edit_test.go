package k8s

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// allows is the allowlist with other programs on it.
func allows(name, action string, programs ...string) *unstructured.Unstructured {
	p := allowlist(name, action)
	values := make([]any, len(programs))
	for i := range programs {
		values[i] = programs[i]
	}
	p.Object["spec"].(map[string]any)["kprobes"] = []any{map[string]any{
		"call": "security_bprm_check",
		"selectors": []any{map[string]any{
			"matchArgs":    []any{map[string]any{"index": int64(0), "operator": "NotEqual", "values": values}},
			"matchActions": []any{map[string]any{"action": action}},
		}},
	}}
	return p
}

func (s *sentinel) edit(p *unstructured.Unstructured, by string) {
	s.c.t.Helper()
	changing, err := s.apply(context.Background(), p, by, "")
	if err != nil || !changing {
		s.c.t.Fatalf("edit: changing %v, err %v", changing, err)
	}
}

// An edit is made behind a bridge, as a mode switch is: the policy is written
// when every agent has a second policy with the new content, once, with its
// labels and annotations as asked, and the bridge carries none of them.
func TestAnEditIsMadeBehindABridge(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Sigkill"))
	s := c.sentinel()
	next := allows("web-allow", "Sigkill", "/bin/sh", "/usr/bin/date")
	next.SetLabels(map[string]string{"team": "shop", "tier": "front"})
	next.SetAnnotations(map[string]string{"note": "date added"})
	uncovered := 0
	c.onUpdate = func(stored, obj *unstructured.Unstructured) {
		if obj.GetName() != "web-allow" {
			return
		}
		for node := range c.agents {
			covered := false
			for _, b := range c.bridgesLocked() {
				if p, ok := c.agents[node].loaded[policyKey("shop", b.GetName())]; ok && p.uid == string(b.GetUID()) {
					covered = true
				}
			}
			if !covered {
				uncovered++
			}
		}
	}
	s.edit(next, "bob")
	b := c.bridges()[0]
	if !reflect.DeepEqual(specOf(&b), specOf(next)) || len(b.GetLabels()) != 1 || b.GetAnnotations()["note"] != "" || b.GetAnnotations()[annotationCreatedBy] != "" {
		t.Errorf("the bridge: labels %v annotations %v", b.GetLabels(), b.GetAnnotations())
	}
	if now := c.get("shop", "web-allow"); !reflect.DeepEqual(specOf(now), specOf(allowlist("web-allow", "Sigkill"))) {
		t.Error("the policy was written with the request")
	}
	if list, _ := s.List(context.Background()); len(list) != 1 {
		t.Errorf("listed: %d", len(list))
	}
	out := s.ended()
	now := c.get("shop", "web-allow")
	if !out.Changed || out.What != "edit" || out.By != "bob" || len(out.Nodes) != 2 {
		t.Errorf("outcome: %+v", out)
	}
	if !reflect.DeepEqual(specOf(now), specOf(next)) {
		t.Errorf("the policy is not what was asked for")
	}
	// The author stays whoever made it.
	if now.GetLabels()["tier"] != "front" || now.GetAnnotations()["note"] != "date added" || now.GetAnnotations()[annotationCreatedBy] != "alice" {
		t.Errorf("labels %v annotations %v", now.GetLabels(), now.GetAnnotations())
	}
	if uncovered != 0 {
		t.Errorf("the policy was written with %d agents not having the bridge", uncovered)
	}
	writes := 0
	for _, w := range c.writes {
		if w == "update shop/web-allow" {
			writes++
		}
	}
	if writes != 1 {
		t.Errorf("the policy was written %d times: %v", writes, c.writes)
	}
}

// Saving what is there already starts nothing and writes nothing, and an edit
// of labels alone is a change like any other.
func TestAnEditThatChangesNothingStartsNothing(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Sigkill"))
	s := c.sentinel()
	changing, err := s.apply(context.Background(), allowlist("web-allow", "Sigkill"), "bob", "")
	if err != nil || changing || len(c.bridges()) != 0 || strings.Contains(strings.Join(c.writes, ";"), "update") {
		t.Fatalf("changing %v, err %v, writes %v", changing, err, c.writes)
	}
	relabelled := allowlist("web-allow", "Sigkill")
	relabelled.SetLabels(map[string]string{"team": "pay"})
	s.edit(relabelled, "bob")
	if out := s.ended(); !out.Changed || c.get("shop", "web-allow").GetLabels()["team"] != "pay" {
		t.Errorf("labels %v, outcome %+v", c.get("shop", "web-allow").GetLabels(), out)
	}
}

// One change of a policy at a time, whatever the two are: the second is told
// who is changing it, and nothing of it is applied. Also when it asks for what
// the policy is now, and is being taken out of.
func TestAChangeWhileAnotherIsUnderWayIsRefused(t *testing.T) {
	var changing *ErrChanging
	t.Run("an edit during a mode switch", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"))
		s := c.sentinel()
		s.begin("web-allow", "Protect", "alice")
		if _, err := s.apply(context.Background(), allows("web-allow", "Post", "/bin/date"), "bob", ""); !errors.As(err, &changing) || changing.By != "alice" {
			t.Errorf("edit: %v", err)
		}
		// What is there now, and will not be.
		if _, err := s.apply(context.Background(), allowlist("web-allow", "Post"), "bob", ""); !errors.As(err, &changing) {
			t.Errorf("an edit to what it is now: %v", err)
		}
		if started, err := s.BeginModeSwitch(context.Background(), "web-allow", "shop", "Monitoring", "bob"); started || !errors.As(err, &changing) {
			t.Errorf("a switch to the mode it is being taken out of: started %v, %v", started, err)
		}
		if out := s.ended(); !out.Changed || modeOf(c.get("shop", "web-allow")) != "Protect" {
			t.Errorf("outcome %+v", out)
		}
	})
	t.Run("a mode switch and an edit during an edit", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"))
		s := c.sentinel()
		s.edit(allows("web-allow", "Post", "/bin/date"), "alice")
		if _, err := s.BeginModeSwitch(context.Background(), "web-allow", "shop", "Protect", "bob"); !errors.As(err, &changing) || changing.By != "alice" {
			t.Errorf("mode switch: %v", err)
		}
		if _, err := s.apply(context.Background(), allows("web-allow", "Post", "/bin/true"), "bob", ""); !errors.As(err, &changing) {
			t.Errorf("second edit: %v", err)
		}
		s.ended()
		if got := specOf(c.get("shop", "web-allow")); !reflect.DeepEqual(got, specOf(allows("web-allow", "Post", "/bin/date"))) {
			t.Errorf("the policy is not the first edit: %v", got)
		}
	})
}

// A manifest with what the form knows nothing of is bridged whole: the bridge
// has every field of it, and so has the policy afterwards.
func TestAnEditOfAManifestKeepsWhatTheFormDoesNotKnow(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	next := allows("web-allow", "Post", "/bin/date")
	spec := next.Object["spec"].(map[string]any)
	spec["tracepoints"] = []any{map[string]any{"subsystem": "raw_syscalls", "event": "sys_exit"}}
	spec["enforcers"] = []any{map[string]any{"calls": []any{"sys_ptrace"}}}
	spec["podSelector"] = map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "In", "values": []any{"web", "api"}}}}
	spec["containerSelector"] = map[string]any{"matchExpressions": []any{map[string]any{"key": "name", "operator": "In", "values": []any{"main"}}}}
	// As the editor has it: the object the cluster gave.
	stored := c.get("shop", "web-allow")
	next.SetResourceVersion(stored.GetResourceVersion())
	next.SetUID(stored.GetUID())
	raw, _ := yaml.Marshal(next.Object)
	changing, err := s.ApplyRaw(context.Background(), string(raw), "bob", "")
	if err != nil || !changing {
		t.Fatalf("changing %v, %v", changing, err)
	}
	b := c.bridges()[0]
	for _, field := range []string{"tracepoints", "enforcers", "containerSelector"} {
		if specOf(&b).(map[string]any)[field] == nil {
			t.Errorf("the bridge has no %s", field)
		}
	}
	s.ended()
	got, _ := yaml.Marshal(specOf(c.get("shop", "web-allow")))
	want, _ := yaml.Marshal(spec)
	if string(got) != string(want) {
		t.Errorf("the policy:\n%s\nwant:\n%s", got, want)
	}
}

// deafToBridges keeps every agent from loading a bridge.
func (c *cluster) deafToBridges() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, a := range c.agents {
		a.deaf = func(name string) bool { return strings.HasPrefix(name, bridgePrefix) }
	}
}

// A change that was not made because the agents did not load its bridge can
// be made without one: the row offers it, and the policy is then written at
// once with what was asked for. Not when the policy is no longer what it was.
func TestAChangeTheAgentsDidNotLoadCanBeAppliedWithoutBridge(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Sigkill"))
	c.deafToBridges()
	s := c.sentinel()
	next := allows("web-allow", "Sigkill", "/bin/sh", "/usr/bin/date")
	next.SetLabels(map[string]string{"tier": "front"})
	s.edit(next, "bob")
	if out := s.ended(); out.Changed {
		t.Fatalf("outcome: %+v", out)
	}
	marked := func() *PolicyRecord {
		list, _ := s.List(context.Background())
		s.MarkChanging(list)
		return &list[0]
	}
	if r := marked(); r.NotChanged == "" || !r.CanApply {
		t.Fatalf("the row: %+v", r)
	}
	if !reflect.DeepEqual(specOf(c.get("shop", "web-allow")), specOf(allowlist("web-allow", "Sigkill"))) {
		t.Fatal("the policy was changed")
	}
	if err := s.ApplyWithoutBridge(context.Background(), "web-allow", "shop", "bob"); err != nil {
		t.Fatal(err)
	}
	now := c.get("shop", "web-allow")
	if !reflect.DeepEqual(specOf(now), specOf(next)) || now.GetLabels()["tier"] != "front" || now.GetAnnotations()[annotationCreatedBy] != "alice" {
		t.Errorf("the policy is not what was asked for: %v %v", now.GetLabels(), now.GetAnnotations())
	}
	if len(c.bridges()) != 0 {
		t.Error("a bridge was made")
	}
	if r := marked(); r.NotChanged != "" || r.CanApply {
		t.Errorf("the row still says: %+v", r)
	}
	if err := s.ApplyWithoutBridge(context.Background(), "web-allow", "shop", "bob"); !errors.Is(err, ErrNotChanging) {
		t.Errorf("a second time: %v", err)
	}

	// Changed by someone since: what was asked for then is not put over it.
	s.edit(allows("web-allow", "Sigkill", "/bin/true"), "bob")
	s.until("given up", func() bool { return len(c.bridges()) == 0 })
	theirs := c.get("shop", "web-allow")
	theirs.Object["spec"] = specOf(allows("web-allow", "Post", "/theirs"))
	if _, err := c.client.Resource(tracingPolicyNamespacedGVR).Namespace("shop").Update(context.Background(), theirs, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyWithoutBridge(context.Background(), "web-allow", "shop", "bob"); !errors.Is(err, ErrChangedSince) {
		t.Errorf("after someone else's change: %v", err)
	}
	if !reflect.DeepEqual(specOf(c.get("shop", "web-allow")), specOf(allows("web-allow", "Post", "/theirs"))) {
		t.Error("their change was written over")
	}
	if r := marked(); r.CanApply {
		t.Error("still offered")
	}
}

// A change that ended for another reason than the agents is not offered.
func TestAChangeEndedBySomeoneIsNotOffered(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	c.deafToBridges()
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	if _, err := s.StopEnforcing(context.Background()); err != nil {
		t.Fatal(err)
	}
	list, _ := s.List(context.Background())
	s.MarkChanging(list)
	if list[0].NotChanged == "" || list[0].CanApply {
		t.Errorf("the row: %+v", list[0])
	}
	if err := s.ApplyWithoutBridge(context.Background(), "web-allow", "shop", "alice"); !errors.Is(err, ErrNotChanging) {
		t.Errorf("applied: %v", err)
	}
	if modeOf(c.get("shop", "web-allow")) != "Monitoring" {
		t.Error("Set all to Monitoring was undone")
	}
}

// While a change waits for the agents it can be made at once as well: the
// bridge is the record of it, so also by a Sentinel that started meanwhile.
func TestAChangeThatWaitsCanBeAppliedWithoutBridge(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Sigkill"))
	c.deafToBridges()
	first := c.sentinel()
	next := allows("web-allow", "Sigkill", "/bin/sh", "/usr/bin/date")
	first.edit(next, "bob")
	first.passBridges(context.Background())
	s := c.sentinel() // the one before is gone
	if err := s.ApplyWithoutBridge(context.Background(), "web-allow", "shop", "carol"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(specOf(c.get("shop", "web-allow")), specOf(next)) || len(c.bridges()) != 0 {
		t.Errorf("policy written: %v, bridges %d", reflect.DeepEqual(specOf(c.get("shop", "web-allow")), specOf(next)), len(c.bridges()))
	}
	if len(s.outcomes) != 1 || !s.outcomes[0].Changed || !s.outcomes[0].Unbridged || !strings.Contains(s.outcomes[0].Reason, "carol") {
		t.Errorf("outcomes: %+v", s.outcomes)
	}
}

// frozen makes the cluster refuse every delete and every update of a bridge,
// as an admission rule can.
func (c *cluster) frozen() {
	c.mu.Lock()
	c.refuseDelete = errors.New("admission webhook denied the request")
	c.refuseUpdate = errors.New("admission webhook denied the request")
	c.mu.Unlock()
}

// restarted is a Sentinel that starts with the key and without the Audit Log
// or anything else the one before knew: the manifest's emptyDir.
func (c *cluster) restarted() *sentinel {
	s := c.sentinel()
	s.bridges.written = func(string, time.Time) bool { return false }
	return s
}

func looks(s *sentinel, n int, each func()) {
	for range n {
		s.passBridges(context.Background())
		roundOver(s.Store)
		each()
	}
}

// Set all to Monitoring is not undone by a restart. A bridge that the cluster
// will neither remove nor let be changed stays, and still proves itself to a
// Sentinel that starts without its Audit Log: that one must not take the
// change up again and write the policy back to Protect.
func TestSetAllToMonitoringIsNotUndoneByARestart(t *testing.T) {
	for _, when := range []string{"before the policy was written", "while the agents load the changed policy", "after the change ended"} {
		t.Run(when, func(t *testing.T) {
			c := newCluster(t, allowlist("web-allow", "Post"), allowlist("api-allow", "Sigkill"))
			s := c.sentinel()
			s.begin("web-allow", "Protect", "alice")
			switch when {
			case "before the policy was written":
				c.frozen()
			case "while the agents load the changed policy":
				s.until("the policy is written", func() bool { return modeOf(c.get("shop", "web-allow")) == "Protect" })
				c.frozen()
				if len(s.outcomes) != 0 {
					t.Skip("the change was over already")
				}
			default:
				s.until("the policy is written", func() bool { return modeOf(c.get("shop", "web-allow")) == "Protect" })
				c.frozen()
				s.until("the change ended", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.outcomes) > 0 })
			}
			name := c.bridges()[0].GetName()
			_, err := s.StopEnforcing(context.Background())
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("Set all to Monitoring with a bridge left in Protect: %v", err)
			}
			// What can be switched is: the policy itself too.
			for _, p := range []string{"web-allow", "api-allow"} {
				if got := modeOf(c.get("shop", p)); got != "Monitoring" {
					t.Errorf("%s left in %s", p, got)
				}
			}
			if r := row(t, s, name); r == nil || r.Mode != "Protect" {
				t.Errorf("the bridge that is left: %+v", r)
			}
			said := len(s.outcomes)

			next := c.restarted()
			hidden := 0
			looks(next, 30, func() {
				if row(t, next, name) == nil {
					hidden++
				}
			})
			if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" {
				t.Errorf("after the restart web-allow is %s", got)
			}
			if hidden != 0 {
				t.Errorf("after the restart the bridge was hidden in %d of 30 looks", hidden)
			}
			if len(next.outcomes) != 0 {
				t.Errorf("after the restart the change was written again: %+v", next.outcomes)
			}
			// Said once by the Sentinel that ended it, however often it looks.
			looks(s, 10, func() {})
			if _, err := s.StopEnforcing(context.Background()); err == nil {
				t.Error("a second Set all to Monitoring is done, with the bridge in Protect")
			}
			if len(s.outcomes) != said {
				t.Errorf("entries after the first Set all: %+v", s.outcomes[said:])
			}
		})
	}
}

// Nor when the policy was changed once more behind such a bridge: what the
// policy is told of a later change does not take away what it was told of the
// one before.
func TestSetAllToMonitoringIsNotUndoneByARestartAfterALaterChange(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	ended := func() {
		t.Helper()
		said := len(s.outcomes)
		s.begin("web-allow", "Protect", "alice")
		s.until("the policy is written", func() bool { return modeOf(c.get("shop", "web-allow")) == "Protect" })
		if left := c.bridges(); len(left) == 1 {
			c.mu.Lock()
			c.refuseOnly = left[0].GetName()
			c.mu.Unlock()
			c.frozen()
		}
		s.until("the change ended", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.outcomes) > said })
	}
	// The first one's bridge stays; the second one's is removed as usual.
	ended()
	s.StopEnforcing(context.Background())
	ended()
	s.until("the second bridge is gone", func() bool { return len(c.bridges()) == 1 })
	s.StopEnforcing(context.Background())
	if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" {
		t.Fatalf("web-allow left in %s", got)
	}
	next := c.restarted()
	looks(next, 30, func() {})
	if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" {
		t.Errorf("after the restart web-allow is %s", got)
	}
	if len(next.outcomes) != 0 {
		t.Errorf("after the restart a change was written again: %+v", next.outcomes)
	}
}

// A change that was given up is not made by the next Sentinel either: its
// bridge, in Monitoring and so with nothing to set, stays as it was when the
// cluster refuses the delete.
func TestAChangeThatWasGivenUpIsNotMadeAfterARestart(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Sigkill"))
	c.deafToBridges()
	s := c.sentinel()
	s.begin("web-allow", "Monitoring", "alice")
	c.mu.Lock()
	c.refuseDelete = errors.New("admission webhook denied the request")
	c.mu.Unlock()
	s.until("given up", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.outcomes) > 0 })
	if s.outcomes[0].Changed {
		t.Fatalf("outcome: %+v", s.outcomes[0])
	}
	// The agents load it now, and a new Sentinel looks.
	c.mu.Lock()
	for _, a := range c.agents {
		a.deaf = nil
	}
	c.mu.Unlock()
	next := c.restarted()
	looks(next, 30, func() {})
	if got := modeOf(c.get("shop", "web-allow")); got != "Protect" {
		t.Errorf("the change that was reported as not made was made after the restart: %s", got)
	}
	if len(next.outcomes) != 0 {
		t.Errorf("written again: %+v", next.outcomes)
	}
}

// The end of a change is written on the policy only together with the change
// itself: a write of an annotation alone is a reload on Tetragon before v1.8.
func TestTheEndOfAChangeIsNotWrittenOnThePolicyAlone(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	s.ended()
	writes := 0
	for _, w := range c.writes {
		if w == "update shop/web-allow" {
			writes++
		}
	}
	if writes != 1 {
		t.Errorf("the policy was written %d times: %v", writes, c.writes)
	}
	if mark := c.get("shop", "web-allow").GetAnnotations()[annotationLastChange]; !strings.HasPrefix(mark, "written:") {
		t.Errorf("mark: %q", mark)
	}
	// And an edit neither shows it as a change nor takes it away.
	next := allowlist("web-allow", "Sigkill")
	if changing, err := s.apply(context.Background(), next, "bob", ""); err != nil || changing {
		t.Errorf("an edit of nothing, of a policy with the mark: changing %v, %v", changing, err)
	}
}

// A policy that something holds is not gone when its delete was taken, and
// the answer says what holds it.
func TestDeletingAPolicyThatIsHeldSaysSo(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"), allowlist("api-allow", "Post"))
	s := c.sentinel()
	p := c.get("shop", "web-allow")
	p.SetFinalizers([]string{"example.com/hold"})
	if _, err := c.client.Resource(tracingPolicyNamespacedGVR).Namespace("shop").Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	held, err := s.Delete(context.Background(), "web-allow", "shop")
	if err != nil || !strings.Contains(held, "example.com/hold") {
		t.Errorf("held %q, %v", held, err)
	}
	if held, err := s.Delete(context.Background(), "api-allow", "shop"); err != nil || held != "" || c.get("shop", "api-allow") != nil {
		t.Errorf("one that nothing holds: held %q, %v", held, err)
	}
}
