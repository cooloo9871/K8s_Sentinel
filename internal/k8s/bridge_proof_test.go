package k8s

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// listed is the policy of that name as the list has it, or nil.
func (s *sentinel) listed(name string) *PolicyRecord {
	s.c.t.Helper()
	list, err := s.List(context.Background())
	if err != nil {
		s.c.t.Fatal(err)
	}
	for i := range list {
		if list[i].Name == name {
			return &list[i]
		}
	}
	return nil
}

// kubectl writes an object as somebody with kubectl does: past Sentinel.
func (c *cluster) kubectl(p *unstructured.Unstructured) *unstructured.Unstructured {
	c.t.Helper()
	p = p.DeepCopy()
	p.SetUID("")
	p.SetResourceVersion("")
	made, err := c.client.Resource(gvrOf(p)).Namespace(p.GetNamespace()).Create(context.Background(), p, metav1.CreateOptions{})
	if err != nil {
		c.t.Fatal(err)
	}
	return made
}

// ordinary checks that an object which says it is a bridge, and cannot prove
// it, is a policy like any other: listed with its mode, counted, opened,
// set to Monitoring with the rest, deletable, and never acted on.
func (s *sentinel) ordinary(name string) {
	t := s.c.t
	t.Helper()
	ctx := context.Background()
	for range 5 {
		s.passBridges(ctx)
		roundOver(s.Store)
		time.Sleep(bridgeTick)
	}
	if s.c.get("shop", name) == nil {
		t.Fatalf("%s was removed", name)
	}
	r := s.listed(name)
	if r == nil || r.Mode != "Protect" {
		t.Fatalf("%s is not in the list with its mode: %+v", name, r)
	}
	if _, err := s.Get(ctx, name, "shop"); err != nil {
		t.Errorf("%s cannot be opened: %v", name, err)
	}
	enforcing, _, _ := s.Enforcing(ctx)
	if _, err := s.StopEnforcing(ctx); err != nil {
		t.Fatal(err)
	}
	if got := modeOf(s.c.get("shop", name)); got != "Monitoring" {
		t.Errorf("after Set all to Monitoring %s is %s", name, got)
	}
	if after, _, _ := s.Enforcing(ctx); after != 0 || enforcing == 0 {
		t.Errorf("counted as enforcing: %d before Set all to Monitoring, %d after", enforcing, after)
	}
	e := TetragonEvent{NodeName: "m1", Namespace: "shop", PolicyName: name, Action: "kill"}
	if s.twin(&e, "exec-1", time.Now()) || e.PolicyName != name {
		t.Errorf("its event is under %q", e.PolicyName)
	}
	if _, err := s.Delete(ctx, name, "shop"); err != nil || s.c.get("shop", name) != nil {
		t.Errorf("%s cannot be deleted: %v", name, err)
	}
}

// Whoever may write a tracing policy may write the label of a bridge on it.
// That hides nothing: an enforcing policy that only says it is Sentinel's is
// a policy like any other.
func TestAPolicyThatSaysItIsABridgeIsAnOrdinaryPolicy(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	pose := allowlist("looks-innocent", "Sigkill")
	pose.SetLabels(map[string]string{BridgeLabel: "true"})
	c.kubectl(pose)
	s.ordinary("looks-innocent")
	if len(s.outcomes) != 0 {
		t.Errorf("outcomes: %+v", s.outcomes)
	}
}

// One that names another policy, with that policy's uid and content, as a
// bridge does: Sentinel does not write its content over the policy, and
// writes nothing in the Audit Log in the name it gives.
func TestAForgedBridgeChangesNothing(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	victim := c.get("shop", "web-allow")
	forge := func(proof string) *unstructured.Unstructured {
		f := allowlist(bridgePrefix+"forged", "Sigkill")
		f.SetLabels(map[string]string{BridgeLabel: "true"})
		ann := map[string]string{
			annotationBridgeFor: "web-allow", annotationBridgeForUID: string(victim.GetUID()),
			annotationBridgeFrom: specHash(victim), annotationBridgeBy: "admin",
			annotationBridgeStarted: time.Now().UTC().Format(time.RFC3339Nano),
			annotationBridgeWhat:    "mode", annotationBridgeWas: "Monitoring", annotationBridgeTo: "Protect",
		}
		if proof != "" {
			ann[annotationBridgeProof] = proof
		}
		f.SetAnnotations(ann)
		return f
	}
	for name, proof := range map[string]string{
		"with no proof":         "",
		"with a proof made up":  strings.Repeat("ab", 32),
		"with a proof not hex":  "true",
		"with a proof by a key": bridgeProof([]byte("not the key of this install, 32b"), forge("")),
	} {
		t.Run(name, func(t *testing.T) {
			made := c.kubectl(forge(proof))
			for range 5 {
				s.passBridges(context.Background())
				roundOver(s.Store)
				time.Sleep(bridgeTick)
			}
			if got := c.get("shop", "web-allow"); specHash(got) != specHash(victim) || got.GetGeneration() != 1 {
				t.Errorf("the policy was written: %v", specOf(got))
			}
			if len(s.outcomes) != 0 {
				t.Errorf("written in the Audit Log: %+v", s.outcomes)
			}
			if _, changing := s.Changing("shop", "web-allow"); changing {
				t.Error("the policy is shown as changing")
			}
			list, _ := s.List(context.Background())
			s.MarkChanging(list)
			for _, r := range list {
				if r.Change != nil || r.NotChanged != "" {
					t.Errorf("%s: %+v %q", r.Name, r.Change, r.NotChanged)
				}
			}
			// And the policy can be switched as if the forgery were not there.
			if started, err := s.BeginModeSwitch(context.Background(), "web-allow", "shop", "Monitoring", "alice"); started || err != nil {
				t.Errorf("a switch beside it: %v %v", started, err)
			}
			s.ordinary(made.GetName())
		})
	}
}

// A copy of a bridge that was genuine, proof and all, made again once the
// change is over: its proof is of the object that is gone.
func TestACopyOfAGenuineBridgeProvesNothing(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	// One agent never loads a bridge: the change is given up, and the policy
	// is as it was, which is where a copy would start the change again.
	c.agents["w1"].deaf = func(n string) bool { return strings.HasPrefix(n, bridgePrefix) }
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	genuine := c.bridges()[0]
	if !s.isBridge(&genuine) {
		t.Fatal("the bridge Sentinel made is not taken for one")
	}
	if out := s.ended(); out.Changed {
		t.Fatalf("outcome: %+v", out)
	}
	c.agents["w1"].deaf = nil
	copied := c.kubectl(&genuine)
	if copied.GetName() != genuine.GetName() || copied.GetAnnotations()[annotationBridgeProof] == "" {
		t.Fatal("not a copy")
	}
	for range 5 {
		s.passBridges(context.Background())
		roundOver(s.Store)
		time.Sleep(bridgeTick)
	}
	if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" {
		t.Errorf("the change was made again from a copy: %s", got)
	}
	if len(s.outcomes) != 1 {
		t.Errorf("outcomes: %+v", s.outcomes)
	}
	s.ordinary(genuine.GetName())

	// And a genuine bridge that somebody edits is no longer what was proven.
	s.begin("web-allow", "Protect", "alice")
	edited := c.bridges()[0]
	edited.Object["spec"].(map[string]any)["podSelector"] = map[string]any{}
	if _, err := c.client.Resource(tracingPolicyNamespacedGVR).Namespace("shop").Update(context.Background(), &edited, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if s.isBridge(c.get("shop", edited.GetName())) {
		t.Error("a bridge whose content was changed is still taken for Sentinel's")
	}
	for range 5 {
		s.passBridges(context.Background())
	}
	if got := c.get("shop", "web-allow"); modeOf(got) != "Monitoring" || len(specOf(got).(map[string]any)["podSelector"].(map[string]any)) == 0 {
		t.Errorf("the edited content was written to the policy: %v", specOf(got))
	}
	if s.listed(edited.GetName()) == nil {
		t.Error("the edited bridge is hidden")
	}
}

// Sentinel's own form, editor and API make nothing that carries what marks a
// bridge.
func TestWhatMarksABridgeIsRefused(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	ctx := context.Background()
	for name, mark := range map[string]func(p *unstructured.Unstructured){
		"the name":      func(p *unstructured.Unstructured) { p.SetName(bridgePrefix + "mine") },
		"the label":     func(p *unstructured.Unstructured) { p.SetLabels(map[string]string{BridgeLabel: "true"}) },
		"the label off": func(p *unstructured.Unstructured) { p.SetLabels(map[string]string{BridgeLabel: "false"}) },
		"an annotation": func(p *unstructured.Unstructured) {
			p.SetAnnotations(map[string]string{annotationBridgeFor: "web-allow"})
		},
		"the proof": func(p *unstructured.Unstructured) { p.SetAnnotations(map[string]string{annotationBridgeProof: "00"}) },
		"on a policy that is there": func(p *unstructured.Unstructured) {
			p.SetName("web-allow")
			p.SetLabels(map[string]string{BridgeLabel: "true"})
		},
	} {
		p := allowlist("new-policy", "Sigkill")
		mark(p)
		data, _ := p.MarshalJSON()
		if _, err := s.ApplyRaw(ctx, string(data), "mallory", ""); !errors.Is(err, ErrReserved) {
			t.Errorf("%s, as YAML: %v", name, err)
		}
	}
	if got := len(c.stored()); got != 1 {
		t.Errorf("%d policies stored, want the one that was there", got)
	}
	if got := c.get("shop", "web-allow"); len(got.GetLabels()) != 1 {
		t.Errorf("labels of the policy that was there: %v", got.GetLabels())
	}
}

// The proof is checked by any Sentinel of the install, also one started
// after the Sentinel that made it is gone: with nothing of its own but the
// key material both are given.
func TestAProofIsCheckedByTheNextSentinel(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	c.sentinel().begin("web-allow", "Protect", "alice")
	bridge := c.bridges()[0]
	next := c.sentinel()
	if !next.isBridge(&bridge) || next.listed(bridge.GetName()) != nil {
		t.Fatal("the next Sentinel does not take the bridge for one")
	}
	if out := next.ended(); !out.Changed || out.By != "alice" {
		t.Errorf("outcome: %+v", out)
	}
}

// When the key is lost, with the data of a Sentinel that had no Secret, what
// it left can no longer be proven. It is then a policy in the list, which can
// be deleted there: not hidden and enforcing for ever.
func TestALeftoverThatCannotBeProvenIsVisible(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	c.agents["w1"].silent = true
	c.sentinel().begin("web-allow", "Protect", "alice")
	bridge := c.bridges()[0].GetName()
	if err := os.WriteFile(c.key, []byte("another key, of another install."), 0o600); err != nil {
		t.Fatal(err)
	}
	next := c.sentinel()
	if _, changing := next.Changing("shop", "web-allow"); changing {
		t.Error("changing")
	}
	next.ordinary(bridge)
	if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" {
		t.Errorf("the policy was changed: %s", got)
	}
	if len(next.outcomes) != 0 {
		t.Errorf("outcomes: %+v", next.outcomes)
	}
}

// A bridge is nobody's policy to switch.
func TestABridgeIsNotSwitched(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	c.agents["w1"].silent = true
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	name := c.bridges()[0].GetName()
	if started, err := s.BeginModeSwitch(context.Background(), name, "shop", "Monitoring", "bob"); started || !k8serrors.IsNotFound(err) {
		t.Errorf("switch of a bridge: %v %v", started, err)
	}
	if err := s.ApplyNow(context.Background(), name, "shop", "bob"); err == nil {
		t.Error("a bridge was told to apply")
	}
	if len(c.bridges()) != 1 {
		t.Errorf("bridges: %d", len(c.bridges()))
	}
}

// An asking that found no agent, because the pods could not be listed for a
// moment, says nothing: the policy is not written on it, and the bridge of a
// policy that was written is not removed on it.
func TestAnAskingThatFoundNoAgentProvesNothing(t *testing.T) {
	away := false
	gone := func(c *cluster) {
		c.typed.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			if away {
				return true, nil, errors.New("the API server is away")
			}
			return false, nil, nil
		})
	}
	t.Run("before the policy is written", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"))
		for _, a := range c.agents {
			a.deaf = func(n string) bool { return strings.HasPrefix(n, bridgePrefix) }
		}
		gone(c)
		s := c.sentinel()
		s.begin("web-allow", "Protect", "alice")
		away = true
		out := s.ended()
		away = false
		if out.Changed || modeOf(c.get("shop", "web-allow")) != "Monitoring" {
			t.Errorf("changed with no agent having the bridge: %+v", out)
		}
	})
	t.Run("after it is written", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"))
		gone(c)
		s := c.sentinel()
		written := false
		c.onUpdate = func(stored, next *unstructured.Unstructured) {
			if stored.GetName() == "web-allow" && specHash(stored) != specHash(next) {
				written, away = true, true
			}
		}
		s.begin("web-allow", "Protect", "alice")
		s.until("the policy is written", func() bool { return written })
		for range 20 {
			s.passBridges(context.Background())
			roundOver(s.Store)
			time.Sleep(bridgeTick)
		}
		if len(c.bridges()) != 1 || len(s.outcomes) != 0 {
			t.Fatalf("the bridge was removed with no agent asked: %+v", s.outcomes)
		}
		// Nobody ever answers: when the time is up the bridge is removed, and
		// the entry does not say the change is on any node.
		out := s.ended()
		away = false
		if !out.Changed || len(out.Nodes) != 0 || !strings.Contains(out.Reason, "No Tetragon agent said it has the change") {
			t.Errorf("outcome: %+v", out)
		}
	})
}

// What was known of a policy before it was written says nothing of the
// change: a Sentinel that has not seen the policy as it is stored now, since
// its own list failed or it is another Sentinel's write, does not remove the
// bridge on it.
func TestTheBridgeIsNotRemovedOnWhatWasKnownBeforeTheWrite(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	a, b := c.sentinel(), c.sentinel()
	look := func(s *sentinel) {
		if policies, err := s.List(context.Background()); err == nil {
			s.MarkInactive(context.Background(), policies)
		}
		roundOver(s.Store)
	}
	a.begin("web-allow", "Protect", "alice")
	bridge := c.bridges()[0]
	b.passBridges(context.Background())
	// B knows the policy as it was, loaded everywhere.
	before := c.get("shop", "web-allow")
	for i := 0; i < 400 && !b.loadsOf(context.Background(), "shop/web-allow", before, false).all(); i++ {
		look(b)
		time.Sleep(5 * time.Millisecond)
	}
	if !b.loadsOf(context.Background(), "shop/web-allow", before, false).all() {
		t.Fatal("B never knew the unchanged policy loaded")
	}
	look(b)
	a.until("A wrote the policy", func() bool { return modeOf(c.get("shop", "web-allow")) == "Protect" })
	if len(c.bridges()) != 1 {
		t.Skip("A removed the bridge itself")
	}
	asked := 0
	inner := tracingPoliciesOn
	tracingPoliciesOn = func(ctx context.Context, p podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
		asked++
		return inner(ctx, p)
	}
	defer func() { tracingPoliciesOn = inner }()
	// The rest of B's look, with what it listed before the write.
	if _, gone := b.passBridge(context.Background(), &bridge); gone || asked != 0 {
		t.Fatalf("B removed the bridge (%v) on what it knew before the write; agents asked since: %d", gone, asked)
	}
	if len(b.outcomes) != 0 {
		t.Errorf("outcomes: %+v", b.outcomes)
	}
}

// Set all to Monitoring at the moment a look is about to write a policy to
// Protect: the look does not write after it.
func TestSetAllToMonitoringIsNotUndoneByALookUnderWay(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	bridge := c.bridges()[0]
	has := func() bool {
		return s.loadsOf(context.Background(), policyKey("shop", bridge.GetName()), &bridge, true).all()
	}
	for i := 0; i < 400 && !has(); i++ {
		if policies, err := s.List(context.Background()); err == nil {
			s.MarkInactive(context.Background(), policies)
		}
		roundOver(s.Store)
		time.Sleep(5 * time.Millisecond)
	}
	if !has() {
		t.Fatal("the bridge was never known loaded")
	}
	if _, err := s.StopEnforcing(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The look goes on with the bridge it listed.
	s.passBridge(context.Background(), &bridge)
	if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" {
		t.Fatalf("after Set all to Monitoring the policy is %s", got)
	}
}

// And one that has the bridge listed, and its policy read, does not write
// after Set all to Monitoring removed the bridge.
func TestTheBridgeIsLookedAtAgainBeforeThePolicyIsWritten(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	bridge, orig := c.bridges()[0], c.get("shop", "web-allow")
	if _, err := s.StopEnforcing(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.writeBridged(context.Background(), orig, &bridge); !k8serrors.IsNotFound(err) {
		t.Errorf("writing for a bridge that is gone: %v", err)
	}
	// Nor for what somebody put under its name since.
	c.kubectl(&bridge)
	if err := s.writeBridged(context.Background(), orig, &bridge); !k8serrors.IsNotFound(err) {
		t.Errorf("writing for a copy of a bridge that is gone: %v", err)
	}
	if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" {
		t.Fatalf("after Set all to Monitoring the policy is %s", got)
	}
}

// Set all to Monitoring waits for the look that is under way, which may be
// about to write.
func TestSetAllToMonitoringWaitsForTheLookUnderWay(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	s.bridges.pass.Lock()
	done := make(chan error, 1)
	go func() { _, err := s.StopEnforcing(context.Background()); done <- err }()
	select {
	case <-done:
		s.bridges.pass.Unlock()
		t.Fatal("Set all to Monitoring did not wait for the look")
	case <-time.After(200 * time.Millisecond):
	}
	if len(c.bridges()) != 1 {
		t.Error("the bridge was removed under the look")
	}
	s.bridges.pass.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(c.bridges()) != 0 {
		t.Error("the bridge is left")
	}
}

// An agent that loads the bridge a second time, at the write of its proof,
// has nothing loaded for a moment: the policy is not written on its first
// listing of the bridge, only when it listed it twice as the same loading.
func TestABridgeAnAgentLoadsAgainIsWaitedFor(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	c.agents["w1"].again = true
	var listed []uint64
	c.onUpdate = func(_, next *unstructured.Unstructured) {
		if next.GetName() != "web-allow" {
			return
		}
		for key, ids := range c.agents["w1"].listed {
			if strings.Contains(key, bridgePrefix) {
				listed = append([]uint64(nil), ids...)
			}
		}
	}
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	s.until("the policy is written", func() bool { return modeOf(c.get("shop", "web-allow")) == "Protect" })
	if n := len(listed); n < 3 || listed[n-1] != listed[n-2] {
		t.Errorf("the policy was written when the agent had listed the bridge as %v", listed)
	}
}

// One entry says how a change ended, also when the Sentinel that wrote it
// was killed before it had removed the bridge: the next one removes the
// bridge and writes nothing, and does not go on with the change either.
func TestTheOutcomeIsWrittenOnceAcrossARestart(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	// What the Audit Log holds, which outlives the Sentinel.
	log := map[string]bool{}
	sentinel := func() *sentinel {
		s := c.sentinel()
		record := s.bridges.record
		s.bridges.record = func(o BridgeOutcome) { log[o.ID] = true; record(o) }
		s.bridges.written = func(id string, _ time.Time) bool { return log[id] }
		return s
	}
	// The change is given up, and the bridge cannot be deleted.
	c.agents["w1"].refuses = func(n string) string {
		if strings.HasPrefix(n, bridgePrefix) {
			return "map is full"
		}
		return ""
	}
	first := sentinel()
	c.refuseDelete = errors.New("etcd is down")
	first.begin("web-allow", "Protect", "alice")
	// Nor written: as it is left by a Sentinel that is killed there.
	c.refuseUpdate = errors.New("etcd is down")
	first.until("the outcome is written", func() bool { return len(first.outcomes) > 0 })
	if first.outcomes[0].Changed || first.outcomes[0].ID == "" {
		t.Fatalf("outcome: %+v", first.outcomes[0])
	}
	c.refuseUpdate = nil
	// The next Sentinel finds every agent willing.
	c.agents["w1"].refuses = nil
	c.agents["w1"].loaded = map[string]standInPolicy{}
	second := sentinel()
	c.refuseDelete = nil
	second.until("no bridge left", func() bool { return len(c.bridges()) == 0 })
	if len(second.outcomes) != 0 {
		t.Errorf("the next Sentinel wrote the outcome again: %+v", second.outcomes)
	}
	if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" {
		t.Errorf("the change that was written as not made was made: %s", got)
	}
}

// An event of a bridge that was removed, from an agent that has not unloaded
// it yet, is the policy's still: also after another change.
func TestEventsOfABridgeThatWasRemovedAreThePolicys(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"), allowlist("api-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	name := c.bridges()[0].GetName()
	s.until("first change over", func() bool { return len(c.bridges()) == 0 })
	s.begin("api-allow", "Protect", "bob")
	s.passBridges(context.Background())
	s.until("second change over", func() bool { return len(c.bridges()) == 0 })
	s.passBridges(context.Background())
	e := TetragonEvent{NodeName: "m1", Namespace: "shop", PolicyName: name, Action: "kill"}
	s.twin(&e, "p2|f", time.Now())
	if e.PolicyName != "web-allow" {
		t.Errorf("under %q", e.PolicyName)
	}
}

// A change that waits for a node can be told to wait no longer: the policy is
// written at once and the bridge removed, and the entry says so.
func TestAChangeCanBeToldToApplyAtOnce(t *testing.T) {
	stuck := func(c *cluster) {
		c.agents["w1"].deaf = func(n string) bool { return strings.HasPrefix(n, bridgePrefix) }
	}
	t.Run("while the bridge is not loaded everywhere", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Sigkill"))
		stuck(c)
		s := c.sentinel()
		s.begin("web-allow", "Monitoring", "alice")
		for range 5 {
			s.passBridges(context.Background())
			roundOver(s.Store)
		}
		if err := s.ApplyNow(context.Background(), "web-allow", "shop", "bob"); err != nil {
			t.Fatal(err)
		}
		if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" || len(c.bridges()) != 0 {
			t.Fatalf("mode %s, bridges %d", got, len(c.bridges()))
		}
		if _, changing := s.Changing("shop", "web-allow"); changing {
			t.Error("still changing")
		}
		for range 3 {
			s.passBridges(context.Background())
		}
		if len(s.outcomes) != 1 {
			t.Fatalf("outcomes: %+v", s.outcomes)
		}
		if o := s.outcomes[0]; !o.Changed || o.By != "alice" || len(o.Nodes) != 0 || o.Reason != "Applied without bridge by bob." || !o.Unbridged {
			t.Errorf("outcome: %+v", o)
		}
	})
	t.Run("after the policy was written", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Sigkill"))
		s := c.sentinel()
		written := false
		c.agents["w1"].deaf = func(n string) bool { return written && n == "web-allow" }
		c.onUpdate = func(stored, _ *unstructured.Unstructured) { written = written || stored.GetName() == "web-allow" }
		s.begin("web-allow", "Monitoring", "alice")
		s.until("the policy is written", func() bool { return written })
		if err := s.ApplyNow(context.Background(), "web-allow", "shop", "bob"); err != nil || len(c.bridges()) != 0 {
			t.Fatalf("%v, bridges %d", err, len(c.bridges()))
		}
		updates := 0
		for _, w := range c.writes {
			if w == "update shop/web-allow" {
				updates++
			}
		}
		if updates != 1 || len(s.outcomes) != 1 || !s.outcomes[0].Changed {
			t.Errorf("writes %v, outcomes %+v", c.writes, s.outcomes)
		}
	})
	t.Run("of a policy that is not being changed", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Sigkill"))
		s := c.sentinel()
		if err := s.ApplyNow(context.Background(), "web-allow", "shop", "bob"); !errors.Is(err, ErrNotChanging) {
			t.Errorf("%v", err)
		}
		// Nor on the word of an object that only says it is its bridge.
		victim := c.get("shop", "web-allow")
		f := allowlist(bridgePrefix+"forged", "Post")
		f.SetLabels(map[string]string{BridgeLabel: "true"})
		f.SetAnnotations(map[string]string{annotationBridgeFor: "web-allow", annotationBridgeForUID: string(victim.GetUID()), annotationBridgeFrom: specHash(victim), annotationBridgeBy: "admin"})
		c.kubectl(f)
		if err := s.ApplyNow(context.Background(), "web-allow", "shop", "bob"); !errors.Is(err, ErrNotChanging) || modeOf(c.get("shop", "web-allow")) != "Protect" {
			t.Errorf("%v, mode %s", err, modeOf(c.get("shop", "web-allow")))
		}
	})
}

// A change made at once, where there is no agent, is a change: the row no
// longer says that the one before it was not made.
func TestAChangeMadeAtOnceClearsWhatTheRowSaidOfTheLast(t *testing.T) {
	ctx := context.Background()
	c := newCluster(t, allowlist("web-allow", "Post"))
	c.agents["w1"].silent = true
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	if out := s.ended(); out.Changed {
		t.Fatalf("outcome: %+v", out)
	}
	for _, pod := range []string{"tetragon-a", "tetragon-b"} {
		c.typed.CoreV1().Pods(tetragonNamespace()).Delete(ctx, pod, metav1.DeleteOptions{})
	}
	if started, err := s.BeginModeSwitch(ctx, "web-allow", "shop", "Protect", "alice"); started || err != nil {
		t.Fatalf("no agent: %v %v", started, err)
	}
	list, _ := s.List(ctx)
	s.MarkChanging(list)
	if list[0].Mode != "Protect" || list[0].NotChanged != "" {
		t.Errorf("row: %s %q", list[0].Mode, list[0].NotChanged)
	}
}
