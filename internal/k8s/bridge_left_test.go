package k8s

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// hold puts a finalizer on the bridge, as somebody with kubectl or a
// controller can: a delete then only marks it.
func (c *cluster) hold() *unstructured.Unstructured {
	c.t.Helper()
	b := c.bridges()[0]
	b.SetFinalizers([]string{"example.com/hold"})
	held, err := c.client.Resource(gvrOf(&b)).Namespace(b.GetNamespace()).Update(context.Background(), &b, metav1.UpdateOptions{})
	if err != nil {
		c.t.Fatal(err)
	}
	return held
}

// release takes the finalizer off, and the object goes.
func (c *cluster) release(b *unstructured.Unstructured) {
	c.t.Helper()
	if err := c.client.Tracker().Delete(gvrOf(b), b.GetNamespace(), b.GetName()); err != nil {
		c.t.Fatal(err)
	}
}

func row(t *testing.T, s *sentinel, name string) *PolicyRecord {
	t.Helper()
	list, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for i := range list {
		if list[i].Name == name {
			return &list[i]
		}
	}
	return nil
}

// A bridge that a finalizer keeps in the cluster is not left hidden and in
// force: Set all to Monitoring sets it to Monitoring, it is listed as the
// policy it is, and the change's entry says that it is left.
func TestABridgeThatIsHeldIsSetToMonitoringAndListed(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	held := c.hold()
	left, err := s.StopEnforcing(context.Background())
	if err != nil || len(left) != 1 || left[0] != "shop/"+held.GetName() {
		t.Fatalf("Set all to Monitoring: left %v, %v", left, err)
	}
	now := c.get("shop", held.GetName())
	if now == nil || modeOf(now) != "Monitoring" {
		t.Fatalf("the bridge that is held: %v", now)
	}
	if r := row(t, s, held.GetName()); r == nil || r.Mode != "Monitoring" {
		t.Errorf("not listed with its mode: %+v", r)
	}
	if len(s.outcomes) != 1 {
		t.Fatalf("outcomes: %+v", s.outcomes)
	}
	o := s.outcomes[0]
	if o.Changed || o.LeftEnforcing || !strings.Contains(o.Left, "shop/"+held.GetName()) || !strings.Contains(o.Left, "example.com/hold") || !strings.Contains(o.Left, "set to Monitoring") {
		t.Errorf("outcome: %+v", o)
	}
	// It is not a change under way any more, and nothing more is written.
	for range 3 {
		s.passBridges(context.Background())
	}
	if _, changing := s.Changing("shop", "web-allow"); changing || len(s.outcomes) != 1 {
		t.Errorf("changing %v, outcomes %+v", changing, s.outcomes)
	}
	// Nor for the next Sentinel, whose log may be a new one.
	next := c.sentinel()
	next.passBridges(context.Background())
	if r := row(t, next, held.GetName()); r == nil || len(next.outcomes) != 0 {
		t.Errorf("the next Sentinel: listed %v, outcomes %+v", r != nil, next.outcomes)
	}
	c.release(now)
	s.passBridges(context.Background())
	if len(c.bridges()) != 0 || len(s.outcomes) != 1 {
		t.Errorf("after the release: %d left, outcomes %+v", len(c.bridges()), s.outcomes)
	}
}

// Marked for deletion and still in Protect, as a Sentinel that was killed
// right after the delete leaves it: listed, whatever its proof says.
func TestABridgeBeingDeletedIsNotHidden(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	held := c.hold()
	if err := c.client.Resource(gvrOf(held)).Namespace("shop").Delete(context.Background(), held.GetName(), metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	next := c.sentinel()
	next.passBridges(context.Background())
	if r := row(t, next, held.GetName()); r == nil || r.Mode != "Protect" {
		t.Fatalf("not listed with its mode: %+v", r)
	}
	if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" {
		t.Errorf("the policy was written for it: %s", got)
	}
	// And Set all to Monitoring reaches it like any policy.
	if _, err := next.StopEnforcing(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := modeOf(c.get("shop", held.GetName())); got != "Monitoring" {
		t.Errorf("after Set all to Monitoring it is %s", got)
	}
}

// Held, and it cannot be set to Monitoring either: Set all to Monitoring
// says so, having switched the others, and the entry says it is in force.
func TestSetAllToMonitoringSaysWhatItCouldNotStop(t *testing.T) {
	c := newCluster(t, allowlist("api-allow", "Sigkill"), allowlist("web-allow", "Post"), allowlist("zz-allow", "Sigkill"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	held := c.hold()
	c.refuseUpdate = k8serrors.NewForbidden(tracingPolicyNamespacedGVR.GroupResource(), held.GetName(), nil)
	_, err := s.StopEnforcing(context.Background())
	if err == nil || !strings.Contains(err.Error(), held.GetName()) || !strings.Contains(err.Error(), "Still in Protect") {
		t.Fatalf("Set all to Monitoring with a bridge that stays in Protect: %v", err)
	}
	for _, name := range []string{"api-allow", "zz-allow"} {
		if got := modeOf(c.get("shop", name)); got != "Monitoring" {
			t.Errorf("%s was left in %s", name, got)
		}
	}
	if r := row(t, s, held.GetName()); r == nil || r.Mode != "Protect" {
		t.Errorf("not listed with its mode: %+v", r)
	}
	if len(s.outcomes) != 1 || !s.outcomes[0].LeftEnforcing || !strings.Contains(s.outcomes[0].Left, "still in force") {
		t.Errorf("outcomes: %+v", s.outcomes)
	}
	// When it can be, it is.
	c.refuseUpdate = nil
	s.passBridges(context.Background())
	if got := modeOf(c.get("shop", held.GetName())); got != "Monitoring" {
		t.Errorf("at the next look it is %s", got)
	}
}

// The delete itself fails, after the change's entry is written: a second
// entry says what is left, the bridge is set to Monitoring and listed, and it
// is removed when that works.
func TestABridgeTheClusterWillNotDeleteIsSetToMonitoringAndListed(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	c.refuseDelete = k8serrors.NewServiceUnavailable("etcd is down")
	s.begin("web-allow", "Protect", "alice")
	name := c.bridges()[0].GetName()
	s.until("the change and what is left are written", func() bool { return len(s.outcomes) > 1 })
	for range 3 {
		s.passBridges(context.Background())
	}
	if len(s.outcomes) != 2 {
		t.Fatalf("outcomes: %+v", s.outcomes)
	}
	if o := s.outcomes[0]; !o.Changed || o.Left != "" {
		t.Errorf("the change: %+v", o)
	}
	if o := s.outcomes[1]; !o.Leftover || o.ID != s.outcomes[0].ID || !strings.Contains(o.Left, "etcd is down") || o.LeftEnforcing {
		t.Errorf("what is left: %+v", o)
	}
	if r := row(t, s, name); r == nil || r.Mode != "Monitoring" {
		t.Errorf("not listed in Monitoring: %+v", r)
	}
	if got := modeOf(c.get("shop", "web-allow")); got != "Protect" {
		t.Errorf("the policy: %s", got)
	}
	c.refuseDelete = nil
	s.passBridges(context.Background())
	if len(c.bridges()) != 0 || len(s.outcomes) != 2 {
		t.Errorf("%d left, outcomes %+v", len(c.bridges()), s.outcomes)
	}
}

// The key is replaced half way: the Sentinel that follows the change writes
// that it did not follow it to its end, once, from what it remembered. The
// policy is not written, and the bridge is listed.
func TestAChangeWhoseKeyWasReplacedHasAnOutcome(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	c.agents["w1"].silent = true
	log := map[string]bool{}
	s := c.sentinel()
	record := s.bridges.record
	s.bridges.record = func(o BridgeOutcome) { log[o.ID] = true; record(o) }
	s.bridges.written = func(id string, _ time.Time) bool { return log[id] }
	s.begin("web-allow", "Protect", "alice")
	name := c.bridges()[0].GetName()
	s.passBridges(context.Background())
	was, _ := os.ReadFile(c.key)
	if err := os.WriteFile(c.key, []byte("another key, of the same length as before"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		s.passBridges(context.Background())
	}
	if len(s.outcomes) != 1 {
		t.Fatalf("outcomes: %+v", s.outcomes)
	}
	o := s.outcomes[0]
	if !o.Lost || o.Changed || o.By != "alice" || o.To != "Protect" || !o.LeftEnforcing ||
		!strings.Contains(o.Left, "could no longer be verified") || !strings.Contains(o.Left, "shop/"+name) || !strings.Contains(o.Left, "was not changed") {
		t.Errorf("outcome: %+v", o)
	}
	if r := row(t, s, name); r == nil || r.Mode != "Protect" {
		t.Errorf("not listed with its mode: %+v", r)
	}
	if r := row(t, s, "web-allow"); r.Mode != "Monitoring" {
		t.Errorf("the policy: %+v", r)
	}
	// The key comes back: the bridge is removed, and nothing is written twice.
	c.agents["w1"].silent = false
	os.WriteFile(c.key, was, 0o600)
	s.until("no bridge left", func() bool { return len(c.bridges()) == 0 })
	if len(s.outcomes) != 1 || modeOf(c.get("shop", "web-allow")) != "Monitoring" {
		t.Errorf("outcomes %+v, policy %s", s.outcomes, modeOf(c.get("shop", "web-allow")))
	}
}

// The bridge of a change this Sentinel follows is deleted with kubectl: the
// change has its end in the log too.
func TestAChangeWhoseBridgeSomebodyRemovedHasAnOutcome(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	c.agents["w1"].silent = true
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	b := c.bridges()[0]
	s.passBridges(context.Background())
	c.release(&b)
	for range 3 {
		s.passBridges(context.Background())
	}
	if len(s.outcomes) != 1 || !s.outcomes[0].Lost || s.outcomes[0].Changed || !strings.Contains(s.outcomes[0].Reason, "removed by someone else") {
		t.Errorf("outcomes: %+v", s.outcomes)
	}
}

// A file that holds too little to be a key is passed over for the next one,
// as a Secret somebody filled in by hand with a word would be.
func TestAKeyThatIsTooShortIsNotUsed(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	short := c.key + ".short"
	if err := os.WriteFile(short, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := c.sentinel()
	s.SetBridgeKeys(short, c.key)
	s.begin("web-allow", "Protect", "alice")
	if b := c.bridges()[0]; !c.sentinel().isBridge(&b) {
		t.Error("the proof was made with the file that holds too little")
	}
}
