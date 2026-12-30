package k8s

import (
	"context"
	"errors"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// outside writes a policy as someone with kubectl does.
func (c *cluster) outside(p *unstructured.Unstructured) {
	c.t.Helper()
	if _, err := c.policies(p).Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		c.t.Fatal(err)
	}
}

func (c *cluster) policies(p *unstructured.Unstructured) interface {
	Update(context.Context, *unstructured.Unstructured, metav1.UpdateOptions, ...string) (*unstructured.Unstructured, error)
} {
	return c.client.Resource(tracingPolicyNamespacedGVR).Namespace(p.GetNamespace())
}

// labelled puts a label and an annotation on the policy from outside.
func (c *cluster) tracked(name string) {
	c.t.Helper()
	now := c.get("shop", name)
	labels := now.GetLabels()
	if labels == nil {
		labels = map[string]string{}
	}
	labels["owner"] = "argo"
	now.SetLabels(labels)
	ann := now.GetAnnotations()
	ann["example.com/tracking-id"] = "shop:web"
	now.SetAnnotations(ann)
	c.outside(now)
}

// Set all to Monitoring does not say it is done while a temporary policy is
// in Protect: also one whose change ended by itself after Set all had read
// the list, and which the cluster then would neither remove nor change.
func TestSetAllSaysWhatAChangeLeftInProtectWhileItRan(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"), allowlist("api-allow", "Sigkill"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	s.until("the policy is written", func() bool { return modeOf(c.get("shop", "web-allow")) == "Protect" })
	if len(c.bridges()) == 0 {
		t.Skip("the change was over already")
	}
	c.frozen()
	name := c.bridges()[0].GetName()
	// The change ends between Set all's reading of the list and its writes.
	items, err := s.listAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s.until("the change ended", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.outcomes) > 0 })
	s.bridges.pass.Lock()
	_, err = s.stopEnforcing(context.Background(), items)
	s.bridges.pass.Unlock()
	if r := row(t, s, name); r == nil || r.Mode != "Protect" {
		t.Fatalf("the temporary policy that is left: %+v", r)
	}
	var still *ErrStillEnforcing
	if !errors.As(err, &still) || !strings.Contains(err.Error(), name) {
		t.Errorf("Set all to Monitoring with %s listed in Protect: %v", name, err)
	}
}

// What someone else puts on a policy while an edit of it waits for the nodes
// stays: the edit's one write changes the labels and annotations it changed,
// and no others.
func TestAnEditKeepsWhatWasLabelledMeanwhile(t *testing.T) {
	was := allowlist("web-allow", "Sigkill")
	was.SetLabels(map[string]string{"tier": "front", "old": "1"})
	c := newCluster(t, was)
	s := c.sentinel()
	next := allows("web-allow", "Sigkill", "/bin/sh", "/usr/bin/date")
	next.SetLabels(map[string]string{"tier": "back"})
	next.SetAnnotations(map[string]string{"team": "shop"})
	s.edit(next, "bob")
	c.tracked("web-allow")
	if out := s.ended(); !out.Changed {
		t.Fatalf("outcome: %+v", out)
	}
	got := c.get("shop", "web-allow")
	if specHash(got) != specHash(next) {
		t.Error("the edit was not made")
	}
	labels, ann := got.GetLabels(), got.GetAnnotations()
	if labels["owner"] != "argo" || ann["example.com/tracking-id"] != "shop:web" {
		t.Errorf("put on meanwhile and gone: labels %v, annotations %v", labels, ann)
	}
	if _, kept := labels["old"]; labels["tier"] != "back" || kept || ann["team"] != "shop" || ann[annotationCreatedBy] != "alice" {
		t.Errorf("the edit's own: labels %v, annotations %v", labels, ann)
	}
}

// The same when the change is made without a bridge, after the offer.
func TestApplyWithoutBridgeKeepsWhatWasLabelledMeanwhile(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Sigkill"))
	c.deafToBridges()
	s := c.sentinel()
	next := allows("web-allow", "Sigkill", "/bin/sh", "/usr/bin/date")
	next.SetLabels(map[string]string{"tier": "front"})
	s.edit(next, "bob")
	if out := s.ended(); out.Changed {
		t.Fatalf("outcome: %+v", out)
	}
	c.tracked("web-allow")
	if err := s.ApplyWithoutBridge(context.Background(), "web-allow", "shop", "bob"); err != nil {
		t.Fatal(err)
	}
	got := c.get("shop", "web-allow")
	if specHash(got) != specHash(next) || got.GetLabels()["tier"] != "front" ||
		got.GetLabels()["owner"] != "argo" || got.GetAnnotations()["example.com/tracking-id"] != "shop:web" {
		t.Errorf("labels %v, annotations %v", got.GetLabels(), got.GetAnnotations())
	}
}

// An edit that was made, and that someone then changed from outside before
// every node had it: it was made, and its end says so, and that it was not
// followed to its end. Nothing is offered of it.
func TestAnEditThatWasMadeAndThenChangedIsNotSaidToBeNotMade(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Sigkill"))
	s := c.sentinel()
	next := allows("web-allow", "Sigkill", "/bin/sh", "/usr/bin/date")
	s.edit(next, "bob")
	s.until("the policy is written", func() bool { return specHash(c.get("shop", "web-allow")) == specHash(next) })
	if len(c.bridges()) == 0 {
		t.Skip("over already")
	}
	now := c.get("shop", "web-allow")
	now.Object["spec"] = allows("web-allow", "Sigkill", "/bin/sh", "/usr/bin/date", "/bin/after").Object["spec"]
	c.outside(now)
	out := s.ended()
	if !out.Changed || !out.Lost || !strings.Contains(out.Reason, "someone else") {
		t.Errorf("outcome: %+v", out)
	}
	list, _ := s.List(context.Background())
	s.MarkChanging(list)
	if list[0].NotChanged != "" || list[0].CanApply {
		t.Errorf("the row: %+v", list[0])
	}
}

// A manifest that was read before someone else changed the policy is not put
// over that change: the version it carries is the one it was read at. One
// that carries none is taken as before.
func TestAManifestReadBeforeSomeoneElsesChangeIsRefused(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	manifest := func(programs ...string) string {
		p := c.get("shop", "web-allow")
		p.Object["spec"] = allows("web-allow", "Post", programs...).Object["spec"]
		raw, err := yaml.Marshal(p.Object)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	stale := manifest("/bin/sh", "/alice")
	// Bob's change, made meanwhile.
	theirs := c.get("shop", "web-allow")
	theirs.Object["spec"] = allows("web-allow", "Sigkill", "/bin/sh", "/bob").Object["spec"]
	c.outside(theirs)

	if _, err := s.ApplyRaw(context.Background(), stale, "alice", ""); !errors.Is(err, ErrStale) {
		t.Fatalf("a manifest read before the change: %v", err)
	}
	if got := c.get("shop", "web-allow"); specHash(got) != specHash(theirs) || len(c.bridges()) != 0 {
		t.Error("something was done with it")
	}
	// Read again, it is taken.
	if changing, err := s.ApplyRaw(context.Background(), manifest("/bin/sh", "/bob", "/alice"), "alice", ""); err != nil || !changing {
		t.Fatalf("read again: changing %v, err %v", changing, err)
	}
	s.ended()
	// Without a version: as it always was.
	bare := allows("web-allow", "Sigkill", "/bin/sh")
	raw, _ := yaml.Marshal(bare.Object)
	if changing, err := s.ApplyRaw(context.Background(), string(raw), "ci", ""); err != nil || !changing {
		t.Fatalf("a manifest with no version: changing %v, err %v", changing, err)
	}
}

// What Apply without bridge would write is on the row: whose change it is and
// the fields it changes, as they are now and as it makes them. Not once the
// policy is no longer what the change was made from.
func TestTheRowSaysWhatApplyWithoutBridgeApplies(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Sigkill"))
	c.deafToBridges()
	s := c.sentinel()
	next := allows("web-allow", "Sigkill", "/bin/sh", "/usr/bin/date")
	next.SetLabels(map[string]string{"tier": "front"})
	s.edit(next, "bob")
	s.ended()
	marked := func() *PolicyRecord {
		list, _ := s.List(context.Background())
		s.MarkChanging(list)
		return &list[0]
	}
	r := marked()
	if !r.CanApply || r.Offer == nil || r.Offer.By != "bob" {
		t.Fatalf("the row: %+v, offer %+v", r, r.Offer)
	}
	var said []string
	for _, ch := range r.Offer.Changes {
		after := "∅"
		if ch.After != nil {
			after = *ch.After
		}
		said = append(said, ch.Path+" → "+after)
	}
	got := strings.Join(said, "; ")
	for _, want := range []string{"metadata.labels.tier → front", "/usr/bin/date"} {
		if !strings.Contains(got, want) {
			t.Errorf("the offer does not say %q: %s", want, got)
		}
	}
	if strings.Contains(got, "sentinel.io") {
		t.Errorf("the offer lists Sentinel's own notes: %s", got)
	}

	theirs := c.get("shop", "web-allow")
	theirs.Object["spec"] = specOf(allows("web-allow", "Post", "/theirs"))
	c.outside(theirs)
	if r := marked(); r.CanApply || r.Offer != nil {
		t.Errorf("offered over someone else's change: %+v", r.Offer)
	}
}
