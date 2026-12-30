package k8s

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	k8stesting "k8s.io/client-go/testing"
)

// asked records what Set all to Monitoring asks of the cluster about each
// policy, in the order it asks.
func (c *cluster) asked() *[]string {
	var mu sync.Mutex
	out := &[]string{}
	c.client.PrependReactor("*", "*", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		name := ""
		switch a := action.(type) {
		case k8stesting.GetAction:
			name = a.GetName()
		case k8stesting.DeleteAction:
			name = a.GetName()
		case k8stesting.UpdateAction:
			name = a.GetObject().(interface{ GetName() string }).GetName()
		}
		mu.Lock()
		*out = append(*out, strings.TrimSpace(action.GetVerb()+" "+name))
		mu.Unlock()
		return false, nil, nil
	})
	return out
}

// Set all to Monitoring costs the cluster nothing for a policy that is in
// Monitoring and is not being changed: with dozens of policies that was most
// of its time, at the few requests a second Sentinel may make.
func TestSetAllAsksNothingAboutAPolicyInMonitoring(t *testing.T) {
	policies := []*unstructured.Unstructured{allowlist("kills-a", "Sigkill"), allowlist("kills-b", "Sigkill")}
	for i := range 40 {
		policies = append(policies, allowlist(fmt.Sprintf("quiet-%02d", i), "Post"))
	}
	c := newCluster(t, policies...)
	s := c.sentinel()
	asked := c.asked()
	if _, err := s.StopEnforcing(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, a := range *asked {
		if strings.Contains(a, "quiet-") {
			t.Fatalf("asked about a policy in Monitoring: %v", *asked)
		}
	}
	// Both kinds listed before and after, and one write for each in Protect.
	if len(*asked) > 6 {
		t.Errorf("%d requests for two policies in Protect: %v", len(*asked), *asked)
	}
	for _, name := range []string{"kills-a", "kills-b"} {
		if modeOf(c.get("shop", name)) != "Monitoring" {
			t.Errorf("%s is not in Monitoring", name)
		}
	}
}

// The policies are switched side by side, and no more than a few at once.
func TestSetAllSwitchesPoliciesSideBySide(t *testing.T) {
	var policies []*unstructured.Unstructured
	for i := range 12 {
		policies = append(policies, allowlist(fmt.Sprintf("kills-%02d", i), "Sigkill"))
	}
	c := newCluster(t, policies...)
	s := c.sentinel()
	var mu sync.Mutex
	at, most := 0, 0
	s.client = writesSeen{s.client, func() func() {
		mu.Lock()
		at++
		most = max(most, at)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		return func() { mu.Lock(); at--; mu.Unlock() }
	}}
	if _, err := s.StopEnforcing(context.Background()); err != nil {
		t.Fatal(err)
	}
	if most < 2 || most > 4 {
		t.Errorf("%d policies written at once, want 2 to 4", most)
	}
}

// What enforces is switched first. A policy in Monitoring whose change is
// ended too comes after, wherever it is in the list.
func TestSetAllSwitchesWhatEnforcesFirst(t *testing.T) {
	policies := []*unstructured.Unstructured{allowlist("aa-edited", "Post")}
	for i := range 6 {
		policies = append(policies, allowlist(fmt.Sprintf("kills-%02d", i), "Sigkill"))
	}
	c := newCluster(t, policies...)
	s := c.sentinel()
	s.edit(allows("aa-edited", "Post", "/bin/sh", "/usr/bin/date"), "alice")
	bridge := c.bridges()[0].GetName()
	asked := c.asked()
	if _, err := s.StopEnforcing(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := map[string]bool{}
	for _, a := range *asked {
		if strings.HasSuffix(a, bridge) || strings.HasSuffix(a, "aa-edited") {
			break
		}
		if _, name, ok := strings.Cut(a, " kills-"); ok {
			before[name] = true
		}
	}
	if len(before) < 3 {
		t.Errorf("the change of a policy in Monitoring was ended before what enforces was switched: %v", *asked)
	}
	if len(c.bridges()) != 0 {
		t.Errorf("the change of the policy in Monitoring is still under way")
	}
}

// A look at the changes that is under way when Set all to Monitoring is asked
// for takes no further change a step on: Set all does not wait for every
// change in turn, and no change is written into Protect meanwhile.
func TestALookAtTheChangesGivesWayToSetAll(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	s.passBridges(context.Background())
	s.bridges.urgent.Add(1)
	for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end); time.Sleep(bridgeTick) {
		s.passBridges(context.Background())
		roundOver(s.Store)
	}
	if modeOf(c.get("shop", "web-allow")) != "Monitoring" {
		t.Fatal("the change was taken on while Set all to Monitoring waited")
	}
	rows := []PolicyRecord{*s.listed("web-allow")}
	if s.MarkChanging(rows); rows[0].Change == nil {
		t.Error("the row no longer says the policy is being changed")
	}
	s.bridges.urgent.Add(-1)
	s.until("the change is made", func() bool { return modeOf(c.get("shop", "web-allow")) == "Protect" })
}

// A policy written by someone else between the reading of the list and its
// turn is switched all the same.
func TestSetAllSwitchesAPolicyChangedSinceItWasListed(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Sigkill"))
	s := c.sentinel()
	items, err := s.listAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.tracked("web-allow")
	s.bridges.pass.Lock()
	_, err = s.stopEnforcing(context.Background(), items)
	s.bridges.pass.Unlock()
	if err != nil || modeOf(c.get("shop", "web-allow")) != "Monitoring" {
		t.Errorf("err %v, mode %s", err, modeOf(c.get("shop", "web-allow")))
	}
	if c.get("shop", "web-allow").GetLabels()["owner"] != "argo" {
		t.Error("what was written from outside is gone")
	}
}

// writesSeen is a cluster client that says when a policy is being written:
// the fake client carries out one request at a time.
type writesSeen struct {
	dynamic.Interface
	write func() (done func())
}

func (c writesSeen) Resource(gvr schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return writesSeenOf{c.Interface.Resource(gvr), c.write}
}

type writesSeenOf struct {
	dynamic.NamespaceableResourceInterface
	write func() (done func())
}

func (r writesSeenOf) Namespace(ns string) dynamic.ResourceInterface {
	return writesSeenIn{r.NamespaceableResourceInterface.Namespace(ns), r.write}
}

type writesSeenIn struct {
	dynamic.ResourceInterface
	write func() (done func())
}

func (r writesSeenIn) Update(ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string) (*unstructured.Unstructured, error) {
	defer r.write()()
	return r.ResourceInterface.Update(ctx, obj, opts, sub...)
}

// A switch of the mode that Apply without bridge would make is said as the
// page says a mode, not as the path of each action it rewrites.
func TestTheRowSaysASwitchOfTheModeAsAMode(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	c.deafToBridges()
	s := c.sentinel()
	s.begin("web-allow", "Protect", "bob")
	s.ended()
	list, _ := s.List(context.Background())
	s.MarkChanging(list)
	o := list[0].Offer
	if o == nil || len(o.Changes) != 1 || o.Changes[0].Path != "mode" || *o.Changes[0].Before != "Monitoring" || *o.Changes[0].After != "Protect" {
		t.Errorf("offer: %+v", o)
	}
}
