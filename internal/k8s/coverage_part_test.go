package k8s

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// on puts a pod of the scene on a node.
func (s *lostScene) on(key, node string) {
	pod := s.pods[key]
	pod.Spec.NodeName = node
	s.pods[key] = pod
}

// partScene is three policies that each select part of a workload, as they
// were written to: the pod with a role, the pods on one node, the pods of one
// track.
func partScene(t *testing.T) *lostScene {
	s := newLostScene(t)
	s.nodes = map[string]map[string]string{"w1": {"pool": "a"}, "w2": {"pool": "b"}}
	s.pod("data", "StatefulSet/db", "db-0", "app=db,role=primary,controller-revision-hash=db-1")
	s.pod("data", "StatefulSet/db", "db-1", "app=db,controller-revision-hash=db-1")
	s.policy("data", "primary", "Protect", `{"podSelector":{"matchLabels":{"role":"primary"}}}`)
	for i := 1; i <= 3; i++ {
		s.pod("shop", "Deployment/web", fmt.Sprintf("web-a-%d", i), "app=web,track=stable")
	}
	s.on("shop/web-a-2", "w2")
	s.on("shop/web-a-3", "w2")
	s.on("data/db-1", "w2")
	s.policy("", "pool-a", "Protect", `{"nodeSelector":{"matchLabels":{"pool":"a"}}}`)
	s.pod("shop", "Deployment/web-canary", "web-canary-a-1", "app=web,track=canary")
	s.policy("shop", "canary", "Monitoring", `{"podSelector":{"matchLabels":{"track":"canary"}}}`)
	return s
}

// A policy that selects part of a workload as it was written to is not in
// loss: not when Sentinel first sees it, not a day later, and not when the
// workload is scaled, restarted or rolled out.
func TestAPolicyForPartOfAWorkloadIsNeverReported(t *testing.T) {
	s := partScene(t)
	s.quiet(4*60*25, "nothing changed, for twenty-five hours")
	want(t, "nothing stands", s.standing())

	// Scaled up: more pods the policies were never for.
	s.pod("data", "StatefulSet/db", "db-2", "app=db,controller-revision-hash=db-1")
	s.on("data/db-2", "w2")
	s.pod("shop", "Deployment/web", "web-a-4", "app=web,track=stable")
	s.on("shop/web-a-4", "w2")
	s.quiet(8, "scaled up")

	// A replica is restarted, and the Deployment rolled out: its new pods
	// happen to be on the other node, all of them.
	delete(s.pods, "data/db-2")
	s.pod("data", "StatefulSet/db", "db-2", "app=db,controller-revision-hash=db-1")
	s.on("data/db-2", "w2")
	for i := 1; i <= 4; i++ {
		s.pod("shop", "Deployment/web", fmt.Sprintf("web-b-%d", i), "app=web,track=stable")
		s.on(fmt.Sprintf("shop/web-b-%d", i), "w2")
		s.quiet(2, "rolling out")
		delete(s.pods, fmt.Sprintf("shop/web-a-%d", i))
		s.quiet(2, "rolling out")
	}
	s.quiet(8, "rolled out to the other node")

	// The StatefulSet is rolled out: the replicas first, with no role, and
	// the role is given again a while after the first pod is back.
	for _, name := range []string{"db-2", "db-1", "db-0"} {
		delete(s.pods, "data/"+name)
		s.quiet(1, "rolling out")
		s.pod("data", "StatefulSet/db", name, "app=db,controller-revision-hash=db-2")
		s.on("data/"+name, "w2")
		s.quiet(4, "rolling out")
	}
	s.pod("data", "StatefulSet/db", "db-1", "app=db,role=primary,controller-revision-hash=db-2")
	s.quiet(8, "the role is given again")

	// The role passes from one pod to another, in either order and in one
	// look: the policy follows it.
	s.pod("data", "StatefulSet/db", "db-0", "app=db,role=primary,controller-revision-hash=db-2")
	s.quiet(1, "two with the role")
	s.pod("data", "StatefulSet/db", "db-1", "app=db,controller-revision-hash=db-2")
	s.quiet(8, "the role passed, the new one first")
	s.pod("data", "StatefulSet/db", "db-0", "app=db,controller-revision-hash=db-2")
	s.quiet(1, "nobody has the role, for a moment")
	s.pod("data", "StatefulSet/db", "db-2", "app=db,role=primary,controller-revision-hash=db-2")
	s.quiet(8, "the role passed, the old one first")
	s.pod("data", "StatefulSet/db", "db-2", "app=db,controller-revision-hash=db-2")
	s.pod("data", "StatefulSet/db", "db-0", "app=db,role=primary,controller-revision-hash=db-2")
	s.quiet(8, "the role passed at once")
	want(t, "nothing stands", s.standing())
}

// The role passes on in a workload of two pods, and for a moment both carry
// it: the policy then selects every pod there is, and is still one that
// selects a part.
func TestARoleThatTwoPodsCarryForAMomentIsStillARole(t *testing.T) {
	s := newLostScene(t)
	s.pod("data", "StatefulSet/db", "db-0", "app=db,role=primary")
	s.pod("data", "StatefulSet/db", "db-1", "app=db")
	s.policy("data", "primary", "Protect", `{"podSelector":{"matchLabels":{"role":"primary"}}}`)
	s.quiet(4, "selected")
	for i := 0; i < 3; i++ {
		s.pod("data", "StatefulSet/db", "db-1", "app=db,role=primary")
		s.quiet(1, "both carry the role")
		s.pod("data", "StatefulSet/db", "db-0", "app=db")
		s.quiet(8, "passed to db-1")
		s.pod("data", "StatefulSet/db", "db-0", "app=db,role=primary")
		s.quiet(1, "both carry the role")
		s.pod("data", "StatefulSet/db", "db-1", "app=db")
		s.quiet(8, "passed back")
	}
	want(t, "nothing stands", s.standing())
	// Once it has selected every pod for half a minute, it selects the whole:
	// a pod that then loses the label is a loss.
	s.pod("data", "StatefulSet/db", "db-1", "app=db,role=primary")
	s.quiet(4, "both carry it for a minute")
	s.pod("data", "StatefulSet/db", "db-0", "app=db")
	s.quiet(2, "not yet half a minute")
	want(t, "one of two", s.look(), "critical data/primary: StatefulSet data/db 1 of 2")
}

// What such a policy did select and no longer does is a loss all the same.
func TestAPolicyForPartOfAWorkloadLosesWhatItSelected(t *testing.T) {
	// The role is taken from the pod that had it, and given to none.
	s := partScene(t)
	s.quiet(4, "selected")
	s.pod("data", "StatefulSet/db", "db-0", "app=db,controller-revision-hash=db-1")
	s.quiet(2, "not yet half a minute")
	want(t, "the role is gone", s.look(), "critical data/primary: StatefulSet data/db 1 of 2")
	s.pod("data", "StatefulSet/db", "db-1", "app=db,role=primary,controller-revision-hash=db-1")
	s.quiet(1, "the role is back, on the other")
	want(t, "ended", s.standing())

	// A new version that the policy is not for on any node.
	s = partScene(t)
	s.quiet(4, "selected")
	s.pod("shop", "Deployment/web", "web-b-1", "app=web,track=stable", "server")
	s.policy("", "pool-a", "Protect", `{"nodeSelector":{"matchLabels":{"pool":"a"}},"containerSelector":{"matchExpressions":[{"key":"name","operator":"In","values":["app","postgres"]}]}}`)
	s.pod("data", "StatefulSet/db", "db-0", "app=db,role=primary,controller-revision-hash=db-1", "postgres")
	s.pod("data", "StatefulSet/db", "db-1", "app=db,controller-revision-hash=db-1", "postgres")
	s.on("data/db-1", "w2")
	s.on("shop/web-b-1", "w2")
	s.quiet(2, "not yet half a minute")
	want(t, "a version with another container, on the other node", s.look(), "critical /pool-a: Deployment shop/web 1 of 4")

	// The policy is changed from outside to another node: the pods it
	// selected run on, outside it.
	s = partScene(t)
	s.quiet(4, "selected")
	s.policy("", "pool-a", "Protect", `{"nodeSelector":{"matchLabels":{"pool":"c"}}}`)
	s.quiet(2, "not yet half a minute")
	want(t, "kept to another node", s.look(),
		`critical /pool-a: StatefulSet data/db 1 of 2`,
		`critical /pool-a: 2 workloads in "shop" 2 of 4: Deployment shop/web 1 of 3, Deployment shop/web-canary 1 of 1`)
}

// A rollout that hangs, its new pod stopping again and again beside the old
// ones: one event, and the mark stays until the version the policy is not
// for is gone, or the policy is for it.
func TestARolloutThatHangsIsOneLoss(t *testing.T) {
	for _, end := range []string{"taken back", "selected"} {
		s := newLostScene(t)
		s.pod("shop", "Deployment/crashy", "crashy-a-1", "app=crashy,tier=a")
		s.pod("shop", "Deployment/crashy", "crashy-a-2", "app=crashy,tier=a")
		s.policy("shop", "crashy-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"a"}}}`)
		s.tops["shop/Deployment/crashy"] = true
		s.quiet(4, "selected")
		var events []string
		for i := 0; i < 80; i++ { // twenty minutes
			// It runs for three looks, and is restarted after ever more.
			state := "app:waiting"
			if i%(4+i/8) < 3 {
				state = "app"
			}
			s.pod("shop", "Deployment/crashy", "crashy-b-1", "app=crashy,tier=b", state)
			events = append(events, s.look()...)
			if i >= 2 {
				want(t, fmt.Sprintf("the mark at look %d (%s)", i+1, state), s.standing(), "shop/crashy-allow: Deployment shop/crashy 1 of 3")
			}
		}
		want(t, "in twenty minutes", events, "critical shop/crashy-allow: Deployment shop/crashy 1 of 3")
		if end == "taken back" {
			delete(s.pods, "shop/crashy-b-1")
		} else {
			s.policy("shop", "crashy-allow", "Protect", `{"podSelector":{"matchLabels":{"app":"crashy"}}}`)
		}
		s.quiet(1, end)
		want(t, end, s.standing())
	}
}

// A pod whose label was changed so that it left its Deployment and the
// policy: it runs on, as a pod of its own, and is found.
func TestAPodTakenOutOfItsWorkloadIsFound(t *testing.T) {
	s := webShop(t)
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"app":"web"}}}`)
	s.policy("", "apps", "Monitoring", `{"podSelector":{"matchLabels":{"app":"web"}}}`)
	s.quiet(4, "selected")
	// kubectl label pod web-a-1 app=debug --overwrite: the ReplicaSet lets
	// go of it and makes another.
	s.pod("shop", "Pod/web-a-1", "web-a-1", "app=debug,tier=web,pod-template-hash=a")
	s.pod("shop", "Deployment/web", "web-a-4", "app=web,tier=web")
	s.quiet(2, "not yet half a minute")
	want(t, "taken out", s.look(), "warning /apps: Pod shop/web-a-1 1 of 1", "critical shop/web-allow: Pod shop/web-a-1 1 of 1")
	want(t, "stands", s.standing(), "/apps: Pod shop/web-a-1 1 of 1", "shop/web-allow: Pod shop/web-a-1 1 of 1")
	s.quiet(40, "reported once")
	// Deleted when the debugging is over: nothing is left of it.
	delete(s.pods, "shop/web-a-1")
	s.quiet(2, "deleted")
	want(t, "ended", s.standing())
	want(t, "remembered", s.remembers("shop/web-allow"), "shop/Deployment/web")
}

// What a person meant is recorded when the policy is written. A look that
// read the policies just before that, and one that read them just before a
// policy was deleted in Sentinel, conclude nothing from what they read.
func TestALookThatReadBeforeAWriteConcludesNothing(t *testing.T) {
	s := webShop(t)
	s.quiet(4, "selected")
	before := []PolicyRecord{s.policies["shop/web-allow"]}
	s.write("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"frontend"}}}`)
	s.now = s.now.Add(time.Second)
	if events := s.c.look(s.now, s.snapshot(), before, nil); len(events) > 0 {
		t.Fatalf("reported %+v", events)
	}
	s.quiet(8, "written in Sentinel")
	// Deleted and made again from outside under its name: another object,
	// at its first generation, and looked at like any other.
	s.write("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"frontend"}}}`)
	again := s.policies["shop/web-allow"]
	again.UID, again.Generation = "another", 1
	s.policies["shop/web-allow"] = again
	s.pod("shop", "Deployment/web", "web-b-1", "tier=frontend")
	s.quiet(4, "selected")
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"none"}}}`)
	s.quiet(2, "not yet half a minute")
	want(t, "the new one, changed outside", s.look(), "critical shop/web-allow: Deployment shop/web 1 of 4")

	s = webShop(t)
	r := s.policies["shop/web-allow"]
	r.UID = "1234"
	s.policies["shop/web-allow"] = r
	s.quiet(4, "selected")
	before = []PolicyRecord{r}
	s.c.deletedInSentinel("shop/web-allow", "1234")
	delete(s.policies, "shop/web-allow")
	s.now = s.now.Add(time.Second)
	if events := s.c.look(s.now, s.snapshot(), before, nil); len(events) > 0 {
		t.Fatalf("reported %+v", events)
	}
	s.quiet(8, "deleted in Sentinel")
	// Another policy under its name, deleted from outside the same day.
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
	s.quiet(4, "made again")
	delete(s.policies, "shop/web-allow")
	s.quiet(2, "not yet half a minute")
	want(t, "deleted outside", s.look(), "critical shop/web-allow: Deployment shop/web 3 of 3")
}

// After Dismiss, a new loss is reported once the policy has selected the
// workload again in between.
func TestALossAfterDismissIsReportedOnceSelectedAgain(t *testing.T) {
	s := newLostScene(t)
	s.pod("shop", "Deployment/client", "client-a-1", "app=client")
	s.policy("shop", "client-allow", "Protect", `{"podSelector":{"matchLabels":{"app":"client"}}}`)
	s.quiet(1, "selected")
	s.policy("shop", "client-allow", "Protect", `{"podSelector":{"matchLabels":{"app":"x"}}}`)
	s.quiet(2, "not yet half a minute")
	want(t, "the first loss", s.look(), "critical shop/client-allow: Deployment shop/client 1 of 1")
	if !s.c.dismiss("shop/client-allow", "shop/Deployment/client") {
		t.Fatal("no loss to dismiss")
	}
	s.quiet(2, "dismissed")
	s.policy("shop", "client-allow", "Protect", `{"podSelector":{"matchLabels":{"app":"client"}}}`)
	s.quiet(2, "selected again")
	s.policy("shop", "client-allow", "Protect", `{"podSelector":{"matchLabels":{"app":"y"}}}`)
	s.quiet(2, "not yet half a minute")
	want(t, "the second loss", s.look(), "critical shop/client-allow: Deployment shop/client 1 of 1")
}

// A policy that loses many workloads at once, changed or deleted from
// outside, says so in one event for each namespace: they are counted, and
// the first hundred named.
func TestOneEventForAPolicyThatLosesManyWorkloads(t *testing.T) {
	for _, how := range []string{"changed", "deleted"} {
		s := newLostScene(t)
		for i := 0; i < 450; i++ {
			s.pod(fmt.Sprintf("team-%d", i%3), fmt.Sprintf("Deployment/app-%03d", i), fmt.Sprintf("app-%03d-a-1", i), "tier=web")
		}
		s.policy("", "all", "Protect", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
		s.quiet(4, "selected")
		if how == "changed" {
			s.policy("", "all", "Protect", `{"podSelector":{"matchLabels":{"tier":"none"}}}`)
		} else {
			delete(s.policies, "/all")
		}
		s.quiet(2, "not yet half a minute")
		s.now = s.now.Add(15 * time.Second)
		var records []PolicyRecord
		for _, r := range s.policies {
			records = append(records, r)
		}
		// One event for each namespace: who is told of one namespace, an
		// alert rule or an account, is told of it and of no other.
		events := s.c.look(s.now, s.snapshot(), records, nil)
		if len(events) != 3 {
			t.Fatalf("%s: %d events, want one for each of the three namespaces", how, len(events))
		}
		for i, e := range events {
			namespace := fmt.Sprintf("team-%d", i)
			if e.Pod != "150 workloads" || e.Namespace != namespace || e.Lost.Count != 150 || len(e.Lost.Workloads) != 100 || e.Lost.NotSelected != 150 || e.Lost.Of != 150 ||
				e.Lost.PolicyGone != (how == "deleted") || e.Severity() != "critical" || !e.IsSecurityEvent() {
				t.Errorf("%s: %+v %+v", how, e, *e.Lost)
			}
			for _, w := range e.Lost.Workloads {
				if w.Namespace != namespace || w.Kind != "Deployment" || w.NotSelected != 1 || w.Of != 1 {
					t.Errorf("%s: in the event of %s: %+v", how, namespace, w)
				}
			}
		}
		s.quiet(8, "reported once")
	}
}

// With the memory gone and the events still there, the losses the events
// tell of stand as they stood: not reported again, with the time they began,
// and ended without a word when they are no longer found.
func TestStandingLossesAreRecalledFromTheEvents(t *testing.T) {
	s := webShop(t)
	s.pod("shop", "Deployment/api", "api-a-1", "tier=api")
	s.pod("shop", "Deployment/api", "api-a-2", "tier=api")
	s.policy("shop", "api-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"api"}}}`)
	s.quiet(2, "selected")
	// Three losses: a policy changed outside, one pod of two relabelled, and
	// one that is put right while the memory is gone.
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"wbe"}}}`)
	s.pod("shop", "Deployment/api", "api-a-1", "tier=other")
	s.pod("shop", "Deployment/cart", "cart-a-1", "tier=cart")
	s.policy("shop", "cart-allow", "Monitoring", `{"podSelector":{"matchLabels":{"tier":"cart"}}}`)
	s.quiet(2, "not yet half a minute")
	s.pod("shop", "Deployment/cart", "cart-a-1", "tier=other")
	var events []string
	for i := 0; i < 4; i++ {
		events = append(events, s.look()...)
	}
	want(t, "reported", events, "critical shop/api-allow: Deployment shop/api 1 of 2", "critical shop/web-allow: Deployment shop/web 3 of 3",
		"warning shop/cart-allow: Deployment shop/cart 1 of 1")
	stood := s.c.lost()

	s.c = &coverage{}
	s.c.load(filepath.Join(t.TempDir(), "coverage.json"), stood)
	s.pod("shop", "Deployment/cart", "cart-a-1", "tier=cart")
	s.quiet(40, "the memory is gone, the events are there")
	want(t, "stand as before", s.standing(), "shop/api-allow: Deployment shop/api 1 of 2", "shop/web-allow: Deployment shop/web 3 of 3")
	for _, l := range s.c.lost() {
		for _, was := range stood {
			if was.Policy == l.Policy && was.Since != l.Since {
				t.Errorf("%s since %s, was %s", l.Policy, l.Since, was.Since)
			}
		}
	}
	// And they end as any other.
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
	s.pod("shop", "Deployment/api", "api-a-1", "tier=api")
	s.quiet(2, "put right")
	want(t, "ended", s.standing())
}

// A policy that is remembered and not there when Sentinel starts is
// forgotten without a word: an older Sentinel run in between may have
// deleted it. One that goes while Sentinel looks is reported.
func TestAPolicyGoneAtTheStartIsForgotten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coverage.json")
	s := webShop(t)
	s.c.load(path, nil)
	s.policy("shop", "web-log", "Monitoring", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
	s.quiet(4, "selected")
	s.c = &coverage{}
	s.c.load(path, nil)
	want(t, "read back", s.remembers("shop/web-allow"), "shop/Deployment/web")
	delete(s.policies, "shop/web-allow")
	s.quiet(8, "gone at the start")
	delete(s.policies, "shop/web-log")
	s.quiet(2, "not yet half a minute")
	want(t, "gone later", s.look(), "warning shop/web-log: Deployment shop/web 3 of 3")
}

// A CronJob with no Job left is looked up like any other workload, and kept
// while it is there: also where Sentinel may not read CronJobs.
func TestACronJobWithNoJobIsLookedUp(t *testing.T) {
	typed := k8sfake.NewSimpleClientset(&batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "report"}})
	s := &Store{typed: typed}
	if found, known := s.workloadExists(context.Background(), "shop/CronJob/report"); !found || !known {
		t.Errorf("one that is there: found %v, known %v", found, known)
	}
	if found, known := s.workloadExists(context.Background(), "shop/CronJob/gone"); found || !known {
		t.Errorf("one that is gone: found %v, known %v", found, known)
	}
	typed.PrependReactor("get", "cronjobs", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "cronjobs"}, "report", nil)
	})
	if found, known := s.workloadExists(context.Background(), "shop/CronJob/gone"); !found || !known {
		t.Errorf("one Sentinel may not read: found %v, known %v", found, known)
	}
}

// What a person meant is recorded where the policy is written, when it is
// written: at once, at the end of a temporary policy, or by Apply long after
// a change that was not made. The same change made from outside is a loss.
func TestAChangeIsMeantWhenItIsWritten(t *testing.T) {
	for _, how := range []string{"at once", "behind a temporary policy", "applied later without one", "from outside"} {
		t.Run(how, func(t *testing.T) {
			c := newCluster(t, allowlist("web-allow", "Sigkill"))
			switch how {
			case "at once":
				c.agents = map[string]*standIn{}
				c.typed = k8sfake.NewSimpleClientset()
			case "applied later without one":
				c.deafToBridges()
			}
			s := c.sentinel()
			yes := true
			var pods []corev1.Pod
			for _, name := range []string{"web-a-1", "web-a-2"} {
				pod := covPod("shop", name, map[string]string{"app": "web", "pod-template-hash": "a"}, "app")
				pod.OwnerReferences = []metav1.OwnerReference{{Kind: "Deployment", Name: "web", Controller: &yes}}
				pods = append(pods, pod)
			}
			s.podsRead.snap, s.podsRead.expiry = covSnapshot(pods), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
			now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
			look := func(times int) (events []TetragonEvent) {
				for range times {
					now = now.Add(podSnapshotTTL)
					s.LookAtCoverageForTest(context.Background(), now)
					for e, ok := s.tetragonQueue.TryPop(); ok; e, ok = s.tetragonQueue.TryPop() {
						events = append(events, e)
					}
				}
				return events
			}
			look(3)
			if got := len(s.coverage.policies["shop/web-allow"].Workloads); got != 1 {
				t.Fatalf("remembered %d workloads, want 1", got)
			}
			next := allowlist("web-allow", "Sigkill")
			next.Object["spec"].(map[string]any)["podSelector"] = map[string]any{"matchLabels": map[string]any{"app": "api"}}
			switch how {
			case "at once":
				if changing, err := s.apply(context.Background(), next, "bob", ""); err != nil || changing {
					t.Fatalf("changing %v, err %v", changing, err)
				}
			case "behind a temporary policy":
				s.edit(next, "bob")
				if out := s.ended(); !out.Changed {
					t.Fatalf("outcome: %+v", out)
				}
			case "applied later without one":
				s.edit(next, "bob")
				if out := s.ended(); out.Changed {
					t.Fatalf("outcome: %+v", out)
				}
				// Eleven minutes pass before somebody presses Apply.
				if events := look(44); len(events) > 0 {
					t.Fatalf("reported before the change: %+v", events)
				}
				if err := s.ApplyWithoutBridge(context.Background(), "web-allow", "shop", "bob"); err != nil {
					t.Fatal(err)
				}
			case "from outside":
				theirs := c.get("shop", "web-allow")
				theirs.Object["spec"] = specOf(next)
				if _, err := c.client.Resource(tracingPolicyNamespacedGVR).Namespace("shop").Update(context.Background(), theirs, metav1.UpdateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			if got := selectionOf(c.get("shop", "web-allow")).String(); got != "app=api" {
				t.Fatalf("the policy selects %q", got)
			}
			events := look(8)
			if how == "from outside" {
				if len(events) != 1 || events[0].Lost == nil || events[0].Lost.Name != "web" || events[0].Lost.NotSelected != 2 {
					t.Fatalf("events: %+v", events)
				}
				return
			}
			if len(events) > 0 {
				t.Fatalf("reported a change made in Sentinel: %+v %+v", events[0], *events[0].Lost)
			}
			if lost := s.ProtectionLost(); len(lost) > 0 {
				t.Errorf("marked: %+v", lost)
			}
		})
	}
}
