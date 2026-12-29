package k8s

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	goruntime "runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func agentPod(name, node, ip string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: tetragonNamespace(), Labels: map[string]string{"app.kubernetes.io/name": "tetragon"}},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip},
	}
}

// loadStore has two agents, which answer with the given policies by node.
func loadStore(t *testing.T, byNode map[string][]*tetragon.TracingPolicyStatus) *Store {
	t.Helper()
	prev := tracingPoliciesOn
	tracingPoliciesOn = func(_ context.Context, a podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
		return byNode[a.Node], nil
	}
	t.Cleanup(func() { tracingPoliciesOn = prev })
	return endRounds(t, NewStore(emptyPolicyClient(), k8sfake.NewSimpleClientset(
		agentPod("tetragon-a", "m1", "10.0.0.1"), agentPod("tetragon-b", "w1", "10.0.0.2")), nil, ""))
}

// endRounds ends the store's round with the test, before what the test put
// in place of the agents is taken away again.
func endRounds(t *testing.T, s *Store) *Store {
	stop, cancel := context.WithCancel(context.Background())
	s.KeepPolicyLoads(stop)
	t.Cleanup(func() {
		cancel()
		roundOver(s)
	})
	return s
}

func status(ns, name string, state tetragon.TracingPolicyState, err string) *tetragon.TracingPolicyStatus {
	return &tetragon.TracingPolicyStatus{Namespace: ns, Name: name, State: state, Error: err}
}

const (
	tpEnabled = tetragon.TracingPolicyState_TP_STATE_ENABLED
	tpFailed  = tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR
	tpLoading = tetragon.TracingPolicyState_TP_STATE_LOADING
)

// loaded is a policy as an agent lists it: Tetragon gives it a new id every
// time it is added, which is every time the agent takes a change of it.
func loaded(name string, id uint64, state tetragon.TracingPolicyState, err string) *tetragon.TracingPolicyStatus {
	return &tetragon.TracingPolicyStatus{Namespace: "shop", Name: name, Id: id, State: state, Error: err}
}

func stored(name string, generation int64) PolicyRecord {
	return PolicyRecord{Name: name, Namespace: "shop", UID: "uid-" + name, Generation: generation}
}

// twoAgents has two agents that say the same, changeable while a test runs.
type twoAgents struct {
	mu   sync.Mutex
	say  []*tetragon.TracingPolicyStatus
	err  error
	asks atomic.Int64
}

func (a *twoAgents) now(p ...*tetragon.TracingPolicyStatus) {
	a.mu.Lock()
	a.say = p
	a.mu.Unlock()
}

func (a *twoAgents) fail(err error) {
	a.mu.Lock()
	a.err = err
	a.mu.Unlock()
}

func agentsSaying(t *testing.T, p ...*tetragon.TracingPolicyStatus) (*Store, *twoAgents) {
	t.Helper()
	a := &twoAgents{say: p}
	prev := tracingPoliciesOn
	tracingPoliciesOn = func(context.Context, podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
		a.asks.Add(1)
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.say, a.err
	}
	t.Cleanup(func() { tracingPoliciesOn = prev })
	return endRounds(t, NewStore(emptyPolicyClient(), k8sfake.NewSimpleClientset(
		agentPod("tetragon-a", "m1", "10.0.0.1"), agentPod("tetragon-b", "w1", "10.0.0.2")), nil, "")), a
}

// read is one read of the list, after the round it may have started.
func read(s *Store, records ...PolicyRecord) []PolicyRecord {
	s.MarkInactive(context.Background(), records)
	roundOver(s)
	s.MarkInactive(context.Background(), records)
	return records
}

// readFor reads the list again and again for a while, as a page left open
// does, and fails the test if a policy is ever shown as it must not be.
func readFor(t *testing.T, s *Store, d time.Duration, never func(PolicyRecord) bool, records ...PolicyRecord) []PolicyRecord {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		for _, r := range read(s, records...) {
			if never != nil && never(r) {
				t.Fatalf("%s: inactive %q, pending %v", r.Name, r.Inactive, r.Pending)
			}
		}
	}
	return read(s, records...)
}

// known reads until nothing is pending.
func known(t *testing.T, s *Store, records ...PolicyRecord) []PolicyRecord {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		pending := false
		for _, r := range read(s, records...) {
			pending = pending || r.Pending
		}
		if !pending {
			return records
		}
	}
	t.Fatalf("still pending: %+v", records)
	return nil
}

// The object in the cluster looks the same whether Tetragon took it or not.
func TestAPolicyAnAgentFailedToLoadIsMarked(t *testing.T) {
	shortLoadTimes(t)
	s := loadStore(t, map[string][]*tetragon.TracingPolicyStatus{
		"m1": {status("shop", "ok", tpEnabled, ""), status("shop", "full", tpFailed, "key too big for map"), status("", "wide", tpEnabled, ""),
			status("shop", "one-node", tpEnabled, "")},
		"w1": {status("shop", "ok", tpEnabled, ""), status("shop", "full", tpFailed, "key too big for map"), status("", "wide", tpEnabled, ""),
			status("shop", "one-node", tpFailed, "")},
	})
	records := known(t, s, PolicyRecord{Name: "ok", Namespace: "shop"}, PolicyRecord{Name: "full", Namespace: "shop"},
		PolicyRecord{Name: "wide"}, PolicyRecord{Name: "one-node", Namespace: "shop"})
	want := map[string]bool{"full": true, "one-node": true}
	for _, r := range records {
		if (r.Inactive != "") != want[r.Name] {
			t.Errorf("%s: inactive = %q", r.Name, r.Inactive)
		}
	}
	if records[1].Inactive != "key too big for map" {
		t.Errorf("reason = %q, want what Tetragon said", records[1].Inactive)
	}
	// Same name, another namespace: not the one that failed.
	other := read(s, append(records, PolicyRecord{Name: "full", Namespace: "other"})...)
	if other[4].Inactive != "" {
		t.Error("a policy of the same name in another namespace was marked")
	}
}

// With no agent to ask, nothing is known and nothing is claimed: not that a
// policy failed, and not that it is loaded.
func TestNoAgentMarksNothing(t *testing.T) {
	shortLoadTimes(t)
	s := endRounds(t, NewStore(emptyPolicyClient(), k8sfake.NewSimpleClientset(), nil, ""))
	records := readFor(t, s, 100*time.Millisecond, nil, PolicyRecord{Name: "p", Namespace: "shop"})
	if records[0].Inactive != "" || !records[0].Pending {
		t.Errorf("inactive %q, pending %v with no agent to say so", records[0].Inactive, records[0].Pending)
	}
}

// A request that was given up on learns nothing, and what it did not learn is
// not what the next one is told.
func TestAnAbandonedRequestDoesNotHideAFailure(t *testing.T) {
	shortLoadTimes(t)
	s := loadStore(t, map[string][]*tetragon.TracingPolicyStatus{
		"m1": {status("shop", "full", tpFailed, "no room")},
	})
	inner := tracingPoliciesOn
	tracingPoliciesOn = func(ctx context.Context, a podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return inner(ctx, a)
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	s.MarkInactive(gone, []PolicyRecord{{Name: "full", Namespace: "shop"}})
	// The round it started is not its own, and goes on.
	records := known(t, s, PolicyRecord{Name: "full", Namespace: "shop"})
	if records[0].Inactive != "no room" {
		t.Error("the failure was hidden by an earlier request that was cancelled")
	}
}

// slowAgents answers for both agents only once release is closed, and counts
// how many questions are under way at once.
func slowAgents(t *testing.T, byNode map[string][]*tetragon.TracingPolicyStatus) (s *Store, release chan struct{}, most *atomic.Int32) {
	t.Helper()
	s = loadStore(t, byNode)
	release, most = make(chan struct{}), &atomic.Int32{}
	var now atomic.Int32
	inner := tracingPoliciesOn
	tracingPoliciesOn = func(ctx context.Context, a podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
		n := now.Add(1)
		defer now.Add(-1)
		for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
		}
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return inner(ctx, a)
	}
	return s, release, most
}

// shortLoadTimes makes the waits of a round short enough to test.
func shortLoadTimes(t *testing.T) {
	t.Helper()
	ttl, settle, again, unload := policyLoadTTL, policyLoadSettle, policyLoadAgain, policyLoadUnload
	policyLoadTTL, policyLoadSettle, policyLoadAgain, policyLoadUnload = 50*time.Millisecond, 50*time.Millisecond, 10*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() {
		policyLoadTTL, policyLoadSettle, policyLoadAgain, policyLoadUnload = ttl, settle, again, unload
	})
}

// roundOver waits for the round under way, if there is one.
func roundOver(s *Store) {
	s.policyLoads.mu.Lock()
	asking := s.policyLoads.asking
	s.policyLoads.mu.Unlock()
	if asking != nil {
		<-asking
	}
}

// An agent that is building a policy's sensors answers nothing until it has,
// which is seconds: the list was held for the slowest of them after every save.
func TestAListDoesNotWaitForASlowAgent(t *testing.T) {
	shortLoadTimes(t)
	s, release, _ := slowAgents(t, map[string][]*tetragon.TracingPolicyStatus{
		"m1": {status("shop", "full", tpFailed, "no room")},
		"w1": {status("shop", "full", tpEnabled, "")},
	})
	records := []PolicyRecord{{Name: "full", Namespace: "shop"}}
	// Both the read that starts a round and one made while it is under way.
	for range 2 {
		start := time.Now()
		s.MarkInactive(context.Background(), records)
		if took := time.Since(start); took > policyLoadWait+time.Second {
			t.Fatalf("the list waited %s for the agents", took)
		}
		// Nothing is known yet: neither failed nor loaded.
		if records[0].Inactive != "" || !records[0].Pending {
			t.Errorf("before any agent answered: inactive %q, pending %v", records[0].Inactive, records[0].Pending)
		}
		time.Sleep(policyLoadSettle + 20*time.Millisecond)
	}

	// The round ends by itself, and a later read has its answer.
	close(release)
	known(t, s, records...)
	if records[0].Inactive != "no room" {
		t.Errorf("after the round: inactive %q", records[0].Inactive)
	}
}

// The read that starts a round waits a moment for it, and no other read does.
func TestOnlyTheReadThatStartsARoundWaits(t *testing.T) {
	shortLoadTimes(t)
	s, _ := agentsSaying(t, loaded("p", 1, tpEnabled, ""))
	known(t, s, stored("p", 1))

	release := make(chan struct{})
	defer close(release)
	inner := tracingPoliciesOn
	tracingPoliciesOn = func(ctx context.Context, a podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return inner(ctx, a)
	}
	time.Sleep(policyLoadTTL + 20*time.Millisecond)
	records := []PolicyRecord{stored("p", 1)}
	start := time.Now()
	s.MarkInactive(context.Background(), records)
	if took := time.Since(start); took < policyLoadWait || took > policyLoadWait+time.Second {
		t.Errorf("the read that started the round took %s, with %s to wait", took, policyLoadWait)
	}
	// What was known is still said, by both.
	start = time.Now()
	s.MarkInactive(context.Background(), records)
	if took := time.Since(start); took > policyLoadWait/2 {
		t.Errorf("a read waited %s for a round it did not start", took)
	}
	if records[0].Pending {
		t.Error("a policy that has not changed became pending while the agents were slow")
	}
}

// However many read the list while the agents are slow, each agent is asked
// once.
func TestOneRoundAtATime(t *testing.T) {
	shortLoadTimes(t)
	s, release, most := slowAgents(t, nil)
	for range 20 {
		s.MarkInactive(context.Background(), []PolicyRecord{{Name: "p", Namespace: "shop"}})
		time.Sleep(5 * time.Millisecond)
	}
	close(release)
	roundOver(s)
	if got := most.Load(); got > 2 {
		t.Errorf("%d questions were under way at once, with two agents", got)
	}
}

// A round is not the request's: it has its own limit, and ends when Sentinel
// stops.
func TestARoundEndsWhenSentinelStops(t *testing.T) {
	shortLoadTimes(t)
	s, _, _ := slowAgents(t, nil)
	stop, cancel := context.WithCancel(context.Background())
	s.KeepPolicyLoads(stop)
	limited := make(chan bool, 2)
	inner := tracingPoliciesOn
	tracingPoliciesOn = func(ctx context.Context, a podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
		_, has := ctx.Deadline()
		limited <- has
		return inner(ctx, a)
	}
	req, done := context.WithCancel(context.Background())
	s.MarkInactive(req, []PolicyRecord{{Name: "p", Namespace: "shop"}})
	done() // the request is over; the round is not
	if !<-limited {
		t.Error("a round has no time limit of its own")
	}
	s.policyLoads.mu.Lock()
	asking := s.policyLoads.asking
	s.policyLoads.mu.Unlock()
	if asking == nil {
		t.Fatal("the round ended with the request that started it")
	}
	cancel()
	select {
	case <-asking:
	case <-time.After(2 * time.Second):
		t.Fatal("the round went on after Sentinel stopped")
	}
}

// A round that Sentinel's end cut short, while it waited to ask, asks nobody.
func TestARoundThatWaitsToAskEndsWhenSentinelStops(t *testing.T) {
	s, a := agentsSaying(t)
	stop, cancel := context.WithCancel(context.Background())
	s.KeepPolicyLoads(stop)
	s.MarkInactive(context.Background(), []PolicyRecord{stored("p", 1)}) // new: asked about in a second
	cancel()
	done := make(chan struct{})
	go func() { roundOver(s); close(done) }()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("the round went on waiting after Sentinel stopped")
	}
	if n := a.asks.Load(); n != 0 {
		t.Errorf("%d questions after Sentinel stopped", n)
	}
}

func isMarked(r PolicyRecord) bool { return r.Inactive != "" }

// Tetragon takes one policy at a time. One changed while an agent is busy
// with another waits its turn, and until then the agent lists it as it was:
// with the state of a version that is no longer the one stored. However long
// that goes on, it is not said of the policy as it is now.
func TestAPolicyWaitingItsTurnIsNotMarkedFromItsOldVersion(t *testing.T) {
	shortLoadTimes(t)
	s, a := agentsSaying(t, loaded("a", 1, tpEnabled, ""), loaded("b", 2, tpFailed, "bad hook"))
	got := known(t, s, stored("a", 1), stored("b", 1))
	if got[1].Inactive != "bad hook" {
		t.Fatalf("b before the change: %q", got[1].Inactive)
	}

	// a is saved and b is mended. The agents start on a; b is listed as it was.
	a.now(loaded("a", 3, tpLoading, ""), loaded("b", 2, tpFailed, "bad hook"))
	readFor(t, s, 10*policyLoadSettle, func(r PolicyRecord) bool { return r.Name == "b" && (isMarked(r) || !r.Pending) },
		stored("a", 2), stored("b", 2))

	// a is done; the agents are on b, which is gone from their list meanwhile.
	a.now(loaded("a", 3, tpEnabled, ""))
	readFor(t, s, 3*policyLoadSettle, func(r PolicyRecord) bool { return r.Name == "b" && (isMarked(r) || !r.Pending) },
		stored("a", 2), stored("b", 2))

	// b under a new id: the agents took it after the change was known.
	a.now(loaded("a", 3, tpEnabled, ""), loaded("b", 4, tpEnabled, ""))
	// a was taken before the agents were first asked about it: known once
	// they are seen with nothing more to do.
	got = known(t, s, stored("a", 2), stored("b", 2))
	if isMarked(got[1]) {
		t.Errorf("b, mended and loaded: inactive %q", got[1].Inactive)
	}
}

// The same the other way: a good policy broken while the agents are busy is
// not shown as loaded.
func TestAPolicyWaitingItsTurnIsNotShownAsLoaded(t *testing.T) {
	shortLoadTimes(t)
	s, a := agentsSaying(t, loaded("a", 1, tpEnabled, ""), loaded("b", 2, tpEnabled, ""))
	known(t, s, stored("a", 1), stored("b", 1))

	a.now(loaded("a", 3, tpLoading, ""), loaded("b", 2, tpEnabled, ""))
	readFor(t, s, 10*policyLoadSettle, func(r PolicyRecord) bool { return r.Name == "b" && !r.Pending },
		stored("a", 2), stored("b", 2))

	// The agents take b the moment a is done, straight from the state it had.
	a.now(loaded("a", 3, tpEnabled, ""), loaded("b", 4, tpFailed, "bad hook"))
	got := known(t, s, stored("a", 2), stored("b", 2))
	if got[1].Inactive != "bad hook" {
		t.Errorf("b, broken: inactive %q", got[1].Inactive)
	}
}

// An agent with nothing else to do has taken a change before it is first
// asked, so no new id is ever seen to come. It is believed once it is seen to
// say the same twice with nothing under way: it has no work waiting.
func TestAnAgentWithNothingToDoIsBelieved(t *testing.T) {
	shortLoadTimes(t)
	s, a := agentsSaying(t, loaded("p", 1, tpEnabled, ""))
	known(t, s, stored("p", 1))

	a.now(loaded("p", 2, tpFailed, "bad hook"))
	got := read(s, stored("p", 2))
	if isMarked(got[0]) || !got[0].Pending {
		t.Errorf("right after the change: inactive %q, pending %v", got[0].Inactive, got[0].Pending)
	}
	got = known(t, s, stored("p", 2))
	if got[0].Inactive != "bad hook" {
		t.Errorf("failed to load: inactive %q", got[0].Inactive)
	}

	// Deleted and made again under the same name: another policy.
	a.now(loaded("p", 3, tpEnabled, ""))
	again := PolicyRecord{Name: "p", Namespace: "shop", UID: "another", Generation: 1}
	got = read(s, again)
	if isMarked(got[0]) || !got[0].Pending {
		t.Errorf("made again: inactive %q, pending %v", got[0].Inactive, got[0].Pending)
	}
	if got = known(t, s, again); isMarked(got[0]) {
		t.Errorf("made again and loaded: inactive %q", got[0].Inactive)
	}
}

// An agent that says the same twice is not thereby idle. While it loads a
// policy, while it does not list one that is stored, and for a while after it
// stops listing one (it unloads a deleted policy with nothing to show for
// it), another policy may be waiting behind that work.
func TestABusyAgentIsNotTakenAsHavingNothingToDo(t *testing.T) {
	shortLoadTimes(t)
	unload := policyLoadUnload
	policyLoadUnload = time.Hour
	t.Cleanup(func() { policyLoadUnload = unload })
	b := func(r PolicyRecord) bool { return r.Name == "b" && (isMarked(r) || !r.Pending) }

	t.Run("loading another", func(t *testing.T) {
		s, a := agentsSaying(t, loaded("a", 1, tpEnabled, ""), loaded("b", 2, tpFailed, "bad hook"))
		readFor(t, s, 3*policyLoadSettle, nil, stored("a", 1), stored("b", 1))
		a.now(loaded("a", 3, tpLoading, ""), loaded("b", 2, tpFailed, "bad hook"))
		readFor(t, s, 6*policyLoadSettle, b, stored("a", 2), stored("b", 2))
	})
	t.Run("not listing another", func(t *testing.T) {
		s, a := agentsSaying(t, loaded("a", 1, tpEnabled, ""), loaded("b", 2, tpFailed, "bad hook"))
		readFor(t, s, 3*policyLoadSettle, nil, stored("a", 1), stored("b", 1))
		a.now(loaded("b", 2, tpFailed, "bad hook"))
		readFor(t, s, 6*policyLoadSettle, b, stored("a", 2), stored("b", 2))
	})
	t.Run("unloading a deleted one", func(t *testing.T) {
		s, a := agentsSaying(t, loaded("a", 1, tpEnabled, ""), loaded("b", 2, tpFailed, "bad hook"))
		readFor(t, s, 3*policyLoadSettle, nil, stored("a", 1), stored("b", 1))
		a.now(loaded("b", 2, tpFailed, "bad hook"))
		readFor(t, s, 6*policyLoadSettle, b, stored("b", 2))
	})
	t.Run("first heard of", func(t *testing.T) {
		s, _ := agentsSaying(t, loaded("b", 2, tpFailed, "bad hook"))
		readFor(t, s, 6*policyLoadSettle, b, stored("b", 2))
	})
}

// Something may keep the agents busy for as long as it likes, so that they
// are never seen with nothing to do. An agent takes the changes of one kind
// of policy in the order they were made, so one that has taken a later change
// of another policy has taken this one's.
func TestAnAgentThatIsNeverIdleIsBelievedByTheOrderOfItsWork(t *testing.T) {
	shortLoadTimes(t)
	unload := policyLoadUnload
	policyLoadUnload = time.Hour // never taken to be idle
	t.Cleanup(func() { policyLoadUnload = unload })
	cluster := func(id uint64) *tetragon.TracingPolicyStatus {
		return &tetragon.TracingPolicyStatus{Name: "wide", Id: id, State: tpEnabled}
	}
	wide := PolicyRecord{Name: "wide", UID: "uid-wide", Generation: 1}
	p := func(r PolicyRecord) bool { return r.Name == "p" && (isMarked(r) || !r.Pending) }

	// p is broken, and the agents have taken it before they are first asked.
	s, a := agentsSaying(t, loaded("p", 1, tpFailed, "bad hook"), loaded("q", 2, tpEnabled, ""), cluster(3))
	records := []PolicyRecord{stored("p", 1), stored("q", 1), wide}
	readFor(t, s, 4*policyLoadSettle, p, records...)
	// A policy of the other kind is no witness: it has a queue of its own.
	for id := uint64(4); id < 7; id++ {
		a.now(loaded("p", 1, tpFailed, "bad hook"), loaded("q", 2, tpEnabled, ""), cluster(id))
		readFor(t, s, 2*policyLoadSettle, p, records...)
	}
	// q is taken once: it was read after p's change, but its turn may have
	// been waiting since before.
	a.now(loaded("p", 1, tpFailed, "bad hook"), loaded("q", 7, tpEnabled, ""), cluster(6))
	readFor(t, s, 2*policyLoadSettle, p, records...)
	// And again: that turn was asked for after p's change, so p's came first.
	a.now(loaded("p", 1, tpFailed, "bad hook"), loaded("q", 8, tpEnabled, ""), cluster(6))
	for end := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		got := read(s, records...)
		if got[0].Inactive == "bad hook" {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("p: inactive %q, pending %v", got[0].Inactive, got[0].Pending)
		}
	}
}

// An agent that never lists some policy (it does not handle that kind, or
// could not take it) is not thereby busy for good: the policy is pending, and
// the others are known as they would be.
func TestAPolicyAnAgentNeverListsDoesNotKeepTheOthersPending(t *testing.T) {
	shortLoadTimes(t)
	s, a := agentsSaying(t, loaded("p", 1, tpEnabled, ""))
	ghost := func(r PolicyRecord) bool { return r.Name == "ghost" && (isMarked(r) || !r.Pending) }
	for end := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if got := read(s, stored("p", 1), stored("ghost", 1)); !got[0].Pending {
			break
		}
		if time.Now().After(end) {
			t.Fatal("p stays pending because the agents do not list another policy")
		}
	}
	a.now(loaded("p", 2, tpFailed, "bad hook"))
	for end := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if got := read(s, stored("p", 2), stored("ghost", 1)); got[0].Inactive == "bad hook" {
			break
		}
		if time.Now().After(end) {
			t.Fatal("p, changed, stays pending because the agents do not list another policy")
		}
	}
	readFor(t, s, 3*policyLoadSettle, ghost, stored("p", 2), stored("ghost", 1))
}

// A policy that comes back into an agent's list was read by the agent before
// it left the list, which may be before the change: no proof by itself.
func TestAPolicyBackInTheListIsNotProofByItself(t *testing.T) {
	shortLoadTimes(t)
	policyLoadUnload = time.Second // the unloading below is within its time
	s, a := agentsSaying(t, loaded("a", 1, tpEnabled, ""), loaded("b", 2, tpEnabled, ""))
	known(t, s, stored("a", 1), stored("b", 1))
	b := func(r PolicyRecord) bool { return r.Name == "b" && (isMarked(r) || !r.Pending) }
	// b is changed twice; the agents were unloading it for the first change.
	a.now(loaded("a", 1, tpEnabled, ""))
	readFor(t, s, 3*policyLoadSettle, b, stored("a", 1), stored("b", 3))
	// It is back, as the first change left it, and a is being loaded next.
	a.now(loaded("a", 4, tpLoading, ""), loaded("b", 3, tpFailed, "first change"))
	readFor(t, s, 6*policyLoadSettle, b, stored("a", 2), stored("b", 3))
}

// An agent reads a policy before it drops it from its list, and waits in
// between for a lock that the work on a policy of the other kind can hold for
// seconds. An answer that waited behind the same lock lists the old id
// although the policy was read long before it was asked.
//
//	0.0  cluster-wide q is changed: the agent holds the lock until 2.4
//	0.1  p is saved broken, generation 2: the agent reads it and waits
//	0.5  p is mended, generation 3: Sentinel sees it at 0.6
//	1.6  asked; answered at 2.4 with p under its old id
//	2.4  p is dropped and added as generation 2, which fails
//	3.4  asked: p under a new id, failed
func TestANewIdAfterOneAnswerWithTheOldOneIsNotProof(t *testing.T) {
	t0 := time.Now()
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	l := &policyLoads{agents: map[string]*agentLoads{"a": {}}, last: &policyRound{agents: []string{"a"}}}
	hear := func(s float64, q, p *tetragon.TracingPolicyStatus) {
		l.agents["a"].hear([]*tetragon.TracingPolicyStatus{q, p}, at(s), l.seen)
	}
	q := func(id uint64, state tetragon.TracingPolicyState) *tetragon.TracingPolicyStatus {
		return &tetragon.TracingPolicyStatus{Name: "q", Id: id, State: state}
	}
	records := func(qGeneration, pGeneration int64) []PolicyRecord {
		return []PolicyRecord{{Name: "q", UID: "uid-q", Generation: qGeneration}, stored("p", pGeneration)}
	}
	l.see(records(1, 1), at(-60))
	for _, s := range []float64{-50, -30, -20} {
		hear(s, q(1, tpEnabled), loaded("p", 5, tpEnabled, ""))
	}
	if inactive, pending := l.state("shop/p"); inactive != "" || pending {
		t.Fatalf("before: inactive %q, pending %v", inactive, pending)
	}

	l.see(records(2, 3), at(0.6))
	hear(1.6, q(2, tpLoading), loaded("p", 5, tpEnabled, ""))
	hear(3.4, q(2, tpLoading), loaded("p", 6, tpFailed, "generation 2"))
	if inactive, pending := l.state("shop/p"); inactive != "" || !pending {
		t.Fatalf("the mended p: inactive %q, pending %v, from a version the agent read before it was asked", inactive, pending)
	}

	// The agent now takes generation 3. Asked twice with the id of generation
	// 2 before, it read p after the first of the two.
	hear(4.9, q(2, tpEnabled), loaded("p", 6, tpFailed, "generation 2"))
	hear(6.0, q(2, tpEnabled), loaded("p", 7, tpFailed, "generation 3"))
	if inactive, _ := l.state("shop/p"); inactive != "generation 3" {
		t.Errorf("p under a new id after two answers with the old one: inactive %q", inactive)
	}
}

// Pending is what is not known: an agent still loading the policy, or one
// that does not list it yet. A failure on one node is known whatever the
// others are doing.
func TestWhatIsNotKnownIsPending(t *testing.T) {
	shortLoadTimes(t)
	s := loadStore(t, map[string][]*tetragon.TracingPolicyStatus{
		"m1": {status("shop", "ok", tpEnabled, ""), status("shop", "loading", tpLoading, ""),
			status("shop", "one-node", tpEnabled, ""), status("shop", "half", tpFailed, "no room")},
		"w1": {status("shop", "ok", tpEnabled, ""), status("shop", "loading", tpEnabled, ""),
			status("shop", "one-node", tpEnabled, ""), status("shop", "half", tpEnabled, "")},
	})
	records := []PolicyRecord{{Name: "ok", Namespace: "shop"}, {Name: "loading", Namespace: "shop"},
		{Name: "one-node", Namespace: "shop"}, {Name: "half", Namespace: "shop"}, {Name: "nowhere", Namespace: "shop"}}
	// m1 is loading a policy, so only w1 is seen with nothing to do.
	records = readFor(t, s, 6*policyLoadSettle, nil, records...)
	for _, r := range records {
		if !r.Pending && r.Inactive == "" {
			t.Errorf("%s is shown as loaded while m1, which is busy, is not believed", r.Name)
		}
	}
	if records[3].Inactive != "" {
		t.Errorf("half: inactive = %q from an agent that is not believed", records[3].Inactive)
	}
}

func TestAnAgentThatCannotBeReachedSaysNothing(t *testing.T) {
	shortLoadTimes(t)
	s := loadStore(t, map[string][]*tetragon.TracingPolicyStatus{
		"m1": {status("shop", "ok", tpEnabled, ""), status("shop", "full", tpFailed, "no room")},
	})
	inner := tracingPoliciesOn
	tracingPoliciesOn = func(ctx context.Context, a podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
		if a.Node == "w1" {
			return nil, errors.New("connection refused")
		}
		return inner(ctx, a)
	}
	records := known(t, s, PolicyRecord{Name: "ok", Namespace: "shop"}, PolicyRecord{Name: "full", Namespace: "shop"})
	if records[0].Inactive != "" {
		t.Errorf("ok: inactive %q", records[0].Inactive)
	}
	if records[1].Inactive != "no room" {
		t.Errorf("full: inactive = %q", records[1].Inactive)
	}
}

// A round nobody answered knows nothing. It does not say that every policy is
// loaded, which is what no failure heard would otherwise read as.
func TestARoundNobodyAnsweredKnowsNothing(t *testing.T) {
	for name, breakIt := range map[string]func(*Store, *twoAgents){
		"no agent answers": func(_ *Store, a *twoAgents) { a.fail(errors.New("deadline exceeded")) },
		"the pod list fails": func(s *Store, _ *twoAgents) {
			s.typed.(*k8sfake.Clientset).PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, errors.New("too many requests")
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			shortLoadTimes(t)
			s, a := agentsSaying(t, loaded("full", 1, tpFailed, "no room"), loaded("ok", 2, tpEnabled, ""))
			got := known(t, s, stored("full", 1), stored("ok", 1))
			if got[0].Inactive == "" {
				t.Fatal("not marked to begin with")
			}
			breakIt(s, a)
			time.Sleep(policyLoadTTL + 20*time.Millisecond)
			for _, r := range read(s, stored("full", 1), stored("ok", 1)) {
				if r.Inactive != "" || !r.Pending {
					t.Errorf("%s: inactive %q, pending %v", r.Name, r.Inactive, r.Pending)
				}
			}
		})
	}
}

// Something that rewrites one policy again and again must not keep the
// agents from being asked about the others.
func TestAPolicyThatKeepsChangingDoesNotStopTheAsking(t *testing.T) {
	shortLoadTimes(t)
	s, a := agentsSaying(t, loaded("p", 1, tpEnabled, ""), loaded("other", 2, tpFailed, "no room"))
	known(t, s, stored("p", 1), stored("other", 1))

	// other is mended; p is rewritten before every read, and the agents keep up.
	generation, id := int64(1), uint64(2)
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(policyLoadSettle / 2) {
		generation, id = generation+1, id+1
		a.now(loaded("p", id, tpEnabled, ""), loaded("other", 1000, tpEnabled, ""))
		got := read(s, stored("p", generation), stored("other", 2))
		if !got[1].Pending && got[1].Inactive == "" {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("other, mended and loaded: inactive %q, pending %v", got[1].Inactive, got[1].Pending)
		}
	}
}

// Many readers, agents that come, go, hang and fail, policies that change,
// and Sentinel stopping in the middle: for the race detector, one round at a
// time, and nothing left running. From the review of this change.
func TestManyReadersAndAgentsThatComeAndGo(t *testing.T) {
	shortLoadTimes(t)
	wait, round := policyLoadWait, policyLoadRound
	policyLoadWait, policyLoadRound = 5*time.Millisecond, 80*time.Millisecond
	t.Cleanup(func() { policyLoadWait, policyLoadRound = wait, round })

	before := goruntime.NumGoroutine()
	var most, now atomic.Int32
	prev := tracingPoliciesOn
	tracingPoliciesOn = func(ctx context.Context, _ podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
		n := now.Add(1)
		defer now.Add(-1)
		for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
		}
		switch r := rand.Intn(100); {
		case r < 10: // hangs until the round gives up
			<-ctx.Done()
			return nil, ctx.Err()
		case r < 25:
			return nil, errors.New("connection refused")
		case r < 50:
			select {
			case <-time.After(time.Duration(rand.Intn(20)) * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		var out []*tetragon.TracingPolicyStatus
		for i := range 20 {
			if rand.Intn(10) == 0 {
				continue
			}
			state := []tetragon.TracingPolicyState{tpEnabled, tpEnabled, tpFailed, tpLoading}[rand.Intn(4)]
			out = append(out, loaded(fmt.Sprintf("p%d", i), uint64(rand.Intn(3)), state, "x"))
		}
		return out, nil
	}
	t.Cleanup(func() { tracingPoliciesOn = prev })
	pods := k8sfake.NewSimpleClientset()
	for i := range 8 {
		_ = pods.Tracker().Add(agentPod(fmt.Sprintf("tetragon-%d", i), fmt.Sprintf("n%d", i), fmt.Sprintf("10.0.0.%d", i+1)))
	}
	s := NewStore(emptyPolicyClient(), pods, nil, "")
	stop, cancel := context.WithCancel(context.Background())
	s.KeepPolicyLoads(stop)

	churn := make(chan struct{})
	go func() {
		defer close(churn)
		for i := 0; stop.Err() == nil; i++ {
			name := fmt.Sprintf("tetragon-x%d", i%3)
			_ = pods.Tracker().Add(agentPod(name, "x"+name, "10.0.1.1"))
			time.Sleep(3 * time.Millisecond)
			_ = pods.CoreV1().Pods(tetragonNamespace()).Delete(context.Background(), name, metav1.DeleteOptions{})
			time.Sleep(3 * time.Millisecond)
		}
	}()

	var readers sync.WaitGroup
	var generation atomic.Int64
	for w := range 16 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for i := range 320 {
				var records []PolicyRecord
				g := generation.Load()
				for p := range 20 {
					if rand.Intn(40) == 0 {
						continue // deleted
					}
					records = append(records, PolicyRecord{Name: fmt.Sprintf("p%d", p), Namespace: "shop", UID: fmt.Sprintf("u%d-%d", p, g/50), Generation: g})
				}
				if rand.Intn(60) == 0 {
					generation.Add(1)
				}
				ctx, done := context.WithTimeout(context.Background(), time.Duration(rand.Intn(8))*time.Millisecond)
				s.MarkInactive(ctx, records)
				done()
				for _, r := range records {
					if r.Inactive != "" && r.Pending {
						t.Errorf("%s is both failed and pending", r.Name)
					}
				}
				if w == 0 && i == 260 {
					cancel() // Sentinel stops; the readers go on for a moment
				}
				time.Sleep(time.Duration(rand.Intn(3)) * time.Millisecond)
			}
		}()
	}
	readers.Wait()
	cancel()
	<-churn
	roundOver(s)
	if got := most.Load(); got > 11 {
		t.Errorf("%d questions under way at once with at most 11 agents: more than one round", got)
	}
	time.Sleep(200 * time.Millisecond)
	if after := goruntime.NumGoroutine(); after > before+2 {
		t.Errorf("goroutines left running: %d before, %d after", before, after)
	}
}
