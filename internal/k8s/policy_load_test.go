package k8s

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"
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
	return NewStore(emptyPolicyClient(), k8sfake.NewSimpleClientset(
		agentPod("tetragon-a", "m1", "10.0.0.1"), agentPod("tetragon-b", "w1", "10.0.0.2")), nil, "")
}

func status(ns, name string, state tetragon.TracingPolicyState, err string) *tetragon.TracingPolicyStatus {
	return &tetragon.TracingPolicyStatus{Namespace: ns, Name: name, State: state, Error: err}
}

// The object in the cluster looks the same whether Tetragon took it or not.
func TestAPolicyAnAgentFailedToLoadIsMarked(t *testing.T) {
	enabled, failed := tetragon.TracingPolicyState_TP_STATE_ENABLED, tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR
	s := loadStore(t, map[string][]*tetragon.TracingPolicyStatus{
		"m1": {status("shop", "ok", enabled, ""), status("shop", "full", failed, "key too big for map"), status("", "wide", enabled, ""),
			status("shop", "one-node", enabled, ""), status("shop", "loading", tetragon.TracingPolicyState_TP_STATE_LOADING, "")},
		"w1": {status("shop", "ok", enabled, ""), status("shop", "full", failed, "key too big for map"), status("", "wide", enabled, ""),
			status("shop", "one-node", failed, "")},
	})
	records := []PolicyRecord{
		{Name: "ok", Namespace: "shop"}, {Name: "full", Namespace: "shop"}, {Name: "wide"},
		{Name: "one-node", Namespace: "shop"}, {Name: "loading", Namespace: "shop"}, {Name: "unknown", Namespace: "shop"},
	}
	s.MarkInactive(context.Background(), records)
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
	other := []PolicyRecord{{Name: "full", Namespace: "other"}}
	s.MarkInactive(context.Background(), other)
	if other[0].Inactive != "" {
		t.Error("a policy of the same name in another namespace was marked")
	}
}

// With no agent to ask, nothing is known and nothing is claimed.
func TestNoAgentMarksNothing(t *testing.T) {
	s := NewStore(emptyPolicyClient(), k8sfake.NewSimpleClientset(), nil, "")
	records := []PolicyRecord{{Name: "p", Namespace: "shop"}}
	s.MarkInactive(context.Background(), records)
	if records[0].Inactive != "" {
		t.Error("a policy was called inactive with no agent to say so")
	}
}

// A request that was given up on learns nothing, and what it did not learn is
// not what the next one is told.
func TestAnAbandonedRequestDoesNotHideAFailure(t *testing.T) {
	s := loadStore(t, map[string][]*tetragon.TracingPolicyStatus{
		"m1": {status("shop", "full", tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR, "no room")},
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
	roundOver(s)

	records := []PolicyRecord{{Name: "full", Namespace: "shop"}}
	s.MarkInactive(context.Background(), records)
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
	ttl, settle, again := policyLoadTTL, policyLoadSettle, policyLoadAgain
	policyLoadTTL, policyLoadSettle, policyLoadAgain = 50*time.Millisecond, 50*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { policyLoadTTL, policyLoadSettle, policyLoadAgain = ttl, settle, again })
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
	s, release, _ := slowAgents(t, map[string][]*tetragon.TracingPolicyStatus{
		"m1": {status("shop", "full", tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR, "no room")},
		"w1": {status("shop", "full", tetragon.TracingPolicyState_TP_STATE_ENABLED, "")},
	})
	records := []PolicyRecord{{Name: "full", Namespace: "shop"}}
	start := time.Now()
	s.MarkInactive(context.Background(), records)
	if took := time.Since(start); took > policyLoadWait+200*time.Millisecond {
		t.Fatalf("the list waited %s for the agents", took)
	}
	// Nothing is known yet: neither failed nor loaded.
	if records[0].Inactive != "" || !records[0].Pending {
		t.Errorf("before any agent answered: inactive %q, pending %v", records[0].Inactive, records[0].Pending)
	}

	// A read while the round is under way waits for nothing.
	start = time.Now()
	s.MarkInactive(context.Background(), records)
	if took := time.Since(start); took > 100*time.Millisecond {
		t.Errorf("a second read waited %s for a round it did not start", took)
	}

	// The round ends by itself, and the next read has its answer.
	close(release)
	roundOver(s)
	s.MarkInactive(context.Background(), records)
	if records[0].Inactive != "no room" || records[0].Pending {
		t.Errorf("after the round: inactive %q, pending %v", records[0].Inactive, records[0].Pending)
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

// What the agents said of a policy before it was changed is not said of the
// policy as it is now: it may have been mended, or broken.
func TestAChangedPolicyIsNotMarkedFromBefore(t *testing.T) {
	shortLoadTimes(t)
	answers := map[string][]*tetragon.TracingPolicyStatus{
		"m1": {status("shop", "p", tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR, "bad hook")},
		"w1": {status("shop", "p", tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR, "bad hook")},
	}
	s := loadStore(t, answers)
	was := []PolicyRecord{{Name: "p", Namespace: "shop", UID: "u1", Generation: 1}}
	s.MarkInactive(context.Background(), was)
	if was[0].Inactive != "bad hook" {
		t.Fatalf("inactive = %q before the change", was[0].Inactive)
	}

	// Saved again. The agents have not got to it: they still say what they
	// said, and for a moment nobody is asked.
	now := []PolicyRecord{{Name: "p", Namespace: "shop", UID: "u1", Generation: 2}}
	s.MarkInactive(context.Background(), now)
	if now[0].Inactive != "" || !now[0].Pending {
		t.Errorf("right after the change: inactive %q, pending %v", now[0].Inactive, now[0].Pending)
	}

	// Asked once the change has had time to reach them, they are believed.
	answers["m1"] = []*tetragon.TracingPolicyStatus{status("shop", "p", tetragon.TracingPolicyState_TP_STATE_ENABLED, "")}
	answers["w1"] = answers["m1"]
	time.Sleep(policyLoadSettle + 20*time.Millisecond)
	s.MarkInactive(context.Background(), now)
	roundOver(s)
	s.MarkInactive(context.Background(), now)
	if now[0].Inactive != "" || now[0].Pending {
		t.Errorf("once loaded: inactive %q, pending %v", now[0].Inactive, now[0].Pending)
	}

	// Deleted and made again under the same name: another policy.
	again := []PolicyRecord{{Name: "p", Namespace: "shop", UID: "u2", Generation: 1}}
	answers["m1"] = []*tetragon.TracingPolicyStatus{status("shop", "p", tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR, "no room")}
	s.MarkInactive(context.Background(), again)
	if again[0].Inactive != "" || !again[0].Pending {
		t.Errorf("made again: inactive %q, pending %v", again[0].Inactive, again[0].Pending)
	}
	time.Sleep(policyLoadSettle + 20*time.Millisecond)
	s.MarkInactive(context.Background(), again)
	roundOver(s)
	s.MarkInactive(context.Background(), again)
	if again[0].Inactive != "no room" || again[0].Pending {
		t.Errorf("failed to load: inactive %q, pending %v", again[0].Inactive, again[0].Pending)
	}
}

// Pending is what is not known: an agent still loading the policy, or one
// that does not list it yet. Never said of a policy every agent has loaded,
// or because an agent could not be reached.
func TestWhatIsNotKnownIsPending(t *testing.T) {
	enabled := tetragon.TracingPolicyState_TP_STATE_ENABLED
	s := loadStore(t, map[string][]*tetragon.TracingPolicyStatus{
		"m1": {status("shop", "ok", enabled, ""), status("shop", "loading", tetragon.TracingPolicyState_TP_STATE_LOADING, ""),
			status("shop", "one-node", enabled, ""), status("shop", "half", tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR, "no room")},
		"w1": {status("shop", "ok", enabled, ""), status("shop", "loading", enabled, ""),
			status("shop", "half", tetragon.TracingPolicyState_TP_STATE_LOADING, "")},
	})
	records := []PolicyRecord{{Name: "ok", Namespace: "shop"}, {Name: "loading", Namespace: "shop"},
		{Name: "one-node", Namespace: "shop"}, {Name: "half", Namespace: "shop"}}
	s.MarkInactive(context.Background(), records)
	want := map[string]bool{"loading": true, "one-node": true}
	for _, r := range records {
		if r.Pending != want[r.Name] {
			t.Errorf("%s: pending = %v", r.Name, r.Pending)
		}
	}
	// A failure on one node is known, whatever the others are doing.
	if records[3].Inactive != "no room" {
		t.Errorf("half: inactive = %q", records[3].Inactive)
	}
}

func TestAnAgentThatCannotBeReachedSaysNothing(t *testing.T) {
	s := loadStore(t, map[string][]*tetragon.TracingPolicyStatus{
		"m1": {status("shop", "ok", tetragon.TracingPolicyState_TP_STATE_ENABLED, ""),
			status("shop", "full", tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR, "no room")},
	})
	inner := tracingPoliciesOn
	tracingPoliciesOn = func(ctx context.Context, a podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
		if a.Node == "w1" {
			return nil, errors.New("connection refused")
		}
		return inner(ctx, a)
	}
	records := []PolicyRecord{{Name: "ok", Namespace: "shop"}, {Name: "full", Namespace: "shop"}}
	s.MarkInactive(context.Background(), records)
	if records[0].Inactive != "" || records[0].Pending {
		t.Errorf("ok: inactive %q, pending %v", records[0].Inactive, records[0].Pending)
	}
	if records[1].Inactive != "no room" {
		t.Errorf("full: inactive = %q", records[1].Inactive)
	}
}
