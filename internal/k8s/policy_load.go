package k8s

import (
	"context"
	"sync"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
)

// A policy that exists in the cluster is not thereby in force: each Tetragon
// agent loads it for its own node, and can fail to. Tetragon holds a fixed
// number of policies, and one past that is created, listed, and does nothing.
// The object says none of this, so the agents are asked.

// Asking is not part of reading the list. An agent holds a lock from the
// moment a policy is added or changed until its sensors are built, seconds on
// some nodes, and answers nothing meanwhile: a list that waited for the
// answer was held that long after every save, and every other reader of it
// behind the first. So the agents are asked in a round of its own, one at a
// time, and a list is answered with what the last round heard.
var (
	// policyLoadTTL is how long a round's answer is reused, so that several
	// people on the list page are one round of questions.
	policyLoadTTL = 10 * time.Second
	// policyLoadWait is how long the read that starts a round waits for it.
	// Agents with nothing to do answer well within it, and the list is then
	// as new as it was when it waited for them.
	policyLoadWait = 300 * time.Millisecond
	// policyLoadRound is the most a round takes, whatever the agents do.
	policyLoadRound = 10 * time.Second
	// policyLoadSettle is how long after a policy is first seen changed the
	// agents are not asked about it: one that has not heard of the change yet
	// answers at once, for the policy as it was.
	policyLoadSettle = time.Second
	// policyLoadAgain is how soon the agents are asked again while something
	// is still not known.
	policyLoadAgain = time.Second
)

type policyLoads struct {
	mu sync.Mutex
	// Sentinel's own lifetime, which a round ends with.
	stop context.Context
	// Each policy as the list last had it, and when it was first seen so.
	seen    map[string]seenPolicy
	started bool
	last    *policyRound  // the last round that was answered
	asking  chan struct{} // closed when the round under way is over
}

type seenPolicy struct {
	generation int64
	at         time.Time // zero for what was there at the first read
}

// policyRound is what one round of questions heard.
type policyRound struct {
	asked, answered time.Time
	agents          int               // that answered
	failed          map[string]string // "namespace/name" → why
	settled         map[string]int    // → agents that have it loaded
}

// KeepPolicyLoads gives the rounds the context they end with.
func (s *Store) KeepPolicyLoads(ctx context.Context) {
	s.policyLoads.mu.Lock()
	s.policyLoads.stop = ctx
	s.policyLoads.mu.Unlock()
}

// tracingPoliciesOn asks one agent for its policies. A variable so that a test
// can answer in its place.
var tracingPoliciesOn = func(ctx context.Context, agent podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
	conn, err := dialGRPC("TETRAGON_GRPC", agent.IP+":"+tetragonGRPCPort())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := tetragon.NewFineGuidanceSensorsClient(conn).ListTracingPolicies(ctx, &tetragon.ListTracingPoliciesRequest{})
	if err != nil {
		return nil, err
	}
	return res.GetPolicies(), nil
}

// readPolicyLoads asks every agent, at once. An agent that does not answer
// says nothing about any policy.
func (s *Store) readPolicyLoads(ctx context.Context) *policyRound {
	round := &policyRound{asked: time.Now(), failed: map[string]string{}, settled: map[string]int{}}
	defer func() { round.answered = time.Now() }()
	if s.typed == nil {
		return round
	}
	pods, err := s.findAllTetragonPods(ctx)
	if err != nil {
		return round
	}
	answers := make([][]*tetragon.TracingPolicyStatus, len(pods))
	errs := make([]error, len(pods))
	var wg sync.WaitGroup
	for i, p := range pods {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i], errs[i] = tracingPoliciesOn(ctx, p)
		}()
	}
	wg.Wait()
	for i, policies := range answers {
		if errs[i] != nil {
			continue
		}
		round.agents++
		for _, p := range policies {
			key := p.GetNamespace() + "/" + p.GetName()
			switch p.GetState() {
			case tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR, tetragon.TracingPolicyState_TP_STATE_ERROR:
				if _, seen := round.failed[key]; !seen {
					round.failed[key] = p.GetError()
					if round.failed[key] == "" {
						round.failed[key] = "Tetragon did not load this policy"
					}
				}
			case tetragon.TracingPolicyState_TP_STATE_LOADING, tetragon.TracingPolicyState_TP_STATE_UNLOADING,
				tetragon.TracingPolicyState_TP_STATE_UNKNOWN:
			default:
				round.settled[key]++
			}
		}
	}
	return round
}

// see notes each policy as the list has it now, and reports whether one of
// them changed so lately that the agents may not have heard.
func (l *policyLoads) see(records []PolicyRecord, now time.Time) (settling bool) {
	seen := make(map[string]seenPolicy, len(records))
	for _, r := range records {
		id := seenKey(r)
		was, known := l.seen[id]
		if !known || was.generation != r.Generation {
			was = seenPolicy{generation: r.Generation}
			if l.started {
				was.at = now
			}
		}
		seen[id] = was
		if !was.at.IsZero() && now.Before(was.at.Add(policyLoadSettle)) {
			settling = true
		}
	}
	l.seen, l.started = seen, true
	return settling
}

// seenKey tells a policy from one made later under its name.
func seenKey(r PolicyRecord) string {
	if r.UID != "" {
		return r.UID
	}
	return r.Namespace + "/" + r.Name
}

// mark fills in what the last round says of each policy, and reports whether
// any of them is not known.
func (l *policyLoads) mark(records []PolicyRecord) (pending bool) {
	for i := range records {
		r := &records[i]
		r.Inactive, r.Pending = "", false
		key := r.Namespace + "/" + r.Name
		switch round := l.last; {
		case round == nil:
			r.Pending = true
		// Asked before the policy was as it is now: said of another policy.
		case !l.seen[seenKey(*r)].at.IsZero() && round.asked.Before(l.seen[seenKey(*r)].at.Add(policyLoadSettle)):
			r.Pending = true
		case round.failed[key] != "":
			r.Inactive = round.failed[key]
		default:
			r.Pending = round.settled[key] < round.agents
		}
		pending = pending || r.Pending
	}
	return pending
}

// MarkInactive fills in, for each policy an agent failed to load, why, and
// for each whose state is not known, that it is pending: one an agent is
// still loading or does not list yet, and one changed since the agents were
// asked. Nothing is said of a policy every agent that answers has loaded.
//
// records is every policy of the cluster. A round is started when the last
// one is old, and the read that starts it waits policyLoadWait for it; any
// other is answered at once with what is known.
func (s *Store) MarkInactive(ctx context.Context, records []PolicyRecord) {
	l := &s.policyLoads
	now := time.Now()
	l.mu.Lock()
	settling := l.see(records, now)
	pending := l.mark(records)
	old := l.last == nil || now.After(l.last.answered.Add(policyLoadTTL)) ||
		(pending && now.After(l.last.answered.Add(policyLoadAgain)))
	var asking chan struct{}
	if old && !settling && l.asking == nil {
		asking = make(chan struct{})
		l.asking = asking
		stop := l.stop
		if stop == nil {
			stop = context.Background()
		}
		go func() {
			defer close(asking)
			roundCtx, cancel := context.WithTimeout(stop, policyLoadRound)
			defer cancel()
			round := s.readPolicyLoads(roundCtx)
			l.mu.Lock()
			// A round that Sentinel's end cut short heard nothing.
			if stop.Err() == nil {
				l.last = round
			}
			l.asking = nil
			l.mu.Unlock()
		}()
	}
	l.mu.Unlock()
	if asking == nil {
		return
	}
	wait := time.NewTimer(policyLoadWait)
	defer wait.Stop()
	select {
	case <-asking:
		l.mu.Lock()
		l.mark(records)
		l.mu.Unlock()
	case <-wait.C:
	case <-ctx.Done():
	}
}
