package k8s

import (
	"context"
	"strings"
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
//
// An answer does not say which version of a policy it is about, and an agent
// takes one policy at a time: one changed while it is busy with another is
// listed as it was, for as long as its turn takes to come. So an agent is
// believed about a policy as it is stored now only on proof (see hear), and
// the policy is pending until then.
var (
	// policyLoadTTL is how long a round's answer is reused, so that several
	// people on the list page are one round of questions.
	policyLoadTTL = 10 * time.Second
	// policyLoadWait is how long the read that starts a round waits for it.
	// Agents with nothing to do answer well within it, and the list is then
	// as new as it was when it waited for them.
	policyLoadWait = 300 * time.Millisecond
	// policyLoadRound is the most one asking takes, whatever the agents do.
	policyLoadRound = 10 * time.Second
	// policyLoadSettle is how long after a policy is first seen changed an
	// agent is given to hear of the change. Nothing an agent was seen to do
	// before that is proof that it has taken it.
	policyLoadSettle = time.Second
	// policyLoadAgain is how soon the agents are asked again while something
	// is still not known.
	policyLoadAgain = time.Second
	// policyLoadUnload is how long an agent that has stopped listing a policy
	// is not taken to be idle: it unloads a deleted or changed policy outside
	// its list, with nothing to show for it, and others wait behind that.
	policyLoadUnload = 10 * time.Second
)

type policyLoads struct {
	mu sync.Mutex
	// Sentinel's own lifetime, which a round ends with.
	stop context.Context
	// Each policy ("namespace/name") as the list last had it.
	seen map[string]seenPolicy
	// Each agent (its pod's name) as it last answered.
	agents map[string]*agentLoads
	last   *policyRound  // the last asking
	asking chan struct{} // closed when the round under way is over
}

type seenPolicy struct {
	uid        string
	generation int64
	at         time.Time // when it was first seen so
}

// policyRound is one asking of every agent.
type policyRound struct {
	asked, answered time.Time
	agents          []string // that answered
	// Every agent that was asked, by its node, and the ones that said nothing.
	nodes  map[string]string
	silent []string
}

type agentLoads struct {
	asked    time.Time // when it was asked for its last answer
	lost     time.Time // when it was asked for the last answer that had a policy gone
	policies map[string]agentPolicy
}

// agentPolicy is a policy as an agent last listed it.
type agentPolicy struct {
	id     uint64
	state  tetragon.TracingPolicyState
	err    string
	listed bool      // in the agent's last answer
	seen   time.Time // when the agent was asked for the last answer that listed it
	before time.Time // and for the one before that, with the same id
	// since is the proof: whatever the agent had heard of this policy by
	// then is in what it lists. Zero when there is none.
	since time.Time
}

func unsettled(state tetragon.TracingPolicyState) bool {
	return state == tetragon.TracingPolicyState_TP_STATE_LOADING || state == tetragon.TracingPolicyState_TP_STATE_UNLOADING ||
		state == tetragon.TracingPolicyState_TP_STATE_UNKNOWN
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

// agentAnswer is what one agent said in a round, or that it said nothing.
type agentAnswer struct {
	name     string
	node     string
	policies []*tetragon.TracingPolicyStatus
	err      error
}

// askAgents asks every agent, at once. ok is false when the agents could not
// be found.
func (s *Store) askAgents(ctx context.Context) (answers []agentAnswer, ok bool) {
	if s.typed == nil {
		return nil, false
	}
	pods, err := s.findAllTetragonPods(ctx)
	if err != nil {
		return nil, false
	}
	answers = make([]agentAnswer, len(pods))
	var wg sync.WaitGroup
	for i, p := range pods {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i].name, answers[i].node = p.Name, p.Node
			answers[i].policies, answers[i].err = tracingPoliciesOn(ctx, p)
		}()
	}
	wg.Wait()
	return answers, true
}

// hear takes an agent's answer to a question asked at asked, and works out
// what it proves. Tetragon v1.8.0 takes a change of a policy by reading the
// policy as it is at that moment, dropping it from its list, unloading it, and
// adding it again under a new id; while it builds the sensors it answers
// nothing, and then lists the policy as loading. It takes the changes of one
// kind of policy one at a time, in the order they were made. Three things are
// proof that what an agent lists is no older than what it had heard by some
// moment:
//
//   - A new id for a policy, after an id that the agent still listed when it
//     was asked at that moment and when it was asked again: it read the
//     policy after that moment. One answer with the old id is not enough. The
//     agent reads the policy first and drops it from its list second, under
//     a lock that the work on a policy of the other kind can hold for
//     seconds, and an answer waits behind that lock too: it can list the old
//     id long after the policy was read. But the agent drops the policy as
//     soon as the lock is free, so no later answer lists the old id.
//   - The same answer twice, with no policy in it loading: the agent did
//     nothing between the two, so it had no work waiting at the first, and
//     everything it lists is as new as that. Not while it may be unloading
//     a policy it has dropped from its list, which no answer shows.
//   - A new id for another policy of the same kind, in place of one that was
//     itself proven as of that moment: that policy had no turn waiting then,
//     so the turn the agent has now taken was asked for later, and every turn
//     asked for by that moment came before it.
func (a *agentLoads) hear(answer []*tetragon.TracingPolicyStatus, asked time.Time, stored map[string]seenPolicy) {
	first := a.asked.IsZero()
	same, idle := !first, true
	// By kind (cluster-wide or of a namespace): the latest moment as of which
	// a policy that has now been taken again was proven.
	var turn [2]time.Time
	kind := func(key string) int {
		if strings.HasPrefix(key, "/") {
			return 0
		}
		return 1
	}
	policies := make(map[string]agentPolicy, len(answer))
	for _, p := range answer {
		key := p.GetNamespace() + "/" + p.GetName()
		now := agentPolicy{id: p.GetId(), state: p.GetState(), err: p.GetError(), listed: true, seen: asked}
		switch was, had := a.policies[key]; {
		case had && was.id == now.id:
			now.since, now.before = was.since, was.seen
			same = same && was.listed && was.state == now.state
		case had:
			now.since = was.before
			same = false
			if k := kind(key); was.since.After(turn[k]) {
				turn[k] = was.since
			}
		default:
			same = false
		}
		idle = idle && !unsettled(now.state)
		policies[key] = now
	}
	for key, was := range a.policies {
		if _, listed := policies[key]; listed {
			continue
		}
		if was.listed {
			same = false
			a.lost = asked
		}
		// Kept while it is stored: its id tells its next loading from this one.
		if _, kept := stored[key]; kept {
			was.listed = false
			policies[key] = was
		}
	}
	if first {
		a.lost = asked
	}
	for key, p := range policies {
		proven := turn[kind(key)]
		if same && idle && !a.asked.Before(a.lost.Add(policyLoadUnload)) {
			proven = a.asked
		}
		if p.listed && p.since.Before(proven) {
			p.since = proven
			policies[key] = p
		}
	}
	a.asked, a.policies = asked, policies
}

// ask is one asking of every agent, and what it proves.
func (s *Store) ask(stop context.Context) {
	l := &s.policyLoads
	ctx, cancel := context.WithTimeout(stop, policyLoadRound)
	defer cancel()
	round := &policyRound{asked: time.Now()}
	answers, found := s.askAgents(ctx)
	round.answered = time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	// An asking that Sentinel's end cut short heard nothing.
	if stop.Err() != nil {
		return
	}
	if l.agents == nil {
		l.agents = map[string]*agentLoads{}
	}
	there := make(map[string]bool, len(answers))
	round.nodes = make(map[string]string, len(answers))
	for _, answer := range answers {
		there[answer.name] = true
		round.nodes[answer.name] = answer.node
		if answer.err != nil {
			round.silent = append(round.silent, answer.name)
			continue
		}
		if l.agents[answer.name] == nil {
			l.agents[answer.name] = &agentLoads{}
		}
		l.agents[answer.name].hear(answer.policies, round.asked, l.seen)
		round.agents = append(round.agents, answer.name)
	}
	if found {
		for name := range l.agents {
			if !there[name] {
				delete(l.agents, name)
			}
		}
	}
	l.last = round
}

// see notes each policy as the list has it now, and reports when the latest
// change of any of them was first seen.
func (l *policyLoads) see(records []PolicyRecord, now time.Time) (changed time.Time) {
	seen := make(map[string]seenPolicy, len(records))
	for _, r := range records {
		key := r.Namespace + "/" + r.Name
		was, known := l.seen[key]
		if !known || was.uid != r.UID || was.generation != r.Generation {
			was = seenPolicy{uid: r.UID, generation: r.Generation, at: now}
		}
		seen[key] = was
		if was.at.After(changed) {
			changed = was.at
		}
	}
	l.seen = seen
	return changed
}

// state is what the last asking says of a policy as it is stored now: why an
// agent failed to load it, or that it is not known.
func (l *policyLoads) state(key string) (inactive string, pending bool) {
	// An asking nobody answered knows nothing: not that anything is loaded.
	if l.last == nil || len(l.last.agents) == 0 {
		return "", true
	}
	told := l.seen[key].at.Add(policyLoadSettle)
	for _, name := range l.last.agents {
		p := l.agents[name].policies[key]
		switch {
		case !p.listed || p.since.Before(told) || unsettled(p.state):
			pending = true
		case p.state == tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR || p.state == tetragon.TracingPolicyState_TP_STATE_ERROR:
			if inactive == "" {
				inactive = p.err
			}
			if inactive == "" {
				inactive = "Tetragon did not load this policy"
			}
		}
	}
	if inactive != "" {
		return inactive, false
	}
	return "", pending
}

// mark fills in the state of each policy, and reports whether any of them is
// not known.
func (l *policyLoads) mark(records []PolicyRecord) (pending bool) {
	for i := range records {
		r := &records[i]
		r.Inactive, r.Pending = l.state(r.Namespace + "/" + r.Name)
		pending = pending || r.Pending
	}
	return pending
}

// MarkInactive fills in, for each policy an agent failed to load, why, and
// for each whose state is not known, that it is pending: one an agent is
// still loading or does not list, and one an agent is not yet known to have
// taken as it is stored now. Nothing is said of a policy every agent that
// answers has loaded.
//
// records is every policy of the cluster. A round is started when the last
// asking is old, or something is pending. It waits until the agents have had
// time to hear of the latest change, asks, and while something is pending
// asks once more. The read that starts it waits policyLoadWait for the first
// asking when that is made at once; any other read is answered at once with
// what is known.
func (s *Store) MarkInactive(ctx context.Context, records []PolicyRecord) {
	l := &s.policyLoads
	now := time.Now()
	// The temporary policies are in no list a reader is given, and are loaded
	// by the agents like any other: they are asked about with the rest.
	seen := append(records[:len(records):len(records)], s.bridges.stored()...)
	l.mu.Lock()
	told := l.see(seen, now).Add(policyLoadSettle)
	// While there is one, the agents are asked as for a policy not yet loaded.
	pending := l.mark(records) || len(seen) > len(records)
	old := l.last == nil || now.After(l.last.answered.Add(policyLoadTTL)) ||
		(pending && now.After(l.last.answered.Add(policyLoadAgain)))
	if !old || l.asking != nil {
		l.mu.Unlock()
		return
	}
	asking, asked := make(chan struct{}), make(chan struct{})
	l.asking = asking
	stop := l.stop
	if stop == nil {
		stop = context.Background()
	}
	l.mu.Unlock()
	go func() {
		defer func() {
			l.mu.Lock()
			l.asking = nil
			l.mu.Unlock()
			close(asking)
		}()
		if !sleepUntil(stop, told) {
			return
		}
		s.ask(stop)
		close(asked)
		l.mu.Lock()
		more := false
		for key := range l.seen {
			_, pending := l.state(key)
			more = more || pending
		}
		l.mu.Unlock()
		if more && sleepUntil(stop, time.Now().Add(policyLoadAgain)) {
			s.ask(stop)
		}
	}()
	if now.Before(told) {
		return
	}
	wait := time.NewTimer(policyLoadWait)
	defer wait.Stop()
	select {
	case <-asked:
		l.mu.Lock()
		l.mark(records)
		l.mu.Unlock()
	case <-asking:
	case <-wait.C:
	case <-ctx.Done():
	}
}

// sleepUntil waits for a moment, and reports false when stop came first.
func sleepUntil(stop context.Context, at time.Time) bool {
	wait := time.NewTimer(time.Until(at))
	defer wait.Stop()
	select {
	case <-wait.C:
		return true
	case <-stop.Done():
		return false
	}
}
