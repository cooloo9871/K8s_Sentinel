package k8s

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	"k8s.io/client-go/dynamic"
)

// Tetragon takes a change of a policy by unloading it and loading it again,
// and for that second, on every node, the policy does nothing: it stops
// nothing and records nothing. Two policies that select the same pod both
// apply, so a second policy with the new content, there while the first is
// loaded again, covers that second. Before it the stricter of old and new
// applies, during it the new, and at no moment less than both would allow.
//
// The second policy is the bridge. It is also the whole record of the change:
// which policy, what that policy was when the change was asked for, by whom
// and when. Nothing about a change is kept anywhere else, so a Sentinel that
// was killed half way, or another Sentinel beside this one, reads the same
// bridges and comes to the same step (see pass).
//
// The policy itself is written once, with the new content. On Tetragon before
// v1.8 a change of a label or an annotation alone is a reload as well, so
// nothing here writes only those to it.
const (
	// BridgeLabel is on every bridge, and on nothing else.
	BridgeLabel  = "sentinel.io/bridge"
	bridgePrefix = "sentinel-bridge-"

	annotationBridgeFor = "sentinel.io/bridge-for"
	// The policy's uid: one made again under the name is not the one that was.
	annotationBridgeForUID = "sentinel.io/bridge-for-uid"
	// What the policy's spec was, hashed: to tell "not changed yet" from
	// "changed by someone else".
	annotationBridgeFrom    = "sentinel.io/bridge-from"
	annotationBridgeBy      = "sentinel.io/bridge-by"
	annotationBridgeStarted = "sentinel.io/bridge-started"
	// What kind of change it is ("mode"), and for that kind from what to what.
	annotationBridgeWhat = "sentinel.io/bridge-what"
	annotationBridgeWas  = "sentinel.io/bridge-was"
	annotationBridgeTo   = "sentinel.io/bridge-to"
)

var (
	// bridgeLoadLimit is how long the agents are given to load a bridge. Past
	// it the policy is left as it was.
	bridgeLoadLimit = 60 * time.Second
	// bridgeEndLimit is how long a bridge is kept, counted from when it was
	// made, for the agents to load the changed policy.
	bridgeEndLimit = 10 * time.Minute
	// bridgeTick is how often the bridges are looked at while there is one,
	// and bridgeIdle while there is none: one left by a Sentinel that is gone.
	bridgeTick = time.Second
	bridgeIdle = 30 * time.Second
	// How long a row says that its last change was not made.
	bridgeFailedFor = time.Hour
)

// ErrChanging is the answer to a change of a policy that is being changed.
type ErrChanging struct{ By string }

func (e *ErrChanging) Error() string {
	if e.By == "" {
		return "this policy is being changed"
	}
	return e.By + " is changing this policy"
}

// PolicyChange is a change under way, as the list shows it: the mode it is
// going to, and on how many of the nodes that are waited for it is in force.
type PolicyChange struct {
	Mode   string `json:"mode,omitempty"`
	Loaded int    `json:"loaded"`
	Of     int    `json:"of"`
}

// BridgeOutcome is how a change ended, for the Audit Log.
type BridgeOutcome struct {
	Namespace, Name string
	By              string
	What, Was, To   string
	Started         time.Time
	Took            time.Duration
	// Changed is false when the policy was left as it was, and Reason says why.
	Changed bool
	Reason  string
	// Leftover: the policy is gone, and the bridge was only cleared away.
	Leftover bool
	// The nodes whose agent has the change, the ones that were not waited for,
	// and the ones that did not say they have it before the bridge was removed.
	Nodes, NotReady, NotConfirmed []string
}

type bridges struct {
	// Held for a look at every bridge, and to start a change: one started
	// while the bridges are being looked at is not lost from what is known.
	pass sync.Mutex
	mu   sync.Mutex
	// By "namespace/name" of the policy being changed.
	changing map[string]*bridgeState
	// The last change of a policy that was not made.
	failed map[string]bridgeFailure
	// Bridges whose outcome is written, by uid: one that could not be deleted
	// yet is not written again.
	recorded map[string]bool
	// Each bridge ("namespace/name") to the name of its policy.
	names map[string]string
	// The bridges as the list has them, for the agents to be asked about.
	records []PolicyRecord
	// Calls an agent's twin has not answered yet: see twin.
	calls map[string][]bridgeCall

	kick   chan struct{}
	record func(BridgeOutcome)
}

type bridgeState struct {
	by     string
	change PolicyChange
}

type bridgeFailure struct {
	why string
	at  time.Time
}

type bridgeCall struct {
	bridge, kill bool
	at           time.Time
}

func (b *bridges) stored() []PolicyRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.records
}

func policyKey(namespace, name string) string { return namespace + "/" + name }

// bridgeName is a name no policy has had before. An agent lists its policies
// by name, and one that lists this name can only mean this bridge: not one of
// an earlier change that it has not unloaded yet. So a bridge is loaded as
// soon as an agent says so, with none of the proof a changed policy needs
// (see agentLoads.hear).
func bridgeName(uid string) string {
	id := strings.ReplaceAll(uid, "-", "")
	if len(id) > 10 {
		id = id[:10]
	}
	return bridgePrefix + strings.ToLower(id) + "-" + utilrand.String(5)
}

// bridgeOf is the bridge of the policy with that uid, or nil.
func (s *Store) bridgeOf(ctx context.Context, namespace, uid string) (*unstructured.Unstructured, error) {
	list, err := s.policies(namespace).List(ctx, metav1.ListOptions{LabelSelector: BridgeLabel + "=true"})
	if err != nil {
		return nil, err
	}
	for i := range list.Items {
		if b := &list.Items[i]; isBridge(b) && b.GetNamespace() == namespace && b.GetAnnotations()[annotationBridgeForUID] == uid {
			return b, nil
		}
	}
	return nil, nil
}

func isBridge(item *unstructured.Unstructured) bool {
	return item.GetLabels()[BridgeLabel] == "true"
}

func specOf(obj *unstructured.Unstructured) any { return obj.Object["spec"] }

func specHash(obj *unstructured.Unstructured) string {
	data, _ := json.Marshal(specOf(obj))
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *Store) policies(namespace string) dynamic.ResourceInterface {
	if namespace != "" {
		return s.client.Resource(tracingPolicyNamespacedGVR).Namespace(namespace)
	}
	return s.client.Resource(tracingPolicyGVR)
}

// agentsThere reports whether any Tetragon agent runs. With none there is
// nothing loaded anywhere and nothing to bridge. An error is a cluster that
// could not be asked: that is not "none".
func (s *Store) agentsThere(ctx context.Context) (int, error) {
	if s.typed == nil {
		return 0, nil
	}
	if pods, err := s.findAllTetragonPods(ctx); err == nil {
		return len(pods), nil
	}
	if _, err := s.typed.CoreV1().Pods(tetragonNamespace()).List(ctx, metav1.ListOptions{Limit: 1}); err != nil {
		return 0, err
	}
	return 0, nil
}

// BeginModeSwitch starts the switch of a policy to a mode. It reports whether
// a change was started: false is a policy already in that mode, or a cluster
// with no agent, where the policy is changed at once. A change that was
// started goes on by itself (see StartBridges) and ends in a BridgeOutcome.
func (s *Store) BeginModeSwitch(ctx context.Context, name, namespace, mode, by string) (started bool, err error) {
	ri := s.policies(namespace)
	orig, err := ri.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return false, err
	}
	target := orig.DeepCopy()
	changed, held := rewriteActions(target.Object, modeAction(mode))
	if changed == 0 {
		if held > 0 {
			return false, ErrUnconditional
		}
		return false, nil
	}
	agents, err := s.agentsThere(ctx)
	if err != nil {
		return false, fmt.Errorf("the Tetragon agents could not be listed, so the policy was not changed: %w", err)
	}
	if agents == 0 {
		if current, err := s.bridgeOf(ctx, namespace, string(orig.GetUID())); err == nil && current != nil {
			return false, &ErrChanging{By: current.GetAnnotations()[annotationBridgeBy]}
		}
		_, err := ri.Update(ctx, target, metav1.UpdateOptions{})
		return false, err
	}
	bridge := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": orig.GetAPIVersion(),
		"kind":       orig.GetKind(),
		"metadata": map[string]any{
			"name":   bridgeName(string(orig.GetUID())),
			"labels": map[string]any{BridgeLabel: "true"},
			"annotations": map[string]any{
				annotationBridgeFor:     name,
				annotationBridgeForUID:  string(orig.GetUID()),
				annotationBridgeFrom:    specHash(orig),
				annotationBridgeBy:      by,
				annotationBridgeStarted: time.Now().UTC().Format(time.RFC3339Nano),
				annotationBridgeWhat:    "mode",
				annotationBridgeWas:     detectMode(orig.Object),
				annotationBridgeTo:      mode,
			},
		},
		"spec": runtime.DeepCopyJSONValue(specOf(target)),
	}}
	if namespace != "" {
		bridge.SetNamespace(namespace)
	}
	// One change of a policy at a time: under the lock, so that of two asked
	// for at once the second finds the bridge of the first.
	s.bridges.pass.Lock()
	defer s.bridges.pass.Unlock()
	current, err := s.bridgeOf(ctx, namespace, string(orig.GetUID()))
	if err != nil {
		return false, err
	}
	if current != nil {
		return false, &ErrChanging{By: current.GetAnnotations()[annotationBridgeBy]}
	}
	made, err := ri.Create(ctx, bridge, metav1.CreateOptions{})
	if err != nil {
		return false, err
	}
	b := &s.bridges
	b.mu.Lock()
	key := policyKey(namespace, name)
	b.init()
	b.changing[key] = &bridgeState{by: by, change: PolicyChange{Mode: mode, Of: agents}}
	delete(b.failed, key)
	b.names[policyKey(namespace, made.GetName())] = name
	b.records = append(b.records[:len(b.records):len(b.records)], bridgeRecord(made))
	kick := b.kick
	b.mu.Unlock()
	if kick != nil {
		select {
		case kick <- struct{}{}:
		default:
		}
	}
	return true, nil
}

func (b *bridges) init() {
	if b.changing == nil {
		b.changing = map[string]*bridgeState{}
		b.failed = map[string]bridgeFailure{}
		b.recorded = map[string]bool{}
		b.names = map[string]string{}
		b.calls = map[string][]bridgeCall{}
	}
}

func bridgeRecord(item *unstructured.Unstructured) PolicyRecord {
	return PolicyRecord{Name: item.GetName(), Namespace: item.GetNamespace(), UID: string(item.GetUID()), Generation: item.GetGeneration()}
}

// Changing reports whether a policy is being changed, and by whom.
func (s *Store) Changing(namespace, name string) (by string, changing bool) {
	b := &s.bridges
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.changing[policyKey(namespace, name)]
	if !ok {
		return "", false
	}
	return st.by, true
}

// MarkChanging sets, on each policy that is being changed, how far the change
// is, and on each whose last change was not made, why.
func (s *Store) MarkChanging(records []PolicyRecord) {
	b := &s.bridges
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range records {
		key := policyKey(records[i].Namespace, records[i].Name)
		if st, ok := b.changing[key]; ok {
			change := st.change
			records[i].Change = &change
			continue
		}
		if f, ok := b.failed[key]; ok {
			if time.Since(f.at) > bridgeFailedFor {
				delete(b.failed, key)
				continue
			}
			records[i].NotChanged = f.why
		}
	}
}

// StartBridges carries every change that was started to its end, and clears
// away the bridges of changes that cannot end: record is told how each ended.
// It looks at once, so that what a Sentinel before this one left half way is
// taken up as soon as this one runs.
func (s *Store) StartBridges(ctx context.Context, record func(BridgeOutcome)) {
	b := &s.bridges
	b.mu.Lock()
	b.init()
	b.kick = make(chan struct{}, 1)
	b.record = record
	kick := b.kick
	b.mu.Unlock()
	go func() {
		for {
			wait := bridgeIdle
			if s.passBridges(ctx) > 0 {
				wait = bridgeTick
			}
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-kick:
				t.Stop()
			case <-t.C:
			}
		}
	}()
}

// listBridges reads every bridge from the cluster. Not from the API server's
// cache: a bridge that was just removed must not be acted on again.
func (s *Store) listBridges(ctx context.Context) ([]unstructured.Unstructured, error) {
	opts := metav1.ListOptions{LabelSelector: BridgeLabel + "=true"}
	var out []unstructured.Unstructured
	cluster, err := s.client.Resource(tracingPolicyGVR).List(ctx, opts)
	if err != nil {
		return nil, err
	}
	namespaced, err := s.client.Resource(tracingPolicyNamespacedGVR).Namespace("").List(ctx, opts)
	if err != nil {
		return nil, err
	}
	for _, list := range []*unstructured.UnstructuredList{cluster, namespaced} {
		for _, item := range list.Items {
			// The fake client of the tests takes no selector.
			if isBridge(&item) {
				out = append(out, item)
			}
		}
	}
	return out, nil
}

// passBridges looks at every bridge once and takes each one step on. It
// reports how many there are left.
func (s *Store) passBridges(ctx context.Context) int {
	if s.client == nil {
		return 0
	}
	s.bridges.pass.Lock()
	defer s.bridges.pass.Unlock()
	list, err := s.listBridges(ctx)
	if err != nil {
		// Whatever is known of the bridges stays as it is: one may be there.
		s.bridges.mu.Lock()
		n := len(s.bridges.records)
		s.bridges.mu.Unlock()
		return n
	}
	b := &s.bridges
	b.mu.Lock()
	b.init()
	names := make(map[string]string, len(list))
	records := make([]PolicyRecord, 0, len(list))
	uids := make(map[string]bool, len(list))
	for i := range list {
		names[policyKey(list[i].GetNamespace(), list[i].GetName())] = list[i].GetAnnotations()[annotationBridgeFor]
		records = append(records, bridgeRecord(&list[i]))
		uids[string(list[i].GetUID())] = true
	}
	b.names, b.records = names, records
	for uid := range b.recorded {
		if !uids[uid] {
			delete(b.recorded, uid)
		}
	}
	b.mu.Unlock()
	if len(list) == 0 {
		b.mu.Lock()
		b.changing = map[string]*bridgeState{}
		b.calls = map[string][]bridgeCall{}
		b.mu.Unlock()
		return 0
	}
	// What the agents have loaded is asked in the rounds the list page starts
	// too; with a bridge there, one is started from here.
	if policies, err := s.List(ctx); err == nil {
		s.MarkInactive(ctx, policies)
	}
	left := 0
	changing := make(map[string]*bridgeState, len(list))
	for i := range list {
		st, gone := s.passBridge(ctx, &list[i])
		if !gone {
			left++
		}
		if st != nil {
			changing[policyKey(list[i].GetNamespace(), list[i].GetAnnotations()[annotationBridgeFor])] = st
		}
	}
	b.mu.Lock()
	b.changing = changing
	b.mu.Unlock()
	return left
}

// passBridge takes one bridge one step on:
//
//   - its policy is gone, or is another under the same name: remove the bridge;
//   - the policy has the bridge's content: it was changed. When every agent
//     that is waited for has loaded it, or the time is up, remove the bridge;
//   - the policy is as it was when the change was asked for: when every agent
//     has loaded the bridge, change the policy. When one failed to load it, or
//     the time is up, remove the bridge and leave the policy;
//   - the policy is neither: someone else changed it. Remove the bridge.
//
// It returns the change as the list shows it while the bridge is there, and
// whether the bridge is gone.
func (s *Store) passBridge(ctx context.Context, bridge *unstructured.Unstructured) (*bridgeState, bool) {
	ann := bridge.GetAnnotations()
	namespace, name := bridge.GetNamespace(), ann[annotationBridgeFor]
	started, _ := time.Parse(time.RFC3339Nano, ann[annotationBridgeStarted])
	if started.IsZero() {
		started = bridge.GetCreationTimestamp().Time
	}
	out := BridgeOutcome{
		Namespace: namespace, Name: name, By: ann[annotationBridgeBy],
		What: ann[annotationBridgeWhat], Was: ann[annotationBridgeWas], To: ann[annotationBridgeTo],
		Started: started,
	}
	state := &bridgeState{by: out.By, change: PolicyChange{Mode: out.To}}
	end := func(o BridgeOutcome, short string) (*bridgeState, bool) {
		return nil, s.endBridge(ctx, bridge, o, short)
	}
	ri := s.policies(namespace)
	orig, err := ri.Get(ctx, name, metav1.GetOptions{})
	switch {
	case k8serrors.IsNotFound(err), err == nil && string(orig.GetUID()) != ann[annotationBridgeForUID]:
		out.Leftover, out.Reason = true, "the policy was deleted"
		return end(out, "")
	case err != nil:
		return state, false
	}
	key, bridgeKey := policyKey(namespace, name), policyKey(namespace, bridge.GetName())
	switch {
	case specHash(orig) == specHash(bridge):
		loads := s.loadsOf(ctx, key, false)
		state.change.Loaded, state.change.Of = len(loads.loaded), loads.waitedFor()
		if !loads.all() && time.Since(started) < bridgeEndLimit {
			return state, false
		}
		out.Changed = true
		out.Nodes, out.NotReady = loads.loaded, loads.notReady
		out.NotConfirmed = append(loads.waiting, loads.failedNodes()...)
		return end(out, "")
	case specHash(orig) == ann[annotationBridgeFrom]:
		loads := s.loadsOf(ctx, bridgeKey, true)
		state.change.Of = loads.waitedFor()
		if node, why := loads.firstFailure(); node != "" {
			out.Reason = fmt.Sprintf("%s could not load the temporary policy: %s. The policy was not changed.", node, why)
			return end(out, node+" could not load it")
		}
		if loads.all() {
			next := orig.DeepCopy()
			next.Object["spec"] = runtime.DeepCopyJSONValue(specOf(bridge))
			_, err := ri.Update(ctx, next, metav1.UpdateOptions{})
			if err == nil || k8serrors.IsConflict(err) {
				// A conflict is someone else's change: the next look finds it.
				return state, false
			}
			out.Reason = "the cluster refused the change: " + err.Error()
			return end(out, "the cluster refused it")
		}
		if time.Since(started) >= bridgeLoadLimit {
			// Nobody to name: a Sentinel that started with the time already up.
			who, short := "Tetragon", "not loaded in time"
			if len(loads.waiting) > 0 {
				who = strings.Join(loads.waiting, ", ")
				short = who + " did not load it"
			}
			out.Reason = fmt.Sprintf("%s did not load the temporary policy within %d s. The policy was not changed.", who, int(bridgeLoadLimit.Seconds()))
			return end(out, short)
		}
		return state, false
	default:
		out.Reason = "the policy was changed by someone else meanwhile"
		return end(out, "changed by someone else")
	}
}

// endBridge writes how a change ended, once, and removes the bridge. It
// reports whether the bridge is gone: one the cluster would not delete is
// tried again at the next look.
func (s *Store) endBridge(ctx context.Context, bridge *unstructured.Unstructured, out BridgeOutcome, short string) bool {
	b := &s.bridges
	uid := string(bridge.GetUID())
	b.mu.Lock()
	first := !b.recorded[uid]
	b.recorded[uid] = true
	record := b.record
	if first && !out.Changed && !out.Leftover {
		b.failed[policyKey(out.Namespace, out.Name)] = bridgeFailure{why: short, at: time.Now()}
	}
	b.mu.Unlock()
	if first {
		out.Took = time.Since(out.Started)
		sort.Strings(out.Nodes)
		sort.Strings(out.NotReady)
		sort.Strings(out.NotConfirmed)
		if record != nil {
			record(out)
		}
	}
	err := s.policies(bridge.GetNamespace()).Delete(ctx, bridge.GetName(), metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: ptrTo(bridge.GetUID())},
	})
	if err != nil && !k8serrors.IsNotFound(err) {
		log.Printf("bridge: %s/%s could not be removed: %v", bridge.GetNamespace(), bridge.GetName(), err)
		return false
	}
	return true
}

func ptrTo[T any](v T) *T { return &v }

// dropBridgeOf removes a policy's bridge without a word, for whoever is about
// to delete the policy or loosen it at once: a bridge left for the next look
// would go on stopping what the policy no longer stops.
func (s *Store) dropBridgeOf(ctx context.Context, namespace string, orig *unstructured.Unstructured) error {
	current, err := s.bridgeOf(ctx, namespace, string(orig.GetUID()))
	if err != nil || current == nil {
		return err
	}
	b := &s.bridges
	b.mu.Lock()
	b.init()
	b.recorded[string(current.GetUID())] = true
	delete(b.changing, policyKey(namespace, orig.GetName()))
	b.mu.Unlock()
	err = s.policies(namespace).Delete(ctx, current.GetName(), metav1.DeleteOptions{})
	if k8serrors.IsNotFound(err) {
		return nil
	}
	return err
}

// policyLoadsOn is what the agents of the last asking say of one policy.
type policyLoadsOn struct {
	asked bool // an asking has been made since the policy was last changed
	// By node.
	loaded, waiting, notReady []string
	failed                    map[string]string
}

// waitedFor is how many nodes the change waits for.
func (p policyLoadsOn) waitedFor() int { return len(p.loaded) + len(p.waiting) + len(p.failed) }

// all reports whether every agent that is waited for has the policy.
func (p policyLoadsOn) all() bool {
	return p.asked && len(p.waiting) == 0 && len(p.failed) == 0
}

func (p policyLoadsOn) failedNodes() []string {
	nodes := make([]string, 0, len(p.failed))
	for node := range p.failed {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)
	return nodes
}

func (p policyLoadsOn) firstFailure() (node, why string) {
	nodes := p.failedNodes()
	if len(nodes) == 0 {
		return "", ""
	}
	return nodes[0], p.failed[nodes[0]]
}

// loadsOf says, of a policy as it is stored now, which nodes' agents have
// loaded it. An agent that did not answer is waited for, unless its node is
// not Ready: such a node is named and not waited for. A bridge is loaded
// where it is listed (see bridgeName).
func (s *Store) loadsOf(ctx context.Context, key string, bridge bool) policyLoadsOn {
	l := &s.policyLoads
	out := policyLoadsOn{failed: map[string]string{}}
	l.mu.Lock()
	seen, known := l.seen[key]
	if l.last == nil || !known {
		l.mu.Unlock()
		return out
	}
	told := seen.at.Add(policyLoadSettle)
	if bridge {
		told = seen.at
	}
	out.asked = !l.last.asked.Before(told)
	answered := make(map[string]bool, len(l.last.agents))
	for _, name := range l.last.agents {
		answered[name] = true
		node := l.last.nodes[name]
		p := l.agents[name].policies[key]
		switch {
		case !p.listed || unsettled(p.state) || bridge && p.seen.Before(told) || !bridge && p.since.Before(told):
			out.waiting = append(out.waiting, node)
		case p.state == tetragon.TracingPolicyState_TP_STATE_LOAD_ERROR || p.state == tetragon.TracingPolicyState_TP_STATE_ERROR:
			why := p.err
			if why == "" {
				why = "Tetragon did not load it"
			}
			out.failed[node] = why
		default:
			out.loaded = append(out.loaded, node)
		}
	}
	var silent []string
	for _, name := range l.last.silent {
		silent = append(silent, l.last.nodes[name])
	}
	l.mu.Unlock()
	for _, node := range silent {
		if s.nodeReady(ctx, node) {
			out.waiting = append(out.waiting, node)
		} else {
			out.notReady = append(out.notReady, node)
		}
	}
	sort.Strings(out.loaded)
	sort.Strings(out.waiting)
	return out
}

// nodeReady reports whether a node is Ready. One that cannot be read is taken
// to be: it is then waited for.
func (s *Store) nodeReady(ctx context.Context, name string) bool {
	if s.typed == nil {
		return true
	}
	node, err := s.typed.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{ResourceVersion: "0"})
	if err != nil {
		return !k8serrors.IsNotFound(err)
	}
	for _, c := range node.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// twin gives an event of a bridge the name of its policy, and reports whether
// the event is to be left out: while a policy and its bridge are both loaded,
// one call makes an event from each, and the second of the two is one too
// many. call is what tells one call from another on the node: the process and
// what it called. A kill is never left out for an event that only recorded.
func (s *Store) twin(evt *TetragonEvent, call string, now time.Time) (drop bool) {
	b := &s.bridges
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.names) == 0 {
		return false
	}
	fromBridge := false
	if name, ok := b.names[policyKey(evt.Namespace, evt.PolicyName)]; ok {
		evt.PolicyName, fromBridge = name, true
	} else if name, ok := b.names[policyKey("", evt.PolicyName)]; ok {
		// A cluster-wide policy's events carry the namespace of the pod.
		evt.PolicyName, fromBridge = name, true
	} else if !b.bridged(evt.PolicyName) {
		return false
	}
	key := evt.NodeName + "|" + evt.PolicyName + "|" + call
	kill := evt.Action == "kill"
	pending := b.calls[key][:0]
	for _, c := range b.calls[key] {
		if now.Sub(c.at) < 2*time.Second {
			pending = append(pending, c)
		}
	}
	for i, c := range pending {
		if c.bridge != fromBridge {
			b.calls[key] = append(pending[:i], pending[i+1:]...)
			if len(b.calls[key]) == 0 {
				delete(b.calls, key)
			}
			return !kill || c.kill
		}
	}
	b.calls[key] = append(pending, bridgeCall{bridge: fromBridge, kill: kill, at: now})
	return false
}

// bridged reports whether a policy of that name has a bridge.
func (b *bridges) bridged(name string) bool {
	for _, of := range b.names {
		if of == name {
			return true
		}
	}
	return false
}
