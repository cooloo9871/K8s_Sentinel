package k8s

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/policy"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/yaml"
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
// bridges and comes to the same step (see pass). None of that is taken from
// an object that cannot prove Sentinel made it: see isBridge.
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
	// What the change does to the policy's labels and annotations, when it
	// is of those too: an edit. See metaChange.
	annotationBridgeMeta = "sentinel.io/bridge-meta"

	// On the policy, written with the bridge's content and never alone but
	// for a bridge that the cluster will neither remove nor let be changed:
	// "written:<uid>" when the bridge of that uid has written the policy, and
	// "ended:<uid>" when its change is over, one beside the other with a comma
	// between. Either way that bridge does not
	// write the policy again, whatever else of the change is forgotten: a
	// Sentinel that starts without its Audit Log would otherwise take a bridge
	// that is still there for a change still to be made.
	annotationLastChange = "sentinel.io/last-change"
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

// PolicyOffer is what Apply without bridge writes: whose change it is, and
// the fields it changes.
type PolicyOffer struct {
	By      string         `json:"by,omitempty"`
	Changes []audit.Change `json:"changes"`
	More    int            `json:"more,omitempty"`
}

// BridgeOutcome is how a change ended, for the Audit Log.
type BridgeOutcome struct {
	// ID is the change's own: no two changes have the same.
	ID              string
	Namespace, Name string
	By              string
	What, Was, To   string
	Started         time.Time
	Took            time.Duration
	// Changed is false when the change was not made, or not by this, and Reason
	// says why. With Changed, a Reason says what was not as asked: that nobody
	// waited for the nodes, or that none of them said it has the change.
	Changed bool
	Reason  string
	// Leftover: the policy is gone, and the bridge was only cleared away.
	Leftover bool
	// The nodes whose agent has the change, the ones that were not waited for,
	// and the ones that did not say they have it before the bridge was removed.
	Nodes, NotReady, NotConfirmed []string
	// Left says that the bridge is still in the cluster and what was done
	// about it: it could not be removed, or could no longer be verified.
	// LeftEnforcing: and it is still in Protect.
	Left          string
	LeftEnforcing bool
	// Unbridged: the policy was written without waiting for the nodes, because
	// someone asked for that.
	Unbridged bool
	// Lost: the bridge lost its proof half way, or was removed by someone
	// else. What is said is of the policy as it is now, by what this Sentinel
	// remembered of the change, and not of a change followed to its end.
	Lost bool
}

type bridges struct {
	// Held for a look at every bridge, and to start a change: one started
	// while the bridges are being looked at is not lost from what is known.
	pass sync.Mutex
	// Set all to Monitoring is waiting for pass: the look that has it takes
	// no further change a step on.
	urgent atomic.Int32
	mu     sync.Mutex
	// By "namespace/name" of the policy being changed.
	changing map[string]*bridgeState
	// The last change of a policy that was not made.
	failed map[string]bridgeFailure
	// Bridges whose outcome is written, by uid: one that could not be deleted
	// yet is not written again.
	recorded map[string]bool
	// Bridges being made: created, and their proof not yet written.
	making map[string]bool
	// Bridges whose change ended and that are still in the cluster, by uid to
	// "namespace/name": not hidden any more, and removed when that works.
	ended map[string]string
	// The changes this Sentinel follows, by the bridge's uid, as they were
	// when the bridge was last proven.
	known map[string]knownBridge
	// Each bridge ("namespace/name") to the name of its policy. Kept a while
	// after the bridge is gone: an agent goes on reporting under its name
	// until it has unloaded it.
	names map[string]bridgeOf
	// The bridges as the list has them, for the agents to be asked about.
	records []PolicyRecord
	// Calls an agent's twin has not answered yet: see twin.
	calls map[string][]bridgeCall
	// The nodes that did not load the last bridge they were given, to the
	// agent that did not and when: see notLoading.
	deaf map[string]deafNode

	kick   chan struct{}
	record func(BridgeOutcome)
	// Whether the outcome of a change is written already, by a Sentinel
	// before this one.
	written func(id string, started time.Time) bool
}

type bridgeOf struct {
	policy string
	gone   time.Time
}

type knownBridge struct {
	out          BridgeOutcome
	bridge       string // its name
	forUID, spec string // the policy's uid, and the hash of what it is to become
}

func knownOf(bridge *unstructured.Unstructured) knownBridge {
	return knownBridge{out: outcomeOf(bridge), bridge: bridge.GetName(),
		forUID: bridge.GetAnnotations()[annotationBridgeForUID], spec: specHash(bridge)}
}

func (b *bridges) isEnded(uid string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ended := b.ended[uid]
	return ended
}

// How long an agent is given to unload a bridge that was removed.
const bridgeUnload = time.Minute

func (b *bridges) isMaking(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.making[key]
}

type bridgeState struct {
	by     string
	change PolicyChange
}

type bridgeFailure struct {
	why string
	at  time.Time
	// What the change was of: see annotationBridgeWhat.
	what string
	// The bridge of the change, when the change can be made without one: the
	// agents did not load it.
	bridge *unstructured.Unstructured
}

type deafNode struct {
	agent string
	at    time.Time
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
		if b := &list.Items[i]; s.isBridge(b) && b.GetNamespace() == namespace && b.GetAnnotations()[annotationBridgeForUID] == uid {
			return b, nil
		}
	}
	return nil, nil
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
	if s.isBridge(orig) {
		return false, k8serrors.NewNotFound(tracingPolicyGVR.GroupResource(), name)
	}
	target := orig.DeepCopy()
	changed, held := rewriteActions(target.Object, modeAction(mode))
	if changed == 0 {
		if held > 0 {
			return false, ErrUnconditional
		}
		// In that mode already, and being taken out of it: not "done". The
		// reading of an image lock's list leaves the mode as it is.
		if current, err := s.bridgeOf(ctx, namespace, string(orig.GetUID())); err != nil {
			return false, err
		} else if current != nil && current.GetAnnotations()[annotationBridgeWhat] != "image-lock" {
			return false, &ErrChanging{By: current.GetAnnotations()[annotationBridgeBy]}
		}
		return false, nil
	}
	return s.beginChange(ctx, orig, target, false, "mode", detectMode(orig.Object), mode, by)
}

// beginChange starts the change of a policy to what target is: its spec, and
// with meta its labels and annotations too. It reports whether a change was
// started: false is a cluster with no agent, where the policy is written at
// once. What it was and is to be, by what the change is of: the modes, or
// the images of an image lock.
func (s *Store) beginChange(ctx context.Context, orig, target *unstructured.Unstructured, meta bool, what, was, to, by string) (started bool, err error) {
	name, namespace := orig.GetName(), orig.GetNamespace()
	ri := s.policies(namespace)
	agents, err := s.agentsThere(ctx)
	if err != nil {
		return false, fmt.Errorf("the Tetragon agents could not be listed, so the policy was not changed: %w", err)
	}
	if agents == 0 {
		if current, err := s.bridgeOf(ctx, namespace, string(orig.GetUID())); err == nil && current != nil {
			return false, &ErrChanging{By: current.GetAnnotations()[annotationBridgeBy]}
		}
		if _, err := ri.Update(ctx, target, metav1.UpdateOptions{}); err != nil {
			return false, err
		}
		s.bridges.mu.Lock()
		delete(s.bridges.failed, policyKey(namespace, name))
		s.bridges.mu.Unlock()
		return false, nil
	}
	annotations := map[string]any{
		annotationBridgeFor:     name,
		annotationBridgeForUID:  string(orig.GetUID()),
		annotationBridgeFrom:    specHash(orig),
		annotationBridgeBy:      by,
		annotationBridgeStarted: time.Now().UTC().Format(time.RFC3339Nano),
		annotationBridgeWhat:    what,
		annotationBridgeWas:     was,
		annotationBridgeTo:      to,
	}
	if meta {
		annotations[annotationBridgeMeta] = metaChangesOf(orig, target)
	}
	bridge := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": orig.GetAPIVersion(),
		"kind":       orig.GetKind(),
		"metadata": map[string]any{
			"name":        bridgeName(string(orig.GetUID())),
			"labels":      map[string]any{BridgeLabel: "true"},
			"annotations": annotations,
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
	b := &s.bridges
	if current != nil {
		if !givesWay(current, what, detectMode(target.Object)) {
			return false, &ErrChanging{By: current.GetAnnotations()[annotationBridgeBy]}
		}
		// Sentinel's own reading of a list does not keep anyone waiting.
		b.mu.Lock()
		b.init()
		delete(b.changing, policyKey(namespace, name))
		b.mu.Unlock()
		out := outcomeOf(current)
		out.Reason = "Gave way to a change by " + by + "."
		now, err := ri.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		// It may have written the list by now: then it was made, and is not
		// followed to the nodes.
		if isTarget(now, current) || hasMark(now, "written", out.ID) {
			out.Changed, out.Lost = true, true
		}
		s.endBridge(ctx, current, out, "", 0)
		// What is asked is asked of the policy as it was read.
		if specHash(now) != specHash(orig) {
			return false, &ErrChanging{By: current.GetAnnotations()[annotationBridgeBy]}
		}
	} else if now, err := ri.Get(ctx, name, metav1.GetOptions{}); err != nil {
		return false, err
	} else if now.GetUID() != orig.GetUID() || specHash(now) != specHash(orig) {
		// No longer the policy that was read: a temporary policy made from
		// it would put in force what its mode was then.
		return false, k8serrors.NewConflict(tracingPolicyGVR.GroupResource(), name, errors.New("the policy was changed meanwhile"))
	}
	bridgeKey := policyKey(namespace, bridge.GetName())
	b.mu.Lock()
	b.init()
	b.making[bridgeKey] = true
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.making, bridgeKey)
		b.mu.Unlock()
	}()
	made, err := ri.Create(ctx, bridge, metav1.CreateOptions{})
	if err != nil {
		return false, err
	}
	// The proof is of the uid too, which only now is known.
	ann := made.GetAnnotations()
	ann[annotationBridgeProof] = bridgeProof(s.bridgeKeys.keys()[0], made)
	made.SetAnnotations(ann)
	if made, err = ri.Update(ctx, made, metav1.UpdateOptions{}); err != nil {
		// Without it the object is somebody's policy, and enforces: not left.
		if derr := ri.Delete(context.WithoutCancel(ctx), bridge.GetName(), metav1.DeleteOptions{}); derr != nil {
			log.Printf("bridge: %s/%s was made without its proof and could not be removed: %v", namespace, bridge.GetName(), derr)
		}
		return false, err
	}
	b.mu.Lock()
	key := policyKey(namespace, name)
	b.changing[key] = &bridgeState{by: by, change: PolicyChange{Mode: detectMode(target.Object), Of: agents}}
	delete(b.failed, key)
	b.names[bridgeKey] = bridgeOf{policy: name}
	b.known[string(made.GetUID())] = knownOf(made)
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

// ownMark reports whether an annotation is one Sentinel writes on a policy
// for itself: no part of what an edit asks for.
func ownMark(k string) bool {
	return k == annotationLastChange || k == annotationWritten || k == annotationDeleted
}

// metaOf is the labels and annotations of an object, as a bridge records them
// for its policy. Not the mark of the policy's last change: that is the
// bridge's to write.
func metaOf(obj *unstructured.Unstructured) string {
	ann := map[string]string{}
	for k, v := range obj.GetAnnotations() {
		if !ownMark(k) {
			ann[k] = v
		}
	}
	labels := obj.GetLabels()
	if labels == nil {
		labels = map[string]string{}
	}
	data, _ := json.Marshal(map[string]map[string]string{"labels": labels, "annotations": ann})
	return string(data)
}

// metaChange is what a change does to the labels or the annotations of its
// policy: the ones it sets and the ones it takes away. The others are not the
// change's: what someone else puts on the policy meanwhile stays.
type metaChange struct {
	Set    map[string]string `json:"set,omitempty"`
	Remove []string          `json:"remove,omitempty"`
}

type metaChanges struct{ Labels, Annotations metaChange }

func changeOf(was, to map[string]string) metaChange {
	var c metaChange
	for k, v := range to {
		if old, ok := was[k]; (!ok || old != v) && !ownMark(k) {
			if c.Set == nil {
				c.Set = map[string]string{}
			}
			c.Set[k] = v
		}
	}
	for k := range was {
		if _, ok := to[k]; !ok && !ownMark(k) {
			c.Remove = append(c.Remove, k)
		}
	}
	sort.Strings(c.Remove)
	return c
}

func (c metaChange) made(on map[string]string) bool {
	for k, v := range c.Set {
		if got, ok := on[k]; !ok || got != v {
			return false
		}
	}
	for _, k := range c.Remove {
		if _, ok := on[k]; ok {
			return false
		}
	}
	return true
}

func (c metaChange) make(on map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range on {
		out[k] = v
	}
	for k, v := range c.Set {
		out[k] = v
	}
	for _, k := range c.Remove {
		delete(out, k)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// metaChangesOf is what a bridge records of the labels and annotations its
// change is of.
func metaChangesOf(orig, target *unstructured.Unstructured) string {
	data, _ := json.Marshal(metaChanges{
		Labels:      changeOf(orig.GetLabels(), target.GetLabels()),
		Annotations: changeOf(orig.GetAnnotations(), target.GetAnnotations()),
	})
	return string(data)
}

func recordedMeta(bridge *unstructured.Unstructured) (m metaChanges) {
	_ = json.Unmarshal([]byte(bridge.GetAnnotations()[annotationBridgeMeta]), &m)
	return m
}

// givesWay reports whether the change a bridge is of ends for one to that
// mode: Sentinel's reading of an image lock's list, for a switch to
// Monitoring. One to Protect waits for it: made at once it would put the
// list as it was before the reading in force.
func givesWay(bridge *unstructured.Unstructured, what, mode string) bool {
	return bridge.GetAnnotations()[annotationBridgeWhat] == "image-lock" && what == "mode" && mode == "Monitoring"
}

// isTarget reports whether a policy is what its bridge is to make of it.
func isTarget(orig, bridge *unstructured.Unstructured) bool {
	if specHash(orig) != specHash(bridge) {
		return false
	}
	m := recordedMeta(bridge)
	return m.Labels.made(orig.GetLabels()) && m.Annotations.made(orig.GetAnnotations())
}

// bridged is the policy as its bridge makes it: the one write of a change.
func bridged(orig, bridge *unstructured.Unstructured) *unstructured.Unstructured {
	next := orig.DeepCopy()
	next.Object["spec"] = runtime.DeepCopyJSONValue(specOf(bridge))
	m := recordedMeta(bridge)
	next.SetLabels(m.Labels.make(orig.GetLabels()))
	next.SetAnnotations(m.Annotations.make(orig.GetAnnotations()))
	return next
}

// marked sets on a policy what the bridge of that uid has done with it. What
// it was told of changes that are over stays: their bridges may still be
// there.
func marked(obj *unstructured.Unstructured, what string, bridge types.UID) {
	ann := obj.GetAnnotations()
	if ann == nil {
		ann = map[string]string{}
	}
	marks := []string{}
	for _, m := range strings.Split(ann[annotationLastChange], ",") {
		if strings.HasPrefix(m, "ended:") && m != "ended:"+string(bridge) {
			marks = append(marks, m)
		}
	}
	ann[annotationLastChange] = strings.Join(append(marks, what+":"+string(bridge)), ",")
	obj.SetAnnotations(ann)
}

// keepMark gives a policy that is to be written the mark the stored one has.
// It is Sentinel's: an edit neither sets it nor takes it away.
func keepMark(obj, existing *unstructured.Unstructured) {
	ann := obj.GetAnnotations()
	delete(ann, annotationLastChange)
	if mark, ok := existing.GetAnnotations()[annotationLastChange]; ok {
		if ann == nil {
			ann = map[string]string{}
		}
		ann[annotationLastChange] = mark
	}
	obj.SetAnnotations(ann)
}

// hasMark reports whether a policy says that of the bridge of that uid.
func hasMark(obj *unstructured.Unstructured, what, bridge string) bool {
	return slices.Contains(strings.Split(obj.GetAnnotations()[annotationLastChange], ","), what+":"+bridge)
}

func (b *bridges) init() {
	if b.changing == nil {
		b.changing = map[string]*bridgeState{}
		b.failed = map[string]bridgeFailure{}
		b.recorded = map[string]bool{}
		b.making = map[string]bool{}
		b.ended = map[string]string{}
		b.known = map[string]knownBridge{}
		b.names = map[string]bridgeOf{}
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
			records[i].Offer = offerOf(records[i], f.bridge)
			records[i].CanApply = records[i].Offer != nil
		}
	}
}

// offerOf is what the bridge of a change that was not made would make of the
// policy, or nil when the policy is no longer what the change was made from.
func offerOf(rec PolicyRecord, bridge *unstructured.Unstructured) *PolicyOffer {
	if bridge == nil {
		return nil
	}
	orig := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(rec.RawYAML), &orig.Object); err != nil {
		return nil
	}
	ann := bridge.GetAnnotations()
	if string(orig.GetUID()) != ann[annotationBridgeForUID] || specHash(orig) != ann[annotationBridgeFrom] {
		return nil
	}
	asked, err := toRecord(*bridged(orig, bridge), rec.Scope)
	if err != nil {
		return nil
	}
	offer := &PolicyOffer{By: ann[annotationBridgeBy]}
	offer.Changes, offer.More = audit.Diff(audit.Manifest(rec.RawYAML), audit.Manifest(asked.RawYAML), nil)
	// A switch of the mode in the page's words, not as each action it rewrites.
	if was, to := rec.Mode, asked.Mode; was != to {
		changes := []audit.Change{{Path: "mode", Before: &was, After: &to}}
		for _, c := range offer.Changes {
			if !strings.HasSuffix(c.Path, ".action") || c.Before == nil || c.After == nil ||
				modeAction(was) != *c.Before || modeAction(to) != *c.After {
				changes = append(changes, c)
			}
		}
		offer.Changes = changes
	}
	return offer
}

// StartBridges carries every change that was started to its end, and clears
// away the bridges of changes that cannot end: record is told how each ended.
// It looks at once, so that what a Sentinel before this one left half way is
// taken up as soon as this one runs.
//
// written says whether the outcome of a change is written already: a Sentinel
// that was killed between writing one and removing the bridge leaves the
// bridge, and the next one removes it and writes nothing.
func (s *Store) StartBridges(ctx context.Context, record func(BridgeOutcome), written func(id string, started time.Time) bool) {
	b := &s.bridges
	b.mu.Lock()
	b.init()
	b.kick = make(chan struct{}, 1)
	b.record, b.written = record, written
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

// listBridges reads every bridge from the cluster: what carries the label and
// the proof. Not from the API server's cache: a bridge that was just removed
// must not be acted on again.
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
			if s.isBridge(&item) {
				out = append(out, item)
			}
		}
	}
	return out, nil
}

// passBridges looks at every bridge once and takes each one step on. It
// reports how many there are left to look at again soon.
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
	b.mu.Unlock()
	s.removeEnded(ctx)
	s.lostBridges(ctx, list)
	b.mu.Lock()
	now := time.Now()
	names := make(map[string]bridgeOf, len(list))
	records := make([]PolicyRecord, 0, len(list))
	uids := make(map[string]bool, len(list))
	for i := range list {
		names[policyKey(list[i].GetNamespace(), list[i].GetName())] = bridgeOf{policy: list[i].GetAnnotations()[annotationBridgeFor]}
		records = append(records, bridgeRecord(&list[i]))
		uids[string(list[i].GetUID())] = true
		b.known[string(list[i].GetUID())] = knownOf(&list[i])
	}
	var gone []string
	for key, was := range b.names {
		if _, there := names[key]; there {
			continue
		}
		if was.gone.IsZero() {
			was.gone = now
		}
		if now.Sub(was.gone) < bridgeUnload {
			names[key] = was
			gone = append(gone, key)
		}
	}
	b.names, b.records = names, records
	for uid := range b.recorded {
		if !uids[uid] {
			delete(b.recorded, uid)
		}
	}
	b.mu.Unlock()
	// The name of a bridge that is gone is the policy's for as long as nothing
	// else has it: what somebody makes under it reports under its own name.
	for _, key := range gone {
		namespace, name, _ := strings.Cut(key, "/")
		if _, err := s.policies(namespace).Get(ctx, name, metav1.GetOptions{}); !k8serrors.IsNotFound(err) {
			b.mu.Lock()
			delete(b.names, key)
			b.mu.Unlock()
		}
	}
	if len(list) == 0 {
		b.mu.Lock()
		b.changing = map[string]*bridgeState{}
		if len(b.names) == 0 {
			b.calls = map[string][]bridgeCall{}
		}
		left := len(b.names) + len(b.ended)
		b.mu.Unlock()
		// Looked at again soon while a name is kept, or a bridge is to be
		// removed still.
		return left
	}
	// What the agents have loaded is asked in the rounds the list page starts
	// too; with a bridge there, one is started from here.
	if policies, err := s.List(ctx); err == nil {
		s.MarkInactive(ctx, policies)
	}
	left := 0
	changing := make(map[string]*bridgeState, len(list))
	for i := range list {
		key := policyKey(list[i].GetNamespace(), list[i].GetAnnotations()[annotationBridgeFor])
		if b.urgent.Load() > 0 {
			left++
			b.mu.Lock()
			if st := b.changing[key]; st != nil {
				changing[key] = st
			}
			b.mu.Unlock()
			continue
		}
		st, gone := s.passBridge(ctx, &list[i])
		if !gone {
			left++
		}
		if st != nil {
			changing[key] = st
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
	out := outcomeOf(bridge)
	state := &bridgeState{by: out.By, change: PolicyChange{Mode: detectMode(bridge.Object)}}
	end := func(o BridgeOutcome, short string) (*bridgeState, bool) {
		s.endBridge(ctx, bridge, o, short, 0)
		return nil, true
	}
	// The agents did not take the bridge: the change can be made without one.
	offer := func(o BridgeOutcome, short string) (*bridgeState, bool) {
		s.endBridge(ctx, bridge, o, short, endOffer)
		return nil, true
	}
	// Its outcome is written, by a Sentinel that did not get to remove it:
	// what is done next is not what was written.
	if s.outcomeWritten(out) {
		return end(out, "")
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
	case hasMark(orig, "ended", out.ID):
		// Over, and said so by the Sentinel that ended it: only cleared away.
		s.endBridge(ctx, bridge, out, "", endQuiet)
		return nil, true
	case isTarget(orig, bridge):
		loads := s.loadsOf(ctx, key, orig, false)
		state.change.Loaded, state.change.Of = len(loads.loaded), loads.waitedFor()
		if !loads.all() && time.Since(out.Started) < bridgeEndLimit {
			return state, false
		}
		out.Changed = true
		out.Nodes, out.NotReady = loads.loaded, loads.notReady
		out.NotConfirmed = append(loads.waiting, loads.failedNodes()...)
		if len(out.Nodes) == 0 {
			out.Reason = fmt.Sprintf("The policy was changed. No Tetragon agent said it has the change within %d min.", int(bridgeEndLimit.Minutes()))
		}
		return end(out, "")
	case hasMark(orig, "written", out.ID):
		// Written by this bridge, and no longer what it wrote: the change
		// was made, and is not followed to the nodes.
		out.Changed, out.Lost = true, true
		out.Reason = "The policy was changed, and then changed by someone else before every node had it."
		return end(out, "")
	case specHash(orig) == ann[annotationBridgeFrom]:
		loads := s.loadsOf(ctx, bridgeKey, bridge, true)
		state.change.Of = loads.waitedFor()
		s.loadedBridge(loads.loaded)
		if node, why := loads.firstFailure(); node != "" {
			s.didNotLoad(ctx, loads.failedNodes())
			out.Reason = fmt.Sprintf("%s could not load the temporary policy: %s. The policy was not changed.", node, why)
			return offer(out, node+" could not load it")
		}
		if loads.all() {
			if err := s.writeBridged(ctx, orig, bridge); err != nil && !k8serrors.IsConflict(err) && !k8serrors.IsNotFound(err) {
				out.Reason = "the cluster refused the change: " + err.Error()
				return end(out, "the cluster refused it")
			}
			// A conflict is someone else's change, and a bridge that is gone
			// was removed by someone: the next look finds either.
			return state, false
		}
		if time.Since(out.Started) >= bridgeLoadLimit {
			// Nobody to name: a Sentinel that started with the time already up.
			short := "not confirmed in time"
			out.Reason = fmt.Sprintf("Sentinel could not confirm the temporary policy on the nodes within %d s. The policy was not changed.", int(bridgeLoadLimit.Seconds()))
			if len(loads.waiting) > 0 {
				s.didNotLoad(ctx, loads.waiting)
				who := strings.Join(loads.waiting, ", ")
				short = who + " did not load it"
				out.Reason = fmt.Sprintf("%s did not load the temporary policy within %d s. The policy was not changed.", who, int(bridgeLoadLimit.Seconds()))
			}
			return offer(out, short)
		}
		return state, false
	default:
		out.Reason = "the policy was changed by someone else meanwhile"
		return end(out, "changed by someone else")
	}
}

// outcomeOf is what a bridge says of its change, before how it ended.
func outcomeOf(bridge *unstructured.Unstructured) BridgeOutcome {
	ann := bridge.GetAnnotations()
	started, _ := time.Parse(time.RFC3339Nano, ann[annotationBridgeStarted])
	if started.IsZero() {
		started = bridge.GetCreationTimestamp().Time
	}
	return BridgeOutcome{
		ID:        string(bridge.GetUID()),
		Namespace: bridge.GetNamespace(), Name: ann[annotationBridgeFor], By: ann[annotationBridgeBy],
		What: ann[annotationBridgeWhat], Was: ann[annotationBridgeWas], To: ann[annotationBridgeTo],
		Started: started,
	}
}

// writeBridged writes the bridge's content to its policy: the one write of a
// change. Not when the bridge is gone since it was listed: whoever removed it
// (Set all to Monitoring, a delete) ended the change.
func (s *Store) writeBridged(ctx context.Context, orig, bridge *unstructured.Unstructured) error {
	ri := s.policies(bridge.GetNamespace())
	now, err := ri.Get(ctx, bridge.GetName(), metav1.GetOptions{})
	if err != nil {
		return err
	}
	if now.GetUID() != bridge.GetUID() || !s.isBridge(now) {
		return k8serrors.NewNotFound(tracingPolicyGVR.GroupResource(), bridge.GetName())
	}
	next := bridged(orig, bridge)
	marked(next, "written", bridge.GetUID())
	_, err = ri.Update(ctx, next, metav1.UpdateOptions{})
	return err
}

// outcomeWritten reports whether a change's outcome is in the Audit Log
// already. Asked of the log once for each bridge.
func (s *Store) outcomeWritten(out BridgeOutcome) bool {
	b := &s.bridges
	b.mu.Lock()
	recorded, known := b.recorded[out.ID]
	written := b.written
	b.mu.Unlock()
	if known || written == nil {
		return recorded
	}
	recorded = written(out.ID, out.Started)
	b.mu.Lock()
	b.recorded[out.ID] = recorded
	b.mu.Unlock()
	return recorded
}

// endBridge writes how a change ended, once, and removes the bridge. A bridge
// that does not go is not left as it was, hidden and in force: it is set to
// Monitoring, listed from then on as the policy it is, and the Audit Log says
// so: in the change's own entry when it is known beforehand (a finalizer),
// in a second one when the delete itself failed. It reports what was left.
func (s *Store) endBridge(ctx context.Context, bridge *unstructured.Unstructured, out BridgeOutcome, short string, how int) (left string, enforcing bool) {
	b := &s.bridges
	ri := s.policies(bridge.GetNamespace())
	uid := string(bridge.GetUID())
	b.mu.Lock()
	b.init()
	first := !b.recorded[uid] && how&endQuiet == 0
	b.recorded[uid] = true
	delete(b.known, uid)
	record := b.record
	if how&endQuiet != 0 {
		record = nil
	}
	if first && !out.Changed && !out.Leftover {
		f := bridgeFailure{why: short, at: time.Now(), what: out.What}
		// A reading of an image lock's list is Sentinel's to finish.
		if how&endOffer != 0 && out.What != "image-lock" {
			f.bridge = bridge.DeepCopy()
		}
		b.failed[policyKey(out.Namespace, out.Name)] = f
	}
	b.mu.Unlock()
	said := false
	if now, err := ri.Get(ctx, bridge.GetName(), metav1.GetOptions{}); err == nil && now.GetUID() == bridge.GetUID() {
		if held := heldBy(now); held != "" {
			left, enforcing = s.neutralise(ctx, now, held)
		}
	}
	if first {
		out.Took = time.Since(out.Started)
		out.Left, out.LeftEnforcing = left, enforcing
		said = left != ""
		sort.Strings(out.Nodes)
		sort.Strings(out.NotReady)
		sort.Strings(out.NotConfirmed)
		if record != nil {
			record(out)
		}
	}
	err := ri.Delete(ctx, bridge.GetName(), metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: ptrTo(bridge.GetUID())},
	})
	now, gerr := ri.Get(ctx, bridge.GetName(), metav1.GetOptions{})
	if k8serrors.IsNotFound(err) || k8serrors.IsNotFound(gerr) || gerr == nil && now.GetUID() != bridge.GetUID() {
		return "", false
	}
	// Still there: listed from now on, and tried again at every look.
	b.mu.Lock()
	_, again := b.ended[uid]
	b.ended[uid] = policyKey(bridge.GetNamespace(), bridge.GetName())
	b.mu.Unlock()
	if left == "" {
		why := heldBy(now)
		if err != nil {
			why = err.Error()
		}
		if why == "" {
			why = "it is still there"
		}
		if now == nil {
			now = bridge
		}
		left, enforcing = s.neutralise(ctx, now, why)
	}
	// As it was, and so a bridge still to whoever reads it without knowing
	// this: the policy is told that its change is over.
	if still, err := ri.Get(ctx, bridge.GetName(), metav1.GetOptions{}); err == nil && still.GetUID() == bridge.GetUID() && s.proven(still) {
		s.markEnded(ctx, bridge)
	}
	if !said && !again && how&endQuiet == 0 {
		log.Printf("bridge: %s/%s: %s", bridge.GetNamespace(), bridge.GetName(), left)
		if record != nil {
			record(BridgeOutcome{ID: out.ID, Namespace: out.Namespace, Name: out.Name, By: out.By, Started: out.Started,
				Leftover: true, Left: left, LeftEnforcing: enforcing})
		}
	}
	return left, enforcing
}

// How a bridge is ended, beside the usual: with the offer to make the change
// without one, and without a word in the Audit Log.
const (
	endOffer = 1 << iota
	endQuiet
)

// markEnded writes on a bridge's policy that the change is over. This is a
// write of an annotation alone, which Tetragon before v1.8 takes as a change
// of the policy and loads it again: it is made only for a bridge that the
// cluster neither removes nor lets be changed.
func (s *Store) markEnded(ctx context.Context, bridge *unstructured.Unstructured) {
	ann := bridge.GetAnnotations()
	ri := s.policies(bridge.GetNamespace())
	for range 3 {
		orig, err := ri.Get(ctx, ann[annotationBridgeFor], metav1.GetOptions{})
		if err != nil || string(orig.GetUID()) != ann[annotationBridgeForUID] ||
			hasMark(orig, "ended", string(bridge.GetUID())) {
			return
		}
		marked(orig, "ended", bridge.GetUID())
		if _, err = ri.Update(ctx, orig, metav1.UpdateOptions{}); err == nil || !k8serrors.IsConflict(err) {
			if err != nil {
				log.Printf("bridge: %s/%s: its policy could not be told that the change is over: %v", bridge.GetNamespace(), bridge.GetName(), err)
			}
			return
		}
	}
}

// heldBy says what keeps an object in the cluster after a delete, if anything.
func heldBy(obj *unstructured.Unstructured) string {
	switch {
	case obj == nil:
		return ""
	case len(obj.GetFinalizers()) > 0:
		return "held by the finalizer " + strings.Join(obj.GetFinalizers(), ", ")
	case obj.GetDeletionTimestamp() != nil:
		return "it is being deleted"
	}
	return ""
}

// neutralise sets a bridge that stays in the cluster to Monitoring, and says
// what is left of it. Its content changed, its proof no longer checks either.
func (s *Store) neutralise(ctx context.Context, obj *unstructured.Unstructured, why string) (left string, enforcing bool) {
	next := obj.DeepCopy()
	name := obj.GetName()
	if obj.GetNamespace() != "" {
		name = obj.GetNamespace() + "/" + name
	}
	var err error
	if changed, _ := rewriteActions(next.Object, policy.ActionPost); changed > 0 {
		_, err = s.policies(obj.GetNamespace()).Update(ctx, next, metav1.UpdateOptions{})
	}
	if err != nil {
		return fmt.Sprintf("The temporary policy %s could not be removed (%s) and could not be set to Monitoring (%v). It is still in force, and listed as a policy.", name, why, err), true
	}
	return fmt.Sprintf("The temporary policy %s could not be removed (%s). It is set to Monitoring and listed as a policy.", name, why), false
}

// removeEnded tries again to remove the bridges that would not go.
func (s *Store) removeEnded(ctx context.Context) {
	b := &s.bridges
	b.mu.Lock()
	ended := make(map[string]string, len(b.ended))
	for uid, key := range b.ended {
		ended[uid] = key
	}
	b.mu.Unlock()
	for uid, key := range ended {
		namespace, name, _ := strings.Cut(key, "/")
		ri := s.policies(namespace)
		s.outside.own(uid)
		err := ri.Delete(ctx, name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: ptrTo(types.UID(uid))}})
		now, gerr := ri.Get(ctx, name, metav1.GetOptions{})
		switch {
		case k8serrors.IsNotFound(err), k8serrors.IsNotFound(gerr), gerr == nil && string(now.GetUID()) != uid:
			b.mu.Lock()
			delete(b.ended, uid)
			b.mu.Unlock()
		case gerr == nil && detectMode(now.Object) == "Protect":
			s.neutralise(ctx, now, "")
		}
	}
}

// lostBridges ends the changes this Sentinel was following whose bridge is no
// longer among the proven ones, and was not ended by it: the key was replaced
// half way, or somebody removed or changed the bridge. Nothing the object says
// is used: what is written is what was remembered, and the policy as it is.
func (s *Store) lostBridges(ctx context.Context, proven []unstructured.Unstructured) {
	b := &s.bridges
	there := make(map[string]bool, len(proven))
	for i := range proven {
		there[string(proven[i].GetUID())] = true
	}
	b.mu.Lock()
	var lost []knownBridge
	for uid, k := range b.known {
		if !there[uid] {
			lost = append(lost, k)
			delete(b.known, uid)
		}
	}
	record := b.record
	b.mu.Unlock()
	for _, k := range lost {
		out := k.out
		// Ended by another Sentinel that writes to the same log.
		if s.outcomeWritten(out) {
			continue
		}
		out.Lost = true
		ri := s.policies(out.Namespace)
		orig, err := ri.Get(ctx, out.Name, metav1.GetOptions{})
		out.Changed = err == nil && string(orig.GetUID()) == k.forUID && specHash(orig) == k.spec
		is := "The policy was not changed."
		if out.Changed {
			is = "The policy was changed."
		}
		name := out.Namespace + "/" + k.bridge
		if out.Namespace == "" {
			name = k.bridge
		}
		now, err := ri.Get(ctx, k.bridge, metav1.GetOptions{})
		if err == nil && string(now.GetUID()) == out.ID {
			out.LeftEnforcing = detectMode(now.Object) == "Protect"
			out.Left = fmt.Sprintf("The temporary policy %s could no longer be verified, so this change was not followed to its end. %s %s is listed as a policy, in %s, and can be deleted.", name, is, name, detectMode(now.Object))
		} else {
			out.Reason = fmt.Sprintf("The temporary policy %s was removed by someone else, so this change was not followed to its end. %s", name, is)
		}
		out.Took = time.Since(out.Started)
		b.mu.Lock()
		if !out.Changed {
			b.failed[policyKey(out.Namespace, out.Name)] = bridgeFailure{why: "not followed to its end", at: time.Now()}
		}
		b.mu.Unlock()
		if record != nil {
			record(out)
		}
	}
}

func ptrTo[T any](v T) *T { return &v }

// dropBridgeOf ends the change of a policy that is about to be deleted or
// loosened at once, and says in the Audit Log that it did (left is the bridge
// when it stays in the cluster, in Monitoring): a bridge left for
// the next look would go on stopping what the policy no longer stops. No look
// is under way meanwhile, so none writes the policy after this.
func (s *Store) dropBridgeOf(ctx context.Context, namespace string, orig *unstructured.Unstructured, why string) (left string, err error) {
	s.bridges.pass.Lock()
	defer s.bridges.pass.Unlock()
	current, err := s.bridgeOf(ctx, namespace, string(orig.GetUID()))
	if err != nil || current == nil {
		return "", err
	}
	return s.dropBridge(ctx, namespace, orig, current, why)
}

// dropBridge is dropBridgeOf for a bridge that was read, by a caller that
// holds bridges.pass.
func (s *Store) dropBridge(ctx context.Context, namespace string, orig, current *unstructured.Unstructured, why string) (left string, err error) {
	s.bridges.mu.Lock()
	s.bridges.init()
	delete(s.bridges.changing, policyKey(namespace, orig.GetName()))
	s.bridges.mu.Unlock()
	out := outcomeOf(current)
	out.Reason = why
	said, enforcing := s.endBridge(ctx, current, out, why, 0)
	if enforcing {
		return "", errors.New(said)
	}
	if said != "" {
		left = policyKey(namespace, current.GetName())
	}
	return left, nil
}

// didNotLoad remembers the nodes that did not load a bridge, with the agent
// that runs on each.
func (s *Store) didNotLoad(ctx context.Context, nodes []string) {
	agents, _ := s.findAllTetragonPods(ctx)
	b := &s.bridges
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.deaf == nil {
		b.deaf = map[string]deafNode{}
	}
	for _, a := range agents {
		if slices.Contains(nodes, a.Node) {
			b.deaf[a.Node] = deafNode{agent: a.Name, at: time.Now()}
		}
	}
}

// loadedBridge forgets that of the nodes that have loaded one since.
func (s *Store) loadedBridge(nodes []string) {
	b := &s.bridges
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, node := range nodes {
		delete(b.deaf, node)
	}
}

// notLoading names the nodes that did not load the last bridge they were
// given and are not known to load one now: the same agent still runs there,
// and it is not long ago. A reading of an image lock's list does not wait
// for them again.
func (s *Store) notLoading(ctx context.Context) (why string, ok bool) {
	b := &s.bridges
	b.mu.Lock()
	known := len(b.deaf) > 0
	b.mu.Unlock()
	if !known {
		return "", false
	}
	agents, err := s.findAllTetragonPods(ctx)
	if err != nil {
		return "", false
	}
	on := map[string]string{}
	for _, a := range agents {
		on[a.Node] = a.Name
	}
	var nodes []string
	b.mu.Lock()
	for node, d := range b.deaf {
		if on[node] != d.agent || time.Since(d.at) > bridgeFailedFor {
			delete(b.deaf, node)
			continue
		}
		nodes = append(nodes, node)
	}
	b.mu.Unlock()
	if len(nodes) == 0 {
		return "", false
	}
	sort.Strings(nodes)
	return strings.Join(nodes, ", ") + " did not load the temporary policy of an earlier change", true
}

// forgetReread drops what is said of a reading of an image lock's list that
// was not made: there is nothing left to read.
func (s *Store) forgetReread(key string) {
	b := &s.bridges
	b.mu.Lock()
	defer b.mu.Unlock()
	if f, ok := b.failed[key]; ok && f.what == "image-lock" {
		delete(b.failed, key)
	}
}

// said writes how a change ended that was made without a bridge, and forgets
// the one before it that was not made.
func (s *Store) said(key string, out BridgeOutcome) {
	b := &s.bridges
	b.mu.Lock()
	delete(b.failed, key)
	record := b.record
	b.mu.Unlock()
	if record != nil {
		record(out)
	}
}

// ErrNotChanging is for a policy that is told to change at once and is not
// being changed.
var ErrNotChanging = errors.New("this policy is not being changed")

// ApplyNow ends the waiting of a change that is under way: the policy is
// written at once, whatever the agents have loaded, and the bridge removed.
// For when a node that does not load the bridge keeps a policy from being
// loosened. The second or so in which each node loads the policy again is
// then not covered.
func (s *Store) ApplyNow(ctx context.Context, name, namespace, by string) error {
	ri := s.policies(namespace)
	orig, err := ri.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	s.bridges.pass.Lock()
	defer s.bridges.pass.Unlock()
	bridge, err := s.bridgeOf(ctx, namespace, string(orig.GetUID()))
	if err != nil {
		return err
	}
	if bridge == nil {
		return ErrNotChanging
	}
	out := outcomeOf(bridge)
	switch {
	case isTarget(orig, bridge):
	case specHash(orig) == bridge.GetAnnotations()[annotationBridgeFrom]:
		if err := s.writeBridged(ctx, orig, bridge); err != nil {
			return err
		}
	default:
		return errors.New("the policy was changed by someone else meanwhile")
	}
	out.Changed, out.Unbridged = true, true
	out.Reason = "Applied without bridge by " + by + "."
	s.bridges.mu.Lock()
	delete(s.bridges.changing, policyKey(namespace, name))
	s.bridges.mu.Unlock()
	if left, enforcing := s.endBridge(ctx, bridge, out, "", 0); enforcing {
		return errors.New(left)
	}
	return nil
}

// ErrChangedSince is for a change that was not made and can no longer be: the
// policy is not what it was when the change was asked for.
var ErrChangedSince = errors.New("the policy was changed since; edit it again")

// ApplyWithoutBridge makes a change of a policy at once, with no bridge to
// cover the second or so in which each node loads the policy again: the change
// that is under way (see ApplyNow), or the last one, which was not made
// because the agents did not load its bridge. That one is remembered by this
// Sentinel only, and for as long as the list says "Not changed".
func (s *Store) ApplyWithoutBridge(ctx context.Context, name, namespace, by string) error {
	if err := s.ApplyNow(ctx, name, namespace, by); !errors.Is(err, ErrNotChanging) {
		return err
	}
	b := &s.bridges
	key := policyKey(namespace, name)
	s.bridges.pass.Lock()
	defer s.bridges.pass.Unlock()
	b.mu.Lock()
	f, ok := b.failed[key]
	b.mu.Unlock()
	if !ok || f.bridge == nil || time.Since(f.at) > bridgeFailedFor {
		return ErrNotChanging
	}
	ri := s.policies(namespace)
	orig, err := ri.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	ann := f.bridge.GetAnnotations()
	if string(orig.GetUID()) != ann[annotationBridgeForUID] || specHash(orig) != ann[annotationBridgeFrom] {
		b.mu.Lock()
		delete(b.failed, key)
		b.mu.Unlock()
		return ErrChangedSince
	}
	if _, err := ri.Update(ctx, bridged(orig, f.bridge), metav1.UpdateOptions{}); err != nil {
		if k8serrors.IsConflict(err) {
			return ErrChangedSince
		}
		return err
	}
	b.mu.Lock()
	delete(b.failed, key)
	b.mu.Unlock()
	return nil
}

// Asked is the policy as the change that is under way makes it, for the
// Audit Log entry of the request that asked for it.
func (s *Store) Asked(ctx context.Context, name, namespace string) (rawYAML string, ok bool) {
	orig, err := s.policies(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return "", false
	}
	bridge, err := s.bridgeOf(ctx, namespace, string(orig.GetUID()))
	if err != nil || bridge == nil {
		return "", false
	}
	scope := "cluster"
	if namespace != "" {
		scope = "namespaced"
	}
	rec, err := toRecord(*bridged(orig, bridge), scope)
	return rec.RawYAML, err == nil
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

// all reports whether every agent that is waited for has the policy, and at
// least one has: an asking that found no agent says nothing.
func (p policyLoadsOn) all() bool {
	return p.asked && len(p.loaded) > 0 && len(p.waiting) == 0 && len(p.failed) == 0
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
// where it is listed (see bridgeName), under one id at two askings: an agent
// of Tetragon before v1.8 loads it twice, for the write of its proof.
//
// Nothing is said of a policy the askings do not know as it is stored now:
// what they proved of it before it was written says nothing of the change.
func (s *Store) loadsOf(ctx context.Context, key string, stored *unstructured.Unstructured, bridge bool) policyLoadsOn {
	l := &s.policyLoads
	out := policyLoadsOn{failed: map[string]string{}}
	l.mu.Lock()
	seen, known := l.seen[key]
	if l.last == nil || !known || seen.uid != string(stored.GetUID()) || seen.generation != stored.GetGeneration() {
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
		case !p.listed || unsettled(p.state) || bridge && p.before.Before(told) || !bridge && p.since.Before(told):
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
	if of, ok := b.names[policyKey(evt.Namespace, evt.PolicyName)]; ok {
		evt.PolicyName, fromBridge = of.policy, true
	} else if of, ok := b.names[policyKey("", evt.PolicyName)]; ok {
		// A cluster-wide policy's events carry the namespace of the pod.
		evt.PolicyName, fromBridge = of.policy, true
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
		if of.policy == name {
			return true
		}
	}
	return false
}
