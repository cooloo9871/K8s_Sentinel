package k8s

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// cluster stands in for an API server and its Tetragon agents. The server
// gives every object a uid, counts its generation up when its spec changes
// and refuses an update of a version that is no longer the stored one. An
// agent loads what is stored when it is asked, under a new id for every
// version, as Tetragon does.
type cluster struct {
	t      *testing.T
	client *dynfake.FakeDynamicClient
	typed  *k8sfake.Clientset

	// The key material every Sentinel of the install is given.
	key string

	mu   sync.Mutex
	uids int
	// Counted up at every write, as the versions of a cluster are; and how
	// far the server's clock is ahead of Sentinel's.
	version int
	ahead   time.Duration
	// Whether the server fills in what a manifest leaves out, as the
	// definition of a tracing policy has it do.
	defaults bool
	agents   map[string]*standIn // by node
	// Called under mu before a policy is updated, with what is stored.
	onUpdate func(stored, next *unstructured.Unstructured)
	// What the server answers to a write that is only asked for (a dry run),
	// when set.
	refuseDry error
	// What the server answers to a delete of a bridge, when set.
	refuseDelete error
	// What the server answers to an update of a bridge, when set.
	refuseUpdate error
	// When set, only the bridge of this name is refused.
	refuseOnly string
	// Every write of a policy, as "verb namespace/name".
	writes []string
}

type standIn struct {
	next   uint64
	loaded map[string]standInPolicy
	// silent answers nothing. deaf never loads a policy of that name, and
	// refuses loads one in error, with what it says.
	silent  bool
	deaf    func(name string) bool
	refuses func(name string) string
	// again loads a bridge a second time after it first listed it, as an agent
	// that loads a policy again at any write of it does after the write of
	// the proof. listed is every id it answered for a policy.
	again  bool
	listed map[string][]uint64
}

type standInPolicy struct {
	uid        string
	generation int64
	id         uint64
	err        string
}

var policyKinds = map[schema.GroupVersionResource]string{
	tracingPolicyGVR:           "TracingPolicyList",
	tracingPolicyNamespacedGVR: "TracingPolicyNamespacedList",
}

// labelled reports whether an object carries the label of a bridge: what the
// cluster shows of one, whoever made it.
func labelled(p *unstructured.Unstructured) bool { return p.GetLabels()[BridgeLabel] == "true" }

func readyNode(name string, ready bool) *corev1.Node {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status}}}}
}

// newCluster has the nodes m1 and w1, an agent on each, and the given policies.
func newCluster(t *testing.T, policies ...*unstructured.Unstructured) *cluster {
	t.Helper()
	shortLoadTimes(t)
	tick, load, end := bridgeTick, bridgeLoadLimit, bridgeEndLimit
	bridgeTick, bridgeLoadLimit, bridgeEndLimit = 5*time.Millisecond, 400*time.Millisecond, 1200*time.Millisecond
	t.Cleanup(func() { bridgeTick, bridgeLoadLimit, bridgeEndLimit = tick, load, end })

	key := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(key, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &cluster{t: t, key: key, agents: map[string]*standIn{"m1": {loaded: map[string]standInPolicy{}}, "w1": {loaded: map[string]standInPolicy{}}}}
	c.client = dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), policyKinds)
	c.typed = k8sfake.NewSimpleClientset(
		agentPod("tetragon-a", "m1", "10.0.0.1"), agentPod("tetragon-b", "w1", "10.0.0.2"),
		readyNode("m1", true), readyNode("w1", true))
	c.client.PrependReactor("*", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		gvr := action.GetResource()
		// An update is a CreateAction too, by its methods: go by the verb.
		switch action.GetVerb() {
		case "create":
			obj := action.(k8stesting.CreateAction).GetObject().(*unstructured.Unstructured)
			c.fillIn(obj)
			// Asked for and not made: answered with what would be stored.
			if len(action.(k8stesting.CreateActionImpl).CreateOptions.DryRun) > 0 {
				if c.refuseDry != nil {
					return true, nil, c.refuseDry
				}
				if _, err := c.client.Tracker().Get(gvr, obj.GetNamespace(), obj.GetName()); err == nil {
					return true, nil, k8serrors.NewAlreadyExists(gvr.GroupResource(), obj.GetName())
				}
				return true, obj, nil
			}
			c.uids++
			obj.SetUID(types.UID(fmt.Sprintf("0000%04d-aaaa-bbbb-cccc-dddddddddddd", c.uids)))
			obj.SetGeneration(1)
			c.version++
			obj.SetResourceVersion(fmt.Sprint(c.version))
			obj.SetCreationTimestamp(metav1.NewTime(time.Now().Add(c.ahead)))
			c.writes = append(c.writes, "create "+policyKey(obj.GetNamespace(), obj.GetName()))
		case "update":
			obj := action.(k8stesting.UpdateAction).GetObject().(*unstructured.Unstructured)
			stored, err := c.client.Tracker().Get(gvr, obj.GetNamespace(), obj.GetName())
			if err != nil {
				return true, nil, err
			}
			was := stored.(*unstructured.Unstructured)
			if c.refuseUpdate != nil && strings.HasPrefix(obj.GetName(), bridgePrefix) && (c.refuseOnly == "" || c.refuseOnly == obj.GetName()) {
				return true, nil, c.refuseUpdate
			}
			if obj.GetResourceVersion() != was.GetResourceVersion() {
				return true, nil, k8serrors.NewConflict(gvr.GroupResource(), obj.GetName(), errors.New("the object has been modified"))
			}
			c.fillIn(obj)
			// What the server gave the object stays, whatever an update says.
			obj.SetUID(was.GetUID())
			obj.SetCreationTimestamp(was.GetCreationTimestamp())
			if len(action.(k8stesting.UpdateActionImpl).UpdateOptions.DryRun) > 0 {
				if c.refuseDry != nil {
					return true, nil, c.refuseDry
				}
				return true, obj, nil
			}
			if c.onUpdate != nil {
				c.onUpdate(was, obj)
			}
			if !reflect.DeepEqual(specOf(was), specOf(obj)) {
				obj.SetGeneration(was.GetGeneration() + 1)
			}
			c.version++
			obj.SetResourceVersion(fmt.Sprint(c.version))
			c.writes = append(c.writes, "update "+policyKey(obj.GetNamespace(), obj.GetName()))
		case "delete":
			a := action.(k8stesting.DeleteAction)
			if c.refuseDelete != nil && strings.HasPrefix(a.GetName(), bridgePrefix) && (c.refuseOnly == "" || c.refuseOnly == a.GetName()) {
				return true, nil, c.refuseDelete
			}
			// As the API server does with a finalizer: marked, and kept.
			if stored, err := c.client.Tracker().Get(gvr, a.GetNamespace(), a.GetName()); err == nil {
				if held := stored.(*unstructured.Unstructured); len(held.GetFinalizers()) > 0 {
					held = held.DeepCopy()
					if held.GetDeletionTimestamp() == nil {
						held.SetDeletionTimestamp(ptrTo(metav1.Now()))
					}
					return true, nil, c.client.Tracker().Update(gvr, held, a.GetNamespace())
				}
			}
			c.writes = append(c.writes, "delete "+policyKey(a.GetNamespace(), a.GetName()))
		}
		return false, nil, nil
	})
	for _, p := range policies {
		c.create(p)
	}
	prev := tracingPoliciesOn
	tracingPoliciesOn = func(_ context.Context, a podEndpoint) ([]*tetragon.TracingPolicyStatus, error) {
		return c.ask(a.Node)
	}
	t.Cleanup(func() { tracingPoliciesOn = prev })
	return c
}

// fillIn adds to a policy what the server stores where a manifest says
// nothing.
func (c *cluster) fillIn(obj *unstructured.Unstructured) {
	if !c.defaults {
		return
	}
	hooks, _, _ := unstructured.NestedSlice(obj.Object, "spec", "kprobes")
	for _, h := range hooks {
		if hook, ok := h.(map[string]any); ok {
			if _, said := hook["return"]; !said {
				hook["return"] = false
			}
		}
	}
	if hooks != nil {
		_ = unstructured.SetNestedSlice(obj.Object, hooks, "spec", "kprobes")
	}
}

// dryRuns has a fake cluster answer a write that is only asked for (a dry
// run) with what it was sent, and store nothing, as an API server does.
func dryRuns(c *dynfake.FakeDynamicClient) {
	c.PrependReactor("*", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		switch a := action.(type) {
		case k8stesting.CreateActionImpl:
			if len(a.CreateOptions.DryRun) > 0 {
				if _, err := c.Tracker().Get(a.GetResource(), a.GetNamespace(), a.GetObject().(*unstructured.Unstructured).GetName()); err == nil {
					return true, nil, k8serrors.NewAlreadyExists(a.GetResource().GroupResource(), a.GetObject().(*unstructured.Unstructured).GetName())
				}
				return true, a.GetObject(), nil
			}
		case k8stesting.UpdateActionImpl:
			if len(a.UpdateOptions.DryRun) > 0 {
				return true, a.GetObject(), nil
			}
		}
		return false, nil, nil
	})
}

func gvrOf(obj *unstructured.Unstructured) schema.GroupVersionResource {
	if obj.GetNamespace() != "" {
		return tracingPolicyNamespacedGVR
	}
	return tracingPolicyGVR
}

func (c *cluster) create(p *unstructured.Unstructured) {
	c.t.Helper()
	if _, err := c.client.Resource(gvrOf(p)).Namespace(p.GetNamespace()).Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		c.t.Fatal(err)
	}
}

// stored is every policy the server has, bridges too.
func (c *cluster) stored() []unstructured.Unstructured {
	var out []unstructured.Unstructured
	for gvr := range policyKinds {
		list, err := c.client.Resource(gvr).Namespace("").List(context.Background(), metav1.ListOptions{})
		if err != nil {
			c.t.Fatal(err)
		}
		out = append(out, list.Items...)
	}
	return out
}

func (c *cluster) get(namespace, name string) *unstructured.Unstructured {
	for _, p := range c.stored() {
		if p.GetNamespace() == namespace && p.GetName() == name {
			return &p
		}
	}
	return nil
}

func (c *cluster) bridges() []unstructured.Unstructured {
	var out []unstructured.Unstructured
	for _, p := range c.stored() {
		if labelled(&p) {
			out = append(out, p)
		}
	}
	return out
}

// ask is one agent's answer: it takes what is stored first.
func (c *cluster) ask(node string) ([]*tetragon.TracingPolicyStatus, error) {
	stored := c.stored()
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.agents[node]
	if a.silent {
		return nil, errors.New("connection refused")
	}
	there := map[string]bool{}
	var out []*tetragon.TracingPolicyStatus
	for _, p := range stored {
		key := policyKey(p.GetNamespace(), p.GetName())
		if a.deaf != nil && a.deaf(p.GetName()) {
			continue
		}
		there[key] = true
		was, had := a.loaded[key]
		if !had || was.uid != string(p.GetUID()) || was.generation != p.GetGeneration() {
			a.next++
			was = standInPolicy{uid: string(p.GetUID()), generation: p.GetGeneration(), id: a.next}
			if a.refuses != nil {
				was.err = a.refuses(p.GetName())
			}
			a.loaded[key] = was
		}
		if a.again && strings.HasPrefix(p.GetName(), bridgePrefix) && len(a.listed[key]) == 1 {
			a.next++
			was.id = a.next
			a.loaded[key] = was
		}
		if a.listed == nil {
			a.listed = map[string][]uint64{}
		}
		a.listed[key] = append(a.listed[key], was.id)
		state := tpEnabled
		if was.err != "" {
			state = tpFailed
		}
		out = append(out, &tetragon.TracingPolicyStatus{Namespace: p.GetNamespace(), Name: p.GetName(), Id: was.id, State: state, Error: was.err})
	}
	for key := range a.loaded {
		if !there[key] {
			delete(a.loaded, key)
		}
	}
	return out, nil
}

// has reports whether an agent has a policy loaded, as it is stored now.
func (c *cluster) has(node string, p *unstructured.Unstructured) bool {
	l, ok := c.agents[node].loaded[policyKey(p.GetNamespace(), p.GetName())]
	return ok && l.uid == string(p.GetUID()) && l.generation == p.GetGeneration() && l.err == ""
}

// sentinel is a Sentinel on the cluster, which knows nothing but what the
// cluster holds: a new one is a restart. What its changes ended with is in
// outcomes.
type sentinel struct {
	*Store
	c        *cluster
	mu       sync.Mutex
	outcomes []BridgeOutcome
}

func (c *cluster) sentinel() *sentinel {
	s := &sentinel{c: c, Store: endRounds(c.t, NewStore(c.client, c.typed, nil, ""))}
	s.SetBridgeKeys(c.key)
	s.bridges.init()
	s.bridges.record = func(o BridgeOutcome) {
		s.mu.Lock()
		s.outcomes = append(s.outcomes, o)
		s.mu.Unlock()
	}
	return s
}

// until looks at the bridges, as the loop does, until done says so.
func (s *sentinel) until(what string, done func() bool) {
	s.c.t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(bridgeTick) {
		s.passBridges(context.Background())
		roundOver(s.Store)
		if done() {
			return
		}
	}
	s.c.t.Fatalf("never: %s (writes: %v)", what, s.c.writes)
}

// ended looks at the bridges until there is none, and gives the one outcome.
func (s *sentinel) ended() BridgeOutcome {
	s.c.t.Helper()
	s.until("no bridge left", func() bool { return len(s.c.bridges()) == 0 })
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.outcomes) != 1 {
		s.c.t.Fatalf("outcomes: %+v, want one", s.outcomes)
	}
	return s.outcomes[0]
}

func (s *sentinel) begin(name, mode, by string) {
	s.c.t.Helper()
	started, err := s.BeginModeSwitch(context.Background(), name, "shop", mode, by)
	if err != nil || !started {
		s.c.t.Fatalf("begin: started %v, err %v", started, err)
	}
}

// allowlist is a policy as the form makes one: a list of programs, and what
// is done to anything else.
func allowlist(name, action string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v1alpha1",
		"kind":       "TracingPolicyNamespaced",
		"metadata": map[string]any{
			"name": name, "namespace": "shop",
			"labels":      map[string]any{"team": "shop"},
			"annotations": map[string]any{annotationCreatedBy: "alice"},
		},
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
			"kprobes": []any{map[string]any{
				"call": "security_bprm_check",
				"selectors": []any{map[string]any{
					"matchArgs":    []any{map[string]any{"index": int64(0), "operator": "NotEqual", "values": []any{"/bin/sh"}}},
					"matchActions": []any{map[string]any{"action": action}},
				}},
			}},
		},
	}}
}

func modeOf(p *unstructured.Unstructured) string { return detectMode(p.Object) }

// The switch is made behind a bridge: when the policy is written, every agent
// has a second policy loaded that already has the new content, and the bridge
// is removed only when every agent has the policy as it was written.
func TestAModeSwitchIsMadeBehindABridge(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	covered := 0
	c.onUpdate = func(stored, next *unstructured.Unstructured) {
		if stored.GetName() != "web-allow" {
			return
		}
		for _, b := range c.bridgesLocked() {
			if modeOf(&b) == "Protect" && c.has("m1", &b) && c.has("w1", &b) {
				covered++
			}
		}
	}
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")

	if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" {
		t.Fatalf("the policy was changed before any agent had the bridge: %s", got)
	}
	bridges := c.bridges()
	if len(bridges) != 1 || bridges[0].GetNamespace() != "shop" || modeOf(&bridges[0]) != "Protect" {
		t.Fatalf("bridges: %+v", bridges)
	}
	if !reflect.DeepEqual(specOf(&bridges[0]).(map[string]any)["podSelector"], specOf(c.get("shop", "web-allow")).(map[string]any)["podSelector"]) {
		t.Error("the bridge does not select what the policy selects")
	}
	// Nothing of the policy's own is on the bridge: a GitOps tool that owns
	// the policy by a label or an annotation would own the bridge too.
	if l := bridges[0].GetLabels(); len(l) != 1 || l[BridgeLabel] != "true" {
		t.Errorf("bridge labels: %v", l)
	}
	if _, has := bridges[0].GetAnnotations()[annotationCreatedBy]; has {
		t.Error("the bridge carries the policy's annotations")
	}

	out := s.ended()
	if covered != 1 {
		t.Errorf("the policy was written %d times with the bridge loaded on every agent, want once", covered)
	}
	now := c.get("shop", "web-allow")
	if modeOf(now) != "Protect" || !c.has("m1", now) || !c.has("w1", now) {
		t.Errorf("after: mode %s, m1 %v, w1 %v", modeOf(now), c.has("m1", now), c.has("w1", now))
	}
	if !out.Changed || out.By != "alice" || out.Was != "Monitoring" || out.To != "Protect" || !reflect.DeepEqual(out.Nodes, []string{"m1", "w1"}) || len(out.NotConfirmed)+len(out.NotReady) != 0 {
		t.Errorf("outcome: %+v", out)
	}
	// The policy is written once, with the new content. On Tetragon before
	// v1.8 a write of its labels or annotations alone is a reload as well.
	updates := 0
	for _, w := range c.writes {
		if w == "update shop/web-allow" {
			updates++
		}
	}
	if updates != 1 {
		t.Errorf("writes: %v", c.writes)
	}
	if now.GetAnnotations()[annotationCreatedBy] != "alice" || now.GetLabels()["team"] != "shop" || len(now.GetAnnotations()) != 3 || now.GetAnnotations()[annotationLastChange] == "" || now.GetAnnotations()[annotationWritten] == "" {
		t.Errorf("the policy's own labels and annotations: %v %v", now.GetLabels(), now.GetAnnotations())
	}
}

// bridgesLocked is bridges for a caller that holds mu, which stored takes not.
func (c *cluster) bridgesLocked() []unstructured.Unstructured {
	var out []unstructured.Unstructured
	for gvr := range policyKinds {
		objs, _ := c.client.Tracker().List(gvr, schema.GroupVersionKind{Group: gvr.Group, Version: gvr.Version, Kind: strings.TrimSuffix(policyKinds[gvr], "List")}, "")
		list, _ := objs.(*unstructured.UnstructuredList)
		if list == nil {
			continue
		}
		for _, p := range list.Items {
			if labelled(&p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// A bridge is part of a change, and nobody's policy: it is in no list, is not
// counted, cannot be opened, and its name cannot be written over.
func TestABridgeIsNotAPolicy(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	bridge := c.bridges()[0].GetName()

	list, err := s.List(context.Background())
	if err != nil || len(list) != 1 || list[0].Name != "web-allow" {
		t.Fatalf("list: %+v, %v", list, err)
	}
	if enforcing, total, _ := s.Enforcing(context.Background()); enforcing != 0 || total != 1 {
		t.Errorf("counted: %d enforcing of %d, want 0 of 1", enforcing, total)
	}
	if _, err := s.Get(context.Background(), bridge, "shop"); err == nil {
		t.Error("the bridge can be opened")
	}
	if _, err := s.Delete(context.Background(), bridge, "shop"); err == nil || len(c.bridges()) != 1 {
		t.Errorf("the bridge can be deleted as a policy: %v", err)
	}
	over := allowlist(bridge, "Post")
	if _, err := s.apply(context.Background(), over, "bob", ""); !errors.Is(err, ErrReserved) {
		t.Errorf("a policy written under the bridge's name: %v", err)
	}
	s.MarkChanging(list)
	if list[0].Change == nil || list[0].Change.Mode != "Protect" || list[0].Change.Of != 2 {
		t.Errorf("the list does not say the policy is changing: %+v", list[0].Change)
	}
	s.ended()
	list, _ = s.List(context.Background())
	s.MarkChanging(list)
	if list[0].Change != nil || list[0].NotChanged != "" {
		t.Errorf("after the change: %+v %q", list[0].Change, list[0].NotChanged)
	}
}

// The list counts the nodes that have the change, of the ones waited for.
func TestTheListSaysOnHowManyNodesTheChangeIs(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	// w1 takes the bridge, and never the changed policy.
	changed := false
	c.agents["w1"].deaf = func(name string) bool { return changed && name == "web-allow" }
	c.onUpdate = func(stored, _ *unstructured.Unstructured) { changed = changed || stored.GetName() == "web-allow" }
	s.begin("web-allow", "Protect", "alice")
	var at *PolicyChange
	s.until("one of two nodes", func() bool {
		list, _ := s.List(context.Background())
		s.MarkChanging(list)
		at = list[0].Change
		return at != nil && at.Loaded == 1
	})
	if at.Of != 2 || at.Mode != "Protect" {
		t.Errorf("change: %+v", at)
	}
	// The bridge is kept while w1 has not said it has the change, and for no
	// longer than the limit.
	out := s.ended()
	if !out.Changed || !reflect.DeepEqual(out.Nodes, []string{"m1"}) || !reflect.DeepEqual(out.NotConfirmed, []string{"w1"}) {
		t.Errorf("outcome: %+v", out)
	}
}

// An agent on a node that is Ready and never loads the bridge: the policy is
// left as it was, the bridge is removed, and the row says which node.
func TestAnAgentThatNeverLoadsTheBridgeLeavesThePolicyAsItWas(t *testing.T) {
	for name, quiet := range map[string]func(a *standIn){
		"does not list it": func(a *standIn) { a.deaf = func(n string) bool { return strings.HasPrefix(n, bridgePrefix) } },
		"answers nothing":  func(a *standIn) { a.silent = true },
	} {
		t.Run(name, func(t *testing.T) {
			c := newCluster(t, allowlist("web-allow", "Post"))
			quiet(c.agents["w1"])
			s := c.sentinel()
			s.begin("web-allow", "Protect", "alice")
			out := s.ended()
			if out.Changed || !strings.Contains(out.Reason, "w1 did not load the temporary policy") {
				t.Errorf("outcome: %+v", out)
			}
			if got := c.get("shop", "web-allow"); modeOf(got) != "Monitoring" || got.GetGeneration() != 1 {
				t.Errorf("the policy was changed: %s, generation %d", modeOf(got), got.GetGeneration())
			}
			list, _ := s.List(context.Background())
			s.MarkChanging(list)
			if list[0].NotChanged != "w1 did not load it" || list[0].Change != nil {
				t.Errorf("row: %q %+v", list[0].NotChanged, list[0].Change)
			}
			// The next change of it clears that.
			c.agents["w1"].deaf, c.agents["w1"].silent = nil, false
			s.begin("web-allow", "Protect", "alice")
			list, _ = s.List(context.Background())
			s.MarkChanging(list)
			if list[0].NotChanged != "" {
				t.Errorf("still says %q", list[0].NotChanged)
			}
		})
	}
}

// An agent that reports the bridge in error, as one past Tetragon's limit of
// policies does: the policy that works is left alone, with what the agent said.
func TestABridgeAnAgentFailsToLoadLeavesThePolicyAsItWas(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	c.agents["w1"].refuses = func(n string) string {
		if strings.HasPrefix(n, bridgePrefix) {
			return "failed to update policy filter: map is full"
		}
		return ""
	}
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	out := s.ended()
	if out.Changed || !strings.Contains(out.Reason, "w1 could not load the temporary policy: failed to update policy filter: map is full") {
		t.Errorf("outcome: %+v", out)
	}
	if got := c.get("shop", "web-allow"); modeOf(got) != "Monitoring" {
		t.Errorf("the policy was changed: %s", modeOf(got))
	}
}

// A node that is not Ready is not waited for, and is named.
func TestANodeThatIsNotReadyIsNotWaitedFor(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	c.agents["w1"].silent = true
	if _, err := c.typed.CoreV1().Nodes().Update(context.Background(), readyNode("w1", false), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	out := s.ended()
	if !out.Changed || !reflect.DeepEqual(out.Nodes, []string{"m1"}) || !reflect.DeepEqual(out.NotReady, []string{"w1"}) {
		t.Errorf("outcome: %+v", out)
	}
	if got := c.get("shop", "web-allow"); modeOf(got) != "Protect" {
		t.Errorf("the policy was not changed: %s", modeOf(got))
	}
}

// Sentinel killed at any step: the one that starts next reads the bridge and
// goes on from where the cluster is.
func TestAChangeGoesOnAfterSentinelIsKilled(t *testing.T) {
	t.Run("after the bridge was made", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"))
		c.sentinel().begin("web-allow", "Protect", "alice")
		out := c.sentinel().ended()
		if !out.Changed || out.By != "alice" || out.To != "Protect" || modeOf(c.get("shop", "web-allow")) != "Protect" {
			t.Errorf("outcome: %+v", out)
		}
	})
	t.Run("after the policy was changed", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"))
		first := c.sentinel()
		first.begin("web-allow", "Protect", "alice")
		// The first is killed the moment the policy is written.
		written := false
		c.onUpdate = func(stored, _ *unstructured.Unstructured) { written = written || stored.GetName() == "web-allow" }
		first.until("the policy is written", func() bool { return written })
		if len(c.bridges()) != 1 {
			t.Fatal("the bridge was removed with the policy not yet loaded")
		}
		out := c.sentinel().ended()
		if !out.Changed || !reflect.DeepEqual(out.Nodes, []string{"m1", "w1"}) {
			t.Errorf("outcome: %+v", out)
		}
		if len(first.outcomes) != 0 {
			t.Errorf("the first wrote an outcome too: %+v", first.outcomes)
		}
	})
	t.Run("and stayed away past the limit, the policy not changed", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"))
		c.sentinel().begin("web-allow", "Protect", "alice")
		for _, a := range c.agents {
			a.silent = true
		}
		time.Sleep(bridgeLoadLimit)
		out := c.sentinel().ended()
		if out.Changed || modeOf(c.get("shop", "web-allow")) != "Monitoring" || !strings.HasPrefix(out.Reason, "Sentinel could not confirm the temporary policy on the nodes within 0 s.") {
			t.Errorf("outcome: %+v", out)
		}
	})
}

// Two changes of one policy at once: the second is refused, and told who.
// It is the bridge in the cluster that says so, so a second Sentinel knows.
func TestASecondChangeAtOnceIsRefused(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	first, second := c.sentinel(), c.sentinel()
	first.begin("web-allow", "Protect", "alice")
	for _, s := range []*sentinel{first, second} {
		_, err := s.BeginModeSwitch(context.Background(), "web-allow", "shop", "Protect", "bob")
		var changing *ErrChanging
		if !errors.As(err, &changing) || changing.By != "alice" || err.Error() != "alice is changing this policy" {
			t.Errorf("second change: %v", err)
		}
	}
	if len(c.bridges()) != 1 {
		t.Errorf("bridges: %d", len(c.bridges()))
	}
	if by, changing := first.Changing("shop", "web-allow"); !changing || by != "alice" {
		t.Errorf("changing: %v %q", changing, by)
	}
	first.ended()
	if _, changing := first.Changing("shop", "web-allow"); changing {
		t.Error("still changing after the end")
	}
}

// Both Sentinels may drive one change: it is made once.
func TestTwoSentinelsMakeOneChange(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	a, b := c.sentinel(), c.sentinel()
	a.begin("web-allow", "Protect", "alice")
	a.until("no bridge left", func() bool {
		b.passBridges(context.Background())
		roundOver(b.Store)
		return len(c.bridges()) == 0
	})
	updates := 0
	for _, w := range c.writes {
		if w == "update shop/web-allow" {
			updates++
		}
	}
	if updates != 1 || modeOf(c.get("shop", "web-allow")) != "Protect" {
		t.Errorf("writes: %v", c.writes)
	}
}

// The policy deleted with kubectl during a change: its bridge would go on
// stopping what the policy no longer does, and is removed at the next look.
func TestABridgeDoesNotOutliveItsPolicy(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	if err := c.client.Resource(tracingPolicyNamespacedGVR).Namespace("shop").Delete(context.Background(), "web-allow", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	s.passBridges(context.Background())
	if n := len(c.bridges()); n != 0 {
		t.Fatalf("%d bridge left one look after its policy was deleted", n)
	}
	if out := s.outcomes[0]; !out.Leftover || out.Changed {
		t.Errorf("outcome: %+v", out)
	}
	// And one made again under the name is another policy.
	c.create(allowlist("web-allow", "Post"))
	s.begin("web-allow", "Protect", "alice")
	bridge := c.bridges()[0]
	c.client.Resource(tracingPolicyNamespacedGVR).Namespace("shop").Delete(context.Background(), "web-allow", metav1.DeleteOptions{})
	c.create(allowlist("web-allow", "Post"))
	s.passBridges(context.Background())
	if c.get("shop", bridge.GetName()) != nil {
		t.Error("the bridge of the policy that was deleted is kept for the one made under its name")
	}
	if got := c.get("shop", "web-allow"); modeOf(got) != "Monitoring" {
		t.Errorf("the new policy was changed: %s", modeOf(got))
	}
}

// The policy changed with kubectl during a change: that edit stands, and the
// bridge, which has other content, is removed at the next look.
func TestAPolicyChangedFromOutsideEndsTheChange(t *testing.T) {
	edit := func(c *cluster) {
		p := c.get("shop", "web-allow")
		rewriteActions(p.Object, "Post")
		p.Object["spec"].(map[string]any)["kprobes"].([]any)[0].(map[string]any)["call"] = "sys_execve"
		if _, err := c.client.Resource(tracingPolicyNamespacedGVR).Namespace("shop").Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
			c.t.Fatal(err)
		}
	}
	check := func(t *testing.T, c *cluster, s *sentinel) {
		t.Helper()
		s.passBridges(context.Background())
		if n := len(c.bridges()); n != 0 {
			t.Fatalf("%d bridge left one look after the policy was changed from outside", n)
		}
		got := c.get("shop", "web-allow")
		if modeOf(got) != "Monitoring" || got.Object["spec"].(map[string]any)["kprobes"].([]any)[0].(map[string]any)["call"] != "sys_execve" {
			t.Errorf("the outside edit does not stand: %v", got.Object["spec"])
		}
	}
	t.Run("before the policy was written", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"))
		s := c.sentinel()
		s.begin("web-allow", "Protect", "alice")
		edit(c)
		check(t, c, s)
		if out := s.outcomes[0]; out.Changed || out.Reason != "the policy was changed by someone else meanwhile" {
			t.Errorf("outcome: %+v", out)
		}
	})
	t.Run("after it was written: loosened, and the bridge would still kill", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"))
		s := c.sentinel()
		s.begin("web-allow", "Protect", "alice")
		// w1 never says it has the changed policy, so the bridge is kept.
		written := false
		c.agents["w1"].deaf = func(n string) bool { return written && n == "web-allow" }
		c.onUpdate = func(stored, _ *unstructured.Unstructured) { written = written || stored.GetName() == "web-allow" }
		s.until("the policy is written", func() bool { return written })
		c.onUpdate = nil
		edit(c)
		check(t, c, s)
	})
	t.Run("at the moment it is written: the write is refused, not made over the edit", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"))
		s := c.sentinel()
		s.begin("web-allow", "Protect", "alice")
		// Only labels: the spec is as it was, so the change goes on, and its
		// write must be of the version it read.
		p := c.get("shop", "web-allow")
		p.SetLabels(map[string]string{"team": "other"})
		if _, err := c.client.Resource(tracingPolicyNamespacedGVR).Namespace("shop").Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		s.ended()
		if got := c.get("shop", "web-allow"); modeOf(got) != "Protect" || got.GetLabels()["team"] != "other" {
			t.Errorf("after: %s, labels %v", modeOf(got), got.GetLabels())
		}
	})
}

// What Sentinel itself does to a policy that is being changed is not left for
// the next look: deleting it, or setting everything to Monitoring because
// enforcement is hurting, removes the bridge first.
func TestDeletingOrStoppingRemovesTheBridgeAtOnce(t *testing.T) {
	t.Run("delete", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"))
		s := c.sentinel()
		s.begin("web-allow", "Protect", "alice")
		if _, err := s.Delete(context.Background(), "web-allow", "shop"); err != nil {
			t.Fatal(err)
		}
		if len(c.stored()) != 0 {
			t.Errorf("left: %v", c.writes)
		}
		if c.writes[len(c.writes)-1] != "delete shop/web-allow" {
			t.Errorf("the policy was deleted before its bridge: %v", c.writes)
		}
		// And the change that was started has its end in the Audit Log.
		for range 3 {
			s.passBridges(context.Background())
		}
		if len(s.outcomes) != 1 || s.outcomes[0].Leftover || s.outcomes[0].By != "alice" || s.outcomes[0].Changed || s.outcomes[0].Reason != "the policy was deleted" {
			t.Errorf("outcomes: %+v", s.outcomes)
		}
	})
	t.Run("stop enforcing", func(t *testing.T) {
		c := newCluster(t, allowlist("web-allow", "Post"), allowlist("api-allow", "Sigkill"))
		s := c.sentinel()
		s.begin("web-allow", "Protect", "alice")
		if _, err := s.StopEnforcing(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n := len(c.bridges()); n != 0 {
			t.Fatalf("%d bridge to Protect left after everything was set to Monitoring", n)
		}
		s.passBridges(context.Background())
		for _, p := range c.stored() {
			if modeOf(&p) != "Monitoring" {
				t.Errorf("%s is %s", p.GetName(), modeOf(&p))
			}
		}
		if len(s.outcomes) != 1 || s.outcomes[0].Changed || s.outcomes[0].Leftover || s.outcomes[0].By != "alice" || s.outcomes[0].Reason != "ended by Set all to Monitoring" {
			t.Errorf("outcomes: %+v", s.outcomes)
		}
	})
}

// Nothing to bridge: a policy already in the mode, one that cannot enforce,
// and a cluster with no agent, where nothing is loaded anywhere.
func TestNoBridgeWhereThereIsNothingToBridge(t *testing.T) {
	ctx := context.Background()
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	if started, err := s.BeginModeSwitch(ctx, "web-allow", "shop", "Monitoring", "alice"); started || err != nil {
		t.Errorf("already Monitoring: %v %v", started, err)
	}
	bare := allowlist("watch", "Post")
	delete(bare.Object["spec"].(map[string]any)["kprobes"].([]any)[0].(map[string]any)["selectors"].([]any)[0].(map[string]any), "matchArgs")
	c.create(bare)
	if _, err := s.BeginModeSwitch(ctx, "watch", "shop", "Protect", "alice"); !errors.Is(err, ErrUnconditional) {
		t.Errorf("a policy with no conditions: %v", err)
	}
	if _, err := s.BeginModeSwitch(ctx, "none", "shop", "Protect", "alice"); !k8serrors.IsNotFound(err) {
		t.Errorf("no such policy: %v", err)
	}
	if len(c.bridges()) != 0 {
		t.Fatalf("bridges: %d", len(c.bridges()))
	}
	for _, pod := range []string{"tetragon-a", "tetragon-b"} {
		c.typed.CoreV1().Pods(tetragonNamespace()).Delete(ctx, pod, metav1.DeleteOptions{})
	}
	if started, err := s.BeginModeSwitch(ctx, "web-allow", "shop", "Protect", "alice"); started || err != nil {
		t.Errorf("no agent: %v %v", started, err)
	}
	if len(c.bridges()) != 0 || modeOf(c.get("shop", "web-allow")) != "Protect" {
		t.Errorf("with no agent the policy is changed at once: %s, %d bridges", modeOf(c.get("shop", "web-allow")), len(c.bridges()))
	}
	// Agents that cannot be listed are not "none".
	c.typed.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("the API server is away")
	})
	if _, err := s.BeginModeSwitch(ctx, "web-allow", "shop", "Monitoring", "alice"); err == nil || modeOf(c.get("shop", "web-allow")) != "Protect" {
		t.Errorf("agents that could not be listed: %v, mode %s", err, modeOf(c.get("shop", "web-allow")))
	}
}

// Image Lockdown writes its own policy when the workload's images change. It
// does not while that policy's mode is being switched.
func TestALockIsNotRereadWhileItsModeIsSwitched(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	if _, changing := s.Changing("shop", "web-allow"); !changing {
		t.Fatal("not changing")
	}
	if _, changing := s.Changing("shop", "other"); changing {
		t.Error("another policy is changing")
	}
}

// While a policy and its bridge are both loaded, one call makes an event from
// each. They are one event, under the policy's name.
func TestABridgesEventsAreThePolicys(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	s := c.sentinel()
	s.begin("web-allow", "Protect", "alice")
	bridge := c.bridges()[0].GetName()
	now := time.Now()
	event := func(policy, action string) TetragonEvent {
		return TetragonEvent{NodeName: "m1", Namespace: "shop", Pod: "web-1", PolicyName: policy, Action: action, Function: "security_bprm_check"}
	}
	kept := func(policy, action, call string, at time.Time) (string, bool) {
		e := event(policy, action)
		drop := s.twin(&e, call, at)
		return e.PolicyName, !drop
	}
	// The bridge kills, the policy still only records: the kill is what happened.
	if name, ok := kept(bridge, "kill", "exec-1", now); !ok || name != "web-allow" {
		t.Errorf("the bridge's kill: kept %v, under %q", ok, name)
	}
	if _, ok := kept("web-allow", "monitor", "exec-1", now); ok {
		t.Error("the policy's event of the same call is listed too")
	}
	// The other way round, the kill is not lost to the event that came first.
	if _, ok := kept("web-allow", "monitor", "exec-2", now); !ok {
		t.Error("the policy's event was left out with nothing before it")
	}
	if name, ok := kept(bridge, "kill", "exec-2", now); !ok || name != "web-allow" {
		t.Errorf("a kill was left out for an event that only recorded: kept %v, under %q", ok, name)
	}
	// Two calls are two events, each once.
	n := 0
	for _, e := range [][2]string{{bridge, "kill"}, {bridge, "kill"}, {"web-allow", "kill"}, {"web-allow", "kill"}} {
		if _, ok := kept(e[0], e[1], "exec-3", now); ok {
			n++
		}
	}
	if n != 2 {
		t.Errorf("two calls seen by both: %d events, want 2", n)
	}
	// While the policy is loaded again only the bridge reports: all are kept.
	for i := range 3 {
		if _, ok := kept(bridge, "kill", "exec-4", now.Add(time.Duration(i)*3*time.Second)); !ok {
			t.Error("a call only the bridge saw was left out")
		}
	}
	// Another policy's events are not touched.
	if name, ok := kept("api-allow", "kill", "exec-1", now); !ok || name != "api-allow" {
		t.Errorf("another policy: kept %v, under %q", ok, name)
	}
	s.ended()
	if name, ok := kept("web-allow", "kill", "exec-9", now); !ok || name != "web-allow" {
		t.Errorf("after the change: kept %v, under %q", ok, name)
	}
}

// A policy for the whole cluster gets a bridge for the whole cluster.
func TestAClusterPolicyGetsAClusterBridge(t *testing.T) {
	p := allowlist("all-allow", "Post")
	p.Object["kind"] = "TracingPolicy"
	unstructured.RemoveNestedField(p.Object, "metadata", "namespace")
	c := newCluster(t, p)
	s := c.sentinel()
	if started, err := s.BeginModeSwitch(context.Background(), "all-allow", "", "Protect", "alice"); !started || err != nil {
		t.Fatal(started, err)
	}
	b := c.bridges()
	if len(b) != 1 || b[0].GetKind() != "TracingPolicy" || b[0].GetNamespace() != "" {
		t.Fatalf("bridges: %+v", b)
	}
	e := TetragonEvent{NodeName: "m1", Namespace: "shop", PolicyName: b[0].GetName(), Action: "kill"}
	if s.twin(&e, "exec-1", time.Now()) || e.PolicyName != "all-allow" {
		t.Errorf("its event: under %q", e.PolicyName)
	}
	if out := s.ended(); !out.Changed || out.Namespace != "" || modeOf(c.get("", "all-allow")) != "Protect" {
		t.Errorf("outcome: %+v", out)
	}
}

// A bridge has a name no policy had before, so an agent that lists it has
// loaded it: the policy is written without waiting for the agent to be idle,
// which the proof of a policy that was there before can need, and which takes
// ten seconds after any policy was removed, as the bridge of the change before
// this one was.
func TestABridgeIsLoadedWhereItIsListed(t *testing.T) {
	c := newCluster(t, allowlist("web-allow", "Post"))
	// And the agents are asked while there is a bridge, not when the last
	// answer is old.
	policyLoadTTL = time.Hour
	s := c.sentinel()
	names := map[string]bool{}
	for _, mode := range []string{"Protect", "Monitoring", "Protect"} {
		// No agent is idle for as long as the bridge is given to load.
		policyLoadUnload = time.Hour
		s.begin("web-allow", mode, "alice")
		names[c.bridges()[0].GetName()] = true
		s.until("the policy is written", func() bool { return modeOf(c.get("shop", "web-allow")) == mode })
		policyLoadUnload = 100 * time.Millisecond
		s.until("no bridge left", func() bool { return len(c.bridges()) == 0 })
	}
	if len(names) != 3 {
		t.Errorf("bridge names of three changes: %v", names)
	}
	for _, o := range s.outcomes {
		if !o.Changed || len(o.NotConfirmed) != 0 {
			t.Errorf("outcome: %+v", o)
		}
	}
}
