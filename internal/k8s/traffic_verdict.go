package k8s

import (
	"bytes"
	"net"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
)

// Whether a connection gets through the policies there are now.
//
// A proposal promises that a connection stays allowed. When a policy changed
// says little about that: a policy written long ago starts to stop a
// connection the day a label is put on a pod or on a namespace, and nothing
// dependable records when that was. So the promise is made from the cluster as
// it is: the policies of both kinds, the labels the pods at each end have now,
// their namespaces' labels and their service accounts. A rule is read for
// whether it reaches the other end, and the answer is yes, no, or maybe for
// anything this does not work out (a rule on HTTP, a name looked up in DNS, a
// label from another source). A connection is said to stay allowed only where
// every answer needed is a plain one.

type tri int

const (
	no tri = iota
	maybe
	yes
)

func both(a, b tri) tri {
	if a < b {
		return a
	}
	return b
}

func either(a, b tri) tri {
	if a > b {
		return a
	}
	return b
}

// policyEnd is one end of a connection as a policy sees it: a pod with its
// labels, or something that is no pod, with the identities Cilium gave it.
type policyEnd struct {
	pod       bool
	namespace string
	labels    map[string]string
	account   string
	// Of an end that is no pod: its address where it has one of its own, and
	// "world", "host", "remote-node", "kube-apiserver".
	ip       string
	entities []string
	// Where it has no address of its own, a node or the API server: every
	// address it can have.
	among []string
	// Its number among the ends of one proposal, once given: see known.
	id int
}

func (e policyEnd) key() string {
	if !e.pod {
		return "-|" + e.ip + "|" + strings.Join(e.entities, ",") + "|" + strings.Join(e.among, ",")
	}
	return e.namespace + "|" + e.account + "|" + labelText(e.labels)
}

// The labels Cilium gives every pod besides its own.
const (
	ciliumNamespaceLabel  = "io.kubernetes.pod.namespace"
	ciliumNamespaceLabels = "io.cilium.k8s.namespace.labels."
	ciliumAccountLabel    = "io.cilium.k8s.policy.serviceaccount"
)

// selectorMatches reports whether a label selector selects a pod. In a Cilium
// policy a key is written with where the label comes from, "k8s:app" or
// "any:app", and the namespace, the namespace's labels and the service account
// are selected by as if they were the pod's own. within is the namespace a
// selector is held to when it names none: a Cilium policy of a namespace
// reaches only that namespace's pods unless it says otherwise.
func (t *trafficPolicies) selectorMatches(cilium bool, raw map[string]interface{}, within string, end policyEnd) tri {
	if !end.pod {
		return no
	}
	sel := t.selector(cilium, raw)
	if sel.matcher == nil {
		return maybe
	}
	if !sel.matcher.Matches(endLabels{t, &end, cilium}) {
		return no
	}
	if within != "" && !sel.namespaced && end.namespace != within {
		// Held to the policy's namespace; whether one that goes by a
		// namespace's labels is too has changed between versions of Cilium.
		if sel.byNamespaceLabel {
			return maybe
		}
		return no
	}
	if sel.unknown {
		return maybe
	}
	return yes
}

// readSelector is a selector made ready to ask pods about: the part of it
// this can read, and what was noticed of the rest.
type readSelector struct {
	matcher                               labels.Selector // nil: not one this can read
	unknown, namespaced, byNamespaceLabel bool
}

// selector reads a selector once. The same one is asked about every pod, for
// every row, and is known by where it is in its policy.
func (t *trafficPolicies) selector(cilium bool, raw map[string]interface{}) *readSelector {
	at := selectorAt{cilium: cilium}
	if raw != nil {
		at.selector = reflect.ValueOf(raw).Pointer()
	}
	if got, ok := t.selectors[at]; ok {
		return got
	}
	out := &readSelector{}
	if t.selectors == nil {
		t.selectors = map[selectorAt]*readSelector{}
	}
	t.selectors[at] = out
	var sel metav1.LabelSelector
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &sel); err != nil {
		return out
	}
	key := func(k string) (string, bool) {
		if !cilium {
			return k, true
		}
		k = strings.TrimPrefix(strings.TrimPrefix(k, "k8s:"), "any:")
		switch {
		case k == ciliumNamespaceLabel:
			out.namespaced = true
		case strings.HasPrefix(k, ciliumNamespaceLabels):
			out.byNamespaceLabel = true
		case k == ciliumAccountLabel:
		case strings.Contains(k, ":"), strings.HasPrefix(k, "io.cilium.k8s.policy."):
			return k, false
		}
		return k, true
	}
	known := metav1.LabelSelector{MatchLabels: map[string]string{}}
	for k, v := range sel.MatchLabels {
		if name, ok := key(k); ok {
			known.MatchLabels[name] = v
		} else {
			out.unknown = true
		}
	}
	for _, e := range sel.MatchExpressions {
		if name, ok := key(e.Key); ok {
			e.Key = name
			known.MatchExpressions = append(known.MatchExpressions, e)
		} else {
			out.unknown = true
		}
	}
	if matcher, err := metav1.LabelSelectorAsSelector(&known); err == nil {
		out.matcher = matcher
	}
	return out
}

type selectorAt struct {
	selector uintptr
	cilium   bool
}

// endLabels is a pod's labels as a selector asks for them: its own and, in a
// Cilium policy, the namespace, the namespace's labels and the service
// account as if they were the pod's.
type endLabels struct {
	t      *trafficPolicies
	end    *policyEnd
	cilium bool
}

func (l endLabels) Lookup(label string) (string, bool) {
	if l.cilium {
		switch {
		case label == ciliumNamespaceLabel:
			return l.end.namespace, true
		case label == ciliumAccountLabel:
			return l.end.account, l.end.account != ""
		case strings.HasPrefix(label, ciliumNamespaceLabels):
			v, ok := l.t.namespaces[l.end.namespace][strings.TrimPrefix(label, ciliumNamespaceLabels)]
			return v, ok
		}
	}
	v, ok := l.end.labels[label]
	return v, ok
}

func (l endLabels) Has(label string) bool { _, ok := l.Lookup(label); return ok }

func (l endLabels) Get(label string) string { v, _ := l.Lookup(label); return v }

// endID numbers each kind of end, for keeping what was worked out of it.
func (t *trafficPolicies) endID(end policyEnd) int {
	if end.id > 0 {
		return end.id
	}
	key := end.key()
	id, ok := t.endIDs[key]
	if !ok {
		if t.endIDs == nil {
			t.endIDs = map[string]int{}
		}
		id = len(t.endIDs) + 1
		t.endIDs[key] = id
	}
	return id
}

// known gives each end its number once, so that it is not worked out from
// the labels every time the end is asked about.
func (t *trafficPolicies) known(ends []policyEnd) []policyEnd {
	for i := range ends {
		ends[i].id = t.endID(ends[i])
	}
	return ends
}

// selects reports whether a policy's own selector selects a pod.
func (t *trafficPolicies) selects(p *clusterPolicy, spec map[string]interface{}, end policyEnd) tri {
	if p.namespace != "" && p.namespace != end.namespace {
		return no
	}
	field := "endpointSelector"
	if p.kind == KindKubernetes {
		field = "podSelector"
	}
	// The selector itself, not a copy: what it said is kept by where it is.
	raw, has := spec[field].(map[string]interface{})
	if !has && p.kind != KindKubernetes {
		return no // a host policy: it selects nodes
	}
	return t.selectorMatches(p.kind != KindKubernetes, raw, "", end)
}

// policySpec is one spec of a policy that selects a pod, or may.
type policySpec struct {
	policy *clusterPolicy
	*readSpec
	sel tri
	// Why what is written is not known to be what is in force, where it is
	// not: "is not valid", "is not checked yet".
	unread string
}

// readSpec is a spec with its rules of each direction read out once: egress,
// ingress.
type readSpec struct {
	spec  map[string]interface{}
	rules [2]specRules
}

type specRules struct {
	allow, deny []map[string]interface{}
	defaultDeny bool
}

// on finds the specs that select a pod, and those that may.
func (t *trafficPolicies) on(end policyEnd) []policySpec {
	key := t.endID(end)
	if got, ok := t.onEnd[key]; ok {
		return got
	}
	var found []policySpec
	for i := range t.all {
		p := &t.all[i]
		switch p.loaded {
		case loadedNot:
			continue
		case loadedUnknown:
			// Some version of it is in force, and it is not this one: it
			// may select any pod it can reach.
			if end.pod && (p.namespace == "" || p.namespace == end.namespace) {
				found = append(found, policySpec{policy: p, sel: maybe, unread: p.unread})
			}
			continue
		}
		for _, spec := range p.eachSpec() {
			if sel := t.selects(p, spec.spec, end); sel != no {
				if p.loaded == loadedMaybe {
					sel = maybe
				}
				found = append(found, policySpec{policy: p, readSpec: spec, sel: sel})
			}
		}
	}
	if t.onEnd == nil {
		t.onEnd = map[int][]policySpec{}
	}
	t.onEnd[key] = found
	return found
}

func ruleList(spec map[string]interface{}, name string) []map[string]interface{} {
	raw, _, _ := unstructured.NestedSlice(spec, name)
	out := make([]map[string]interface{}, 0, len(raw))
	for _, r := range raw {
		m, _ := r.(map[string]interface{})
		out = append(out, m)
	}
	return out
}

// direction gives what one spec says of one direction: the rules that allow,
// the rules that deny, and whether everything else in that direction is denied.
func specDirection(kind string, spec map[string]interface{}, ingress bool) (allow, deny []map[string]interface{}, defaultDeny bool) {
	name := "egress"
	if ingress {
		name = "ingress"
	}
	allow = ruleList(spec, name)
	if kind == KindKubernetes {
		types, found, _ := unstructured.NestedStringSlice(spec, "policyTypes")
		if !found || len(types) == 0 {
			return allow, nil, ingress || len(allow) > 0
		}
		for _, t := range types {
			defaultDeny = defaultDeny || strings.EqualFold(t, name)
		}
		return allow, nil, defaultDeny
	}
	deny = ruleList(spec, name+"Deny")
	if set, found, _ := unstructured.NestedBool(spec, "enableDefaultDeny", name); found {
		return allow, deny, set
	}
	return allow, deny, len(allow)+len(deny) > 0
}

// cidrReaches reports whether an address rule reaches an end. It reaches no
// pod: Cilium goes by a pod's identity and not by its address.
func cidrReaches(cidr string, except []string, other policyEnd) tri {
	if other.pod {
		return no
	}
	if !strings.Contains(cidr, "/") {
		if ip := hostCIDR(cidr); ip != "" {
			cidr = ip
		}
	}
	_, block, err := net.ParseCIDR(cidr)
	if err != nil {
		return maybe
	}
	ip := net.ParseIP(other.ip)
	if ip == nil {
		// A node or the API server is reached by an address rule only if one
		// of its addresses is in the block. All of outside behind a node's
		// address: which address is not known.
		if len(other.among) == 0 {
			return maybe
		}
		for _, a := range other.among {
			if _, known, err := net.ParseCIDR(a); err == nil {
				if known.Contains(block.IP) || block.Contains(known.IP) {
					return maybe
				}
			} else if at := net.ParseIP(a); at == nil || block.Contains(at) {
				return maybe
			}
		}
		return no
	}
	if !block.Contains(ip) {
		return no
	}
	for _, x := range except {
		if _, out, err := net.ParseCIDR(x); err != nil {
			return maybe
		} else if out.Contains(ip) {
			return no
		}
	}
	// An address rule reaches what is outside the cluster; whether it reaches
	// a node depends on how Cilium was set up.
	for _, e := range other.entities {
		if e == "world" {
			return yes
		}
	}
	return maybe
}

// entityReaches reports whether one of Cilium's entities is the other end.
func entityReaches(name string, other policyEnd) tri {
	if name == "all" {
		return yes
	}
	if other.pod {
		switch name {
		case "cluster":
			return yes
		case "world", "world-ipv4", "world-ipv6", "host", "remote-node", "health", "init", "unmanaged", "ingress", "none":
			return no
		}
		return maybe
	}
	if len(other.entities) == 0 {
		return maybe
	}
	world := false
	for _, e := range other.entities {
		if e == name {
			return yes
		}
		world = world || e == "world"
	}
	switch name {
	case "cluster":
		if world {
			return no
		}
		return yes
	case "world-ipv4", "world-ipv6":
		if world {
			return maybe
		}
		return no
	case "world", "host", "remote-node", "kube-apiserver", "health", "init", "unmanaged", "ingress", "none":
		return no
	}
	return maybe
}

// portReaches reports whether a rule's port is the connection's. A connection
// whose port was not kept, only that it was above 32767, is reached by a port
// only as far as the port may be that high.
func portReaches(rulePort interface{}, endPort int64, ruleProto, port, proto string, cilium bool) tri {
	switch p := strings.ToUpper(ruleProto); {
	case p == "" && !cilium:
		if proto != "TCP" {
			return no
		}
	case p == "", p == "ANY":
	case p != proto:
		return no
	}
	var from int64
	switch v := rulePort.(type) {
	case nil:
	case int64:
		from = v
	case float64:
		from = int64(v)
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return maybe // a port by its name
		}
		from = n
	default:
		return maybe
	}
	if from == 0 {
		return yes
	}
	to := from
	if endPort > from {
		to = endPort
	}
	if port == "dynamic" {
		if to >= 32768 {
			return maybe
		}
		return no
	}
	n, err := strconv.ParseInt(port, 10, 64)
	if err != nil {
		return maybe
	}
	if n >= from && n <= to {
		return yes
	}
	return no
}

func isICMP(proto string) bool { return strings.HasPrefix(proto, "ICMP") }

// ciliumPorts reads a rule's toPorts.
func ciliumPorts(raw interface{}, has bool, port, proto string) tri {
	if !has {
		return yes
	}
	items, ok := raw.([]interface{})
	if !ok || len(items) == 0 {
		return maybe
	}
	if isICMP(proto) {
		return no
	}
	got := no
	for _, item := range items {
		m, _ := item.(map[string]interface{})
		ports, _ := m["ports"].([]interface{})
		reach := no
		for _, p := range ports {
			pm, _ := p.(map[string]interface{})
			end, _, _ := unstructured.NestedInt64(pm, "endPort")
			name, _ := pm["protocol"].(string)
			reach = either(reach, portReaches(pm["port"], end, name, port, proto, true))
		}
		// With anything beside the ports, HTTP rules or TLS, it is not every
		// connection to the port.
		if len(ports) == 0 {
			reach = maybe
		} else if len(m) > 1 {
			reach = both(reach, maybe)
		}
		got = either(got, reach)
	}
	return got
}

// reservedSelector reports whether a selector of pods may reach an end that
// is no pod. One that asks for a label of a pod does not; one that names an
// identity Cilium reserves may, and so may one that asks for nothing in a
// cluster-wide policy, which is everything.
func reservedSelector(sel map[string]interface{}, namespace string) tri {
	reserved := false
	asks := func(k string) bool {
		if strings.HasPrefix(k, "reserved:") || strings.HasPrefix(k, "any:") {
			reserved = true
			return false
		}
		return true
	}
	labels, _, _ := unstructured.NestedMap(sel, "matchLabels")
	for k := range labels {
		if asks(k) {
			return no
		}
	}
	exprs, _, _ := unstructured.NestedSlice(sel, "matchExpressions")
	for _, e := range exprs {
		m, _ := e.(map[string]interface{})
		k, _ := m["key"].(string)
		if op, _ := m["operator"].(string); (op == "In" || op == "Exists") && asks(k) {
			return no
		}
	}
	if namespace != "" && !reserved {
		return no
	}
	return maybe
}

// ciliumRule reports whether one rule of a Cilium policy reaches a connection
// with the other end, on a port. A rule with a part this does not work out
// may.
func (t *trafficPolicies) ciliumRule(rule map[string]interface{}, ingress bool, namespace string, other policyEnd, port, proto string) tri {
	prefix := "to"
	if ingress {
		prefix = "from"
	}
	peers, named := no, false
	for key, v := range rule {
		list, _ := v.([]interface{})
		switch key {
		case "toPorts":
			continue
		case prefix + "Endpoints", prefix + "Entities", prefix + "CIDR", prefix + "CIDRSet":
			if len(list) == 0 {
				return maybe
			}
			named = true
		default:
			return maybe
		}
		for _, item := range list {
			switch key {
			case prefix + "Endpoints":
				sel, _ := item.(map[string]interface{})
				if !other.pod {
					peers = either(peers, reservedSelector(sel, namespace))
					continue
				}
				peers = either(peers, t.selectorMatches(true, sel, namespace, other))
			case prefix + "Entities":
				name, _ := item.(string)
				peers = either(peers, entityReaches(name, other))
			case prefix + "CIDR":
				cidr, _ := item.(string)
				peers = either(peers, cidrReaches(cidr, nil, other))
			case prefix + "CIDRSet":
				set, _ := item.(map[string]interface{})
				cidr, has := set["cidr"].(string)
				except, _, _ := unstructured.NestedStringSlice(set, "except")
				if !has {
					peers = either(peers, maybe)
					continue
				}
				peers = either(peers, cidrReaches(cidr, except, other))
			}
		}
	}
	ports, hasPorts := rule["toPorts"]
	if !named {
		if !hasPorts {
			return maybe
		}
		peers = yes
	}
	return both(peers, ciliumPorts(ports, hasPorts, port, proto))
}

// nativeRule is the same for a rule of a Kubernetes NetworkPolicy.
func (t *trafficPolicies) nativeRule(rule map[string]interface{}, ingress bool, namespace string, other policyEnd, port, proto string) tri {
	side := "to"
	if ingress {
		side = "from"
	}
	for key := range rule {
		if key != side && key != "ports" {
			return maybe
		}
	}
	peers := yes
	if list, _ := rule[side].([]interface{}); len(list) > 0 {
		peers = no
		for _, item := range list {
			peer, _ := item.(map[string]interface{})
			if block, has := peer["ipBlock"].(map[string]interface{}); has {
				cidr, _ := block["cidr"].(string)
				except, _, _ := unstructured.NestedStringSlice(block, "except")
				peers = either(peers, cidrReaches(cidr, except, other))
				continue
			}
			if !other.pod {
				continue
			}
			reach := yes
			if ns, has := peer["namespaceSelector"].(map[string]interface{}); has {
				nsLabels := map[string]string{"kubernetes.io/metadata.name": other.namespace}
				for k, v := range t.namespaces[other.namespace] {
					nsLabels[k] = v
				}
				reach = t.selectorMatches(false, ns, "", policyEnd{pod: true, labels: nsLabels})
			} else if other.namespace != namespace {
				reach = no
			}
			if pods, has := peer["podSelector"].(map[string]interface{}); has {
				reach = both(reach, t.selectorMatches(false, pods, "", other))
			}
			peers = either(peers, reach)
		}
	}
	ports := yes
	if list, _ := rule["ports"].([]interface{}); len(list) > 0 {
		ports = no
		if isICMP(proto) {
			return no
		}
		for _, item := range list {
			pm, _ := item.(map[string]interface{})
			end, _, _ := unstructured.NestedInt64(pm, "endPort")
			name, _ := pm["protocol"].(string)
			ports = either(ports, portReaches(pm["port"], end, name, port, proto, false))
		}
	}
	return both(peers, ports)
}

// standing is how a connection stands with the policies on one of its ends.
type standing struct {
	allowed tri
	// The policies that stand against it, and what they do: "denies it",
	// "may deny it", "does not allow it", "may not allow it".
	against []*clusterPolicy
	how     string
	// Those that do not allow it either, where one that denies it is named.
	also []*clusterPolicy
}

// judge says whether the policies on side let a connection with other
// through, in one direction, one protocol. granted: a rule of the new policy
// allows it there, so only a rule that denies can stop it.
func (t *trafficPolicies) judge(side, other policyEnd, ingress bool, port, proto string, granted bool) standing {
	if !side.pod {
		return standing{allowed: yes}
	}
	var denies, mayDeny, governs, mayGovern, unread []*clusterPolicy
	allowed := no
	for _, s := range t.on(side) {
		if s.unread != "" {
			unread = append(unread, s.policy)
			continue
		}
		rules := s.rules[0]
		if ingress {
			rules = s.rules[1]
		}
		allow, deny, defaultDeny := rules.allow, rules.deny, rules.defaultDeny
		reach := func(rule map[string]interface{}) tri {
			if s.policy.kind == KindKubernetes {
				return both(s.sel, t.nativeRule(rule, ingress, s.policy.namespace, other, port, proto))
			}
			return both(s.sel, t.ciliumRule(rule, ingress, s.policy.namespace, other, port, proto))
		}
		for _, rule := range deny {
			switch reach(rule) {
			case yes:
				denies = append(denies, s.policy)
			case maybe:
				mayDeny = append(mayDeny, s.policy)
			}
		}
		for _, rule := range allow {
			allowed = either(allowed, reach(rule))
		}
		if defaultDeny {
			if s.sel == yes {
				governs = append(governs, s.policy)
			} else {
				mayGovern = append(mayGovern, s.policy)
			}
		}
	}
	var also []*clusterPolicy
	if allowed == no {
		also = governs
	}
	switch {
	case len(denies) > 0:
		return standing{no, denies, "denies it", also}
	case len(unread) > 0:
		return standing{maybe, unread, unread[0].unread, also}
	case len(mayDeny) > 0:
		return standing{maybe, mayDeny, "may deny it", also}
	case granted, len(governs)+len(mayGovern) == 0, allowed == yes:
		return standing{allowed: yes}
	case len(governs) == 0:
		return standing{allowed: maybe, against: mayGovern, how: "may not allow it"}
	case allowed == maybe:
		return standing{allowed: maybe, against: governs, how: "may not allow it"}
	}
	return standing{allowed: no, against: governs, how: "does not allow it"}
}

// How far what a policy says is what Cilium enforces. Cilium checks a policy
// when it is written and says so in the Valid condition of its status. One it
// rejects is not loaded, and where it was valid before, the version before
// stays in force (seen on Cilium 1.19.1), which nothing here can read.
const (
	loadedYes     = iota // as written
	loadedMaybe          // as written, or not at all
	loadedNot            // not at all
	loadedUnknown        // some version that is not this one, or this one
)

// policyLoaded reads that off a Cilium policy. settle is how long after a
// change Cilium is given to check it: until then the condition may still be
// that of the version before.
func policyLoaded(item *unstructured.Unstructured, now time.Time) (int, string) {
	const settle = time.Minute
	valid, since := "", time.Time{}
	conditions, _, _ := unstructured.NestedSlice(item.Object, "status", "conditions")
	for _, c := range conditions {
		m, _ := c.(map[string]interface{})
		if m["type"] == "Valid" {
			valid, _ = m["status"].(string)
			if at, ok := m["lastTransitionTime"].(string); ok {
				since, _ = time.Parse(time.RFC3339, at)
			}
		}
	}
	first := item.GetGeneration() <= 1
	switch {
	case first && valid == "True":
		return loadedYes, ""
	case first && valid == "False":
		return loadedNot, ""
	case first:
		return loadedMaybe, ""
	case valid == "False":
		return loadedUnknown, "is not valid"
	case valid != "True":
		return loadedUnknown, "is not checked yet"
	}
	var written time.Time
	for _, f := range item.GetManagedFields() {
		if f.Time != nil && f.Subresource == "" && f.FieldsV1 != nil && bytes.Contains(f.FieldsV1.Raw, []byte(`"f:spec`)) && f.Time.Time.After(written) {
			written = f.Time.Time
		}
	}
	if now.Sub(written) < settle && !since.After(written) {
		return loadedUnknown, "is not checked yet"
	}
	return loadedYes, ""
}

// verdictPairs is how many pairs of a selected pod and a pod at the other end
// one row is judged for.
const verdictPairs = 2500

func hasEntity(e policyEnd, name string) bool {
	for _, have := range e.entities {
		if have == name {
			return true
		}
	}
	return false
}

// selectorKeys notes every label a selector anywhere in a policy asks about.
func selectorKeys(v interface{}, keys map[string]bool) {
	switch x := v.(type) {
	case []interface{}:
		for _, item := range x {
			selectorKeys(item, keys)
		}
	case map[string]interface{}:
		for k, item := range x {
			switch k {
			case "matchLabels":
				labels, _ := item.(map[string]interface{})
				for name := range labels {
					keys[strings.TrimPrefix(strings.TrimPrefix(name, "k8s:"), "any:")] = true
				}
			case "matchExpressions":
				exprs, _ := item.([]interface{})
				for _, e := range exprs {
					m, _ := e.(map[string]interface{})
					if name, ok := m["key"].(string); ok {
						keys[strings.TrimPrefix(strings.TrimPrefix(name, "k8s:"), "any:")] = true
					}
				}
			default:
				selectorKeys(item, keys)
			}
		}
	}
}

// asked leaves of a pod's labels those some policy asks about. A label no
// selector names (a StatefulSet's pod name, a template hash) cannot make one
// pod's answer differ from another's, so pods that differ only in those are
// judged once.
func (t *trafficPolicies) asked(labels map[string]string) map[string]string {
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		if t.keys[k] {
			out[k] = v
		}
	}
	return out
}

// TrafficPeerRef says what is at the other end of a connection, for asking
// whether the policies let it through: a workload as "namespace/Kind/name", a
// pod nothing owns as "namespace/pod", or what is no pod by the identities
// Cilium gave it and, where it has one of its own, its address.
type TrafficPeerRef struct {
	Workload, Pod, Entity, IP string
}

// TrafficVerdict is whether a connection can be shown to get through the
// policies there are now. Ticked is why not where a rule of the new policy
// allows it, Untouched why not where the new policy leaves its direction
// alone; empty is shown to get through. Against names the policies that stand
// against it, with when each was made.
type TrafficVerdict struct {
	Ticked, Untouched string
	Against           map[string]time.Time
}

// verdict judges a connection between each of the selected pods and each of
// the pods at the other end, at both ends. One it cannot place is not shown to
// get through.
func (t *trafficPolicies) verdict(selected, others []policyEnd, direction, port, protocol string) TrafficVerdict {
	if len(selected) == 0 || len(others) == 0 {
		return TrafficVerdict{Ticked: "Peer not running", Untouched: "Peer not running"}
	}
	// Pods that no policy tells apart are one question, so this many pairs is
	// hundreds of pods a policy selects one by one at each end. Judging them
	// all is not worth what it costs: the row is not shown to get through.
	if len(selected)*len(others) > verdictPairs || (t.stop != nil && t.stop()) {
		return TrafficVerdict{Ticked: "Too many pods to check", Untouched: "Too many pods to check"}
	}
	out := TrafficVerdict{Against: map[string]time.Time{}}
	worst := [2]tri{yes, yes}
	note := func(i int, s standing, text *string) {
		if s.allowed >= worst[i] {
			return
		}
		worst[i] = s.allowed
		sort.Slice(s.against, func(a, b int) bool { return s.against[a].Name < s.against[b].Name })
		name := "a policy"
		for _, p := range s.against {
			if !p.Hidden {
				name = p.Name
				break
			}
		}
		*text = name + " " + s.how
	}
	ingress := direction == "ingress"
	// A policy of the nodes' own firewall is not read: what it does to a
	// connection that ends at a node, or comes in through one, is not known.
	if len(t.hosts) > 0 {
		for _, other := range others {
			if !other.pod && (other.ip == "" || len(other.entities) == 0 || !hasEntity(other, "world")) {
				unread := standing{allowed: maybe, against: append([]*clusterPolicy{}, t.hosts...), how: "may deny it"}
				note(0, unread, &out.Ticked)
				note(1, unread, &out.Untouched)
				for _, p := range t.hosts {
					if !p.Hidden {
						out.Against[p.Name] = p.Created
					}
				}
				break
			}
		}
	}
	for _, proto := range strings.Split(protocol, "+") {
		for _, own := range selected {
			if t.stop != nil && t.stop() {
				return TrafficVerdict{Ticked: "Too many pods to check", Untouched: "Too many pods to check"}
			}
			for _, other := range others {
				far := t.judge(other, own, !ingress, port, proto, false)
				for i, near := range []standing{t.judge(own, other, ingress, port, proto, true), t.judge(own, other, ingress, port, proto, false)} {
					text := &out.Ticked
					if i == 1 {
						text = &out.Untouched
					}
					note(i, near, text)
					note(i, far, text)
					if i == 1 {
						for _, s := range []standing{near, far} {
							for _, p := range append(s.against, s.also...) {
								if !p.Hidden {
									out.Against[p.Name] = p.Created
								}
							}
						}
					}
				}
			}
		}
	}
	return out
}
