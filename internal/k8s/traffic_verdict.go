package k8s

import (
	"net"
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
}

func (e policyEnd) key() string {
	if !e.pod {
		return "-|" + e.ip + "|" + strings.Join(e.entities, ",")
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
	var sel metav1.LabelSelector
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &sel); err != nil {
		return maybe
	}
	set := labels.Set{}
	for k, v := range end.labels {
		set[k] = v
	}
	unknown, namespaced, byNamespaceLabel := false, false, false
	key := func(k string) (string, bool) {
		if !cilium {
			return k, true
		}
		k = strings.TrimPrefix(strings.TrimPrefix(k, "k8s:"), "any:")
		switch {
		case k == ciliumNamespaceLabel:
			namespaced = true
		case strings.HasPrefix(k, ciliumNamespaceLabels):
			byNamespaceLabel = true
		case k == ciliumAccountLabel:
		case strings.Contains(k, ":"), strings.HasPrefix(k, "io.cilium.k8s.policy."):
			return k, false
		}
		return k, true
	}
	if cilium {
		set[ciliumNamespaceLabel] = end.namespace
		for k, v := range t.namespaces[end.namespace] {
			set[ciliumNamespaceLabels+k] = v
		}
		if end.account != "" {
			set[ciliumAccountLabel] = end.account
		}
	}
	known := metav1.LabelSelector{MatchLabels: map[string]string{}}
	for k, v := range sel.MatchLabels {
		if name, ok := key(k); ok {
			known.MatchLabels[name] = v
		} else {
			unknown = true
		}
	}
	for _, e := range sel.MatchExpressions {
		if name, ok := key(e.Key); ok {
			e.Key = name
			known.MatchExpressions = append(known.MatchExpressions, e)
		} else {
			unknown = true
		}
	}
	matcher, err := metav1.LabelSelectorAsSelector(&known)
	if err != nil {
		return maybe
	}
	if !matcher.Matches(set) {
		return no
	}
	if within != "" && !namespaced && end.namespace != within {
		// Held to the policy's namespace; whether one that goes by a
		// namespace's labels is too has changed between versions of Cilium.
		if byNamespaceLabel {
			return maybe
		}
		return no
	}
	if unknown {
		return maybe
	}
	return yes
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
	raw, has, _ := unstructured.NestedMap(spec, field)
	if !has && p.kind != KindKubernetes {
		return no // a host policy: it selects nodes
	}
	return t.selectorMatches(p.kind != KindKubernetes, raw, "", end)
}

// policySpec is one spec of a policy that selects a pod, or may.
type policySpec struct {
	policy *clusterPolicy
	spec   map[string]interface{}
	sel    tri
}

// on finds the specs that select a pod, and those that may.
func (t *trafficPolicies) on(end policyEnd) []policySpec {
	key := end.key()
	if got, ok := t.onEnd[key]; ok {
		return got
	}
	var found []policySpec
	for i := range t.all {
		p := &t.all[i]
		for _, spec := range collectSpecs(p.item.Object) {
			if sel := t.selects(p, spec, end); sel != no {
				found = append(found, policySpec{p, spec, sel})
			}
		}
	}
	if t.onEnd == nil {
		t.onEnd = map[string][]policySpec{}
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
func (s policySpec) direction(ingress bool) (allow, deny []map[string]interface{}, defaultDeny bool) {
	name := "egress"
	if ingress {
		name = "ingress"
	}
	allow = ruleList(s.spec, name)
	if s.policy.kind == KindKubernetes {
		types, found, _ := unstructured.NestedStringSlice(s.spec, "policyTypes")
		if !found || len(types) == 0 {
			return allow, nil, ingress || len(allow) > 0
		}
		for _, t := range types {
			defaultDeny = defaultDeny || strings.EqualFold(t, name)
		}
		return allow, nil, defaultDeny
	}
	deny = ruleList(s.spec, name+"Deny")
	if set, found, _ := unstructured.NestedBool(s.spec, "enableDefaultDeny", name); found {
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
		// All of outside behind a node's address: which address is not known.
		return maybe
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
	var denies, mayDeny, governs, mayGovern []*clusterPolicy
	allowed := no
	for _, s := range t.on(side) {
		allow, deny, defaultDeny := s.direction(ingress)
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
	for _, proto := range strings.Split(protocol, "+") {
		for _, own := range selected {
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
