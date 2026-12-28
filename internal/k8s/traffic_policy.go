package k8s

import (
	"net"
	"sort"
	"strings"
	"time"
)

// A network policy proposed from the connections a workload was seen to make.
//
// The history says who talked to whom and on which port. It is turned here
// into one row for each peer and port, with the rule that would allow it in
// each kind of policy, and what is known against taking it for normal. Nothing
// here reads the cluster: what it needs to know of it is handed in, so that
// every case can be tried in a test.
//
// The selectors come from the workloads as they are now, never from the flows:
// a flow's labels are one pod's, and include the ones that change with every
// rollout.

// TrafficSubject is the workload a policy is proposed for.
type TrafficSubject struct {
	Namespace, Kind, Name string
	// "namespace/pod" to what owns each pod that exists now, for the history
	// written before owners were kept.
	LiveOwners map[string]Workload
}

// Owns reports whether a pod at one end of a kept connection was the
// workload's. owner is what the entry kept, "Kind/name"; without it a pod is
// the workload's only if it still exists and is.
func (s TrafficSubject) Owns(namespace, pod, owner string) bool {
	if pod == "" || namespace != s.Namespace {
		return false
	}
	if owner == "" {
		w, ok := s.LiveOwners[namespace+"/"+pod]
		return ok && w.Kind == s.Kind && w.Name == s.Name
	}
	return owner == s.Kind+"/"+s.Name
}

// TrafficSeen is one kept connection in one hour.
type TrafficSeen struct {
	Hour  time.Time
	Entry CiliumTopoEntry
}

// TrafficPolicy is a policy already on the workload, as far as the preview
// needs it.
type TrafficPolicy struct {
	Name string
	// The directions it governs, and those it has deny rules for.
	Ingress, Egress         bool
	IngressDeny, EgressDeny bool
	// When it was last written.
	Changed time.Time
	// Not the account's to see: it counts, and is not named.
	Hidden bool
}

// TrafficInput is everything a proposal is made from.
type TrafficInput struct {
	Namespace, Kind, Name string
	Now                   time.Time
	// The hours asked for, oldest first, and what was seen in them with the
	// workload at either end.
	Hours []TopoHour
	Seen  []TrafficSeen
	// Cilium enforces here and the flows are Hubble's. Otherwise only a
	// native policy is proposed, and an end without a pod is its address.
	Cilium bool
	// "namespace/Kind/name" to the labels that select a workload's pods. A
	// workload with none that last is there with no labels; one that is gone
	// is not there.
	Selectors  map[string]map[string]string
	LiveOwners map[string]Workload
	// Node addresses, the ranges pods are given addresses from, and the API
	// server's endpoints as "address:port".
	Nodes      map[string]string
	PodCIDRs   []string
	APIServers map[string]bool
	// Names the internal network an address is in.
	Network func(addr string) string
	// How the workload is reachable from outside, to say beside traffic that
	// arrives from a node: "NodePort 30443".
	Exposed string
	// Whether the account may see a namespace.
	Visible  func(namespace string) bool
	Policies []TrafficPolicy
	// "namespace/Kind/name" to a native policy that governs what reaches that
	// workload. Only where Cilium does not enforce: the flows there say what
	// was tried, and not on every CNI what a policy dropped.
	Guards map[string]string
}

// guard names a policy that may be dropping a connection recorded as seen:
// one on the workload in that direction, or one on the workload it goes to.
// Nothing under Cilium, whose flows say what was dropped.
func (in TrafficInput) guard(c trafficClass, direction string) string {
	if in.Cilium {
		return ""
	}
	for _, p := range in.Policies {
		if (direction == "ingress" && p.Ingress) || (direction == "egress" && p.Egress) {
			if p.Hidden {
				return "a policy"
			}
			return p.Name
		}
	}
	if direction != "egress" {
		return ""
	}
	if c.peer.Kind == "Other" {
		return "a policy" // in a namespace out of the account's sight: not looked at
	}
	return in.Guards[strings.TrimPrefix(c.key, "workload|")]
}

// TrafficPort is a port of a rule.
type TrafficPort struct {
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
}

// TrafficRule is one rule as the network policy form holds it.
type TrafficRule struct {
	// "labels" | "entity" | "cidr" | "any"
	PeerKind  string            `json:"peerKind"`
	Labels    map[string]string `json:"labels,omitempty"`
	Namespace string            `json:"namespace,omitempty"`
	Entity    string            `json:"entity,omitempty"`
	CIDR      string            `json:"cidr,omitempty"`
	// None is every port.
	Ports []TrafficPort `json:"ports,omitempty"`
}

// TrafficPeer is the other end of a row.
type TrafficPeer struct {
	// A workload kind, or "Pod", "Entity", "CIDR", "Node", "Address", "Other".
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	// Its selector, the network an address is in, how a node comes to be a
	// source.
	Detail string `json:"detail,omitempty"`
}

// TrafficRow is one proposed rule and what it was proposed from.
type TrafficRow struct {
	ID        string      `json:"id"`
	Direction string      `json:"direction"` // "ingress" | "egress"
	Peer      TrafficPeer `json:"peer"`
	Port      string      `json:"port"`
	Protocol  string      `json:"protocol"`
	// Peer addresses and pods it stands for.
	Connections int `json:"connections"`
	Flows       int `json:"flows"`
	HoursSeen   int `json:"hoursSeen"`
	// Flows in each stretch of the period, oldest first: days, or hours when
	// the period is a day.
	Spread []int `json:"spread"`
	// The hour it is first in, and when it was last seen.
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	// It was denied at some time, by this policy where one is known; and the
	// last time it was seen it was denied.
	Denied   bool   `json:"denied,omitempty"`
	DeniedBy string `json:"deniedBy,omitempty"`
	Blocked  bool   `json:"blocked,omitempty"`
	// First seen in the last day of a history longer than two.
	New bool `json:"new,omitempty"`
	// Seen in fewer than one hour in twenty.
	Rare bool `json:"rare,omitempty"`
	// The kubelet checking the pod, which no policy stops.
	Probe bool `json:"probe,omitempty"`
	// Why it has no rule, or what is wide about the one it has.
	Note string `json:"note,omitempty"`
	// Why it cannot be said to stay allowed though a rule allows it: a policy
	// with deny rules changed since it was last seen, or, without Cilium, a
	// policy governs it and what that policy drops is not seen. DoubtUntouched
	// is the same for a direction the new policy leaves alone, where any
	// policy changed since counts.
	Doubt          string `json:"doubt,omitempty"`
	DoubtUntouched string `json:"doubtUntouched,omitempty"`
	// The rules that allow it in each kind of policy. None: that kind cannot
	// write it.
	Cilium []TrafficRule `json:"cilium,omitempty"`
	Native []TrafficRule `json:"native,omitempty"`
	// Ticked to begin with.
	Selected bool `json:"selected"`
}

// TrafficHour is one hour of the period.
type TrafficHour struct {
	Hour time.Time `json:"hour"`
	// "missing" (nothing was recorded), "full" (it stopped taking new
	// connections), "quiet" or "traffic".
	State string `json:"state"`
	Flows int    `json:"flows"`
}

// TrafficProposal is what the page is drawn from.
type TrafficProposal struct {
	Hours []TrafficHour `json:"hours"`
	// Hours recorded whole, of the hours asked for.
	HoursRecorded int `json:"hoursRecorded"`
	HoursTotal    int `json:"hoursTotal"`
	Connections   int `json:"connections"`
	Peers         int `json:"peers"`
	// Pods of the workload that were seen, the replaced ones among them.
	Pods int `json:"podsSeen"`
	// The hours of one entry of a row's Spread.
	SpreadHours int          `json:"spreadHours"`
	Rows        []TrafficRow `json:"rows"`
}

// The entities the form can write. One Cilium reports and this does not hold
// is listed and left for the operator.
var trafficEntities = map[string]bool{
	"world": true, "cluster": true, "host": true, "remote-node": true, "kube-apiserver": true,
	"ingress": true, "all": true, "init": true, "health": true, "unmanaged": true,
}

type trafficEnd struct {
	ns, pod, ip, owner, entity string
	world                      bool
}

func (e trafficEnd) id() string { return topoEndID(e.ns, e.pod, e.ip) }

// trafficClass is what a peer is and how each kind of policy names it, before
// the ports.
type trafficClass struct {
	key            string
	peer           TrafficPeer
	cilium, native []TrafficRule
	note           string
}

func hostCIDR(addr string) string {
	ip := net.ParseIP(addr)
	switch {
	case ip == nil:
		return ""
	case ip.To4() != nil:
		return ip.String() + "/32"
	}
	return ip.String() + "/128"
}

func (in TrafficInput) inPodCIDR(addr string) bool {
	ip := net.ParseIP(addr)
	for _, c := range in.PodCIDRs {
		if _, n, err := net.ParseCIDR(c); err == nil && ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func labelText(l map[string]string) string {
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		keys[i] = k + "=" + l[k]
	}
	return strings.Join(keys, ", ")
}

// classify says what the other end of a connection is. port is the
// destination port, which is how the API server is told from its node.
func (in TrafficInput) classify(e trafficEnd, direction, port string) trafficClass {
	if e.pod != "" {
		return in.classifyPod(e)
	}
	unknown := trafficClass{key: "addr|" + e.ip, peer: TrafficPeer{Kind: "Address", Name: e.ip}, note: "Unknown identity"}
	host := hostCIDR(e.ip)
	if host == "" {
		return unknown
	}
	address := trafficClass{
		key:    "cidr|" + host,
		peer:   TrafficPeer{Kind: "CIDR", Name: host},
		cilium: []TrafficRule{{PeerKind: "cidr", CIDR: host}},
		native: []TrafficRule{{PeerKind: "cidr", CIDR: host}},
	}
	if in.Network != nil {
		address.peer.Detail = in.Network(e.ip)
	}
	node, isNode := in.Nodes[e.ip]
	apiServer := direction == "egress" && in.APIServers[net.JoinHostPort(e.ip, port)]

	// A native CNI goes by the address, whatever is behind it.
	if !in.Cilium {
		address.cilium = nil
		switch {
		case apiServer:
			address.peer.Detail = "kube-apiserver"
		case isNode:
			address.peer.Detail = "node " + node
		}
		return address
	}

	// Cilium goes by the identity it gave the end, and a rule for an address
	// does not reach an end that has one of the cluster's.
	named := func(name string) trafficClass {
		c := trafficClass{key: "entity|" + name, peer: TrafficPeer{Kind: "Entity", Name: name}}
		if !trafficEntities[name] {
			c.note = "Unknown identity"
			return c
		}
		c.cilium = []TrafficRule{{PeerKind: "entity", Entity: name}}
		return c
	}
	entities := strings.Split(e.entity, ",")
	if e.entity == "" {
		entities = nil
		if e.world {
			entities = []string{"world"}
		}
	}
	has := func(name string) bool {
		for _, n := range entities {
			if n == name {
				return true
			}
		}
		return false
	}
	switch {
	case has("world"):
		// Through a NodePort the address is a node's and says nothing of who
		// it was: all of outside, or none of it.
		if direction == "ingress" && isNode {
			c := named("world")
			c.peer.Detail = in.Exposed
			c.native = []TrafficRule{{PeerKind: "cidr", CIDR: "0.0.0.0/0"}}
			return c
		}
		return address
	case len(entities) > 0:
		// The API server is named as itself where the pod connects to it;
		// coming in, it is the node it runs on.
		if direction == "egress" && has("kube-apiserver") {
			return named("kube-apiserver")
		}
		return named(entities[0])
	}
	// Kept before identities were: the address is all there is.
	switch {
	case apiServer:
		return named("kube-apiserver")
	case isNode:
		return trafficClass{
			key:    "node|" + node,
			peer:   TrafficPeer{Kind: "Node", Name: node},
			cilium: []TrafficRule{{PeerKind: "entity", Entity: "host"}, {PeerKind: "entity", Entity: "remote-node"}},
		}
	case in.inPodCIDR(e.ip):
		return unknown
	}
	return address
}

func (in TrafficInput) classifyPod(e trafficEnd) trafficClass {
	// A namespace the account may not see: that there is traffic, and
	// nothing of whose. The one rule that names nothing is every peer.
	if in.Visible != nil && !in.Visible(e.ns) {
		return trafficClass{
			key:    "other",
			peer:   TrafficPeer{Kind: "Other", Name: "Other namespaces"},
			cilium: []TrafficRule{{PeerKind: "entity", Entity: "cluster"}},
			native: []TrafficRule{{PeerKind: "any"}},
			note:   "Any peer",
		}
	}
	owner := e.owner
	if owner == "" {
		if w, ok := in.LiveOwners[e.ns+"/"+e.pod]; ok {
			owner = w.Kind + "/" + w.Name
		}
	}
	kind, name, ok := strings.Cut(owner, "/")
	if !ok {
		return trafficClass{key: "pod|" + e.ns + "/" + e.pod, peer: TrafficPeer{Kind: "Pod", Namespace: e.ns, Name: e.pod}, note: "Owner unknown"}
	}
	c := trafficClass{key: "workload|" + e.ns + "/" + owner, peer: TrafficPeer{Kind: kind, Namespace: e.ns, Name: name}}
	selector, exists := in.Selectors[e.ns+"/"+owner]
	switch {
	case !exists:
		c.note = "Gone"
	case len(selector) == 0:
		c.note = "No stable label"
	default:
		c.peer.Detail = labelText(selector)
		rule := TrafficRule{PeerKind: "labels", Labels: selector}
		if e.ns != in.Namespace {
			rule.Namespace = e.ns
		}
		c.native = []TrafficRule{rule}
		if in.Cilium {
			c.cilium = []TrafficRule{rule}
		}
	}
	return c
}

func withPorts(rules []TrafficRule, ports []TrafficPort) []TrafficRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]TrafficRule, len(rules))
	for i, r := range rules {
		r.Ports = ports
		out[i] = r
	}
	return out
}

// ProposeFromTraffic turns what was seen into rows.
func ProposeFromTraffic(in TrafficInput) TrafficProposal {
	subject := TrafficSubject{Namespace: in.Namespace, Kind: in.Kind, Name: in.Name, LiveOwners: in.LiveOwners}
	out := TrafficProposal{HoursTotal: len(in.Hours), SpreadHours: 24, Rows: []TrafficRow{}}
	if len(in.Hours) <= 24 {
		out.SpreadHours = 1
	}
	if len(in.Hours) == 0 {
		return out
	}
	start := in.Hours[0].Hour
	buckets := (len(in.Hours) + out.SpreadHours - 1) / out.SpreadHours
	hourFlows := map[time.Time]int{}

	type building struct {
		row                        TrafficRow
		class                      trafficClass
		hours                      map[time.Time]bool
		ends                       map[string]bool
		lastAllowed, lastDropped   time.Time
		probeOnly, anyPort, noRule bool
	}
	rows := map[string]*building{}
	pods := map[string]bool{}

	take := func(seen TrafficSeen, direction string, own, other trafficEnd) {
		e := seen.Entry
		pods[own.id()] = true
		class := in.classify(other, direction, e.Port)
		// DNS is one rule over both protocols: a name looked up over UDP is
		// asked again over TCP when the answer is too long for it.
		proto, ports := e.Protocol, []TrafficPort{{Port: e.Port, Protocol: e.Protocol}}
		if e.Port == "53" && (e.Protocol == "UDP" || e.Protocol == "TCP") {
			proto, ports = "UDP+TCP", []TrafficPort{{Port: "53", Protocol: "UDP"}, {Port: "53", Protocol: "TCP"}}
		}
		id := direction + "|" + class.key + "|" + e.Port + "|" + proto
		b := rows[id]
		if b == nil {
			b = &building{class: class, hours: map[time.Time]bool{}, ends: map[string]bool{}, probeOnly: true}
			b.row = TrafficRow{ID: id, Direction: direction, Peer: class.peer, Port: e.Port, Protocol: proto,
				Spread: make([]int, buckets), FirstSeen: seen.Hour, Note: class.note}
			switch {
			case strings.HasPrefix(e.Protocol, "ICMP"):
				// Neither form writes ICMP.
				b.noRule, b.row.Note = true, "ICMP"
			case e.Port == "dynamic":
				// The port itself was not kept, only that it was above 32767.
				b.anyPort, ports = true, nil
				if b.row.Note == "" {
					b.row.Note = "Any port"
				}
			}
			if !b.noRule {
				b.row.Cilium, b.row.Native = withPorts(class.cilium, ports), withPorts(class.native, ports)
			}
			rows[id] = b
		}
		b.hours[seen.Hour] = true
		b.ends[other.id()] = true
		b.row.Flows += e.Count
		if i := int(seen.Hour.Sub(start)/time.Hour) / out.SpreadHours; i >= 0 && i < buckets {
			b.row.Spread[i] += e.Count
		}
		if seen.Hour.Before(b.row.FirstSeen) {
			b.row.FirstSeen = seen.Hour
		}
		if e.LastSeen.After(b.row.LastSeen) {
			b.row.LastSeen = e.LastSeen
		}
		if e.Verdict == "dropped" {
			b.row.Denied = true
			if e.PolicyName != "" {
				b.row.DeniedBy = e.PolicyName
			}
			if e.LastSeen.After(b.lastDropped) {
				b.lastDropped = e.LastSeen
			}
		} else if e.LastSeen.After(b.lastAllowed) {
			b.lastAllowed = e.LastSeen
		}
		b.probeOnly = b.probeOnly && e.HealthProbe
	}

	for _, seen := range in.Seen {
		e := seen.Entry
		src := trafficEnd{ns: e.SrcNs, pod: e.SrcPod, ip: e.SrcIP, owner: e.SrcOwner, entity: e.SrcEntity, world: e.SrcIsWorld}
		dst := trafficEnd{ns: e.DstNs, pod: e.DstPod, ip: e.DstIP, owner: e.DstOwner, entity: e.DstEntity}
		counted := false
		if subject.Owns(src.ns, src.pod, src.owner) {
			take(seen, "egress", src, dst)
			counted = true
		}
		if subject.Owns(dst.ns, dst.pod, dst.owner) {
			take(seen, "ingress", dst, src)
			counted = true
		}
		if counted {
			hourFlows[seen.Hour] += e.Count
		}
	}

	// The hours, and how far back anything was recorded at all.
	var earliest time.Time
	for _, h := range in.Hours {
		state := "quiet"
		switch {
		case !h.Recorded:
			state = "missing"
		case h.Full:
			state = "full"
		case hourFlows[h.Hour] > 0:
			state = "traffic"
		}
		if h.Recorded {
			if earliest.IsZero() {
				earliest = h.Hour
			}
			if !h.Full {
				out.HoursRecorded++
			}
		}
		out.Hours = append(out.Hours, TrafficHour{Hour: h.Hour, State: state, Flows: hourFlows[h.Hour]})
	}
	longEnough := !earliest.IsZero() && in.Now.Sub(earliest) > 48*time.Hour
	recorded := 0
	for _, h := range in.Hours {
		if h.Recorded {
			recorded++
		}
	}

	peers := map[string]bool{}
	for _, b := range rows {
		r := b.row
		r.HoursSeen, r.Connections = len(b.hours), len(b.ends)
		r.Probe = b.probeOnly && !r.Denied
		if r.Probe {
			r.Cilium, r.Native, r.Note = nil, nil, ""
		} else {
			out.Connections += r.Connections
			peers[b.class.key] = true
		}
		r.Blocked = b.lastDropped.After(b.lastAllowed)
		r.New = longEnough && !r.FirstSeen.Before(in.Now.Add(-24*time.Hour).Truncate(time.Hour))
		r.Rare = recorded >= 24 && r.HoursSeen*20 < recorded
		for _, p := range in.Policies {
			governs, denies := p.Ingress, p.IngressDeny
			if r.Direction == "egress" {
				governs, denies = p.Egress, p.EgressDeny
			}
			if !governs || b.lastAllowed.IsZero() || !p.Changed.After(b.lastAllowed) {
				continue
			}
			name := p.Name
			if p.Hidden {
				name = "a policy"
			}
			r.DoubtUntouched = name + " changed since"
			if denies {
				r.Doubt = name + " changed since"
			}
		}
		if guard := in.guard(b.class, r.Direction); guard != "" && !b.lastAllowed.IsZero() {
			r.Doubt, r.DoubtUntouched = guard+" may block", guard+" may block"
		}
		wide := b.anyPort || b.class.note == "Any peer"
		r.Selected = !r.Probe && !r.Denied && !r.New && !wide && (len(r.Cilium) > 0 || len(r.Native) > 0)
		out.Rows = append(out.Rows, r)
	}
	out.Peers, out.Pods = len(peers), len(pods)

	rank := func(r TrafficRow) int {
		switch {
		case r.Probe:
			return 2
		case r.Selected:
			return 0
		}
		return 1
	}
	sort.Slice(out.Rows, func(i, j int) bool {
		a, b := out.Rows[i], out.Rows[j]
		if a.Direction != b.Direction {
			return a.Direction == "ingress"
		}
		if rank(a) != rank(b) {
			return rank(a) < rank(b)
		}
		if a.Flows != b.Flows {
			return a.Flows > b.Flows
		}
		return a.ID < b.ID
	})
	return out
}
