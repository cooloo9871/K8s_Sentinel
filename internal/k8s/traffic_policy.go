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

// TrafficSeen is one kept connection in one hour.
type TrafficSeen struct {
	Hour  time.Time
	Entry CiliumTopoEntry
}

// TrafficPolicy is a policy that selects the pods at one end of a connection,
// as far as the preview needs it. One whose selector cannot be worked out is
// taken to select them.
type TrafficPolicy struct {
	Name string
	// The directions it governs, and those it has deny rules for.
	Ingress, Egress         bool
	IngressDeny, EgressDeny bool
	// When it was made, and when it was last written.
	Created, Changed time.Time
	// Not the account's to see: it counts, and is not named.
	Hidden bool
}

// TrafficInput is everything a proposal is made from.
type TrafficInput struct {
	Namespace, Kind, Name string
	Now                   time.Time
	// The hours asked for, oldest first, what was seen in them, and what was
	// seen before them, which only says that a connection is not new.
	Hours   []TopoHour
	Seen    []TrafficSeen
	Earlier []TrafficSeen
	// The first hour anything was kept of. Zero: the first of Hours that was.
	HistoryFrom time.Time
	// The other workloads of the namespace the policy's selector selects pods
	// of, as "Kind/name", and the pods it selects that no workload owns, as
	// "namespace/pod". The policy governs their traffic as it does the
	// workload's own, so it is read with it.
	Also map[string]bool
	Pods map[string]bool
	// "namespace/Kind/name" to the labels that select a workload's pods. A
	// workload with none that last is there with no labels; one that is gone
	// is not there.
	Selectors  map[string]map[string]string
	LiveOwners map[string]Workload
	// The other workloads a workload's selector also selects pods of, by name.
	AlsoMatched func(workload string) []string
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
	// Whether the account may see a namespace, and whether there is any it
	// may not.
	Visible func(namespace string) bool
	Limited bool
	// The policies on the pods the new policy selects, and those on the pods
	// of a workload at the other end.
	Policies     []TrafficPolicy
	PeerPolicies func(workload string) []TrafficPolicy
}

// owns reports whether a pod at one end of a kept connection is one the new
// policy would select. owner is what the entry kept, "Kind/name"; without it a
// pod is one only if it still exists.
func (in TrafficInput) owns(namespace, pod, owner string) bool {
	if pod == "" || namespace != in.Namespace {
		return false
	}
	if owner == "" {
		w, ok := in.LiveOwners[namespace+"/"+pod]
		if !ok {
			return in.Pods[namespace+"/"+pod]
		}
		owner = w.Kind + "/" + w.Name
	}
	return owner == in.Kind+"/"+in.Name || in.Also[owner]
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
	// It was denied at some time, last then, by this policy where one that
	// was there at the time is known; and the last time it was seen it was
	// denied.
	Denied   bool       `json:"denied,omitempty"`
	DeniedAt *time.Time `json:"deniedAt,omitempty"`
	DeniedBy string     `json:"deniedBy,omitempty"`
	Blocked  bool       `json:"blocked,omitempty"`
	// First seen in the last day of a history longer than two.
	New bool `json:"new,omitempty"`
	// Seen in fewer than one hour in twenty.
	Rare bool `json:"rare,omitempty"`
	// The kubelet checking the pod, which no policy stops.
	Probe bool `json:"probe,omitempty"`
	// Why it has no rule, or what is wide about the one it has.
	Note string `json:"note,omitempty"`
	// The other workloads its rule also lets through: their pods have the
	// labels the rule selects by.
	AlsoMatches []string `json:"alsoMatches,omitempty"`
	// Why it cannot be said to stay allowed though a rule allows it: a policy
	// that can stop it was written after it was last seen getting through.
	// That is a policy with deny rules on the pods the new policy selects, or
	// any policy on the pods at the other end. DoubtUntouched is the same for
	// a direction the new policy leaves alone, where any policy on either end
	// counts.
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
	// "missing" (nothing was recorded), "part" (it stopped taking new
	// connections, or was written before owners were kept), "quiet" or
	// "traffic".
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
	key string
	// The workload at the other end, "namespace/Kind/name", where it is one.
	workload       string
	also           []string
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
	// An address pods are given and no pod is known at: a pod not yet known
	// when the flow came, or one since gone. A rule for the address would let
	// through whichever pod has it next, and an account limited to namespaces
	// is not shown the address of a pod that may be another's.
	if in.inPodCIDR(e.ip) && !isNode {
		if in.Limited {
			unknown = trafficClass{key: "podnet", peer: TrafficPeer{Kind: "Address", Name: "Pod network"}, note: "Unknown identity"}
		}
		address = unknown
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
	}
	return address
}

func (in TrafficInput) classifyPod(e trafficEnd) trafficClass {
	owner := e.owner
	if owner == "" {
		if w, ok := in.LiveOwners[e.ns+"/"+e.pod]; ok {
			owner = w.Kind + "/" + w.Name
		}
	}
	kind, name, ok := strings.Cut(owner, "/")
	workload := ""
	if ok {
		workload = e.ns + "/" + owner
	}
	// A namespace the account may not see: that there is traffic, and
	// nothing of whose. The one rule that names nothing is every peer.
	if in.Visible != nil && !in.Visible(e.ns) {
		return trafficClass{
			key:      "other",
			workload: workload,
			peer:     TrafficPeer{Kind: "Other", Name: "Other namespaces"},
			cilium:   []TrafficRule{{PeerKind: "entity", Entity: "cluster"}},
			native:   []TrafficRule{{PeerKind: "any"}},
			note:     "Any peer",
		}
	}
	if !ok {
		return trafficClass{key: "pod|" + e.ns + "/" + e.pod, peer: TrafficPeer{Kind: "Pod", Namespace: e.ns, Name: e.pod}, note: "Owner unknown"}
	}
	c := trafficClass{key: "workload|" + workload, workload: workload, peer: TrafficPeer{Kind: kind, Namespace: e.ns, Name: name}}
	selector, exists := in.Selectors[workload]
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
		c.cilium, c.native = []TrafficRule{rule}, []TrafficRule{rule}
		if in.AlsoMatched != nil {
			c.also = in.AlsoMatched(workload)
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

// The most rows a proposal has, and the most other ends it counts. A workload
// past the first has more peers than anyone reads, and is refused; past the
// second its connections are a count of at least that many.
const (
	trafficMaxRows = 5000
	trafficMaxEnds = 200000
)

type trafficBuilding struct {
	row                        TrafficRow
	class                      trafficClass
	hours                      map[time.Time]bool
	ends                       map[string]bool
	lastAllowed, lastDropped   time.Time
	deniedBy                   string
	probeOnly, anyPort, noRule bool
	// When each workload at the other end was last seen let through, and
	// whether the row was seen before the period.
	peers  map[string]time.Time
	before bool
}

// trafficProposer gathers kept connections into rows as they are read, so
// that none of them has to be kept.
type trafficProposer struct {
	in          TrafficInput
	start       time.Time
	spreadHours int
	buckets     int
	rows        map[string]*trafficBuilding
	pods        map[string]bool
	hourFlows   map[time.Time]int
	ends        int
	// More rows than trafficMaxRows were asked of it.
	over bool
}

// newTrafficProposer is for a period of so many hours from start.
func newTrafficProposer(in TrafficInput, start time.Time, hours int) *trafficProposer {
	p := &trafficProposer{in: in, start: start, spreadHours: 24,
		rows: map[string]*trafficBuilding{}, pods: map[string]bool{}, hourFlows: map[time.Time]int{}}
	if hours <= 24 {
		p.spreadHours = 1
	}
	p.buckets = (hours + p.spreadHours - 1) / p.spreadHours
	return p
}

// sides hands fn each direction in which the entry is the selected pods'
// traffic: both, between two of them.
func (p *trafficProposer) sides(e *CiliumTopoEntry, fn func(direction string, own, other trafficEnd)) bool {
	src := trafficEnd{ns: e.SrcNs, pod: e.SrcPod, ip: e.SrcIP, owner: e.SrcOwner, entity: e.SrcEntity, world: e.SrcIsWorld}
	dst := trafficEnd{ns: e.DstNs, pod: e.DstPod, ip: e.DstIP, owner: e.DstOwner, entity: e.DstEntity}
	counted := false
	if p.in.owns(src.ns, src.pod, src.owner) {
		fn("egress", src, dst)
		counted = true
	}
	if p.in.owns(dst.ns, dst.pod, dst.owner) {
		fn("ingress", dst, src)
		counted = true
	}
	return counted
}

// rowOf says which row a connection belongs to. DNS is one rule over both
// protocols: a name looked up over UDP is asked again over TCP when the answer
// is too long for it.
func (p *trafficProposer) rowOf(e *CiliumTopoEntry, direction string, other trafficEnd) (id, proto string, ports []TrafficPort, class trafficClass) {
	class = p.in.classify(other, direction, e.Port)
	proto, ports = e.Protocol, []TrafficPort{{Port: e.Port, Protocol: e.Protocol}}
	if e.Port == "53" && (e.Protocol == "UDP" || e.Protocol == "TCP") {
		proto, ports = "UDP+TCP", []TrafficPort{{Port: "53", Protocol: "UDP"}, {Port: "53", Protocol: "TCP"}}
	}
	return direction + "|" + class.key + "|" + e.Port + "|" + proto, proto, ports, class
}

// add takes one connection kept in an hour of the period.
func (p *trafficProposer) add(hour time.Time, e *CiliumTopoEntry) {
	counted := p.sides(e, func(direction string, own, other trafficEnd) {
		p.pods[own.id()] = true
		id, proto, ports, class := p.rowOf(e, direction, other)
		b := p.rows[id]
		if b == nil {
			if len(p.rows) >= trafficMaxRows {
				p.over = true
				return
			}
			b = &trafficBuilding{class: class, hours: map[time.Time]bool{}, ends: map[string]bool{}, peers: map[string]time.Time{}, probeOnly: true}
			b.row = TrafficRow{ID: id, Direction: direction, Peer: class.peer, Port: e.Port, Protocol: proto,
				Spread: make([]int, p.buckets), FirstSeen: hour, Note: class.note, AlsoMatches: class.also}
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
			p.rows[id] = b
		}
		b.hours[hour] = true
		if end := other.id(); !b.ends[end] && p.ends < trafficMaxEnds {
			b.ends[end] = true
			p.ends++
		}
		b.row.Flows += e.Count
		if i := int(hour.Sub(p.start)/time.Hour) / p.spreadHours; i >= 0 && i < p.buckets {
			b.row.Spread[i] += e.Count
		}
		if hour.Before(b.row.FirstSeen) {
			b.row.FirstSeen = hour
		}
		if e.LastSeen.After(b.row.LastSeen) {
			b.row.LastSeen = e.LastSeen
		}
		if e.Verdict == "dropped" {
			if !e.LastSeen.Before(b.lastDropped) {
				b.lastDropped, b.deniedBy = e.LastSeen, e.PolicyName
			}
		} else {
			if e.LastSeen.After(b.lastAllowed) {
				b.lastAllowed = e.LastSeen
			}
			if class.workload != "" && e.LastSeen.After(b.peers[class.workload]) {
				b.peers[class.workload] = e.LastSeen
			}
		}
		b.probeOnly = b.probeOnly && e.HealthProbe
	})
	if counted {
		p.hourFlows[hour] += e.Count
	}
}

// earlier takes one connection kept before the period: all it says is that a
// row of the period is not new.
func (p *trafficProposer) earlier(e *CiliumTopoEntry) {
	p.sides(e, func(direction string, _, other trafficEnd) {
		id, _, _, _ := p.rowOf(e, direction, other)
		if b := p.rows[id]; b != nil {
			b.before = true
		}
	})
}

func (p *trafficProposer) recent(b *trafficBuilding) bool {
	return !b.before && !b.row.FirstSeen.Before(p.in.Now.Add(-24*time.Hour).Truncate(time.Hour))
}

// unsettled is how many rows are first seen in the last day and have not been
// found before the period: while there are any, what was kept before it is
// worth reading.
func (p *trafficProposer) unsettled() int {
	n := 0
	for _, b := range p.rows {
		if p.recent(b) {
			n++
		}
	}
	return n
}

// doubt says why a row that was let through cannot be said to stay so: a
// policy that could stop it was written after it last got through.
func (p *trafficProposer) doubt(b *trafficBuilding) (ticked, untouched string) {
	if b.lastAllowed.IsZero() {
		return "", ""
	}
	name := func(pol TrafficPolicy) string {
		if pol.Hidden {
			return "a policy changed since"
		}
		return pol.Name + " changed since"
	}
	for _, pol := range p.in.Policies {
		governs, denies := pol.Ingress, pol.IngressDeny
		if b.row.Direction == "egress" {
			governs, denies = pol.Egress, pol.EgressDeny
		}
		if !governs || !pol.Changed.After(b.lastAllowed) {
			continue
		}
		// One that only allows cannot stop what the new policy allows.
		untouched = name(pol)
		if denies {
			ticked = name(pol)
		}
	}
	if p.in.PeerPolicies == nil {
		return ticked, untouched
	}
	// At the other end the new policy allows nothing: whatever was written
	// there since may have taken the connection away.
	for workload, last := range b.peers {
		for _, pol := range p.in.PeerPolicies(workload) {
			governs := pol.Egress
			if b.row.Direction == "egress" {
				governs = pol.Ingress
			}
			if governs && pol.Changed.After(last) {
				ticked, untouched = name(pol), name(pol)
			}
		}
	}
	return ticked, untouched
}

// deniedBy keeps, of the policies a denial was put down to, those known to
// have been there when it happened. The names are worked out a minute after
// the denial from the policies there are then, so one may be of a policy made
// since.
func (p *trafficProposer) deniedBy(b *trafficBuilding) string {
	known := func(name string) bool {
		ok := func(pol TrafficPolicy) bool {
			return pol.Name == name && !pol.Hidden && !pol.Created.After(b.lastDropped)
		}
		for _, pol := range p.in.Policies {
			if ok(pol) {
				return true
			}
		}
		if p.in.PeerPolicies != nil && b.class.workload != "" {
			for _, pol := range p.in.PeerPolicies(b.class.workload) {
				if ok(pol) {
					return true
				}
			}
		}
		return false
	}
	var kept []string
	for _, name := range strings.Split(b.deniedBy, ", ") {
		if name != "" && known(name) {
			kept = append(kept, name)
		}
	}
	return strings.Join(kept, ", ")
}

// finish turns what was gathered into the proposal. hours are those of the
// period, oldest first.
func (p *trafficProposer) finish(hours []TopoHour) TrafficProposal {
	in := p.in
	out := TrafficProposal{HoursTotal: len(hours), SpreadHours: p.spreadHours, Rows: []TrafficRow{}}

	// The hours, and how far back anything was recorded at all.
	earliest, recorded := in.HistoryFrom, 0
	for _, h := range hours {
		state := "quiet"
		switch {
		case !h.Recorded:
			state = "missing"
		case h.Full || h.Unowned:
			state = "part"
		case p.hourFlows[h.Hour] > 0:
			state = "traffic"
		}
		if h.Recorded {
			recorded++
			if earliest.IsZero() {
				earliest = h.Hour
			}
			if state != "part" {
				out.HoursRecorded++
			}
		}
		out.Hours = append(out.Hours, TrafficHour{Hour: h.Hour, State: state, Flows: p.hourFlows[h.Hour]})
	}
	longEnough := !earliest.IsZero() && in.Now.Sub(earliest) > 48*time.Hour

	peers := map[string]bool{}
	for _, b := range p.rows {
		r := b.row
		r.HoursSeen, r.Connections = len(b.hours), len(b.ends)
		r.Denied = !b.lastDropped.IsZero()
		r.Probe = b.probeOnly && !r.Denied
		if r.Probe {
			r.Cilium, r.Native, r.Note, r.AlsoMatches = nil, nil, "", nil
		} else {
			out.Connections += r.Connections
			peers[b.class.key] = true
		}
		if r.Denied {
			at := b.lastDropped
			r.DeniedAt, r.DeniedBy = &at, p.deniedBy(b)
		}
		r.Blocked = b.lastDropped.After(b.lastAllowed)
		r.New = longEnough && p.recent(b)
		r.Rare = recorded >= 24 && r.HoursSeen*20 < recorded
		r.Doubt, r.DoubtUntouched = p.doubt(b)
		// Denied once and let through for an hour since is let through; denied
		// within the hour may be denied again.
		steady := !r.Denied || b.lastAllowed.Sub(b.lastDropped) >= time.Hour
		wide := b.anyPort || b.class.note == "Any peer"
		r.Selected = !r.Probe && steady && !r.New && !wide && (len(r.Cilium) > 0 || len(r.Native) > 0)
		out.Rows = append(out.Rows, r)
	}
	out.Peers, out.Pods = len(peers), len(p.pods)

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

// ProposeFromTraffic turns what was seen into rows.
func ProposeFromTraffic(in TrafficInput) TrafficProposal {
	if len(in.Hours) == 0 {
		return TrafficProposal{SpreadHours: 24, Rows: []TrafficRow{}}
	}
	p := newTrafficProposer(in, in.Hours[0].Hour, len(in.Hours))
	for i := range in.Seen {
		p.add(in.Seen[i].Hour, &in.Seen[i].Entry)
	}
	for i := range in.Earlier {
		p.earlier(&in.Earlier[i].Entry)
	}
	return p.finish(in.Hours)
}
