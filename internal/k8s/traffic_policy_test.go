package k8s

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

var trafficNow = time.Date(2026, 12, 28, 14, 30, 0, 0, time.UTC)

// A week of recorded hours ending at trafficNow.
func trafficWeek() []TopoHour {
	var hours []TopoHour
	for h := trafficNow.Add(-7 * 24 * time.Hour).Truncate(time.Hour); !h.After(trafficNow); h = h.Add(time.Hour) {
		hours = append(hours, TopoHour{Hour: h, Recorded: true})
	}
	return hours
}

func trafficInput(cilium bool, seen ...TrafficSeen) TrafficInput {
	return TrafficInput{
		Namespace: "shop", Kind: "Deployment", Name: "checkout",
		Now: trafficNow, Hours: trafficWeek(), Seen: seen, Cilium: cilium,
		Selectors: map[string]map[string]string{
			"shop/Deployment/checkout":       {"app": "checkout"},
			"shop/Deployment/frontend":       {"app": "frontend"},
			"shop/StatefulSet/orders-db":     {"app": "orders-db"},
			"kube-system/Deployment/coredns": {"k8s-app": "kube-dns"},
			"batch/Job/report":               {},
		},
		Nodes:      map[string]string{"10.89.0.48": "cp", "10.89.0.49": "worker", "10.244.1.202": "worker"},
		PodCIDRs:   []string{"10.244.0.0/16"},
		APIServers: map[string]bool{"10.89.0.48:6443": true},
		Network: func(addr string) string {
			if addr == "203.0.113.24" {
				return "billing-dc"
			}
			return ""
		},
		Visible: func(string) bool { return true },
	}
}

// One entry seen in every hour of the last week, the checkout pod at one end.
type seenOpt func(*CiliumTopoEntry)

func egress(opts ...seenOpt) CiliumTopoEntry {
	e := CiliumTopoEntry{SrcNs: "shop", SrcPod: "checkout-7c9-x", SrcOwner: "Deployment/checkout", Protocol: "TCP", Port: "8080", Verdict: "allowed", Count: 1}
	for _, o := range opts {
		o(&e)
	}
	return e
}

func ingress(opts ...seenOpt) CiliumTopoEntry {
	e := CiliumTopoEntry{DstNs: "shop", DstPod: "checkout-7c9-x", DstOwner: "Deployment/checkout", Protocol: "TCP", Port: "8080", Verdict: "allowed", Count: 1}
	for _, o := range opts {
		o(&e)
	}
	return e
}

func toPod(ns, pod, owner string) seenOpt {
	return func(e *CiliumTopoEntry) { e.DstNs, e.DstPod, e.DstOwner = ns, pod, owner }
}
func fromPod(ns, pod, owner string) seenOpt {
	return func(e *CiliumTopoEntry) { e.SrcNs, e.SrcPod, e.SrcOwner = ns, pod, owner }
}
func toAddr(ip, entity string) seenOpt {
	return func(e *CiliumTopoEntry) { e.DstIP, e.DstEntity = ip, entity }
}
func fromAddr(ip, entity string) seenOpt {
	return func(e *CiliumTopoEntry) { e.SrcIP, e.SrcEntity = ip, entity }
}
func port(p, proto string) seenOpt {
	return func(e *CiliumTopoEntry) { e.Port, e.Protocol = p, proto }
}
func verdict(v, policy string) seenOpt {
	return func(e *CiliumTopoEntry) { e.Verdict, e.PolicyName = v, policy }
}

// at puts an entry in the hours that many hours back from now.
func at(e CiliumTopoEntry, hoursAgo ...int) []TrafficSeen {
	var out []TrafficSeen
	for _, ago := range hoursAgo {
		kept := e
		kept.LastSeen = trafficNow.Add(-time.Duration(ago) * time.Hour)
		out = append(out, TrafficSeen{Hour: kept.LastSeen.Truncate(time.Hour), Entry: kept})
	}
	return out
}

// Often enough, and long enough ago, to be neither rare nor new.
var steady = []int{1, 20, 40, 60, 80, 100, 110, 120, 130, 140, 150}

func byLabels(l map[string]string, ns string, ports ...TrafficPort) []TrafficRule {
	return []TrafficRule{{PeerKind: "labels", Labels: l, Namespace: ns, Ports: ports}}
}
func entity(name string, ports ...TrafficPort) TrafficRule {
	return TrafficRule{PeerKind: "entity", Entity: name, Ports: ports}
}
func cidr(c string, ports ...TrafficPort) []TrafficRule {
	return []TrafficRule{{PeerKind: "cidr", CIDR: c, Ports: ports}}
}

var tcp8080 = TrafficPort{Port: "8080", Protocol: "TCP"}

// Every case of the design's table: what one kind of connection is proposed
// as, in each kind of policy.
func TestTrafficRowsAreWrittenAsTheRulesThatAllowThem(t *testing.T) {
	tcp6443 := TrafficPort{Port: "6443", Protocol: "TCP"}
	tcp443 := TrafficPort{Port: "443", Protocol: "TCP"}
	cases := []struct {
		name   string
		cilium bool
		entry  CiliumTopoEntry
		// What the one row is.
		direction, peerKind, peerNs, peerName, note string
		ciliumRules, nativeRules                    []TrafficRule
		selected                                    bool
	}{
		{
			name: "a workload in the same namespace", cilium: true,
			entry:     ingress(fromPod("shop", "frontend-5d-a", "Deployment/frontend")),
			direction: "ingress", peerKind: "Deployment", peerNs: "shop", peerName: "frontend",
			ciliumRules: byLabels(map[string]string{"app": "frontend"}, "", tcp8080),
			nativeRules: byLabels(map[string]string{"app": "frontend"}, "", tcp8080),
			selected:    true,
		},
		{
			name: "a workload in another namespace", cilium: true,
			entry:     egress(toPod("kube-system", "coredns-1", "Deployment/coredns"), port("9153", "TCP")),
			direction: "egress", peerKind: "Deployment", peerNs: "kube-system", peerName: "coredns",
			ciliumRules: byLabels(map[string]string{"k8s-app": "kube-dns"}, "kube-system", TrafficPort{Port: "9153", Protocol: "TCP"}),
			nativeRules: byLabels(map[string]string{"k8s-app": "kube-dns"}, "kube-system", TrafficPort{Port: "9153", Protocol: "TCP"}),
			selected:    true,
		},
		{
			name: "DNS seen over UDP is allowed over TCP too", cilium: true,
			entry:     egress(toPod("kube-system", "coredns-1", "Deployment/coredns"), port("53", "UDP")),
			direction: "egress", peerKind: "Deployment", peerNs: "kube-system", peerName: "coredns",
			ciliumRules: byLabels(map[string]string{"k8s-app": "kube-dns"}, "kube-system", TrafficPort{Port: "53", Protocol: "UDP"}, TrafficPort{Port: "53", Protocol: "TCP"}),
			nativeRules: byLabels(map[string]string{"k8s-app": "kube-dns"}, "kube-system", TrafficPort{Port: "53", Protocol: "UDP"}, TrafficPort{Port: "53", Protocol: "TCP"}),
			selected:    true,
		},
		{
			name: "an address outside the cluster", cilium: true,
			entry:     egress(toAddr("203.0.113.24", "world"), port("443", "TCP")),
			direction: "egress", peerKind: "CIDR", peerName: "203.0.113.24/32",
			ciliumRules: cidr("203.0.113.24/32", tcp443), nativeRules: cidr("203.0.113.24/32", tcp443),
			selected: true,
		},
		{
			name: "an IPv6 address outside the cluster", cilium: true,
			entry:     egress(toAddr("2001:db8::1", "world"), port("443", "TCP")),
			direction: "egress", peerKind: "CIDR", peerName: "2001:db8::1/128",
			ciliumRules: cidr("2001:db8::1/128", tcp443), nativeRules: cidr("2001:db8::1/128", tcp443),
			selected: true,
		},
		{
			name: "the API server, which a native policy cannot name on Cilium", cilium: true,
			entry:     egress(toAddr("10.89.0.48", "remote-node,kube-apiserver"), port("6443", "TCP")),
			direction: "egress", peerKind: "Entity", peerName: "kube-apiserver",
			ciliumRules: []TrafficRule{entity("kube-apiserver", tcp6443)},
			selected:    true,
		},
		{
			name: "the API server coming in is the node it runs on", cilium: true,
			entry:     ingress(fromAddr("10.89.0.48", "remote-node,kube-apiserver")),
			direction: "ingress", peerKind: "Entity", peerName: "remote-node",
			ciliumRules: []TrafficRule{entity("remote-node", tcp8080)},
			selected:    true,
		},
		{
			name: "the pod's own node", cilium: true,
			entry:     egress(toAddr("10.89.0.49", "host"), port("10250", "TCP")),
			direction: "egress", peerKind: "Entity", peerName: "host",
			ciliumRules: []TrafficRule{entity("host", TrafficPort{Port: "10250", Protocol: "TCP"})},
			selected:    true,
		},
		{
			name: "from outside through a NodePort, its address replaced by a node's", cilium: true,
			entry:     ingress(fromAddr("10.244.1.202", "world")),
			direction: "ingress", peerKind: "Entity", peerName: "world",
			ciliumRules: []TrafficRule{entity("world", tcp8080)},
			nativeRules: cidr("0.0.0.0/0", tcp8080),
			selected:    true,
		},
		{
			name: "from outside with its own address", cilium: true,
			entry:     ingress(fromAddr("198.51.100.7", "world")),
			direction: "ingress", peerKind: "CIDR", peerName: "198.51.100.7/32",
			ciliumRules: cidr("198.51.100.7/32", tcp8080), nativeRules: cidr("198.51.100.7/32", tcp8080),
			selected: true,
		},
		{
			name: "from outside, kept before identities were: only the world flag says so", cilium: true,
			entry:     ingress(fromAddr("10.244.1.202", ""), func(e *CiliumTopoEntry) { e.SrcIsWorld = true }),
			direction: "ingress", peerKind: "Entity", peerName: "world",
			ciliumRules: []TrafficRule{entity("world", tcp8080)},
			nativeRules: cidr("0.0.0.0/0", tcp8080),
			selected:    true,
		},
		{
			name: "a node, kept before identities were, may be either kind of node", cilium: true,
			entry:     ingress(fromAddr("10.89.0.49", "")),
			direction: "ingress", peerKind: "Node", peerName: "worker",
			ciliumRules: []TrafficRule{entity("host", tcp8080), entity("remote-node", tcp8080)},
			selected:    true,
		},
		{
			name: "the API server by its address, kept before identities were", cilium: true,
			entry:     egress(toAddr("10.89.0.48", ""), port("6443", "TCP")),
			direction: "egress", peerKind: "Entity", peerName: "kube-apiserver",
			ciliumRules: []TrafficRule{entity("kube-apiserver", tcp6443)},
			selected:    true,
		},
		{
			name: "an address among the pods' that is no pod and has no identity", cilium: true,
			entry:     egress(toAddr("10.244.3.9", "")),
			direction: "egress", peerKind: "Address", peerName: "10.244.3.9", note: "Unknown identity",
		},
		{
			name: "an identity the form has no entity for", cilium: true,
			entry:     egress(toAddr("10.244.3.9", "unknown")),
			direction: "egress", peerKind: "Entity", peerName: "unknown", note: "Unknown identity",
		},
		{
			name: "what is not an address at all", cilium: true,
			entry:     egress(toAddr("1.2.3.4/0\nevil: true", "world")),
			direction: "egress", peerKind: "Address", peerName: "1.2.3.4/0\nevil: true", note: "Unknown identity",
		},
		{
			name:      "native CNI: the API server is its address",
			entry:     egress(toAddr("10.89.0.48", ""), port("6443", "TCP")),
			direction: "egress", peerKind: "CIDR", peerName: "10.89.0.48/32",
			nativeRules: cidr("10.89.0.48/32", tcp6443),
			selected:    true,
		},
		{
			name:      "native CNI: a node is its address",
			entry:     ingress(fromAddr("10.89.0.49", "")),
			direction: "ingress", peerKind: "CIDR", peerName: "10.89.0.49/32",
			nativeRules: cidr("10.89.0.49/32", tcp8080),
			selected:    true,
		},
		{
			name:      "native CNI: a workload",
			entry:     egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db"), port("5432", "TCP")),
			direction: "egress", peerKind: "StatefulSet", peerNs: "shop", peerName: "orders-db",
			nativeRules: byLabels(map[string]string{"app": "orders-db"}, "", TrafficPort{Port: "5432", Protocol: "TCP"}),
			selected:    true,
		},
		{
			name: "a Job with no label of its own", cilium: true,
			entry:     ingress(fromPod("batch", "report-28912-x", "Job/report")),
			direction: "ingress", peerKind: "Job", peerNs: "batch", peerName: "report", note: "No stable label",
		},
		{
			name: "a workload that is gone", cilium: true,
			entry:     ingress(fromPod("shop", "old-1", "Deployment/old")),
			direction: "ingress", peerKind: "Deployment", peerNs: "shop", peerName: "old", note: "Gone",
		},
		{
			name: "a pod nothing is known to own", cilium: true,
			entry:     ingress(fromPod("shop", "debug-shell", "")),
			direction: "ingress", peerKind: "Pod", peerNs: "shop", peerName: "debug-shell", note: "Owner unknown",
		},
		{
			name: "a port above 32767 is not kept, so only every port can be allowed", cilium: true,
			entry:     egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db"), port("dynamic", "TCP")),
			direction: "egress", peerKind: "StatefulSet", peerNs: "shop", peerName: "orders-db", note: "Any port",
			ciliumRules: byLabels(map[string]string{"app": "orders-db"}, ""),
			nativeRules: byLabels(map[string]string{"app": "orders-db"}, ""),
		},
		{
			name: "ICMP is listed and not written", cilium: true,
			entry:     egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db"), port("", "ICMPv4")),
			direction: "egress", peerKind: "StatefulSet", peerNs: "shop", peerName: "orders-db", note: "ICMP",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ProposeFromTraffic(trafficInput(c.cilium, at(c.entry, steady...)...))
			if len(got.Rows) != 1 {
				t.Fatalf("%d rows, want 1: %+v", len(got.Rows), got.Rows)
			}
			r := got.Rows[0]
			if r.Direction != c.direction || r.Peer.Kind != c.peerKind || r.Peer.Namespace != c.peerNs || r.Peer.Name != c.peerName {
				t.Errorf("row is %s %s %s/%s, want %s %s %s/%s", r.Direction, r.Peer.Kind, r.Peer.Namespace, r.Peer.Name,
					c.direction, c.peerKind, c.peerNs, c.peerName)
			}
			if r.Note != c.note {
				t.Errorf("note %q, want %q", r.Note, c.note)
			}
			if !reflect.DeepEqual(r.Cilium, c.ciliumRules) {
				t.Errorf("Cilium rules\n got %+v\nwant %+v", r.Cilium, c.ciliumRules)
			}
			if !reflect.DeepEqual(r.Native, c.nativeRules) {
				t.Errorf("native rules\n got %+v\nwant %+v", r.Native, c.nativeRules)
			}
			if r.Selected != c.selected {
				t.Errorf("selected %v, want %v", r.Selected, c.selected)
			}
			if r.Flows != len(steady) || r.HoursSeen != len(steady) {
				t.Errorf("flows %d in %d hours, want %d in %d", r.Flows, r.HoursSeen, len(steady), len(steady))
			}
		})
	}
}

func rowsBy(p TrafficProposal) map[string]TrafficRow {
	out := map[string]TrafficRow{}
	for _, r := range p.Rows {
		out[r.Direction+" "+r.Peer.Name+" "+r.Port] = r
	}
	return out
}

// Rare traffic is a backup or a schedule, and leaving it out is what breaks
// things. Traffic that was denied, or that nobody had seen until today, is not
// learnt as normal.
func TestTrafficDefaultsTickRareAndLeaveDeniedAndNew(t *testing.T) {
	db := toPod("shop", "orders-db-0", "StatefulSet/orders-db")
	var seen []TrafficSeen
	seen = append(seen, at(egress(db, port("5432", "TCP")), steady...)...)
	seen = append(seen, at(egress(db, port("9000", "TCP")), 100, 101)...)                              // rare
	seen = append(seen, at(egress(db, port("4444", "TCP")), 2, 1)...)                                  // new
	seen = append(seen, at(egress(db, port("8443", "TCP"), verdict("dropped", "shop-egress")), 50)...) // denied
	seen = append(seen, at(egress(db, port("7000", "TCP")), 90)...)
	seen = append(seen, at(egress(db, port("7000", "TCP"), verdict("dropped", "")), 80)...) // denied since
	seen = append(seen, at(egress(db, port("7001", "TCP"), verdict("dropped", "")), 90)...)
	seen = append(seen, at(egress(db, port("7001", "TCP")), 80)...) // denied once, through since

	rows := rowsBy(ProposeFromTraffic(trafficInput(true, seen...)))
	check := func(key string, selected, rare, isNew, denied, blocked bool) {
		t.Helper()
		r, ok := rows[key]
		if !ok {
			t.Fatalf("no row %q in %v", key, rows)
		}
		if r.Selected != selected || r.Rare != rare || r.New != isNew || r.Denied != denied || r.Blocked != blocked {
			t.Errorf("%s: selected=%v rare=%v new=%v denied=%v blocked=%v, want %v %v %v %v %v",
				key, r.Selected, r.Rare, r.New, r.Denied, r.Blocked, selected, rare, isNew, denied, blocked)
		}
	}
	check("egress orders-db 5432", true, false, false, false, false)
	check("egress orders-db 9000", true, true, false, false, false)
	check("egress orders-db 4444", false, true, true, false, false)
	check("egress orders-db 8443", false, true, false, true, true)
	check("egress orders-db 7000", false, true, false, true, true)
	check("egress orders-db 7001", false, true, false, true, false)
	if got := rows["egress orders-db 8443"].DeniedBy; got != "shop-egress" {
		t.Errorf("denied by %q, want shop-egress", got)
	}
}

// With two days of history or less there is no telling new from usual.
func TestTrafficIsNotNewWhenTheHistoryIsShort(t *testing.T) {
	in := trafficInput(true, at(egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db")), 2, 1)...)
	for i := range in.Hours {
		in.Hours[i].Recorded = in.Hours[i].Hour.After(trafficNow.Add(-40 * time.Hour))
	}
	got := ProposeFromTraffic(in)
	if r := got.Rows[0]; r.New || !r.Selected {
		t.Errorf("new=%v selected=%v, want a row that is not new and is ticked", r.New, r.Selected)
	}
}

// The kubelet's probe gets through whatever the policy says, and is neither
// proposed nor counted.
func TestTrafficProbeIsListedAndNotProposed(t *testing.T) {
	probe := ingress(fromAddr("10.89.0.49", "host"), func(e *CiliumTopoEntry) { e.HealthProbe = true })
	got := ProposeFromTraffic(trafficInput(true, at(probe, steady...)...))
	r := got.Rows[0]
	if !r.Probe || r.Selected || len(r.Cilium) != 0 || len(r.Native) != 0 {
		t.Errorf("probe row: %+v", r)
	}
	if got.Connections != 0 {
		t.Errorf("%d connections counted, want none", got.Connections)
	}
}

// A pod is replaced within days. What the old ones did is the workload's too.
func TestTrafficOfReplacedPodsIsTheWorkloads(t *testing.T) {
	old := egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db"), port("5432", "TCP"))
	old.SrcPod = "checkout-6b8-old"
	now := egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db"), port("5432", "TCP"))
	got := ProposeFromTraffic(trafficInput(true, append(at(old, 150, 140, 130), at(now, 3, 2, 1)...)...))
	if len(got.Rows) != 1 || got.Rows[0].Flows != 6 || got.Pods != 2 {
		t.Fatalf("rows %+v, pods %d: want one row of 6 flows from 2 pods", got.Rows, got.Pods)
	}
	if !got.Rows[0].FirstSeen.Equal(trafficNow.Add(-150 * time.Hour).Truncate(time.Hour)) {
		t.Errorf("first seen %v", got.Rows[0].FirstSeen)
	}
}

// History kept by v0.98.0 names no owner. A pod that is still there is looked
// up; one that is gone belongs to nobody that can be said.
func TestTrafficKeptBeforeOwnersWere(t *testing.T) {
	live := egress(toPod("shop", "orders-db-0", ""), port("5432", "TCP"))
	live.SrcOwner = ""
	gone := live
	gone.SrcPod = "checkout-6b8-old"
	in := trafficInput(true, append(at(live, steady...), at(gone, steady...)...)...)
	in.LiveOwners = map[string]Workload{
		"shop/checkout-7c9-x": {Kind: "Deployment", Name: "checkout"},
		"shop/orders-db-0":    {Kind: "StatefulSet", Name: "orders-db"},
	}
	subject := TrafficSubject{Namespace: in.Namespace, Kind: in.Kind, Name: in.Name, LiveOwners: in.LiveOwners}
	if !subject.Owns("shop", "checkout-7c9-x", "") || subject.Owns("shop", "checkout-6b8-old", "") {
		t.Fatalf("the live pod is the workload's and the one that is gone is not known to be")
	}
	got := ProposeFromTraffic(in)
	if len(got.Rows) != 1 || got.Rows[0].Flows != len(steady) || got.Rows[0].Peer.Kind != "StatefulSet" || !got.Rows[0].Selected {
		t.Errorf("rows %+v: want the live pod's traffic alone, to the StatefulSet", got.Rows)
	}
}

// A workload's pods talking to each other need a rule each way.
func TestTrafficWithinTheWorkloadIsBothDirections(t *testing.T) {
	e := egress(toPod("shop", "checkout-7c9-y", "Deployment/checkout"), port("7946", "TCP"))
	got := ProposeFromTraffic(trafficInput(true, at(e, steady...)...))
	if len(got.Rows) != 2 || got.Rows[0].Direction == got.Rows[1].Direction {
		t.Fatalf("rows %+v, want one each way", got.Rows)
	}
}

// An account limited to namespaces is told that there is traffic with other
// namespaces, and nothing of whose it is.
func TestTrafficFromANamespaceOutOfSightNamesNothing(t *testing.T) {
	in := trafficInput(true, append(
		at(ingress(fromPod("payments", "ledger-1", "Deployment/ledger")), steady...),
		at(egress(toPod("kube-system", "coredns-1", "Deployment/coredns"), port("53", "UDP")), steady...)...)...)
	in.Selectors["payments/Deployment/ledger"] = map[string]string{"team": "secret-team"}
	in.Visible = func(ns string) bool { return ns == "shop" }
	got := ProposeFromTraffic(in)
	raw, _ := json.Marshal(got)
	for _, leaked := range []string{"payments", "ledger", "secret-team", "kube-system", "coredns", "kube-dns"} {
		if strings.Contains(string(raw), leaked) {
			t.Errorf("%q is in what a limited account is sent: %s", leaked, raw)
		}
	}
	rows := rowsBy(got)
	in8080, dns := rows["ingress Other namespaces 8080"], rows["egress Other namespaces 53"]
	if in8080.Selected || dns.Selected || in8080.Note != "Any peer" {
		t.Errorf("rows %+v: want both unticked and marked as any peer", rows)
	}
	if !reflect.DeepEqual(in8080.Cilium, []TrafficRule{entity("cluster", tcp8080)}) ||
		!reflect.DeepEqual(in8080.Native, []TrafficRule{{PeerKind: "any", Ports: []TrafficPort{tcp8080}}}) {
		t.Errorf("written as %+v / %+v", in8080.Cilium, in8080.Native)
	}
}

// A deny rule outranks every allow. A connection last seen before a policy
// with deny rules was changed has not been seen getting past it.
func TestTrafficPastAChangedPolicyIsInDoubt(t *testing.T) {
	db := toPod("shop", "orders-db-0", "StatefulSet/orders-db")
	seen := append(at(egress(db, port("5432", "TCP")), 100, 90), at(egress(db, port("6379", "TCP")), 100, 2)...)
	in := trafficInput(true, seen...)
	in.Policies = []TrafficPolicy{
		{Name: "lockdown", Egress: true, EgressDeny: true, Changed: trafficNow.Add(-10 * time.Hour)},
		{Name: "ingress-only", Ingress: true, IngressDeny: true, Changed: trafficNow},
	}
	rows := rowsBy(ProposeFromTraffic(in))
	if got := rows["egress orders-db 5432"]; got.Doubt != "lockdown changed since" || got.DoubtUntouched != "lockdown changed since" {
		t.Errorf("last seen before the change: %+v", got)
	}
	if got := rows["egress orders-db 6379"]; got.Doubt != "" || got.DoubtUntouched != "" {
		t.Errorf("seen since the change: %+v", got)
	}

	// A policy that only allows cannot stop what a new rule allows, but a
	// direction the new policy leaves alone is as that policy now has it.
	in.Policies = []TrafficPolicy{{Name: "allowlist", Egress: true, Changed: trafficNow.Add(-10 * time.Hour), Hidden: true}}
	rows = rowsBy(ProposeFromTraffic(in))
	if got := rows["egress orders-db 5432"]; got.Doubt != "" || got.DoubtUntouched != "a policy changed since" {
		t.Errorf("an allow-only policy, out of sight: %+v", got)
	}
}

// Without Cilium a flow says a connection was tried, not that it got through.
// One a policy governs, on the workload or on the workload it goes to, cannot
// be said to stay allowed.
func TestTrafficAPolicyGovernsIsInDoubtWithoutCilium(t *testing.T) {
	admin := toPod("shop", "admin-0", "StatefulSet/admin")
	db := toPod("shop", "orders-db-0", "StatefulSet/orders-db")
	seen := append(at(egress(admin, port("8443", "TCP")), 10, 1), at(egress(db, port("5432", "TCP")), 10, 1)...)
	seen = append(seen, at(ingress(fromPod("shop", "frontend-1", "Deployment/frontend"), port("8080", "TCP")), 10, 1)...)
	in := trafficInput(false, seen...)
	in.Selectors["shop/StatefulSet/admin"] = map[string]string{"app": "admin"}
	in.Guards = map[string]string{"shop/StatefulSet/admin": "admin-allow"}
	in.Policies = []TrafficPolicy{{Name: "checkout-allow", Ingress: true}}
	rows := rowsBy(ProposeFromTraffic(in))
	if got := rows["egress admin 8443"]; got.Doubt != "admin-allow may block" || got.DoubtUntouched != "admin-allow may block" {
		t.Errorf("to a workload a policy governs: %+v", got)
	}
	if got := rows["egress orders-db 5432"]; got.Doubt != "" || got.DoubtUntouched != "" {
		t.Errorf("to a workload no policy governs: %+v", got)
	}
	if got := rows["ingress frontend 8080"]; got.Doubt != "checkout-allow may block" {
		t.Errorf("into a workload a policy governs: %+v", got)
	}

	// Cilium's flows say what was dropped: the same policies are no doubt there.
	in.Cilium = true
	for key, got := range rowsBy(ProposeFromTraffic(in)) {
		if got.Doubt != "" || got.DoubtUntouched != "" {
			t.Errorf("%s under Cilium: %+v", key, got)
		}
	}
}

// An hour without a file is not an hour without traffic, and neither is one
// that filled up.
func TestTrafficHoursSayWhatWasNotRecorded(t *testing.T) {
	in := trafficInput(true, at(egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db")), 3, 3, 1)...)
	n := len(in.Hours)
	in.Hours[n-6].Recorded = false
	in.Hours[n-5].Full = true
	got := ProposeFromTraffic(in)
	states := map[string]int{}
	for _, h := range got.Hours {
		states[h.State]++
	}
	if states["missing"] != 1 || states["full"] != 1 || states["traffic"] != 2 || states["quiet"] != n-4 {
		t.Errorf("hours %v", states)
	}
	if got.HoursTotal != n || got.HoursRecorded != n-2 {
		t.Errorf("%d of %d hours recorded, want %d of %d", got.HoursRecorded, got.HoursTotal, n-2, n)
	}
}
