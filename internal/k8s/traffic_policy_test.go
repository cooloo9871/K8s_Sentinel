package k8s

import (
	"encoding/json"
	"reflect"
	"strconv"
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

func trafficInput(seen ...TrafficSeen) TrafficInput {
	return TrafficInput{
		Namespace: "shop", Kind: "Deployment", Name: "checkout",
		Now: trafficNow, Hours: trafficWeek(), Seen: seen,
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
		name  string
		entry CiliumTopoEntry
		// What the one row is.
		direction, peerKind, peerNs, peerName, note string
		ciliumRules, nativeRules                    []TrafficRule
		selected                                    bool
	}{
		{
			name:      "a workload in the same namespace",
			entry:     ingress(fromPod("shop", "frontend-5d-a", "Deployment/frontend")),
			direction: "ingress", peerKind: "Deployment", peerNs: "shop", peerName: "frontend",
			ciliumRules: byLabels(map[string]string{"app": "frontend"}, "", tcp8080),
			nativeRules: byLabels(map[string]string{"app": "frontend"}, "", tcp8080),
			selected:    true,
		},
		{
			name:      "a workload in another namespace",
			entry:     egress(toPod("kube-system", "coredns-1", "Deployment/coredns"), port("9153", "TCP")),
			direction: "egress", peerKind: "Deployment", peerNs: "kube-system", peerName: "coredns",
			ciliumRules: byLabels(map[string]string{"k8s-app": "kube-dns"}, "kube-system", TrafficPort{Port: "9153", Protocol: "TCP"}),
			nativeRules: byLabels(map[string]string{"k8s-app": "kube-dns"}, "kube-system", TrafficPort{Port: "9153", Protocol: "TCP"}),
			selected:    true,
		},
		{
			name:      "DNS seen over UDP is allowed over TCP too",
			entry:     egress(toPod("kube-system", "coredns-1", "Deployment/coredns"), port("53", "UDP")),
			direction: "egress", peerKind: "Deployment", peerNs: "kube-system", peerName: "coredns",
			ciliumRules: byLabels(map[string]string{"k8s-app": "kube-dns"}, "kube-system", TrafficPort{Port: "53", Protocol: "UDP"}, TrafficPort{Port: "53", Protocol: "TCP"}),
			nativeRules: byLabels(map[string]string{"k8s-app": "kube-dns"}, "kube-system", TrafficPort{Port: "53", Protocol: "UDP"}, TrafficPort{Port: "53", Protocol: "TCP"}),
			selected:    true,
		},
		{
			name:      "an address outside the cluster",
			entry:     egress(toAddr("203.0.113.24", "world"), port("443", "TCP")),
			direction: "egress", peerKind: "CIDR", peerName: "203.0.113.24/32",
			ciliumRules: cidr("203.0.113.24/32", tcp443), nativeRules: cidr("203.0.113.24/32", tcp443),
			selected: true,
		},
		{
			name:      "an IPv6 address outside the cluster",
			entry:     egress(toAddr("2001:db8::1", "world"), port("443", "TCP")),
			direction: "egress", peerKind: "CIDR", peerName: "2001:db8::1/128",
			ciliumRules: cidr("2001:db8::1/128", tcp443), nativeRules: cidr("2001:db8::1/128", tcp443),
			selected: true,
		},
		{
			name:      "the API server, which a native policy cannot name on Cilium",
			entry:     egress(toAddr("10.89.0.48", "remote-node,kube-apiserver"), port("6443", "TCP")),
			direction: "egress", peerKind: "Entity", peerName: "kube-apiserver",
			ciliumRules: []TrafficRule{entity("kube-apiserver", tcp6443)},
			selected:    true,
		},
		{
			name:      "the API server coming in is the node it runs on",
			entry:     ingress(fromAddr("10.89.0.48", "remote-node,kube-apiserver")),
			direction: "ingress", peerKind: "Entity", peerName: "remote-node",
			ciliumRules: []TrafficRule{entity("remote-node", tcp8080)},
			selected:    true,
		},
		{
			name:      "the pod's own node",
			entry:     egress(toAddr("10.89.0.49", "host"), port("10250", "TCP")),
			direction: "egress", peerKind: "Entity", peerName: "host",
			ciliumRules: []TrafficRule{entity("host", TrafficPort{Port: "10250", Protocol: "TCP"})},
			selected:    true,
		},
		{
			name:      "from outside through a NodePort, its address replaced by a node's",
			entry:     ingress(fromAddr("10.244.1.202", "world")),
			direction: "ingress", peerKind: "Entity", peerName: "world",
			ciliumRules: []TrafficRule{entity("world", tcp8080)},
			nativeRules: cidr("0.0.0.0/0", tcp8080),
			selected:    true,
		},
		{
			name:      "from outside with its own address",
			entry:     ingress(fromAddr("198.51.100.7", "world")),
			direction: "ingress", peerKind: "CIDR", peerName: "198.51.100.7/32",
			ciliumRules: cidr("198.51.100.7/32", tcp8080), nativeRules: cidr("198.51.100.7/32", tcp8080),
			selected: true,
		},
		{
			name:      "from outside, kept before identities were: only the world flag says so",
			entry:     ingress(fromAddr("10.244.1.202", ""), func(e *CiliumTopoEntry) { e.SrcIsWorld = true }),
			direction: "ingress", peerKind: "Entity", peerName: "world",
			ciliumRules: []TrafficRule{entity("world", tcp8080)},
			nativeRules: cidr("0.0.0.0/0", tcp8080),
			selected:    true,
		},
		{
			name:      "a node, kept before identities were, may be either kind of node",
			entry:     ingress(fromAddr("10.89.0.49", "")),
			direction: "ingress", peerKind: "Node", peerName: "worker",
			ciliumRules: []TrafficRule{entity("host", tcp8080), entity("remote-node", tcp8080)},
			selected:    true,
		},
		{
			name:      "the API server by its address, kept before identities were",
			entry:     egress(toAddr("10.89.0.48", ""), port("6443", "TCP")),
			direction: "egress", peerKind: "Entity", peerName: "kube-apiserver",
			ciliumRules: []TrafficRule{entity("kube-apiserver", tcp6443)},
			selected:    true,
		},
		{
			name:      "an address among the pods' that is no pod and has no identity",
			entry:     egress(toAddr("10.244.3.9", "")),
			direction: "egress", peerKind: "Address", peerName: "10.244.3.9", note: "Unknown identity",
		},
		{
			name:      "an identity the form has no entity for",
			entry:     egress(toAddr("10.244.3.9", "unknown")),
			direction: "egress", peerKind: "Entity", peerName: "unknown", note: "Unknown identity",
		},
		{
			name:      "what is not an address at all",
			entry:     egress(toAddr("1.2.3.4/0\nevil: true", "world")),
			direction: "egress", peerKind: "Address", peerName: "1.2.3.4/0\nevil: true", note: "Unknown identity",
		},
		{
			name:      "a Job with no label of its own",
			entry:     ingress(fromPod("batch", "report-28912-x", "Job/report")),
			direction: "ingress", peerKind: "Job", peerNs: "batch", peerName: "report", note: "No stable label",
		},
		{
			name:      "a workload that is gone",
			entry:     ingress(fromPod("shop", "old-1", "Deployment/old")),
			direction: "ingress", peerKind: "Deployment", peerNs: "shop", peerName: "old", note: "Gone",
		},
		{
			name:      "a pod nothing is known to own",
			entry:     ingress(fromPod("shop", "debug-shell", "")),
			direction: "ingress", peerKind: "Pod", peerNs: "shop", peerName: "debug-shell", note: "Owner unknown",
		},
		{
			name:      "a port above 32767 is not kept, so only every port can be allowed",
			entry:     egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db"), port("dynamic", "TCP")),
			direction: "egress", peerKind: "StatefulSet", peerNs: "shop", peerName: "orders-db", note: "Any port",
			ciliumRules: byLabels(map[string]string{"app": "orders-db"}, ""),
			nativeRules: byLabels(map[string]string{"app": "orders-db"}, ""),
		},
		{
			name:      "ICMP is listed and not written",
			entry:     egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db"), port("", "ICMPv4")),
			direction: "egress", peerKind: "StatefulSet", peerNs: "shop", peerName: "orders-db", note: "ICMP",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ProposeFromTraffic(trafficInput(at(c.entry, steady...)...))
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

	in := trafficInput(seen...)
	in.Policies = []TrafficPolicy{{Name: "shop-egress", Egress: true, Created: trafficNow.Add(-200 * time.Hour), Changed: trafficNow.Add(-200 * time.Hour)}}
	rows := rowsBy(ProposeFromTraffic(in))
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
	// Let through for an hour and more since the denial: taken as let through.
	check("egress orders-db 7001", true, true, false, true, false)
	if got := rows["egress orders-db 8443"].DeniedBy; got != "shop-egress" {
		t.Errorf("denied by %q, want shop-egress", got)
	}
}

// With two days of history or less there is no telling new from usual.
func TestTrafficIsNotNewWhenTheHistoryIsShort(t *testing.T) {
	in := trafficInput(at(egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db")), 2, 1)...)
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
	got := ProposeFromTraffic(trafficInput(at(probe, steady...)...))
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
	got := ProposeFromTraffic(trafficInput(append(at(old, 150, 140, 130), at(now, 3, 2, 1)...)...))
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
	in := trafficInput(append(at(live, steady...), at(gone, steady...)...)...)
	in.LiveOwners = map[string]Workload{
		"shop/checkout-7c9-x": {Kind: "Deployment", Name: "checkout"},
		"shop/orders-db-0":    {Kind: "StatefulSet", Name: "orders-db"},
	}
	if !in.owns("shop", "checkout-7c9-x", "") || in.owns("shop", "checkout-6b8-old", "") {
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
	got := ProposeFromTraffic(trafficInput(at(e, steady...)...))
	if len(got.Rows) != 2 || got.Rows[0].Direction == got.Rows[1].Direction {
		t.Fatalf("rows %+v, want one each way", got.Rows)
	}
}

// An account limited to namespaces is told that there is traffic with other
// namespaces, and nothing of whose it is.
func TestTrafficFromANamespaceOutOfSightNamesNothing(t *testing.T) {
	in := trafficInput(append(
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
	in := trafficInput(seen...)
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

// An hour without a file is not an hour without traffic, and neither is one
// that filled up.
func TestTrafficHoursSayWhatWasNotRecorded(t *testing.T) {
	in := trafficInput(at(egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db")), 3, 3, 1)...)
	n := len(in.Hours)
	in.Hours[n-6].Recorded = false
	in.Hours[n-5].Full = true
	in.Hours[n-9].Unowned = true // written before owners were kept
	got := ProposeFromTraffic(in)
	states := map[string]int{}
	for _, h := range got.Hours {
		states[h.State]++
	}
	if states["missing"] != 1 || states["part"] != 2 || states["traffic"] != 2 || states["quiet"] != n-5 {
		t.Errorf("hours %v", states)
	}
	if got.HoursTotal != n || got.HoursRecorded != n-3 {
		t.Errorf("%d of %d hours recorded, want %d of %d", got.HoursRecorded, got.HoursTotal, n-3, n)
	}
}

// The reviewer's M1: the connection got through, and then a policy was written
// that takes it away, on the pods at the other end or on the workload's own.
// It is not said to stay allowed.
func TestTrafficPastAPolicyWrittenAtEitherEndIsInDoubt(t *testing.T) {
	a := toPod("shop", "oneoff-a-0", "StatefulSet/oneoff-a")
	b := toPod("shop", "oneoff-b-0", "StatefulSet/oneoff-b")
	db := toPod("shop", "orders-db-0", "StatefulSet/orders-db")
	seen := append(at(egress(a, port("9100", "TCP")), 30, 5), at(egress(b, port("9100", "TCP")), 30, 5)...)
	seen = append(seen, at(egress(db, port("5432", "TCP")), 30, 1)...)
	seen = append(seen, at(ingress(fromPod("shop", "frontend-1", "Deployment/frontend")), 30, 5)...)
	in := trafficInput(seen...)
	in.Selectors["shop/StatefulSet/oneoff-a"] = map[string]string{"app": "oneoff-a"}
	in.Selectors["shop/StatefulSet/oneoff-b"] = map[string]string{"app": "oneoff-b"}
	since := trafficNow.Add(-3 * time.Hour)
	in.PeerPolicies = func(workload string) []TrafficPolicy {
		switch workload {
		case "shop/StatefulSet/oneoff-a":
			return []TrafficPolicy{{Name: "oneoff-a-only-web", Ingress: true, Changed: since}}
		case "shop/StatefulSet/orders-db":
			// Written since the frontend was seen, and before the database was.
			return []TrafficPolicy{{Name: "db-allow", Ingress: true, Changed: since}}
		case "shop/Deployment/frontend":
			return []TrafficPolicy{{Name: "frontend-egress", Egress: true, Changed: since, Hidden: true},
				{Name: "frontend-ingress", Ingress: true, Changed: since}}
		}
		return nil
	}
	in.Policies = []TrafficPolicy{{Name: "api-no-oneoff-b", Egress: true, EgressDeny: true, Changed: since}}
	rows := rowsBy(ProposeFromTraffic(in))
	for key, want := range map[string]string{
		"egress oneoff-a 9100":  "oneoff-a-only-web changed since",
		"egress oneoff-b 9100":  "api-no-oneoff-b changed since",
		"ingress frontend 8080": "a policy changed since",
	} {
		if got := rows[key]; got.Doubt != want || got.DoubtUntouched != want {
			t.Errorf("%s: doubt %q / %q, want %q", key, got.Doubt, got.DoubtUntouched, want)
		}
	}
	// Seen getting through after everything that could stop it was written.
	if got := rows["egress orders-db 5432"]; got.Doubt != "" || got.DoubtUntouched != "" {
		t.Errorf("seen since: %+v", got)
	}
}

// The reviewer's M3: the policy's selector selects the pods of another
// workload, so what they do is read as the workload's own.
func TestTrafficOfOtherSelectedWorkloadsIsRead(t *testing.T) {
	canary := egress(toPod("shop", "flags-0", "StatefulSet/flags"), port("7000", "TCP"))
	canary.SrcPod, canary.SrcOwner = "checkout-canary-1", "Deployment/checkout-canary"
	bare := egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db"), port("5432", "TCP"))
	bare.SrcPod, bare.SrcOwner = "checkout-debug", ""
	in := trafficInput(append(at(canary, steady...), at(bare, steady...)...)...)
	in.Selectors["shop/StatefulSet/flags"] = map[string]string{"app": "flags"}
	if got := ProposeFromTraffic(in); len(got.Rows) != 0 {
		t.Fatalf("not selected, and read: %+v", got.Rows)
	}
	in.Also = map[string]bool{"Deployment/checkout-canary": true}
	in.Pods = map[string]bool{"shop/checkout-debug": true}
	rows := rowsBy(ProposeFromTraffic(in))
	if r := rows["egress flags 7000"]; !r.Selected || r.Flows != len(steady) {
		t.Errorf("the canary's traffic: %+v", rows)
	}
	if r := rows["egress orders-db 5432"]; !r.Selected {
		t.Errorf("the traffic of a pod nothing owns: %+v", rows)
	}
}

// The reviewer's S1: a rule by a workload's selector lets through every
// workload whose pods carry those labels, and the row says which.
func TestTrafficRowNamesWhatElseItsRuleSelects(t *testing.T) {
	in := trafficInput(at(egress(toPod("shop", "orders-db-0", "StatefulSet/orders-db"), port("5432", "TCP")), steady...)...)
	in.AlsoMatched = func(workload string) []string {
		if workload == "shop/StatefulSet/orders-db" {
			return []string{"orders-db-admin"}
		}
		return nil
	}
	if r := ProposeFromTraffic(in).Rows[0]; !reflect.DeepEqual(r.AlsoMatches, []string{"orders-db-admin"}) || !r.Selected {
		t.Errorf("row %+v", r)
	}
}

// The reviewer's S2: asked for a day, a connection that began three hours ago
// is new all the same when the history goes back further, and one that is in
// the history before the day is not.
func TestTrafficIsNewAgainstTheWholeHistory(t *testing.T) {
	db := toPod("shop", "orders-db-0", "StatefulSet/orders-db")
	day := trafficWeek()
	day = day[len(day)-24:]
	in := trafficInput(append(at(egress(db, port("5432", "TCP")), 3, 2, 1), at(egress(toAddr("203.0.113.66", "world"), port("4444", "TCP")), 3, 2, 1)...)...)
	in.Hours = day
	in.HistoryFrom = trafficNow.Add(-7 * 24 * time.Hour)
	in.Earlier = at(egress(db, port("5432", "TCP")), 30)
	rows := rowsBy(ProposeFromTraffic(in))
	if r := rows["egress orders-db 5432"]; r.New || !r.Selected {
		t.Errorf("seen before the day: %+v", r)
	}
	if r := rows["egress 203.0.113.66/32 4444"]; !r.New || r.Selected {
		t.Errorf("first seen three hours ago: %+v", r)
	}
	// A history of two days or less cannot tell.
	in.HistoryFrom = trafficNow.Add(-40 * time.Hour)
	if r := rowsBy(ProposeFromTraffic(in))["egress 203.0.113.66/32 4444"]; r.New || !r.Selected {
		t.Errorf("with a short history: %+v", r)
	}
}

// The reviewer's S7: a denial is put down only to a policy that was there when
// it happened and that the account may see; and a connection denied a moment
// ago is not taken as let through.
func TestTrafficDenialsAreBlamedOnWhatIsKnown(t *testing.T) {
	db := toPod("shop", "orders-db-0", "StatefulSet/orders-db")
	dns := toPod("kube-system", "coredns-1", "Deployment/coredns")
	var seen []TrafficSeen
	seen = append(seen, at(egress(dns, port("53", "UDP")), steady...)...)
	seen = append(seen, at(egress(dns, port("53", "UDP"), verdict("dropped", "checkout-from-traffic")), 50)...)
	seen = append(seen, at(egress(db, port("5432", "TCP"), verdict("dropped", "old-deny, hidden-deny")), 2)...)
	seen = append(seen, at(egress(db, port("5432", "TCP")), 3)...)
	brief := egress(db, port("6379", "TCP"))
	briefDrop := egress(db, port("6379", "TCP"), verdict("dropped", ""))
	briefDrop.LastSeen = trafficNow.Add(-90 * time.Minute)
	seen = append(seen, at(brief, steady...)...)
	seen = append(seen, TrafficSeen{Hour: briefDrop.LastSeen.Truncate(time.Hour), Entry: briefDrop})
	in := trafficInput(seen...)
	long := trafficNow.Add(-300 * time.Hour)
	in.Policies = []TrafficPolicy{
		{Name: "checkout-from-traffic", Egress: true, Created: trafficNow.Add(-10 * time.Hour), Changed: long},
		{Name: "old-deny", Egress: true, Created: long, Changed: long},
		{Name: "hidden-deny", Egress: true, Created: long, Changed: long, Hidden: true},
	}
	rows := rowsBy(ProposeFromTraffic(in))
	if r := rows["egress coredns 53"]; r.DeniedBy != "" || !r.Denied || r.Blocked || !r.Selected || r.DeniedAt == nil {
		t.Errorf("DNS, denied once before the policy it was put down to existed: %+v", r)
	}
	if r := rows["egress orders-db 5432"]; r.DeniedBy != "old-deny" || !r.Blocked || r.Selected {
		t.Errorf("denied now: %+v", r)
	}
	if r := rows["egress orders-db 6379"]; r.Blocked || r.Selected {
		t.Errorf("denied half an hour before it was last let through: %+v", r)
	}
}

// The reviewer's M6: an address pods are given, with no pod known at it, gets
// no rule, and an account limited to namespaces is not shown it.
func TestTrafficFromAnUnknownPodAddressHasNoRule(t *testing.T) {
	in := trafficInput(at(ingress(fromAddr("10.244.216.196", "world")), steady...)...)
	r := ProposeFromTraffic(in).Rows[0]
	if len(r.Cilium)+len(r.Native) != 0 || r.Selected || r.Note != "Unknown identity" || r.Peer.Name != "10.244.216.196" {
		t.Errorf("row %+v", r)
	}
	in.Limited = true
	raw, _ := json.Marshal(ProposeFromTraffic(in))
	if strings.Contains(string(raw), "10.244.216") {
		t.Errorf("the address is shown to a limited account: %s", raw)
	}
}

// The reviewer's M2: rows are gathered as entries are read, and a workload
// with more peers than can be proposed for is refused, not gathered.
func TestTrafficProposerIsBounded(t *testing.T) {
	in := trafficInput()
	hour := trafficNow.Truncate(time.Hour)
	p := newTrafficProposer(in, hour, 1)
	for i := 0; i < trafficMaxRows+10; i++ {
		e := egress(toAddr("198.51."+strconv.Itoa(i/250)+"."+strconv.Itoa(i%250), "world"))
		e.LastSeen = trafficNow
		p.add(hour, &e)
	}
	if !p.over || len(p.rows) != trafficMaxRows {
		t.Errorf("over=%v with %d rows", p.over, len(p.rows))
	}
}

// A dual-stack cluster names the family of an outside address; a policy's
// entity is world either way.
func TestReservedEntityOfADualStackWorld(t *testing.T) {
	for labels, want := range map[string]string{
		"reserved:world-ipv4":                          "world",
		"reserved:world-ipv6":                          "world",
		"reserved:world":                               "world",
		"reserved:remote-node,reserved:kube-apiserver": "remote-node,kube-apiserver",
	} {
		if got := reservedEntity(strings.Split(labels, ",")); got != want {
			t.Errorf("%s: %q, want %q", labels, got, want)
		}
	}
}
