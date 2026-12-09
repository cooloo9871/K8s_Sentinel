package handler

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// findEdge returns the single edge between two pods, or nil.
func findEdge(resp TopologyResponse, src, dst string) *TopologyEdge {
	for i := range resp.Edges {
		if resp.Edges[i].Source == src && resp.Edges[i].Target == dst {
			return &resp.Edges[i]
		}
	}
	return nil
}

// build runs the topology builder over a fixed set of buffer entries. ipMap is
// left empty so pruning is skipped — these tests are about verdict selection.
func build(t *testing.T, entries []k8s.CiliumTopoEntry) TopologyResponse {
	t.Helper()
	store := k8s.NewStore(nil, nil, nil, "")
	store.SeedCiliumTopoForTest(entries)
	return buildCiliumTopology(context.Background(), store, nil, k8s.NodeIPMap{}, nil, nil, false)
}

func entry(key, verdict string, seen time.Time) k8s.CiliumTopoEntry {
	return k8s.CiliumTopoEntry{
		Key:   key,
		SrcNs: "demo", SrcPod: "client",
		DstNs: "demo", DstPod: "server",
		Port:     "80",
		Verdict:  verdict,
		Count:    1,
		LastSeen: seen,
	}
}

// requireOneEdge pins what every dual-verdict case relies on: whatever the two
// verdicts' timing, the pair renders once. The graph draws every edge it is
// given and keeps no verdict arbitration of its own.
func requireOneEdge(t *testing.T, resp TopologyResponse) {
	t.Helper()
	if len(resp.Edges) != 1 {
		t.Errorf("got %d edges, want 1 — the pair must not render twice", len(resp.Edges))
	}
}

// The case that sent an operator looking: the policy was deleted, traffic now
// flows, and the graph still showed a red edge — because "blocked wins" also
// suppressed the allowed edge that replaced it, for as long as the 24h buffer
// held the stale denial.
func TestNewerAllowedTrafficReplacesAStaleDenial(t *testing.T) {
	now := time.Now()
	resp := build(t, []k8s.CiliumTopoEntry{
		entry("a", "dropped", now.Add(-2*time.Hour)),
		entry("b", "allowed", now.Add(-1*time.Minute)),
	})

	e := findEdge(resp, "demo/client", "demo/server")
	if e == nil {
		t.Fatal("no edge between the two pods")
	}
	if e.Blocked {
		t.Error("edge is still blocked; the newer allowed flow should have replaced the denial")
	}
	requireOneEdge(t, resp)
}

// The reverse still has to work, or applying a policy would not turn the edge red
// while older allowed flows sit in the buffer.
func TestNewerDenialReplacesAllowedTraffic(t *testing.T) {
	now := time.Now()
	resp := build(t, []k8s.CiliumTopoEntry{
		entry("a", "allowed", now.Add(-2*time.Hour)),
		entry("b", "dropped", now.Add(-1*time.Minute)),
	})

	e := findEdge(resp, "demo/client", "demo/server")
	if e == nil {
		t.Fatal("no edge between the two pods")
	}
	if !e.Blocked {
		t.Error("edge is not blocked; the newer denial should have replaced the allowed flow")
	}
	requireOneEdge(t, resp)
}

// Of the two, a denial is the one worth surfacing.
func TestTieGoesToTheDenial(t *testing.T) {
	at := time.Now().Add(-time.Minute)
	resp := build(t, []k8s.CiliumTopoEntry{
		entry("a", "allowed", at),
		entry("b", "dropped", at),
	})

	e := findEdge(resp, "demo/client", "demo/server")
	if e == nil {
		t.Fatal("no edge between the two pods")
	}
	if !e.Blocked {
		t.Error("a tie should render as blocked")
	}
	requireOneEdge(t, resp)
}

// An L7 denial means L3/L4 passed: the connection is permitted and only the
// request is refused, so Hubble reports both verdicts for the same pair at the
// same time. Picking the newer one showed the allow and hid the denial, which is
// the one thing the operator needs to see.
func TestALiveL7DenialWinsOverTheAllowedConnection(t *testing.T) {
	now := time.Now()
	resp := build(t, []k8s.CiliumTopoEntry{
		// The allowed L3/L4 flow keeps arriving, so it is always the newer one.
		entry("a", "allowed", now.Add(-1*time.Second)),
		entry("b", "dropped", now.Add(-5*time.Second)),
	})

	e := findEdge(resp, "demo/client", "demo/server")
	if e == nil {
		t.Fatal("no edge between the two pods")
	}
	if !e.Blocked {
		t.Error("the live denial was hidden by the allowed connection it rides on")
	}
	requireOneEdge(t, resp)
}

// The case the recency rule was written for still has to work: once a policy is
// deleted the drops stop, and the traffic now flowing takes the edge back.
func TestADenialThatStoppedGivesWayToCurrentTraffic(t *testing.T) {
	now := time.Now()
	resp := build(t, []k8s.CiliumTopoEntry{
		entry("a", "dropped", now.Add(-10*time.Minute)),
		entry("b", "allowed", now.Add(-2*time.Second)),
	})

	e := findEdge(resp, "demo/client", "demo/server")
	if e == nil {
		t.Fatal("no edge between the two pods")
	}
	if e.Blocked {
		t.Error("a denial that stopped ten minutes ago is still shown")
	}
	requireOneEdge(t, resp)
}

// The UI compares payloads across polls to decide whether anything changed
// before it re-lays the graph out. Nodes and edges come out of maps, so left
// unsorted they reshuffle on every request — every poll looked like news, and
// the re-layout threw away wherever the reader had dragged the nodes.
func TestResponseOrderIsDeterministic(t *testing.T) {
	now := time.Now()
	entries := make([]k8s.CiliumTopoEntry, 0, 8)
	for i := 0; i < 8; i++ {
		e := entry(fmt.Sprintf("k%d", i), "allowed", now)
		e.SrcPod = fmt.Sprintf("client-%d", i)
		entries = append(entries, e)
	}
	resp := build(t, entries)
	if len(resp.Edges) != 8 {
		t.Fatalf("got %d edges, want 8", len(resp.Edges))
	}
	if !sort.SliceIsSorted(resp.Nodes, func(i, j int) bool { return resp.Nodes[i].ID < resp.Nodes[j].ID }) {
		t.Error("nodes are not sorted by ID, so their order changes from poll to poll")
	}
	if !sort.SliceIsSorted(resp.Edges, func(i, j int) bool { return resp.Edges[i].ID < resp.Edges[j].ID }) {
		t.Error("edges are not sorted by ID, so their order changes from poll to poll")
	}
}

// A cluster quiet for longer than the window looks identical to one where Hubble
// delivers nothing, and only one of those needs the install instructions. The
// response has to carry the difference.
func TestResponseSaysWhetherAnyFlowWasEverSeen(t *testing.T) {
	store := k8s.NewStore(nil, nil, nil, "")
	resp := buildCiliumTopology(context.Background(), store, nil, k8s.NodeIPMap{}, nil, nil, false)
	if resp.FlowsEverSeen {
		t.Error("a store that never received a flow reports otherwise")
	}

	store.SeedCiliumTopoForTest([]k8s.CiliumTopoEntry{entry("a", "allowed", time.Now())})
	resp = buildCiliumTopology(context.Background(), store, nil, k8s.NodeIPMap{}, nil, nil, false)
	if !resp.FlowsEverSeen {
		t.Error("a store holding a flow reports that none was ever seen")
	}
}

func nodeEntry(key, srcIP, dstNs, dstPod string, seen time.Time) k8s.CiliumTopoEntry {
	return k8s.CiliumTopoEntry{
		Key: key, SrcIP: srcIP, DstNs: dstNs, DstPod: dstPod,
		Port: "80", Verdict: "allowed", Count: 1, LastSeen: seen,
	}
}

// Cilium SNATs inbound NodePort traffic to the ingress node's cilium_host when
// the backend pod is on another node. That address used to be hidden, which did
// not hide a node — it dropped the whole edge, losing the fact that something
// outside the cluster reached a workload.
func TestInboundTrafficViaCiliumHostReachesTheGraph(t *testing.T) {
	store := k8s.NewStore(nil, nil, nil, "")
	store.SeedCiliumTopoForTest([]k8s.CiliumTopoEntry{
		nodeEntry("a", "10.0.1.1", "demo", "nginx", time.Now()),
	})
	nodeIPs := k8s.NodeIPMap{IPToName: map[string]string{"10.0.1.1": "worker-1"}}

	resp := buildCiliumTopology(context.Background(), store, nil, nodeIPs, nil, nil, false)
	e := findEdge(resp, "node:10.0.1.1", "demo/nginx")
	if e == nil {
		t.Fatalf("inbound edge missing; got %d edges", len(resp.Edges))
	}
	for _, n := range resp.Nodes {
		if n.ID == "node:10.0.1.1" && n.Label != "worker-1" {
			t.Errorf("node label = %q, want the node name", n.Label)
		}
	}
}

// Traffic between two node addresses is Cilium's own plumbing — inter-node
// health probing and tunnel chatter — not a workload's traffic, so it is never
// drawn.
func TestNodeToNodeIsNotDrawn(t *testing.T) {
	store := k8s.NewStore(nil, nil, nil, "")
	store.SeedCiliumTopoForTest([]k8s.CiliumTopoEntry{{
		Key: "a", SrcIP: "10.0.1.1", DstIP: "10.0.2.1",
		Port: "4240", Verdict: "allowed", Count: 1, LastSeen: time.Now(),
	}})
	nodeIPs := k8s.NodeIPMap{IPToName: map[string]string{
		"10.0.1.1": "worker-1", "10.0.2.1": "worker-2",
	}}

	resp := buildCiliumTopology(context.Background(), store, nil, nodeIPs, nil, nil, false)
	if len(resp.Edges) != 0 {
		t.Errorf("got %d edges, want node-to-node plumbing left undrawn", len(resp.Edges))
	}
}

// Identity outranks the address: an external source whose IP was rewritten to a
// node's must not read as the node, or the graph says a node initiated traffic
// that came from outside.
func TestAWorldSourceStaysExternalEvenWithANodeAddress(t *testing.T) {
	store := k8s.NewStore(nil, nil, nil, "")
	store.SeedCiliumTopoForTest([]k8s.CiliumTopoEntry{{
		Key: "a", SrcIP: "10.0.0.181", SrcIsWorld: true,
		DstNs: "default", DstPod: "nginx",
		Port: "80", Verdict: "allowed", Count: 1, LastSeen: time.Now(),
	}})
	nodeIPs := k8s.NodeIPMap{IPToName: map[string]string{"10.0.0.181": "cilium-w0"}}

	resp := buildCiliumTopology(context.Background(), store, nil, nodeIPs, nil, nil, false)
	e := findEdge(resp, "ext:10.0.0.181", "default/nginx")
	if e == nil {
		t.Fatalf("external edge missing; got %d edges", len(resp.Edges))
	}
	for _, n := range resp.Nodes {
		if n.ID != "ext:10.0.0.181" {
			continue
		}
		if n.Kind != "external" {
			t.Errorf("kind = %q, want external", n.Kind)
		}
		// The address belongs to the ingress node, not the client, and the label
		// has to stop it being read as the client's.
		if n.ViaNode != "cilium-w0" {
			t.Errorf("viaNode = %q, want cilium-w0", n.ViaNode)
		}
	}
}

// The kubelet checking each pod is constant and uniform, and says nothing about
// how workloads talk to each other. It is reported rather than dropped, because
// it is exactly what a whitelist ingress policy blocks — the UI decides.
func TestAKubeletProbeIsFlaggedRatherThanDropped(t *testing.T) {
	store := k8s.NewStore(nil, nil, nil, "")
	store.SeedCiliumTopoForTest([]k8s.CiliumTopoEntry{
		nodeEntry("a", "10.0.1.1", "demo", "nginx", time.Now()),
	})
	nodeIPs := k8s.NodeIPMap{IPToName: map[string]string{"10.0.1.1": "worker-1"}}

	resp := buildCiliumTopology(context.Background(), store, nil, nodeIPs, nil, nil, false)
	e := findEdge(resp, "node:10.0.1.1", "demo/nginx")
	if e == nil {
		t.Fatal("edge missing")
	}
	// With no pod data behind it, nothing can be called a probe — the store has
	// no clients here, so the lookup finds nothing and must not guess.
	if e.HealthProbe {
		t.Error("an edge was called a probe without any pod spec to say so")
	}
}

// Sentinel dials Tetragon on 54321, a real server port that sits in the
// ephemeral range; the topology must show it, not fold it into "dynamic".
func TestMonitoringPortIsNotCollapsed(t *testing.T) {
	if got := normalizePort("54321"); got != "54321" {
		t.Errorf("normalizePort(54321) = %q, want 54321 (a monitoring port)", got)
	}
	// A genuine ephemeral client port still collapses.
	if got := normalizePort("41000"); got != "dynamic" {
		t.Errorf("normalizePort(41000) = %q, want dynamic", got)
	}
	// And an ordinary low server port is untouched.
	if got := normalizePort("443"); got != "443" {
		t.Errorf("normalizePort(443) = %q, want 443", got)
	}
}

// A pod whose images carry critical findings is marked; one with only lesser
// findings, or none recorded, is not.
func TestPodsWithCriticalVulnerabilitiesAreMarked(t *testing.T) {
	store := k8s.NewStore(nil, nil, nil, "")
	store.SeedCiliumTopoForTest([]k8s.CiliumTopoEntry{entry("k", "FORWARDED", time.Now())})
	vulns := map[string]k8s.VulnCounts{
		"demo/server": {Critical: 3, High: 1},
		"demo/client": {High: 5},
	}

	resp := buildCiliumTopology(context.Background(), store, nil, k8s.NodeIPMap{}, nil, vulns, false)

	got := map[string]int{}
	for _, n := range resp.Nodes {
		got[n.ID] = n.CriticalVulns
	}
	if got["demo/server"] != 3 {
		t.Errorf("server criticalVulns = %d, want 3", got["demo/server"])
	}
	if got["demo/client"] != 0 {
		t.Errorf("client criticalVulns = %d, want 0", got["demo/client"])
	}
}

// An ingress router on the host network: what arrives at its node on a port
// it declares is drawn to the router, and nothing else about the node changes.
func TestTrafficToAHostNetworkPodsPortIsDrawnToThePod(t *testing.T) {
	now := time.Now()
	nodes := k8s.NodeIPMap{IPToName: map[string]string{"10.0.0.5": "worker1", "10.0.0.6": "worker2"}}
	nodes.SeedHostListenersForTest([]corev1.Pod{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ingress", Name: "router"},
		Spec: corev1.PodSpec{HostNetwork: true, NodeName: "worker1", Containers: []corev1.Container{{
			Ports: []corev1.ContainerPort{{ContainerPort: 443}},
		}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, HostIP: "10.0.0.5"},
	}})
	store := k8s.NewStore(nil, nil, nil, "")
	store.SeedCiliumTopoForTest([]k8s.CiliumTopoEntry{
		{Key: "in", SrcIP: "203.0.113.9", DstIP: "10.0.0.5", Port: "443", Protocol: "TCP", Verdict: "allowed", Count: 1, LastSeen: now},
		{Key: "ssh", SrcIP: "203.0.113.9", DstIP: "10.0.0.5", Port: "22", Protocol: "TCP", Verdict: "allowed", Count: 1, LastSeen: now},
		{Key: "pod", SrcNs: "shop", SrcPod: "web", DstIP: "10.0.0.5", Port: "443", Protocol: "TCP", Verdict: "allowed", Count: 1, LastSeen: now},
		// Between nodes: theirs, whichever pod it was for.
		{Key: "nodes", SrcIP: "10.0.0.6", DstIP: "10.0.0.5", Port: "443", Protocol: "TCP", Verdict: "allowed", Count: 1, LastSeen: now},
	})
	resp := buildCiliumTopology(context.Background(), store, nil, nodes, nil, nil, false)

	if findEdge(resp, "ext:203.0.113.9", "ingress/router") == nil {
		t.Error("traffic from outside to the router's port is not drawn to the router")
	}
	if findEdge(resp, "shop/web", "ingress/router") == nil {
		t.Error("a pod's traffic to the router's port is not drawn to the router")
	}
	if findEdge(resp, "ext:203.0.113.9", "node:10.0.0.5") == nil {
		t.Error("a port no pod declares is no longer drawn to the node")
	}
	if len(resp.Edges) != 3 {
		t.Errorf("got %d edges, want 3: traffic between nodes stays off the graph", len(resp.Edges))
	}
	for _, n := range resp.Nodes {
		if n.ID == "ingress/router" && (n.Kind != "pod" || n.Namespace != "ingress" || n.IP != "10.0.0.5") {
			t.Errorf("router node = %+v", n)
		}
	}
}

// A flow named for a pod on the host network is kept: such a pod is in no map
// of pod addresses, and was taken for one that had been deleted.
func TestAHostNetworkPodAsTheSourceIsNotPrunedAsGone(t *testing.T) {
	now := time.Now()
	nodes := k8s.NodeIPMap{HostPods: map[string]string{"ingress/router": "10.0.0.5"}}
	ips := map[string]k8s.IPInfo{"10.128.0.7": {IP: "10.128.0.7", Name: "web", Namespace: "shop", Kind: "pod"}}
	store := k8s.NewStore(nil, nil, nil, "")
	store.SeedCiliumTopoForTest([]k8s.CiliumTopoEntry{
		{Key: "out", SrcNs: "ingress", SrcPod: "router", SrcIP: "10.128.2.2", DstNs: "shop", DstPod: "web",
			Port: "8080", Protocol: "TCP", Verdict: "allowed", Count: 1, LastSeen: now},
		{Key: "gone", SrcNs: "ingress", SrcPod: "old-router", SrcIP: "10.128.2.2", DstNs: "shop", DstPod: "web",
			Port: "8080", Protocol: "TCP", Verdict: "allowed", Count: 1, LastSeen: now},
	})
	resp := buildCiliumTopology(context.Background(), store, ips, nodes, nil, nil, false)
	if findEdge(resp, "ingress/router", "shop/web") == nil {
		t.Error("the router's connection to the pod is not drawn")
	}
	if len(resp.Edges) != 1 {
		t.Errorf("got %d edges, want 1: a pod that no longer exists is still pruned", len(resp.Edges))
	}
	for _, n := range resp.Nodes {
		if n.ID == "ingress/router" && n.IP != "10.0.0.5" {
			t.Errorf("router IP = %q, want its node's", n.IP)
		}
	}
}

// The past: a pod that no longer exists stays and is marked, a pair that was
// ever denied is drawn as denied, and nothing is taken from the live buffer.
func TestHistoryKeepsDeletedPodsAndPastDenials(t *testing.T) {
	now := time.Now()
	ips := map[string]k8s.IPInfo{"10.1.0.7": {IP: "10.1.0.7", Name: "api", Namespace: "shop", Kind: "pod"}}
	store := k8s.NewStore(nil, nil, nil, "")
	live := []k8s.CiliumTopoEntry{{Key: "live", SrcNs: "shop", SrcPod: "old-web", DstNs: "shop", DstPod: "api",
		Port: "8080", Verdict: "allowed", Count: 1, LastSeen: now}}
	store.SeedCiliumTopoForTest(live)
	past := []k8s.CiliumTopoEntry{
		{Key: "d", SrcNs: "shop", SrcPod: "old-web", SrcIP: "10.1.0.9", DstNs: "shop", DstPod: "api",
			Port: "8080", Verdict: "dropped", PolicyName: "deny-web", Count: 4, LastSeen: now.Add(-48 * time.Hour)},
		{Key: "a", SrcNs: "shop", SrcPod: "old-web", SrcIP: "10.1.0.9", DstNs: "shop", DstPod: "api",
			Port: "8080", Verdict: "allowed", Count: 900, LastSeen: now.Add(-time.Hour)},
		{Key: "p", SrcIP: "10.0.0.5", DstNs: "shop", DstPod: "api", Port: "8081", Verdict: "allowed",
			HealthProbe: true, Count: 50, LastSeen: now.Add(-time.Hour)},
	}
	nodes := k8s.NodeIPMap{IPToName: map[string]string{"10.0.0.5": "worker1"}}
	resp := buildTopology(context.Background(), store, past, true, ips, nodes, nil, nil, false)

	e := findEdge(resp, "shop/old-web", "shop/api")
	if e == nil || !e.Blocked || e.DeniedBy != "deny-web" || e.Count != 4 || e.LastSeen == "" {
		t.Fatalf("edge = %+v, want the denial of two days ago, named and dated", e)
	}
	if p := findEdge(resp, "node:10.0.0.5", "shop/api"); p == nil || !p.HealthProbe {
		t.Errorf("probe edge = %+v, want it marked as a probe from what was recorded", p)
	}
	for _, n := range resp.Nodes {
		switch n.ID {
		case "shop/old-web":
			if !n.Gone || n.IP != "10.1.0.9" {
				t.Errorf("deleted pod = %+v, want it marked gone with the address it had", n)
			}
		case "shop/api":
			if n.Gone {
				t.Errorf("a pod that exists is marked gone: %+v", n)
			}
		}
	}
	if len(store.ListCiliumTopoEntries()) != 1 {
		t.Error("reading the history pruned the live buffer")
	}
	// The live graph still drops the deleted pod.
	if got := buildCiliumTopology(context.Background(), store, ips, nodes, nil, nil, false); len(got.Edges) != 0 {
		t.Errorf("live graph has %d edges, want the deleted pod dropped", len(got.Edges))
	}
}

// A pod released from quarantine connects again at once. The denial is seconds
// old, and without this it stayed on the graph for two more minutes.
func TestADenialEndsWhenTheSameConnectionIsAnswered(t *testing.T) {
	now := time.Now()
	denied := entry("b", "dropped", now.Add(-10*time.Second))
	denied.Answered = now.Add(-2 * time.Second)
	resp := build(t, []k8s.CiliumTopoEntry{entry("a", "allowed", now.Add(-2*time.Second)), denied})
	if e := findEdge(resp, "demo/client", "demo/server"); e == nil || e.Blocked {
		t.Errorf("edge = %+v, want the answered connection", e)
	}
	requireOneEdge(t, resp)

	// Dropped again after the answer: the denial is back.
	denied.LastSeen = now.Add(-1 * time.Second)
	resp = build(t, []k8s.CiliumTopoEntry{entry("a", "allowed", now.Add(-2*time.Second)), denied})
	if e := findEdge(resp, "demo/client", "demo/server"); e == nil || !e.Blocked {
		t.Errorf("edge = %+v, want the denial that came after the answer", e)
	}

	// A refused request rides a connection that is answered all along.
	denied.LastSeen, denied.L7Type = now.Add(-10*time.Second), "HTTP"
	resp = build(t, []k8s.CiliumTopoEntry{entry("a", "allowed", now.Add(-2*time.Second)), denied})
	if e := findEdge(resp, "demo/client", "demo/server"); e == nil || !e.Blocked {
		t.Errorf("edge = %+v, want the refused request", e)
	}

	// Another port of the same pair, still refused, keeps the pair red.
	denied.L7Type = ""
	other := entry("c", "dropped", now.Add(-5*time.Second))
	other.Port = "9999"
	resp = build(t, []k8s.CiliumTopoEntry{entry("a", "allowed", now.Add(-2*time.Second)), denied, other})
	e := findEdge(resp, "demo/client", "demo/server")
	if e == nil || !e.Blocked {
		t.Fatalf("edge = %+v, want the port still refused", e)
	}
	if len(e.Ports) != 1 || e.Ports[0].Port != "9999" {
		t.Errorf("ports = %+v, want only the one still refused", e.Ports)
	}
}

// To whoever runs the network, the office reaching a pod is not the internet
// reaching it. The address a node put in place of a client's says nothing of
// where the client is, and is left unnamed.
func TestAnOutsideAddressIsNamedByItsInternalNetwork(t *testing.T) {
	store := k8s.NewStore(nil, nil, nil, "")
	if _, err := store.SetInternalNetworks([]k8s.InternalNetwork{{Name: "Office", CIDR: "192.168.0.0/16"}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	from := func(key, ip string, world bool) k8s.CiliumTopoEntry {
		return k8s.CiliumTopoEntry{Key: key, SrcIP: ip, SrcIsWorld: world, DstNs: "demo", DstPod: "server", Port: "80", Verdict: "allowed", Count: 1, LastSeen: now}
	}
	out := entry("d", "allowed", now)
	out.DstPod, out.DstNs, out.DstIP = "", "", "192.168.9.9"
	store.SeedCiliumTopoForTest([]k8s.CiliumTopoEntry{
		from("a", "192.168.1.7", true), from("b", "8.8.8.8", true), from("c", "192.168.0.5", true), out,
	})
	nodes := k8s.NodeIPMap{IPToName: map[string]string{"192.168.0.5": "w1"}}
	resp := buildCiliumTopology(context.Background(), store, nil, nodes, nil, nil, false)
	got := map[string]string{}
	for _, n := range resp.Nodes {
		got[n.ID] = n.Network
	}
	want := map[string]string{"ext:192.168.1.7": "Office", "ext:192.168.9.9": "Office", "ext:8.8.8.8": "", "ext:192.168.0.5": "", "demo/server": "", "demo/client": ""}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("networks = %v, want %v", got, want)
	}
}

// One port refused and another going through is not a pair with nothing
// getting through: the denied edge says what did. A port refused as well is
// not listed as going through.
func TestADeniedEdgeListsThePortsThatWentThrough(t *testing.T) {
	now := time.Now()
	allowed := entry("a", "allowed", now.Add(-time.Minute))
	allowed.Port, allowed.Count = "8080", 30
	half := entry("h", "allowed", now)
	half.Port, half.Count = "9090", 2
	dropped := entry("d", "dropped", now)
	dropped.Port, dropped.Count = "9090", 3

	resp := build(t, []k8s.CiliumTopoEntry{allowed, half, dropped})
	requireOneEdge(t, resp)
	e := findEdge(resp, "demo/client", "demo/server")
	if e == nil || !e.Blocked || len(e.Ports) != 1 || e.Ports[0].Port != "9090" {
		t.Fatalf("edge = %+v, want the denial on 9090", e)
	}
	if len(e.AllowedPorts) != 1 || e.AllowedPorts[0] != (PortStat{Port: "8080", Count: 30}) {
		t.Errorf("allowed ports = %+v, want 8080 x30 alone", e.AllowedPorts)
	}
}

// A live count runs from when the pair was first seen, and the edge says when
// that was. The history's count is for the stretch asked for.
func TestALiveEdgeSaysWhenItsCountBegan(t *testing.T) {
	now := time.Now()
	first := now.Add(-3 * time.Hour).Truncate(time.Second)
	a := entry("a", "allowed", now)
	a.FirstSeen = first
	b := entry("b", "allowed", now)
	b.Port, b.FirstSeen = "443", now.Add(-time.Hour)

	resp := build(t, []k8s.CiliumTopoEntry{a, b})
	if e := findEdge(resp, "demo/client", "demo/server"); e == nil || e.Since != first.UTC().Format(time.RFC3339) {
		t.Errorf("edge = %+v, want since %s", e, first.UTC().Format(time.RFC3339))
	}
	store := k8s.NewStore(nil, nil, nil, "")
	past := buildTopology(context.Background(), store, []k8s.CiliumTopoEntry{a}, true, nil, k8s.NodeIPMap{}, nil, nil, false)
	if e := findEdge(past, "demo/client", "demo/server"); e == nil || e.Since != "" {
		t.Errorf("history edge = %+v, want no since", e)
	}
}

// A denial whose policy could be named when it happened, and for which none
// can be named now, has lost its policy: nothing refuses that connection any
// more. One that never had a name stays, its cause not known to be over.
func TestADenialEndsWithItsPolicy(t *testing.T) {
	now := time.Now()
	store := k8s.NewStore(nil, nil, nil, "")
	explained := entry("a", "dropped", now)
	explained.Attributed = true
	unexplained := entry("b", "dropped", now)
	unexplained.DstPod = "other"
	store.SeedCiliumTopoForTest([]k8s.CiliumTopoEntry{explained, unexplained})

	resp := buildCiliumTopology(context.Background(), store, nil, k8s.NodeIPMap{}, nil, nil, false)

	if e := findEdge(resp, "demo/client", "demo/server"); e != nil {
		t.Errorf("edge = %+v, want the denial gone with its policy", e)
	}
	if e := findEdge(resp, "demo/client", "demo/other"); e == nil || !e.Blocked {
		t.Errorf("edge = %+v, want the unexplained denial kept", e)
	}
	// The past is what it was.
	past := buildTopology(context.Background(), store, []k8s.CiliumTopoEntry{explained}, true, nil, k8s.NodeIPMap{}, nil, nil, false)
	if e := findEdge(past, "demo/client", "demo/server"); e == nil || !e.Blocked {
		t.Errorf("history edge = %+v, want the denial kept", e)
	}
}

// A Job's pod that ran to an end is still there. The history does not call it
// deleted.
func TestHistoryTellsAFinishedPodFromADeletedOne(t *testing.T) {
	now := time.Now()
	ips := map[string]k8s.IPInfo{"10.1.0.7": {IP: "10.1.0.7", Name: "api", Namespace: "shop", Kind: "pod"}}
	from := func(key, pod string) k8s.CiliumTopoEntry {
		return k8s.CiliumTopoEntry{Key: key, SrcNs: "shop", SrcPod: pod, SrcIP: "10.1.0.9", DstNs: "shop", DstPod: "api",
			Port: "8080", Verdict: "allowed", Count: 1, LastSeen: now.Add(-time.Hour)}
	}
	nodes := k8s.NodeIPMap{FinishedPods: map[string]bool{"shop/backup-1": true}}
	resp := buildTopology(context.Background(), k8s.NewStore(nil, nil, nil, ""),
		[]k8s.CiliumTopoEntry{from("a", "backup-1"), from("b", "old-web")}, true, ips, nodes, nil, nil, false)

	got := map[string][2]bool{}
	for _, n := range resp.Nodes {
		got[n.ID] = [2]bool{n.Gone, n.Finished}
	}
	want := map[string][2]bool{"shop/backup-1": {true, true}, "shop/old-web": {true, false}, "shop/api": {false, false}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("gone, finished = %v, want %v", got, want)
	}
}
