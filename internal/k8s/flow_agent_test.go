package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"reflect"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/cooloo9871/K8s_Sentinel/internal/pbflow"
)

func v4(a, b, c, d byte) *pbflow.IP {
	return &pbflow.IP{IpFamily: &pbflow.IP_Ipv4{Ipv4: uint32(a)<<24 | uint32(b)<<16 | uint32(c)<<8 | uint32(d)}}
}

// A record between two pods, reported by the agent on node w1 (10.0.0.5).
func tcpRecord(flags uint32) *pbflow.Record {
	return &pbflow.Record{
		Network:   &pbflow.Network{SrcAddr: v4(10, 1, 0, 7), DstAddr: v4(10, 1, 1, 9)},
		Transport: &pbflow.Transport{SrcPort: 41000, DstPort: 80, Protocol: 6},
		AgentIp:   v4(10, 0, 0, 5),
		Flags:     flags,
		Packets:   1,
	}
}

// The bit for an ACK, which every packet of a connection after the first has.
const tcpACK = 0x10

var (
	testIPs = map[string]IPInfo{
		"10.1.0.7":  {IP: "10.1.0.7", Name: "client", Namespace: "demo", Kind: "pod"},
		"10.1.1.9":  {IP: "10.1.1.9", Name: "web", Namespace: "demo", Kind: "pod"},
		"10.96.0.8": {IP: "10.96.0.8", Name: "web", Namespace: "demo", Kind: "service"},
	}
	testNodes = NodeIPMap{IPToName: map[string]string{"10.0.0.5": "w1", "10.0.0.6": "w2"}}
)

func TestRecordBecomesANamedFlow(t *testing.T) {
	f, ok := newFlowTranslator().translate(tcpRecord(tcpSYN|tcpACK), testIPs, testNodes, time.Now())
	if !ok {
		t.Fatal("the record was not translated")
	}
	if f.SrcPod != "client" || f.SrcNs != "demo" || f.DstPod != "web" || f.DstPort != 80 || f.Protocol != "TCP" {
		t.Errorf("flow = %+v", f)
	}
	if f.NodeName != "w1" {
		t.Errorf("node = %q, want the node of the agent that reported it", f.NodeName)
	}
	if f.Verdict != "allowed" || f.IsReply {
		t.Errorf("verdict=%q reply=%v, want an allowed request", f.Verdict, f.IsReply)
	}
}

// The same cause is one number on one kernel and another on the next, so a
// drop is a policy's only by the reporting node's own numbering.
func TestDropCountsOnlyByTheReportingNodesNumbering(t *testing.T) {
	tr := newFlowTranslator()
	tr.setCauses("10.0.0.5", map[string]uint32{"OVS_DROP_EXPLICIT": 0x20003, "SKB_DROP_REASON_TCP_FLAGS": 24})
	tr.setCauses("10.0.0.6", map[string]uint32{"OVS_DROP_EXPLICIT": 0x30003, "SKB_DROP_REASON_TCP_FLAGS": 29})

	port := uint32(41000)
	dropped := func(agent *pbflow.IP, cause uint32) CiliumFlow {
		r := tcpRecord(tcpSYN | tcpACK)
		r.AgentIp, r.PktDropPackets, r.PktDropLatestDropCause = agent, 1, cause
		// Each a connection of its own, with packets the agent saw.
		port++
		r.Packets, r.Transport.SrcPort = 3, port
		f, _ := tr.translate(r, testIPs, testNodes, time.Now())
		return f
	}

	if f := dropped(v4(10, 0, 0, 5), 0x20003); !f.IsPolicyDenial() {
		t.Errorf("w1's policy drop was not one: %+v", f)
	}
	if f := dropped(v4(10, 0, 0, 6), 0x30003); !f.IsPolicyDenial() {
		t.Errorf("w2's policy drop was not one: %+v", f)
	}
	// w2's number, reported by w1: on w1 that is some other cause.
	if f := dropped(v4(10, 0, 0, 5), 0x30003); f.Verdict != "allowed" {
		t.Errorf("another node's number was taken for a policy drop: %+v", f)
	}
	// A connection closing drops packets too. That is not a denial.
	if f := dropped(v4(10, 0, 0, 5), 24); f.Verdict != "allowed" {
		t.Errorf("an ordinary kernel drop was drawn as a denial: %+v", f)
	}
	// A node that has not said how it numbers its causes: nothing is assumed.
	if f := dropped(v4(10, 0, 0, 9), 0x20003); f.Verdict != "allowed" {
		t.Errorf("a drop was called a policy's with no numbering to go by: %+v", f)
	}
}

// The handshake says who opened the connection, and later records of the
// same connection, which carry no handshake, are read by it.
func TestReplyIsToldFromTheHandshake(t *testing.T) {
	tr := newFlowTranslator()
	now := time.Now()
	back := func(flags uint32) *pbflow.Record {
		r := tcpRecord(flags)
		r.Network.SrcAddr, r.Network.DstAddr = r.Network.DstAddr, r.Network.SrcAddr
		r.Transport.SrcPort, r.Transport.DstPort = 80, 41000
		return r
	}
	if f, _ := tr.translate(tcpRecord(tcpSYN), testIPs, testNodes, now); f.IsReply {
		t.Error("the SYN was taken for a reply")
	}
	if f, _ := tr.translate(back(tcpSYNACK), testIPs, testNodes, now); !f.IsReply {
		t.Error("the SYN-ACK was taken for a request")
	}
	if f, _ := tr.translate(tcpRecord(0x10), testIPs, testNodes, now); f.IsReply {
		t.Error("a later packet from the opening end was taken for a reply")
	}
	if f, _ := tr.translate(back(0x10), testIPs, testNodes, now); !f.IsReply {
		t.Error("a later packet from the answering end was taken for a request")
	}

	// A server on a high port, a client on a lower one: the handshake still wins.
	tr = newFlowTranslator()
	r := tcpRecord(tcpSYN)
	r.Transport.SrcPort, r.Transport.DstPort = 30000, 50051
	if f, _ := tr.translate(r, testIPs, testNodes, now); f.IsReply {
		t.Error("a request to a high port was taken for a reply")
	}
}

// With no handshake to go by, the end with the lower port is the server.
func TestReplyWithoutAHandshakeGoesByThePort(t *testing.T) {
	tr := newFlowTranslator()
	r := tcpRecord(0)
	r.Transport = &pbflow.Transport{SrcPort: 53, DstPort: 47000, Protocol: 17}
	r.DnsId, r.DnsFlags, r.DnsName = 7, 0x8183, "nowhere.example."
	f, ok := tr.translate(r, testIPs, testNodes, time.Now())
	if !ok {
		t.Fatal("the DNS answer was not translated")
	}
	if f.L7Type != "DNS" || f.DNSQuery != "nowhere.example" || f.DNSRcode != "NXDomain" {
		t.Errorf("dns = %q %q %q", f.L7Type, f.DNSQuery, f.DNSRcode)
	}
	// What the agent learned of a lookup is on the answer, and the graph
	// draws requests: the answer is told as the lookup, asker first.
	if f.IsReply || f.SrcPod != "web" || f.DstPod != "client" || f.DstPort != 53 {
		t.Errorf("the lookup was not told from the asker's side: %+v", f)
	}

	// The same without DNS in it stays a reply.
	r = tcpRecord(0)
	r.Transport = &pbflow.Transport{SrcPort: 53, DstPort: 47000, Protocol: 17}
	if f, _ := tr.translate(r, testIPs, testNodes, time.Now()); !f.IsReply {
		t.Errorf("an answer from the lower port was taken for a request: %+v", f)
	}
}

// A Service address is neither end of a connection; the same connection is
// reported again with the pod's.
func TestServiceAddressRecordIsSkipped(t *testing.T) {
	r := tcpRecord(tcpSYN)
	r.Network.DstAddr = v4(10, 96, 0, 8)
	if _, ok := newFlowTranslator().translate(r, testIPs, testNodes, time.Now()); ok {
		t.Error("a record to a Service address became a flow")
	}
}

func TestNonIPRecordIsSkipped(t *testing.T) {
	r := tcpRecord(0)
	r.Network = &pbflow.Network{}
	if _, ok := newFlowTranslator().translate(r, testIPs, testNodes, time.Now()); ok {
		t.Error("a record with no addresses became a flow")
	}
}

// The collector accepts only the agents' certificate, and the agents get one
// signed by the same authority as the collector's own.
func TestFlowTLSGivesTheAgentsAMatchingCertificate(t *testing.T) {
	typed := k8sfake.NewSimpleClientset()
	s := NewStore(emptyPolicyClient(), typed, nil, "")
	ctx := context.Background()

	cfg, err := s.flowServerTLS(ctx, "sentinel-system")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Error("the collector does not require a client certificate")
	}
	agent, err := typed.CoreV1().Secrets("sentinel-system").Get(ctx, FlowAgentTLSSecret, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("the agents' secret was not written: %v", err)
	}
	if _, has := agent.Data["ca.key"]; has {
		t.Error("the agents were handed the authority's key")
	}
	pair, err := tls.X509KeyPair(agent.Data["tls.crt"], agent.Data["tls.key"])
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: cfg.ClientCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("the collector would refuse the agents' certificate: %v", err)
	}
	// And the agents accept the collector, by the name they dial.
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(agent.Data["ca.crt"])
	server, _ := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if _, err := server.Verify(x509.VerifyOptions{Roots: roots, DNSName: "sentinel-flows.sentinel-system.svc"}); err != nil {
		t.Errorf("the agents would refuse the collector: %v", err)
	}

	// A restart keeps the authority: the agents' certificate is left alone.
	before := agent.Data["tls.crt"]
	if _, err := s.flowServerTLS(ctx, "sentinel-system"); err != nil {
		t.Fatal(err)
	}
	agent, _ = typed.CoreV1().Secrets("sentinel-system").Get(ctx, FlowAgentTLSSecret, metav1.GetOptions{})
	if string(agent.Data["tls.crt"]) != string(before) {
		t.Error("the agents were given a new certificate although the authority had not changed")
	}

	// A secret left by another authority (a reinstalled Sentinel) is replaced.
	agent.Data["ca.crt"] = []byte("someone else's")
	_, _ = typed.CoreV1().Secrets("sentinel-system").Update(ctx, agent, metav1.UpdateOptions{})
	if _, err := s.flowServerTLS(ctx, "sentinel-system"); err != nil {
		t.Fatal(err)
	}
	agent, _ = typed.CoreV1().Secrets("sentinel-system").Get(ctx, FlowAgentTLSSecret, metav1.GetOptions{})
	if string(agent.Data["ca.crt"]) == "someone else's" {
		t.Error("the agents kept a certificate the collector does not accept")
	}
}

// Routers and neighbours announcing themselves are not connections.
func TestNetworkChatterIsSkipped(t *testing.T) {
	v6 := func(s string) *pbflow.IP { return &pbflow.IP{IpFamily: &pbflow.IP_Ipv6{Ipv6: net.ParseIP(s)}} }
	for name, addrs := range map[string][2]*pbflow.IP{
		"neighbour discovery": {v6("fe80::858:aff:fe80:1c"), v6("ff02::2")},
		"unspecified source":  {v6("::"), v6("ff02::1:ff82:198")},
		"broadcast":           {v4(10, 1, 0, 7), v4(255, 255, 255, 255)},
		"multicast":           {v4(10, 1, 0, 7), v4(224, 0, 0, 251)},
	} {
		r := tcpRecord(0)
		r.Transport.Protocol = 17
		r.Network.SrcAddr, r.Network.DstAddr = addrs[0], addrs[1]
		if _, ok := newFlowTranslator().translate(r, testIPs, testNodes, time.Now()); ok {
			t.Errorf("%s became a flow", name)
		}
	}
	// The cloud metadata address is link-local too, and a pod reaching it matters.
	r := tcpRecord(tcpSYN | tcpACK)
	r.Network.DstAddr = v4(169, 254, 169, 254)
	if _, ok := newFlowTranslator().translate(r, testIPs, testNodes, time.Now()); !ok {
		t.Error("a connection to the metadata address was skipped")
	}
}

// OVN-Kubernetes leaves node.Spec.PodCIDR empty and says the same in
// annotations, with the node's own addresses on the pod network derived from
// them.
func TestOVNNodeAddresses(t *testing.T) {
	m := NodeIPMap{IPToName: map[string]string{}}
	ovnNodeAddresses(&m, "worker1", map[string]string{
		"k8s.ovn.org/node-subnets": `{"default":["10.128.2.0/23"]}`,
		"k8s.ovn.org/node-id":      "5",
	})
	if len(m.PodCIDRs) != 1 || m.PodCIDRs[0] != "10.128.2.0/23" {
		t.Errorf("pod CIDRs = %v", m.PodCIDRs)
	}
	if m.IPToName["10.128.2.2"] != "worker1" {
		t.Errorf("the address the kubelet probes from is not the node's: %v", m.IPToName)
	}
	if m.IPToName["100.64.0.5"] != "worker1" {
		t.Errorf("the node's join address is not the node's: %v", m.IPToName)
	}

	// The form older releases wrote, and a node with no OVN annotations at all.
	m = NodeIPMap{IPToName: map[string]string{}}
	ovnNodeAddresses(&m, "n1", map[string]string{"k8s.ovn.org/node-subnets": `{"default":"10.244.1.0/24"}`})
	if len(m.PodCIDRs) != 1 || m.IPToName["10.244.1.2"] != "n1" {
		t.Errorf("single-subnet form: %+v", m)
	}
	m = NodeIPMap{IPToName: map[string]string{}}
	ovnNodeAddresses(&m, "n2", map[string]string{"k8s.ovn.org/node-id": "5"})
	if len(m.PodCIDRs) != 0 || len(m.IPToName) != 0 {
		t.Errorf("a node that is not OVN's got addresses: %+v", m)
	}
}

// A pod made a moment ago is not in the address map yet. An address inside a
// pod network that nothing knows asks for the map to be read again, and not
// again straight after.
func TestUnknownPodAddressAsksForNamesOnce(t *testing.T) {
	tr := newFlowTranslator()
	nodes := NodeIPMap{IPToName: map[string]string{"10.1.0.2": "w1"}, PodCIDRs: []string{"10.1.0.0/16"}}
	now := time.Now()
	batch := func(src *pbflow.IP) *pbflow.Records {
		r := tcpRecord(tcpSYN)
		r.Network.SrcAddr = src
		return &pbflow.Records{Entries: []*pbflow.Record{r}}
	}
	if tr.dueForNames(batch(v4(10, 1, 0, 7)), testIPs, nodes, now) {
		t.Error("known pods asked for the map to be read again")
	}
	if tr.dueForNames(batch(v4(10, 1, 0, 2)), testIPs, nodes, now) {
		t.Error("the node's own address asked for the map to be read again")
	}
	if tr.dueForNames(batch(v4(8, 8, 8, 8)), testIPs, nodes, now) {
		t.Error("an address outside the pod networks asked for the map to be read again")
	}
	if !tr.dueForNames(batch(v4(10, 1, 9, 9)), testIPs, nodes, now) {
		t.Fatal("an unknown pod address did not ask for the map to be read again")
	}
	if tr.dueForNames(batch(v4(10, 1, 9, 9)), testIPs, nodes, now.Add(time.Second)) {
		t.Error("it asked again a second later")
	}
	if !tr.dueForNames(batch(v4(10, 1, 9, 9)), testIPs, nodes, now.Add(6*time.Second)) {
		t.Error("it never asks again")
	}
}

// A connection a policy refuses is reported twice: where the SYN left the
// pod, untouched, and where it was dropped. Only the second is kept, or the
// first would stand as an allowed connection that never was.
func TestAnUnansweredSYNIsNoConnection(t *testing.T) {
	tr := newFlowTranslator()
	tr.setCauses("10.0.0.5", map[string]uint32{"OVS_DROP_EXPLICIT": 0x20003})
	now := time.Now()

	for _, flags := range []uint32{tcpSYN, tcpSYN | 0x40 | 0x80} { // plain, and asking for ECN
		if f, ok := tr.translate(tcpRecord(flags), testIPs, testNodes, now); ok {
			t.Errorf("flags %#x: a SYN nobody answered was kept as %+v", flags, f)
		}
	}
	// The same SYN where it was dropped is the denial.
	r := tcpRecord(tcpSYN)
	r.PktDropPackets, r.PktDropLatestDropCause = 1, 0x20003
	if f, ok := tr.translate(r, testIPs, testNodes, now); !ok || !f.IsPolicyDenial() {
		t.Errorf("the dropped SYN = %+v %v, want a policy denial", f, ok)
	}
	// An answered connection: the opening record alone is not kept, and the
	// packets that follow are, from the end that opened it.
	tr = newFlowTranslator()
	if _, ok := tr.translate(tcpRecord(tcpSYN), testIPs, testNodes, now); ok {
		t.Error("the opening record was kept before anything answered")
	}
	if f, ok := tr.translate(tcpRecord(tcpACK|0x08), testIPs, testNodes, now); !ok || f.IsReply || f.Verdict != "allowed" {
		t.Errorf("the packets after the handshake = %+v %v, want an allowed request", f, ok)
	}
	// A record holding the whole exchange is kept as it always was.
	if _, ok := newFlowTranslator().translate(tcpRecord(tcpSYN|tcpACK|0x08|0x200), testIPs, testNodes, now); !ok {
		t.Error("a whole connection in one record was not kept")
	}
	// UDP has no handshake and is not judged by one.
	u := tcpRecord(0)
	u.Transport.Protocol = 17
	if _, ok := tr.translate(u, testIPs, testNodes, now); !ok {
		t.Error("a UDP record was not kept")
	}
}

func TestTheAgentsHandshakeAnswerIsMarked(t *testing.T) {
	tr, now := newFlowTranslator(), time.Now()
	r := tcpRecord(tcpSYNACK | tcpACK)
	r.Network.SrcAddr, r.Network.DstAddr = r.Network.DstAddr, r.Network.SrcAddr
	r.Transport.SrcPort, r.Transport.DstPort = 80, 41000
	if f, ok := tr.translate(r, testIPs, testNodes, now); !ok || !f.IsReply || !f.Answered {
		t.Errorf("the answer to a handshake = %+v %v, want a reply marked answered", f, ok)
	}
	if f, _ := tr.translate(tcpRecord(tcpACK|0x08), testIPs, testNodes, now); f.Answered {
		t.Error("packets from the opening end were taken for an answer")
	}
}

// The same connection between two nodes comes from the agent of each. Counted
// from both it is twice what happened, so the first node to report it is the
// one believed, for the request and for the answer alike.
func TestAConnectionAcrossNodesIsCountedOnce(t *testing.T) {
	ips := map[string]IPInfo{
		"10.1.0.7":  {IP: "10.1.0.7", Name: "client", Namespace: "demo", Kind: "pod", Node: "w1"},
		"10.1.1.9":  {IP: "10.1.1.9", Name: "web", Namespace: "demo", Kind: "pod", Node: "w2"},
		"10.96.0.8": {IP: "10.96.0.8", Name: "web", Namespace: "demo", Kind: "service"},
	}
	from := func(agent *pbflow.IP, reply bool) *pbflow.Record {
		r := tcpRecord(tcpACK)
		r.AgentIp = agent
		if reply {
			r.Network.SrcAddr, r.Network.DstAddr = r.Network.DstAddr, r.Network.SrcAddr
			r.Transport.SrcPort, r.Transport.DstPort = r.Transport.DstPort, r.Transport.SrcPort
		}
		return r
	}
	w1, w2 := v4(10, 0, 0, 5), v4(10, 0, 0, 6)
	now := time.Now()

	tr := newFlowTranslator()
	for _, c := range []struct {
		name  string
		agent *pbflow.IP
		reply bool
		keep  bool
	}{
		{"request seen where it was opened", w1, false, true},
		{"request seen where it arrived", w2, false, false},
		{"answer seen where the connection was opened", w1, true, true},
		{"answer seen where it was sent", w2, true, false},
		{"request seen where it was opened, again", w1, false, true},
	} {
		if _, ok := tr.translate(from(c.agent, c.reply), ips, testNodes, now); ok != c.keep {
			t.Errorf("%s: kept = %v, want %v", c.name, ok, c.keep)
		}
	}

	// A node that stops reporting a connection leaves it to the other.
	if _, ok := tr.translate(from(w2, false), ips, testNodes, now.Add(2*time.Minute)); !ok {
		t.Error("a connection its first node went quiet about was left unreported")
	}

	// A drop is reported where it happened, whoever reports what got through.
	tr.setCauses("10.0.0.6", map[string]uint32{"OVS_DROP_EXPLICIT": 8})
	drop := from(w2, false)
	drop.PktDropPackets, drop.PktDropLatestDropCause = 1, 8
	if f, ok := tr.translate(drop, ips, testNodes, now); !ok || f.Verdict != "dropped" {
		t.Errorf("a drop on the far node = %+v, %v, want it kept", f, ok)
	}
}

// Through a Service, the node a connection was opened on may see nothing of it
// but the Service's address: with kube-proxy and an IP-in-IP tunnel (Calico's
// default) the translated packet leaves through a device the agent cannot
// read. The node it arrives on is then the only one to report it with the
// pod's address, and is believed.
func TestAConnectionThroughAServiceToAnotherNodeIsRecorded(t *testing.T) {
	ips := map[string]IPInfo{
		"10.1.0.7":  {IP: "10.1.0.7", Name: "client", Namespace: "demo", Kind: "pod", Node: "w1"},
		"10.1.1.9":  {IP: "10.1.1.9", Name: "web", Namespace: "demo", Kind: "pod", Node: "w2"},
		"10.96.0.8": {IP: "10.96.0.8", Name: "web", Namespace: "demo", Kind: "service"},
	}
	tr, now := newFlowTranslator(), time.Now()
	tr.setCauses("10.0.0.5", nil)
	tr.setCauses("10.0.0.6", nil)

	// Where it was opened: to the Service's address and port.
	opened := tcpRecord(tcpSYN | tcpACK)
	opened.Network.DstAddr = v4(10, 96, 0, 8)
	if f, ok := tr.translate(opened, ips, testNodes, now); ok {
		t.Errorf("the record to the Service's address was kept: %+v", f)
	}
	// Where it arrived: to the pod, on the port the pod listens on.
	arrived := tcpRecord(tcpSYN | tcpACK)
	arrived.AgentIp = v4(10, 0, 0, 6)
	arrived.Transport.DstPort = 8080
	f, ok := tr.translate(arrived, ips, testNodes, now)
	if !ok {
		t.Fatal("the only record of the connection with the pod's address was dropped")
	}
	if f.SrcPod != "client" || f.DstPod != "web" || f.DstPort != 8080 || f.Verdict != "allowed" || f.IsReply {
		t.Errorf("flow = %+v, want client to web:8080, allowed", f)
	}
}

// What a node dropped without the agent seeing it on any interface is not
// traffic: a connection closing, a packet for a socket that is gone. On a node
// that shares its kernel with others (kind's do) it is not even the node's own.
func TestADropAndNothingElseIsNoTraffic(t *testing.T) {
	tr, now := newFlowTranslator(), time.Now()
	tr.setCauses("10.0.0.5", map[string]uint32{"SKB_DROP_REASON_NETFILTER_DROP": 11, "SKB_DROP_REASON_QUEUE_PURGE": 88})
	r := tcpRecord(0)
	r.Packets, r.PktDropPackets, r.PktDropLatestDropCause, r.PktDropLatestFlags = 0, 1, 88, 0x200
	if f, ok := tr.translate(r, testIPs, testNodes, now); ok {
		t.Errorf("a record of nothing but a dropped packet was kept as %+v", f)
	}
}

// kube-proxy refuses in the same packet filter a policy is enforced in, and
// the kernel gives the one cause for both: a NodePort with no pod behind it,
// one that keeps to its own node's pods and has none there. No policy governs
// a connection with no pod at either end, and none decides one to a port
// kube-proxy refuses whatever the policy says. Neither is a denial, and
// neither got through.
func TestAFilterDropThatIsNoPolicysIsNotRecorded(t *testing.T) {
	nodes := NodeIPMap{
		IPToName:     map[string]string{"10.0.0.5": "w1", "10.0.0.6": "w2"},
		refusedPorts: map[string]bool{"TCP/30182": true, "UDP/30183": true, "w1/UDP/30186": true},
	}
	drop := func(src, dst *pbflow.IP, proto, port uint32) *pbflow.Record {
		r := tcpRecord(tcpSYN)
		r.Network.SrcAddr, r.Network.DstAddr = src, dst
		r.Transport.Protocol, r.Transport.DstPort = proto, port
		r.PktDropPackets, r.PktDropLatestDropCause, r.PktDropLatestFlags = 1, 11, tcpSYN
		if proto == 17 {
			r.Flags, r.PktDropLatestFlags = 0, 0
		}
		return r
	}
	sent := func(src, dst *pbflow.IP, port uint32) *pbflow.Record {
		r := drop(src, dst, 17, port)
		r.PktDropPackets, r.PktDropLatestDropCause = 0, 0
		return r
	}
	for _, c := range []struct {
		name   string
		r      *pbflow.Record
		denial bool
	}{
		{"from outside to a NodePort with no pod behind it", drop(v4(172, 20, 0, 8), v4(10, 0, 0, 5), 6, 30182), false},
		{"from a node to another node's port", drop(v4(10, 0, 0, 6), v4(10, 0, 0, 5), 6, 30184), false},
		{"from a pod to a NodePort with no pod behind it", drop(v4(10, 1, 0, 7), v4(10, 0, 0, 5), 6, 30182), false},
		{"the same over UDP", drop(v4(10, 1, 0, 7), v4(10, 0, 0, 5), 17, 30183), false},
		{"the same over UDP, the drop reported apart", sent(v4(10, 1, 0, 7), v4(10, 0, 0, 5), 30183), false},
		{"from outside over UDP to a NodePort that keeps to its node's pods, where there are none", sent(v4(172, 20, 0, 8), v4(10, 0, 0, 5), 30186), false},
		{"from a pod to a port of a node that is no such NodePort", drop(v4(10, 1, 0, 7), v4(10, 0, 0, 5), 6, 6443), true},
		{"from outside to a pod", drop(v4(172, 20, 0, 8), v4(10, 1, 1, 9), 6, 8080), true},
	} {
		tr := newFlowTranslator()
		tr.setCauses("10.0.0.5", map[string]uint32{"SKB_DROP_REASON_NETFILTER_DROP": 11})
		f, ok := tr.translate(c.r, testIPs, nodes, time.Now())
		if c.denial && (!ok || !f.IsPolicyDenial()) {
			t.Errorf("%s = %+v %v, want a policy denial", c.name, f, ok)
		}
		if !c.denial && ok {
			t.Errorf("%s was recorded as %s (%s), want nothing", c.name, f.Verdict, f.DropReason)
		}
	}
	// The pods of the node itself reach that NodePort through any pod of the
	// Service, wherever it is.
	r := sent(v4(10, 1, 0, 7), v4(10, 0, 0, 5), 30186)
	if f, ok := newFlowTranslator().translate(r, testIPs, nodes, time.Now()); !ok || f.Verdict != "allowed" {
		t.Errorf("a pod's UDP to a NodePort that keeps to its node's pods = %+v %v, want it recorded", f, ok)
	}
}

// A NodePort is refused where the Service has no pod that is ready, and one
// that keeps to its own node's pods on each node that has none.
func TestRefusedPortsAreTheNodePortsWithNoPodBehindThem(t *testing.T) {
	ready, notReady := true, false
	svc := func(name string, port int32, proto corev1.Protocol) *corev1.Service {
		return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "demo"},
			Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeNodePort, Ports: []corev1.ServicePort{{Port: 80, NodePort: port, Protocol: proto}}}}
	}
	w2 := "w2"
	slice := func(name string, isReady *bool) *discoveryv1.EndpointSlice {
		return &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Name: name + "-x", Namespace: "demo", Labels: map[string]string{discoveryv1.LabelServiceName: name}},
			Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.1.1.9"}, NodeName: &w2, Conditions: discoveryv1.EndpointConditions{Ready: isReady}}},
		}
	}
	local := svc("local", 30186, corev1.ProtocolUDP)
	local.Spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyLocal
	s := &Store{typed: k8sfake.NewSimpleClientset(
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w2"}},
		local, slice("local", &ready),
		svc("empty", 30182, corev1.ProtocolTCP), svc("empty-udp", 30183, corev1.ProtocolUDP),
		svc("web", 30180, corev1.ProtocolTCP), slice("web", &ready),
		svc("starting", 30185, ""), slice("starting", &notReady),
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "inside", Namespace: "demo"}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 80}}}},
	)}
	got := s.ListNodeIPMap(context.Background()).refusedPorts
	want := map[string]bool{"TCP/30182": true, "UDP/30183": true, "TCP/30185": true, "w1/UDP/30186": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("refused ports = %v, want %v", got, want)
	}
}

// The list of refused NodePorts is read every half minute, and a Service gets
// its first ready pod in between: scaled up from none, or its one pod
// restarted. kube-proxy forwards at once. A connection that was answered, or a
// packet that was translated on to a pod, got through whatever the list says,
// and is recorded from the first one. Back at no pod, what is refused is left
// out again.
func TestAConnectionThatWorkedIsRecordedWhateverTheListOfRefusedPortsSays(t *testing.T) {
	ctx := context.Background()
	ready := true
	typed := k8sfake.NewSimpleClientset(
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}, Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.5"}}}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "demo"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeNodePort,
			Ports: []corev1.ServicePort{{Port: 80, NodePort: 30182}, {Port: 81, NodePort: 30183, Protocol: corev1.ProtocolUDP}}}},
	)
	s := &Store{typed: typed}
	slice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Name: "web-x", Namespace: "demo", Labels: map[string]string{discoveryv1.LabelServiceName: "web"}},
		Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.1.1.9"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
	}
	to := func(proto, port, flags uint32) *pbflow.Record {
		r := tcpRecord(flags)
		r.Network.SrcAddr, r.Network.DstAddr = v4(172, 20, 0, 8), v4(10, 0, 0, 5)
		r.Transport.Protocol, r.Transport.DstPort = proto, port
		return r
	}
	answered := to(6, 30182, tcpSYN|tcpACK)
	translated := to(17, 30183, 0)
	translated.Xlat = &pbflow.Xlat{SrcAddr: v4(10, 0, 0, 5), DstAddr: v4(10, 1, 1, 9), SrcPort: 40000, DstPort: 8081}
	refusedTCP := to(6, 30182, 0)
	refusedTCP.Packets, refusedTCP.PktDropPackets, refusedTCP.PktDropLatestDropCause, refusedTCP.PktDropLatestFlags = 0, 1, 11, tcpSYN
	refusedUDP := to(17, 30183, 0)
	// On its way to another node's address a pod's packet has its source
	// rewritten to its own node's. That is a translation, and not one to a pod.
	masqueraded := to(17, 30183, 0)
	masqueraded.Network.SrcAddr = v4(10, 1, 0, 7)
	masqueraded.Xlat = &pbflow.Xlat{SrcAddr: v4(10, 0, 0, 6), DstAddr: v4(10, 0, 0, 5), SrcPort: 40000, DstPort: 30183}
	kept := func(nodes NodeIPMap, r *pbflow.Record) bool {
		tr := newFlowTranslator()
		tr.setCauses("10.0.0.5", map[string]uint32{"SKB_DROP_REASON_NETFILTER_DROP": 11})
		_, ok := tr.translate(r, testIPs, nodes, time.Now())
		return ok
	}

	none := s.ListNodeIPMap(ctx)
	if !none.refusedPorts["TCP/30182"] || !none.refusedPorts["UDP/30183"] {
		t.Fatalf("with no pod behind the Service its NodePorts are not refused: %v", none.refusedPorts)
	}
	if kept(none, refusedTCP) || kept(none, refusedUDP) || kept(none, masqueraded) {
		t.Error("what a NodePort with no pod behind it refused was recorded")
	}
	// The first ready pod, and the list as it was read before.
	if !kept(none, answered) {
		t.Error("a connection to the NodePort that was answered is not recorded, by a list read before the pod was ready")
	}
	if !kept(none, translated) {
		t.Error("UDP to the NodePort that was translated on to the pod is not recorded, by a list read before the pod was ready")
	}

	if _, err := typed.DiscoveryV1().EndpointSlices("demo").Create(ctx, slice, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	backed := s.ListNodeIPMap(ctx)
	if len(backed.refusedPorts) != 0 {
		t.Fatalf("with a ready pod behind the Service: refused %v", backed.refusedPorts)
	}
	if !kept(backed, answered) || !kept(backed, translated) || !kept(backed, refusedUDP) {
		t.Error("traffic to a NodePort with a ready pod behind it is not recorded")
	}

	if err := typed.DiscoveryV1().EndpointSlices("demo").Delete(ctx, "web-x", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	again := s.ListNodeIPMap(ctx)
	if !again.refusedPorts["TCP/30182"] || !again.refusedPorts["UDP/30183"] {
		t.Fatalf("back at no pod the NodePorts are not refused: %v", again.refusedPorts)
	}
	if kept(again, refusedTCP) || kept(again, refusedUDP) {
		t.Error("back at no pod, what the NodePort refused was recorded")
	}
}

// The agent also reports an address translation by itself, of a connection
// whose packets it saw on no interface. An opening nobody answered, sent on
// under the node's address, looked like traffic that way.
func TestATranslationAndNothingElseIsNoTraffic(t *testing.T) {
	tr, r := newFlowTranslator(), tcpRecord(0)
	r.Packets = 0
	r.Xlat = &pbflow.Xlat{SrcAddr: v4(10, 0, 0, 5), DstAddr: r.Network.DstAddr, SrcPort: 40000, DstPort: 8080}
	if f, ok := tr.translate(r, testIPs, testNodes, time.Now()); ok {
		t.Errorf("a record of nothing but a translation was kept as %+v", f)
	}
}

// Calico, kindnet and every other network that enforces policy with the
// kernel's packet filter drop with one cause, which the kernel also gives for
// whatever else a filter rule drops. It is a denial where the packet dropped
// is the one that opens a connection, and nothing of the connection got past.
func TestAPacketFilterDropOfAnOpeningIsADenial(t *testing.T) {
	now := time.Now()
	causes := map[string]uint32{"SKB_DROP_REASON_NETFILTER_DROP": 11}
	rec := func(packets uint64, flags, dropped uint32) *pbflow.Record {
		r := tcpRecord(flags)
		r.Packets, r.PktDropPackets, r.PktDropLatestDropCause, r.PktDropLatestFlags = packets, 1, 11, dropped
		return r
	}
	for _, c := range []struct {
		name string
		r    *pbflow.Record
	}{
		{"the SYN, seen on the pod's interface and dropped", rec(1, tcpSYN, tcpSYN)},
		{"the SYN, dropped after the Service's translation and seen nowhere", rec(0, 0, tcpSYN)},
	} {
		tr := newFlowTranslator()
		tr.setCauses("10.0.0.5", causes)
		if f, ok := tr.translate(c.r, testIPs, testNodes, now); !ok || !f.IsPolicyDenial() {
			t.Errorf("%s = %+v %v, want a policy denial", c.name, f, ok)
		}
	}

	// A packet of a connection that is open, dropped by a rule: not a denial of
	// the connection.
	tr := newFlowTranslator()
	tr.setCauses("10.0.0.5", causes)
	if f, ok := tr.translate(rec(9, tcpSYN|tcpACK, tcpACK), testIPs, testNodes, now); !ok || f.Verdict != "allowed" {
		t.Errorf("an open connection that lost a packet = %+v %v, want it allowed", f, ok)
	}
	// And of one the agent saw nothing of: nothing to say.
	if f, ok := tr.translate(rec(0, 0, tcpACK), testIPs, testNodes, now); ok {
		t.Errorf("a stray dropped packet was kept as %+v", f)
	}

	// UDP opens nothing. It is denied where every packet of the record was dropped.
	udp := func(packets, dropped uint64) *pbflow.Record {
		r := tcpRecord(0)
		r.Transport.Protocol = 17
		r.Packets, r.PktDropPackets, r.PktDropLatestDropCause = packets, dropped, 11
		return r
	}
	if f, ok := tr.translate(udp(2, 2), testIPs, testNodes, now); !ok || !f.IsPolicyDenial() {
		t.Errorf("UDP dropped whole = %+v %v, want a policy denial", f, ok)
	}
	if f, ok := tr.translate(udp(40, 1), testIPs, testNodes, now); !ok || f.Verdict != "allowed" {
		t.Errorf("UDP that lost one packet of many = %+v %v, want it allowed", f, ok)
	}
}

// kind's nodes share one kernel, and the agent of each reports every drop of
// all of them.
func TestADenialReportedByTwoNodesIsCountedOnce(t *testing.T) {
	tr, now := newFlowTranslator(), time.Now()
	kept := 0
	for _, agent := range []*pbflow.IP{v4(10, 0, 0, 5), v4(10, 0, 0, 6), v4(10, 0, 0, 5)} {
		tr.setCauses(pbAddr(agent), map[string]uint32{"SKB_DROP_REASON_NETFILTER_DROP": 11})
		r := tcpRecord(0)
		r.AgentIp, r.PktDropPackets, r.PktDropLatestDropCause, r.PktDropLatestFlags = agent, 1, 11, tcpSYN
		if _, ok := tr.translate(r, testIPs, testNodes, now); ok {
			kept++
		}
	}
	if kept != 2 {
		t.Errorf("kept %d of three reports, want the two of the node that reported first", kept)
	}
}

// The API server and every other Service of pods on the host network end at a
// node's address. Nothing sees such a connection with the pod that opened it
// and the node it reached together, except the agent that watched the
// Service's address being translated, and says so in the same record.
func TestAServiceThatEndsAtANodeIsRecordedByItsTranslation(t *testing.T) {
	ips := map[string]IPInfo{
		"10.1.0.7":  {IP: "10.1.0.7", Name: "client", Namespace: "demo", Kind: "pod", Node: "w1"},
		"10.1.1.9":  {IP: "10.1.1.9", Name: "web", Namespace: "demo", Kind: "pod", Node: "w2"},
		"10.96.0.1": {IP: "10.96.0.1", Name: "kubernetes", Namespace: "default", Kind: "service"},
		"10.96.0.8": {IP: "10.96.0.8", Name: "web", Namespace: "demo", Kind: "service"},
	}
	toService := func(service, backend *pbflow.IP, port uint32) *pbflow.Record {
		r := tcpRecord(tcpSYN | tcpACK)
		r.Packets = 6
		r.Network.DstAddr, r.Transport.DstPort = service, 443
		// The source as the node rewrote it on the way out, which is not the
		// pod's and is not used.
		r.Xlat = &pbflow.Xlat{SrcAddr: v4(10, 0, 0, 5), SrcPort: 14448, DstAddr: backend, DstPort: port}
		return r
	}
	tr, now := newFlowTranslator(), time.Now()

	f, ok := tr.translate(toService(v4(10, 96, 0, 1), v4(10, 0, 0, 6), 6443), ips, testNodes, now)
	if !ok {
		t.Fatal("a connection to the API server through its Service was not recorded")
	}
	if f.SrcPod != "client" || f.DstIP != "10.0.0.6" || f.DstPort != 6443 || f.Verdict != "allowed" || f.IsReply {
		t.Errorf("flow = %+v, want client to 10.0.0.6:6443, allowed", f)
	}

	// Where the network does not rewrite the source, the same agent has the
	// connection once more as it left the node. It is one connection.
	left := tcpRecord(tcpSYN | tcpACK)
	left.Network.DstAddr, left.Transport.DstPort = v4(10, 0, 0, 6), 6443
	if f, ok := tr.translate(left, ips, testNodes, now); ok {
		t.Errorf("the same connection was recorded again as %+v", f)
	}
	// Its answer is not counted, and is the proof that it was answered.
	answer := tcpRecord(tcpSYNACK | tcpACK)
	answer.Network.SrcAddr, answer.Network.DstAddr = v4(10, 0, 0, 6), v4(10, 1, 0, 7)
	answer.Transport.SrcPort, answer.Transport.DstPort = 6443, 41000
	if f, ok := tr.translate(answer, ips, testNodes, now); !ok || !f.IsReply || !f.Answered {
		t.Errorf("the answer = %+v %v, want a reply marked answered", f, ok)
	}

	// A Service of pods is recorded where the pod's own address is seen, as
	// it always was.
	if f, ok := tr.translate(toService(v4(10, 96, 0, 8), v4(10, 1, 1, 9), 8080), ips, testNodes, now); ok {
		t.Errorf("the record to a Service of pods was kept: %+v", f)
	}
	// A translation the agent watched for a connection it saw no packet of,
	// which is another node's on a kernel that is shared.
	none := toService(v4(10, 96, 0, 1), v4(10, 0, 0, 6), 6443)
	none.Packets, none.Transport.SrcPort = 0, 41001
	if f, ok := tr.translate(none, ips, testNodes, now); ok {
		t.Errorf("a translation and no packet was kept as %+v", f)
	}
}

// Calico gives pods addresses out of blocks of its own, which are in no
// node's pod range. A pod made a moment ago is known for one all the same, by
// the range of the whole cluster.
func TestThePodNetworkIsTheClustersWhereNodesHaveNoRangeOfTheirOwn(t *testing.T) {
	typed := k8sfake.NewSimpleClientset(
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}, Spec: corev1.NodeSpec{PodCIDR: "10.244.1.0/24"}},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "kube-controller-manager-cp", Namespace: "kube-system", Labels: map[string]string{"component": "kube-controller-manager"}},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Command: []string{"kube-controller-manager", "--cluster-cidr=10.244.0.0/16"}}}},
		},
	)
	s := &Store{typed: typed, client: dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		ciliumNodeGVR: "CiliumNodeList", serviceCIDRGVR: "ServiceCIDRList",
	})}
	s.flowSource.Store("agent")
	nodes := s.ListNodeIPMap(context.Background())
	if !IPInCIDRs("10.244.216.196", nodes.PodCIDRs) {
		t.Fatalf("an address of one of Calico's blocks is not in the pod network: %v", nodes.PodCIDRs)
	}
	r := tcpRecord(tcpSYN)
	r.Network.SrcAddr = v4(10, 244, 216, 196)
	if !newFlowTranslator().dueForNames(&pbflow.Records{Entries: []*pbflow.Record{r}}, testIPs, nodes, time.Now()) {
		t.Error("a new pod's address did not ask for the map to be read again")
	}
}

func TestCalicoNodeAddresses(t *testing.T) {
	m := NodeIPMap{IPToName: map[string]string{}}
	calicoNodeAddresses(&m, "w1", map[string]string{
		"projectcalico.org/IPv4Address":         "10.0.0.5/24",
		"projectcalico.org/IPv4IPIPTunnelAddr":  "10.244.134.128",
		"projectcalico.org/IPv4VXLANTunnelAddr": "10.244.134.129",
	})
	if m.IPToName["10.244.134.128"] != "w1" || m.IPToName["10.244.134.129"] != "w1" || len(m.IPToName) != 2 {
		t.Errorf("the node's tunnel addresses are not the node's: %v", m.IPToName)
	}
	m = NodeIPMap{IPToName: map[string]string{}}
	calicoNodeAddresses(&m, "w2", map[string]string{"k8s.ovn.org/node-id": "5"})
	if len(m.IPToName) != 0 {
		t.Errorf("a node that is not Calico's got addresses: %v", m.IPToName)
	}
}

// An agent sees its node's network segment, not only its cluster.
func TestTrafficBetweenOutsidersIsSkipped(t *testing.T) {
	nodes := NodeIPMap{IPToName: map[string]string{"10.0.0.5": "w1"}, PodCIDRs: []string{"10.1.0.0/16"}}
	between := func(src, dst *pbflow.IP) *pbflow.Record {
		r := tcpRecord(tcpACK)
		r.Network.SrcAddr, r.Network.DstAddr = src, dst
		return r
	}
	for _, c := range []struct {
		name     string
		src, dst *pbflow.IP
		keep     bool
	}{
		{"two other hosts", v4(172, 20, 0, 8), v4(172, 20, 0, 9), false},
		{"a host and the segment's broadcast", v4(172, 20, 0, 8), v4(172, 20, 255, 255), false},
		{"a host to a pod", v4(172, 20, 0, 8), v4(10, 1, 1, 9), true},
		{"a pod to a host", v4(10, 1, 0, 7), v4(172, 20, 0, 9), true},
		{"a host to a node", v4(172, 20, 0, 8), v4(10, 0, 0, 5), true},
		{"a host to a pod not yet named", v4(172, 20, 0, 8), v4(10, 1, 9, 9), true},
	} {
		if _, ok := newFlowTranslator().translate(between(c.src, c.dst), testIPs, nodes, time.Now()); ok != c.keep {
			t.Errorf("%s: kept = %v, want %v", c.name, ok, c.keep)
		}
	}
	// Without the cluster's addresses nothing can be called an outsider.
	if _, ok := newFlowTranslator().translate(between(v4(172, 20, 0, 8), v4(172, 20, 0, 9)), nil, nodes, time.Now()); !ok {
		t.Error("skipped with no addresses to go by")
	}
}

// The agent carries 31 bytes of a name. A Service's full name is longer than
// that more often than not, and the end it lost is the one thing known.
func TestACutServiceNameIsCompleted(t *testing.T) {
	services := map[string]bool{"web/sentinel-exp": true, "kubernetes/default": true,
		"sentinel-flows/sentinel-system": true, "web/shop": true, "oauth-openshift/apps": true}
	isService := func(name, ns string) bool { return services[name+"/"+ns] }
	for _, c := range []struct{ got, want string }{
		{"web.sentinel-exp.svc.cluster", "web.sentinel-exp.svc.cluster.local"},
		{"kubernetes.default.svc.cluster", "kubernetes.default.svc.cluster.local"},
		// Cut before "svc": even that did not fit.
		{"sentinel-flows.sentinel-system", "sentinel-flows.sentinel-system.svc.cluster.local"},
		// Short enough that the next label would have fitted: this is what
		// was asked for.
		{"web.shop.svc", "web.shop.svc"},
		{"kubernetes.default.svc", "kubernetes.default.svc"},
		{"web.shop.svc.cluster.local", "web.shop.svc.cluster.local"},
		// No such Service, or not how its name goes on.
		{"api.sentinel-exp.svc.cluster", "api.sentinel-exp.svc.cluster"},
		{"oauth-openshift.apps.topgun", "oauth-openshift.apps.topgun"},
		{"web.sentinel-exp.svc.clusterx", "web.sentinel-exp.svc.clusterx"},
		{"localhost", "localhost"},
	} {
		if got := completeDNSName(c.got, "cluster.local", isService); got != c.want {
			t.Errorf("%s: %s, want %s", c.got, got, c.want)
		}
	}
	if got := completeDNSName("web.sentinel-exp.svc.cluster", "", isService); got != "web.sentinel-exp.svc.cluster" {
		t.Errorf("with no domain known: %s", got)
	}
}

func TestClusterDomainComesFromTheSearchList(t *testing.T) {
	conf := "search sentinel-system.svc.k8s.example svc.k8s.example k8s.example\nnameserver 10.96.0.10\noptions ndots:5\n"
	if got := searchClusterDomain(conf); got != "k8s.example" {
		t.Errorf("domain = %q", got)
	}
	if got := searchClusterDomain("nameserver 8.8.8.8\n"); got != "" {
		t.Errorf("domain = %q with no search list", got)
	}
}
