package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"google.golang.org/grpc"

	"github.com/cooloo9871/K8s_Sentinel/internal/pbflow"
)

// Flows on a cluster without Cilium. A DaemonSet of flow agents (the NetObserv
// eBPF agent) watches each node's packets and pushes records to the collector
// port served here; each record becomes a CiliumFlow, and everything after
// that is the code Hubble's flows already go through.

const (
	flowAgentDaemonSet = "sentinel-flow-agent"
	// DropCausesPath is where a node reports how its kernel numbers the drop
	// causes, on the collector port.
	DropCausesPath = "/drop-causes"
)

// policyDropCauses are the kernel's drop causes that mean a network policy
// dropped the packet. Everything else the kernel drops (a connection closing,
// a checksum, a full queue) is not a denial, and drawing it as one would teach
// people to ignore the colour. Only causes measured on a real cluster are
// here: OVS_DROP_EXPLICIT is what OVN-Kubernetes and Antrea drop with, and the
// packet filter's is what Calico and kindnet do. A filter rule drops for other
// ends than a policy's too, so that one counts only as deniedOpening says.
var policyDropCauses = map[string]bool{
	"OVS_DROP_EXPLICIT": true,
	packetFilterDrop:    true,
}

const packetFilterDrop = "SKB_DROP_REASON_NETFILTER_DROP"

// detectFlowAgent reports whether the flow agents are installed.
func (s *Store) detectFlowAgent(ctx context.Context) bool {
	if s.typed == nil {
		return false
	}
	var ds *appsv1.DaemonSet
	ds, err := s.typed.AppsV1().DaemonSets(OwnNamespace()).Get(ctx, flowAgentDaemonSet, metav1.GetOptions{})
	return err == nil && ds != nil
}

// flowTranslator turns agent records into flows. It holds what a single
// record does not say: how each node numbers its drop causes, and which end of
// a connection opened it.
type flowTranslator struct {
	mu sync.Mutex
	// Agent address → the cause numbers that are policy drops on that node,
	// with their names. A kernel numbers its causes as it was built, so two
	// nodes of one cluster can disagree, and do during an upgrade.
	causes map[string]map[uint32]string
	conns  map[connKey]connState
	// Connection, let through or dropped → the agent whose records of it are
	// the ones kept.
	reporters map[reportKey]reporter
	seen      int
	// When the address map was last read again for an unknown pod address.
	namesRead time.Time
}

type connKey struct {
	a, b  string // "ip:port", a < b
	proto uint32
}

type connState struct {
	initiator string
	at        time.Time
}

type reportKey struct {
	conn    connKey
	dropped bool
}

type reporter struct {
	agent string
	// Whether its records are of the connection to a Service's address, read
	// by their translation.
	translated bool
	at         time.Time
}

func newFlowTranslator() *flowTranslator {
	return &flowTranslator{causes: map[string]map[uint32]string{}, conns: map[connKey]connState{}, reporters: map[reportKey]reporter{}}
}

// setCauses records a node's numbering. all is every cause the node's kernel
// defines, name to number; the ones that count are picked here, so the list of
// those stays in one place.
func (t *flowTranslator) setCauses(agentIP string, all map[string]uint32) {
	picked := map[uint32]string{}
	for name, n := range all {
		if policyDropCauses[name] {
			picked[n] = name
		}
	}
	t.mu.Lock()
	t.causes[agentIP] = picked
	t.mu.Unlock()
}

// ofCluster reports whether an address is a node's or inside a pod network.
func ofCluster(addr string, nodes NodeIPMap) bool {
	_, node := nodes.IPToName[addr]
	return node || IPInCIDRs(addr, nodes.PodCIDRs)
}

// knows reports whether the node of that agent has said how it numbers its
// drop causes.
func (t *flowTranslator) knows(agentIP string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.causes[agentIP]
	return ok
}

const (
	tcpSYN    = 0x02  // a bare SYN: the packet that opens a connection
	tcpSYNACK = 0x100 // the agent's own bit for SYN+ACK, the answer to it
	// What a SYN may carry and still be nothing but a SYN: the two bits that
	// ask for congestion notification, and the urgent bit.
	tcpSYNExtras = 0x20 | 0x40 | 0x80

	connMemory = 10 * time.Minute
	// How long a connection stays with the agent that reported it after that
	// agent's last record of it. An agent reports a connection in use every
	// few seconds.
	reporterMemory = time.Minute
)

// firstToReport says whether a record of a connection is from the agent whose
// records of it are kept: the first to send one that was kept.
//
// A connection between two nodes is seen by the agent of each, and counted
// from both it is twice what happened. Which of the two sees it as it was is
// not the same everywhere: with a tunnel the agent cannot read, the node a
// connection through a Service was opened on has it with the Service's address
// and nothing else, and the node it arrived on is the only one to have it with
// the pod's. So no node is preferred; one is kept to.
//
// One agent can have a connection twice as well, to a Service's address with
// its translation and as it went on from there, and is kept to one of the two
// the same way. An answer is in the second form only, and counts for neither.
func (t *flowTranslator) firstToReport(agent string, translated, reply bool, key reportKey, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	r, ok := t.reporters[key]
	if ok && now.Sub(r.at) < reporterMemory {
		if r.agent != agent || (!reply && r.translated != translated) {
			return false
		}
		r.at = now
		t.reporters[key] = r
		return true
	}
	if !reply {
		t.reporters[key] = reporter{agent: agent, translated: translated, at: now}
	}
	return true
}

// deniedOpening says whether what a packet filter dropped is a connection
// being refused: the packet that opens one, with nothing of the connection let
// through. A filter also drops packets of a connection that is open, ones its
// connection tracking no longer knows, and those are not a policy's denial.
// UDP and the rest open nothing, and are denied where all of it was dropped.
func deniedOpening(r *pbflow.Record) bool {
	if r.GetTransport().GetProtocol() == 6 {
		return unansweredSYN(r.GetPktDropLatestFlags()) && r.GetFlags()&^(tcpSYN|tcpSYNExtras) == 0
	}
	return r.GetPktDropPackets() >= r.GetPackets()
}

// isReply says whether a record runs from the answering end to the opening
// end. The topology draws the request and drops the reply, so getting this
// wrong draws the arrow backwards.
//
// A TCP handshake says it outright and is remembered for the records that
// follow. Without one (UDP, or a connection older than this process) the end
// with the lower port is taken for the server, which is right for every
// well-known service and for anything listening below the ephemeral range.
func (t *flowTranslator) isReply(proto uint32, src, dst string, srcPort, dstPort, flags uint32, now time.Time) bool {
	key := connKey{a: src, b: dst, proto: proto}
	if key.a > key.b {
		key.a, key.b = key.b, key.a
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	t.seen++
	if t.seen%5000 == 0 {
		for k, c := range t.conns {
			if now.Sub(c.at) > connMemory {
				delete(t.conns, k)
			}
		}
		for k, r := range t.reporters {
			if now.Sub(r.at) > reporterMemory {
				delete(t.reporters, k)
			}
		}
	}

	if proto == 6 {
		switch {
		case flags&tcpSYN != 0:
			t.conns[key] = connState{initiator: src, at: now}
			return false
		case flags&tcpSYNACK != 0:
			t.conns[key] = connState{initiator: dst, at: now}
			return true
		}
		if c, ok := t.conns[key]; ok {
			t.conns[key] = connState{initiator: c.initiator, at: now}
			return c.initiator != src
		}
	}
	return srcPort != 0 && dstPort != 0 && srcPort < dstPort
}

// networkChatter reports whether an address is one only the network's own
// housekeeping uses: unspecified, multicast, broadcast, or IPv6 link-local.
func networkChatter(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && (ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) ||
		(ip.To4() == nil && ip.IsLinkLocalUnicast()))
}

// unansweredSYN reports whether the flags of a record are those of a SYN and
// nothing after it.
func unansweredSYN(flags uint32) bool {
	return flags&tcpSYN != 0 && flags&^(tcpSYN|tcpSYNExtras) == 0
}

// dueForNames reports whether the batch has an address inside a pod network
// that is no known pod or node, and the address map has not just been read
// again for the same reason.
func (t *flowTranslator) dueForNames(recs *pbflow.Records, ips map[string]IPInfo, nodes NodeIPMap, now time.Time) bool {
	t.mu.Lock()
	recent := now.Sub(t.namesRead) < 5*time.Second
	t.mu.Unlock()
	if recent || len(nodes.PodCIDRs) == 0 {
		return false
	}
	for _, r := range recs.GetEntries() {
		for _, a := range []string{pbAddr(r.GetNetwork().GetSrcAddr()), pbAddr(r.GetNetwork().GetDstAddr())} {
			if _, known := ips[a]; known || a == "" {
				continue
			}
			if _, node := nodes.IPToName[a]; !node && IPInCIDRs(a, nodes.PodCIDRs) {
				t.mu.Lock()
				t.namesRead = now
				t.mu.Unlock()
				return true
			}
		}
	}
	return false
}

func pbAddr(ip *pbflow.IP) string {
	if ip == nil {
		return ""
	}
	if v6 := ip.GetIpv6(); len(v6) == net.IPv6len {
		return net.IP(v6).String()
	}
	if _, ok := ip.GetIpFamily().(*pbflow.IP_Ipv4); ok {
		n := ip.GetIpv4()
		return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).String()
	}
	return ""
}

// The agent copies the first 31 bytes of the name a lookup asks for, as it is
// on the wire: each label behind a byte for its length. A label that does not
// fit whole is left off, so a longer name arrives cut short at a dot.
const agentDNSNameBytes = 31

// cutDNSName is a name as the agent would report it.
func cutDNSName(labels []string) []string {
	used := 0
	for i, l := range labels {
		if used += 1 + len(l); used > agentDNSNameBytes {
			return labels[:i]
		}
	}
	return labels
}

// completeDNSName gives a Service's name back the end the agent cut off.
// web.shop.svc.cluster.local is longer than the agent carries, as most
// Services' names are, and arrives as web.shop.svc.cluster. Where the name
// begins with a Service that exists and its namespace, goes on as that
// Service's full name does, and the full name cut the agent's way is exactly
// what arrived, the full name is given. Any other name that was cut stays cut:
// nothing says how it went on.
func completeDNSName(name, domain string, isService func(name, namespace string) bool) string {
	labels := strings.Split(name, ".")
	if domain == "" || len(labels) < 2 {
		return name
	}
	whole := append([]string{labels[0], labels[1], "svc"}, strings.Split(domain, ".")...)
	if len(labels) >= len(whole) || !slices.Equal(labels, whole[:len(labels)]) ||
		!slices.Equal(cutDNSName(whole), labels) || !isService(labels[0], labels[1]) {
		return name
	}
	return strings.Join(whole, ".")
}

// clusterDomain is the cluster's DNS domain, read once from the search list
// the kubelet gave this pod: its "svc.<domain>" entry.
var clusterDomain = sync.OnceValue(func() string {
	data, _ := os.ReadFile("/etc/resolv.conf")
	return searchClusterDomain(string(data))
})

func searchClusterDomain(resolvConf string) string {
	for _, line := range strings.Split(resolvConf, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "search" {
			continue
		}
		for _, s := range fields[1:] {
			if d, ok := strings.CutPrefix(s, "svc."); ok {
				return strings.TrimSuffix(d, ".")
			}
		}
	}
	return ""
}

var dnsRcodes = map[uint32]string{
	0: "NoError", 1: "FormErr", 2: "ServFail", 3: "NXDomain", 4: "NotImp", 5: "Refused",
}

// translate makes one flow from one record, or reports that the record is not
// one to show. ips and nodes are the cluster's addresses as Sentinel knows
// them; a record itself has addresses and nothing else.
func (t *flowTranslator) translate(r *pbflow.Record, ips map[string]IPInfo, nodes NodeIPMap, now time.Time) (CiliumFlow, bool) {
	src := pbAddr(r.GetNetwork().GetSrcAddr())
	dst := pbAddr(r.GetNetwork().GetDstAddr())
	if src == "" || dst == "" {
		return CiliumFlow{}, false // not IP: ARP and the like
	}
	// Neighbour discovery, router adverts, multicast and broadcast: the
	// network talking to itself, never a workload's connection.
	if networkChatter(src) || networkChatter(dst) {
		return CiliumFlow{}, false
	}
	// A Service address is neither end of a connection. The same connection is
	// reported again with the pod's address once the CNI has translated it,
	// and that is the record to keep.
	//
	// Not where the Service ends at something that is no pod: a node, for the
	// API server and for pods on the host network. Past the translation that
	// connection is seen with the node's address for the pod that opened it,
	// or not at all. The agent says in the record to the Service's address
	// what it was translated to, and that is taken for where it went.
	srcInfo, dstInfo := ips[src], ips[dst]
	translated := false
	if to := pbAddr(r.GetXlat().GetDstAddr()); dstInfo.Kind == "service" && to != "" && ips[to].Kind == "" && r.GetPackets() > 0 {
		dst, dstInfo, translated = to, IPInfo{}, true
	}
	if srcInfo.Kind == "service" || dstInfo.Kind == "service" {
		return CiliumFlow{}, false
	}
	// An agent watches the node's own interfaces, and they carry what the
	// rest of the network segment says to itself: other hosts' broadcasts,
	// their connections with each other. With neither end in the cluster it
	// is none of the cluster's traffic. Only where the cluster's addresses
	// are known, or everything would look like this.
	if len(ips) > 0 && len(nodes.IPToName) > 0 && srcInfo.Kind == "" && dstInfo.Kind == "" &&
		!ofCluster(src, nodes) && !ofCluster(dst, nodes) {
		return CiliumFlow{}, false
	}

	agent := pbAddr(r.GetAgentIp())
	f := CiliumFlow{
		Verdict:  "allowed",
		SrcIP:    src,
		DstIP:    dst,
		NodeName: nodes.IPToName[agent],
	}
	if ts := r.GetTimeFlowEnd(); ts != nil {
		f.Time = ts.AsTime().UTC().Format(time.RFC3339Nano)
	} else {
		f.Time = now.UTC().Format(time.RFC3339Nano)
	}
	if srcInfo.Kind == "pod" {
		f.SrcPod, f.SrcNs = srcInfo.Name, srcInfo.Namespace
	}
	if dstInfo.Kind == "pod" {
		f.DstPod, f.DstNs = dstInfo.Name, dstInfo.Namespace
	}

	proto := r.GetTransport().GetProtocol()
	conn := connKey{a: src, b: dst, proto: proto}
	switch proto {
	case 6:
		f.Protocol = "TCP"
	case 17:
		f.Protocol = "UDP"
	case 1:
		f.Protocol = "ICMPv4"
	case 58:
		f.Protocol = "ICMPv6"
	case 132:
		f.Protocol = "SCTP"
	default:
		return CiliumFlow{}, false
	}
	switch proto {
	case 1, 58:
		f.ICMPType = r.GetIcmpType()
		// Echo reply (0, and 129 for v6) answers a ping; everything else is
		// either the ping or an error, which IsICMPError sorts out later.
		f.IsReply = (proto == 1 && f.ICMPType == 0) || (proto == 58 && f.ICMPType == 129)
	default:
		f.SrcPort = r.GetTransport().GetSrcPort()
		f.DstPort = r.GetTransport().GetDstPort()
		if translated {
			f.DstPort = r.GetXlat().GetDstPort()
		}
		conn.a, conn.b = fmt.Sprintf("%s:%d", src, f.SrcPort), fmt.Sprintf("%s:%d", dst, f.DstPort)
		f.IsReply = t.isReply(proto, conn.a, conn.b, f.SrcPort, f.DstPort, r.GetFlags(), now)
	}
	if conn.a > conn.b {
		conn.a, conn.b = conn.b, conn.a
	}

	// A NodePort kube-proxy refuses: nothing sent there got anywhere, and the
	// drop the kernel reports of it reads like a policy's. The record of the
	// packet and the record of its drop do not always come as one, so both
	// are left out here. The list of those ports is half a minute old at
	// most, and a Service may have got its first ready pod since: what the
	// record itself shows got through (an answer, or the translation on to
	// another address, which is not the rewriting of the source alone) is
	// kept whatever the list says.
	to := pbAddr(r.GetXlat().GetDstAddr())
	through := r.GetFlags()&^(tcpSYN|tcpSYNExtras) != 0 || (to != "" && to != dst)
	if !through && nodes.refuses(dst, f.Protocol, f.DstPort, srcInfo.Kind == "" && !ofCluster(src, nodes)) {
		return CiliumFlow{}, false
	}

	if r.GetPktDropPackets() > 0 {
		t.mu.Lock()
		name, policy := t.causes[agent][r.GetPktDropLatestDropCause()]
		t.mu.Unlock()
		denied := policy && (name != packetFilterDrop || deniedOpening(r))
		// The packet filter is kube-proxy's as well, and whoever else wrote
		// a rule. A policy governs pods: with a pod at neither end it was no
		// policy. The opening did not get through either way.
		if denied && name == packetFilterDrop && len(ips) > 0 && srcInfo.Kind != "pod" && dstInfo.Kind != "pod" {
			return CiliumFlow{}, false
		}
		if denied {
			f.Verdict = "dropped"
			// The wording IsPolicyDenial looks for, then the kernel's own name.
			f.DropReason = "POLICY_DENIED (" + strings.TrimPrefix(name, "SKB_DROP_REASON_") + ")"
		}
	}
	// A record of no packet on any interface is a packet the node dropped (the
	// last of a connection that closed, one for a socket that is gone) or an
	// address translation, each reported by itself. Nothing in it says anything
	// got through.
	if f.Verdict == "allowed" && r.GetPackets() == 0 {
		return CiliumFlow{}, false
	}

	// A record of nothing but the opening packet is a connection asked for
	// and, so far, not answered. It is no connection, and it is exactly what
	// a denied one looks like where it left the pod: the same packet is
	// reported again where it was dropped, and that record is the truth of
	// it. Kept as an allowed flow, this one outlived the denial on the graph
	// and turned a refused connection blue. One that is answered is reported
	// again with the packets that followed, and is kept then.
	if proto == 6 && f.Verdict == "allowed" && unansweredSYN(r.GetFlags()) {
		return CiliumFlow{}, false
	}
	if !t.firstToReport(agent, translated, f.IsReply, reportKey{conn: conn, dropped: f.Verdict == "dropped"}, now) {
		return CiliumFlow{}, false
	}
	f.Answered = proto == 6 && f.Verdict == "allowed" && r.GetFlags()&tcpSYNACK != 0

	if r.GetDnsId() != 0 || r.GetDnsFlags() != 0 || r.GetDnsName() != "" {
		f.L7Type = "DNS"
		f.DNSQuery = strings.TrimSuffix(r.GetDnsName(), ".")
		if r.GetDnsFlags()&0x8000 != 0 { // a response; a query has no result yet
			f.DNSRcode = dnsRcodes[r.GetDnsFlags()&0xf]
		}
		// Only a name that resolved. A resolver tries a name with each of its
		// search domains on the end first, and those longer names, which do
		// not exist, arrive cut to the same thing.
		if f.DNSRcode == "NoError" {
			f.DNSQuery = completeDNSName(f.DNSQuery, clusterDomain(), func(name, namespace string) bool {
				for _, info := range ips {
					if info.Kind == "service" && info.Name == name && info.Namespace == namespace {
						return true
					}
				}
				return false
			})
		}
		// The agent hangs what it learned of a lookup on the answer. The graph
		// draws requests and drops replies, so the answer is turned round and
		// told as the lookup it answers: who asked whom, for what, with what
		// result.
		if f.IsReply {
			f.SrcIP, f.DstIP = f.DstIP, f.SrcIP
			f.SrcPort, f.DstPort = f.DstPort, f.SrcPort
			f.SrcPod, f.DstPod = f.DstPod, f.SrcPod
			f.SrcNs, f.DstNs = f.DstNs, f.SrcNs
			f.IsReply = false
		}
	}
	return f, true
}

// flowCollector is the gRPC service the agents send to.
type flowCollector struct {
	pbflow.UnimplementedCollectorServer
	s       *Store
	ctx     context.Context
	started time.Time
}

// A node says how it numbers its drop causes every fifteen seconds, and
// Sentinel keeps the answer in memory. For that long after a start, a drop
// cannot be told from a packet that got through, and a denied connection would
// be drawn as an allowed one. Nothing is better than that, so nothing is taken
// until every node has had the time to say.
const dropCausesGrace = 20 * time.Second

func (c *flowCollector) Send(ctx context.Context, recs *pbflow.Records) (*pbflow.CollectorReply, error) {
	// Nobody reads the flows where they come from Hubble.
	if c.s.FlowSource() != "agent" {
		return &pbflow.CollectorReply{}, nil
	}
	c.s.ingestion.MarkHubbleConnected()
	if time.Since(c.started) < dropCausesGrace {
		return &pbflow.CollectorReply{}, nil
	}
	// The same for one node that has not said yet: a node that just joined.
	if len(recs.GetEntries()) > 0 && !c.s.flowAgent.knows(pbAddr(recs.GetEntries()[0].GetAgentIp())) {
		return &pbflow.CollectorReply{}, nil
	}
	ips, err := c.s.CachedClusterIPs(ctx)
	if err != nil {
		ips = nil // flows keep their addresses; names are resolved when read
	}
	nodes := c.s.CachedNodeIPMap(ctx)
	now := time.Now()
	// A pod made a moment ago is not in the address map yet, which is kept for
	// half a minute. Its first connections are the ones that matter most, and
	// unnamed they are an unknown address on the graph and a denial blamed on
	// the wrong pod. So an address that should be a pod's and is not known
	// has the map read again, at most every few seconds.
	if c.s.flowAgent.dueForNames(recs, ips, nodes, now) {
		c.s.ipCacheMu.Lock()
		c.s.ipCacheExpiry = time.Time{}
		c.s.ipCacheMu.Unlock()
		if fresh, err := c.s.CachedClusterIPs(ctx); err == nil {
			ips = fresh
		}
	}
	for _, r := range recs.GetEntries() {
		c.s.ingestion.MarkHubbleEvent()
		f, ok := c.s.flowAgent.translate(r, ips, nodes, now)
		if !ok {
			continue
		}
		select {
		case c.s.agentFlows <- f:
		case <-c.ctx.Done():
			return &pbflow.CollectorReply{}, nil
		case <-ctx.Done():
			return &pbflow.CollectorReply{}, nil
		}
	}
	return &pbflow.CollectorReply{}, nil
}

// DropCauses is what a node reports on DropCausesPath.
type DropCauses struct {
	// The address the node's agent gives as its own in every record.
	AgentIP string `json:"agentIP"`
	// Every drop cause the node's kernel defines, name to number.
	Causes map[string]uint32 `json:"causes"`
}

func (s *Store) handleDropCauses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != DropCausesPath {
		http.NotFound(w, r)
		return
	}
	var body DropCauses
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || net.ParseIP(body.AgentIP) == nil {
		http.Error(w, "agentIP and causes are required", http.StatusBadRequest)
		return
	}
	s.flowAgent.setCauses(body.AgentIP, body.Causes)
	w.WriteHeader(http.StatusNoContent)
}

// AuditEventsPath is where the audit forwarders post what they read of the API
// server's audit log.
const AuditEventsPath = "/audit-events"

// What an audit forwarder says of itself with each post, and what it is told.
const (
	AuditNodeHeader    = "X-Sentinel-Node"          // the node it reads the log of
	AuditReadToHeader  = "X-Sentinel-Audit-Read-To" // every event up to this time is in this post or an earlier one
	AuditDroppedHeader = "X-Sentinel-Audit-Dropped" // events it gave up on since its last post got through
	AuditResumeHeader  = "X-Sentinel-Audit-Resume"  // in the answer: how far Sentinel has it down as having read
)

// auditForwarderDaemonSet is the name deploy/audit-forwarder.yaml gives the
// forwarders, and how Sentinel knows they are installed.
const auditForwarderDaemonSet = "sentinel-audit-forwarder"

// SetAuditHandler says what takes the audit forwarders' posts. Set before the
// listener starts.
func (s *Store) SetAuditHandler(h http.Handler) { s.auditHandler = h }

// agentsInstalled reports whether anything that reports to the agent port is
// installed: the flow agents or the audit forwarders.
func (s *Store) agentsInstalled(ctx context.Context) bool {
	if s.typed == nil {
		return false
	}
	for _, name := range []string{flowAgentDaemonSet, auditForwarderDaemonSet} {
		if _, err := s.typed.AppsV1().DaemonSets(OwnNamespace()).Get(ctx, name, metav1.GetOptions{}); err == nil {
			return true
		}
	}
	return false
}

// StartAgentListener serves the port Sentinel's own agents report to, once
// any of them is installed. Looked for every minute: they may be installed
// after Sentinel. Until then the port is closed.
func (s *Store) StartAgentListener(ctx context.Context) {
	go func() {
		for !s.agentsInstalled(ctx) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
		log.Printf("agent-listener: agents detected, serving %s", envOr("FLOW_COLLECTOR_ADDR", ":9443"))
		for ctx.Err() == nil {
			if err := s.serveAgents(ctx); err != nil && ctx.Err() == nil {
				log.Printf("agent-listener: %v", err)
				if s.FlowSource() == "agent" {
					s.ingestion.MarkHubbleError(err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(15 * time.Second):
			}
		}
	}()
}

// serveAgents serves the agent port until the context ends or the listener
// fails. Every caller has shown the agents' certificate.
func (s *Store) serveAgents(ctx context.Context) error {
	tlsCfg, err := s.flowServerTLS(ctx, OwnNamespace())
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", envOr("FLOW_COLLECTOR_ADDR", ":9443"))
	if err != nil {
		return err
	}
	g := grpc.NewServer()
	pbflow.RegisterCollectorServer(g, &flowCollector{s: s, ctx: ctx, started: time.Now()})
	srv := &http.Server{
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		// One port for every caller: the flow agents speak gRPC, the rest are
		// plain requests.
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc"):
				g.ServeHTTP(w, r)
			case r.URL.Path == AuditEventsPath && s.auditHandler != nil:
				s.auditHandler.ServeHTTP(w, r)
			default:
				s.handleDropCauses(w, r)
			}
		}),
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
		case <-stop:
		}
		_ = srv.Close()
	}()
	if err := srv.ServeTLS(ln, "", ""); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// streamAgentFlows sends every flow the agents report to out, until the
// context ends. It is the agent source's counterpart of StreamCiliumFlows;
// the port itself is StartAgentListener's.
func (s *Store) streamAgentFlows(ctx context.Context, out chan<- CiliumFlow) error {
	// Until an agent sends, nothing is known to work. Said as an error so the
	// status page does not show a stream that nobody is on the other end of.
	s.ingestion.MarkHubbleError(fmt.Errorf("no flow agent has reported yet"))
	for {
		select {
		case f := <-s.agentFlows:
			select {
			case out <- f:
			case <-ctx.Done():
				return nil
			}
		case <-ctx.Done():
			return nil
		}
	}
}

// OwnNamespace is the namespace Sentinel runs in.
func OwnNamespace() string {
	if b, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil && len(b) > 0 {
		return strings.TrimSpace(string(b))
	}
	return envOr("POD_NAMESPACE", "sentinel-system")
}
