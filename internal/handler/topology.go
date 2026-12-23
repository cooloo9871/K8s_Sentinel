package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

type TopologyNode struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Pod       string `json:"pod"`
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"` // "pod" | "external" | "node"
	IP        string `json:"ip,omitempty"`
	// Set when an external source arrived through a node and its address was
	// rewritten on the way, so the UI can say the IP is not the client's.
	ViaNode   string         `json:"viaNode,omitempty"`
	Exposures []k8s.Exposure `json:"exposures,omitempty"` // static attack-surface paths (pod nodes only)
	// What the pod belongs to, a Deployment or the like. Absent on a pod nothing
	// owns, and on one that no longer exists.
	Workload *k8s.Workload `json:"workload,omitempty"`
	// The Services that select the pod, so it can be found by their names.
	Services []string `json:"services,omitempty"`
	// Cut off from the network by Sentinel. Its edges are all denials, so without
	// saying so the graph shows a pod nothing can reach and gives no reason.
	Quarantined bool `json:"quarantined,omitempty"`
	// Whether the quarantine is in force yet: one of k8s.Quarantine*, or empty
	// where it cannot be read.
	QuarantineState string `json:"quarantineState,omitempty"`
	// Critical findings in the images this pod runs, per Trivy Operator.
	CriticalVulns int `json:"criticalVulns,omitempty"`
	// A pod in the history that no longer exists.
	Gone bool `json:"gone,omitempty"`
	// Set with Gone for one that is not deleted: it ran to an end and is
	// still there, as a Job's pods are.
	Finished bool `json:"finished,omitempty"`
	// On an address outside the cluster: the internal network it is in, by
	// the list in the settings. Without one it is taken for the internet's.
	Network string `json:"network,omitempty"`
}

// PortStat is one destination port's share of an aggregated edge.
type PortStat struct {
	// "TCP", "UDP" or "SCTP"; empty in a history recorded before it was kept.
	Protocol string `json:"protocol,omitempty"`
	Port     string `json:"port"`
	Count    int    `json:"count"`
}

// TopologyEdge is one drawn connection. The handler emits at most one edge per
// (Source, Target) pair, carrying a single verdict — a still-arriving denial
// wins over allowed traffic, a stopped one gives way. The UI relies on this: it
// draws every edge it is given and keeps no verdict arbitration of its own.
type TopologyEdge struct {
	ID      string `json:"id"`
	Source  string `json:"source"`
	Target  string `json:"target"`
	DestIP  string `json:"destIp,omitempty"`
	Count   int    `json:"count"`
	Blocked bool   `json:"blocked"`
	// Which policy denied the traffic. Named by Hubble correlation when an
	// explicit deny rule fired, otherwise resolved from the policies that
	// govern the pod. Empty when neither can identify one.
	DeniedBy string `json:"deniedBy,omitempty"`
	// The kubelet checking the destination pod, rather than traffic between
	// workloads. Reported instead of dropped so the UI can offer it as a choice —
	// it is the traffic a whitelist ingress policy silently blocks.
	HealthProbe bool       `json:"healthProbe,omitempty"`
	Ports       []PortStat `json:"ports,omitempty"` // per-port breakdown, count-desc
	// On a denied edge: the ports of the same pair that went through. An edge
	// is one verdict, and without these a pair with one port refused read as a
	// pair with nothing getting through.
	AllowedPorts []PortStat `json:"allowedPorts,omitempty"`
	// On the live graph: when Count started, which is when the pair was first
	// seen and not the start of any window.
	Since string `json:"since,omitempty"`
	// L7 fields (populated from Cilium/Hubble data)
	L7Type     string `json:"l7Type,omitempty"`
	HTTPMethod string `json:"httpMethod,omitempty"`
	HTTPURL    string `json:"httpURL,omitempty"`
	HTTPStatus uint32 `json:"httpStatus,omitempty"`
	DNSQuery   string `json:"dnsQuery,omitempty"`
	// When the connection was last seen. Only in the history: on the live
	// graph it would change with every poll and make each one look like news.
	LastSeen string `json:"lastSeen,omitempty"`
}

// metadataServiceIP is the cloud instance metadata endpoint, the one link-local
// address worth naming: reaching it is a known exfiltration and credential-theft
// path, so an operator should be able to see what a pod is talking to.
const metadataServiceIP = "169.254.169.254"

// denialStillLive is how recently a drop must have been seen to count as
// happening now. Comfortably above the 30s the UI polls at, and far below the
// buffer window, so a denial that has genuinely stopped still gives way.
const denialStillLive = 2 * time.Minute

// normalizePort collapses ephemeral ports (Linux default range starts at
// 32768) into one "dynamic" bucket so a single logical connection pair does
// not explode into N parallel edges keyed by client-side ports. The ports
// Sentinel dials to collect events are exempt: they are real server ports that
// happen to sit in that range.
func normalizePort(port string) string {
	if p, err := strconv.Atoi(port); err == nil && p >= 32768 && !k8s.IsMonitoringPort(port) {
		return "dynamic"
	}
	return port
}

// portStats flattens a "port/protocol"→count map into a count-descending slice.
func portStats(ports map[string]int) []PortStat {
	out := make([]PortStat, 0, len(ports))
	for p, c := range ports {
		port, proto, _ := strings.Cut(p, "/")
		out = append(out, PortStat{Port: port, Protocol: proto, Count: c})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

type TopologyResponse struct {
	Nodes            []TopologyNode `json:"nodes"`
	Edges            []TopologyEdge `json:"edges"`
	HasNetworkEvents bool           `json:"hasNetworkEvents"`
	// Whether any flow has arrived since startup. Without this the UI cannot tell
	// a cluster that has simply been quiet from one where Hubble is not working,
	// and it explained how to install Cilium to people already running it.
	FlowsEverSeen     bool   `json:"flowsEverSeen"`
	PartialResolution bool   `json:"partialResolution"`
	DataSource        string `json:"dataSource"` // "cilium" | "agent"
	// Set when the graph is of the past: the stretch it covers.
	HistoryFrom string `json:"historyFrom,omitempty"`
	HistoryTo   string `json:"historyTo,omitempty"`
	// How many days of the past are kept, so the page offers no stretch
	// longer than that.
	HistoryDays int `json:"historyDays,omitempty"`
	// Nodes Hubble Relay cannot reach: what only they see is not on the graph.
	UnavailableNodes     int      `json:"unavailableNodes,omitempty"`
	UnavailableNodeNames []string `json:"unavailableNodeNames,omitempty"`
}

// topologyRanges are the stretches of the past the graph can be drawn for.
var topologyRanges = map[string]time.Duration{
	"1h":  time.Hour,
	"6h":  6 * time.Hour,
	"24h": 24 * time.Hour,
	"3d":  3 * 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

// getNetworkTopology serves the graph from Cilium/Hubble flows. There is no
// Tetragon fallback: kprobe-derived topology could only see pod-initiated
// connections to raw IPs, missed the real source of inbound traffic (the
// kprobe fires after SNAT) and required a TracingPolicy just to collect data.
// When no flows have been observed yet the response is empty and the UI
// explains the Cilium prerequisites.
func getNetworkTopology(k8sStore *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")

		// A stretch of the past, or the live graph.
		span, history := topologyRanges[r.URL.Query().Get("range")]
		if r.URL.Query().Get("range") != "" && !history {
			http.Error(w, "range must be one of 1h, 6h, 24h, 3d, 7d", http.StatusBadRequest)
			return
		}

		if k8sStore == nil {
			writeJSON(w, http.StatusOK, TopologyResponse{
				Nodes:      []TopologyNode{},
				Edges:      []TopologyEdge{},
				DataSource: flowDataSource(k8sStore),
			})
			return
		}
		historyDays := k8sStore.TopologyHistoryConfig().Days
		missingNodes, missingNames := k8sStore.Ingestion().UnavailableNodes()
		if !history && !k8sStore.HasCiliumTopoData() {
			writeJSON(w, http.StatusOK, TopologyResponse{
				UnavailableNodes:     missingNodes,
				UnavailableNodeNames: missingNames,

				Nodes:         []TopologyNode{},
				Edges:         []TopologyEdge{},
				DataSource:    flowDataSource(k8sStore),
				FlowsEverSeen: k8sStore.EverSawCiliumFlow(),
				HistoryDays:   historyDays,
			})
			return
		}

		// Resolve cluster IPs using TTL-cached lookup
		ipMap := map[string]k8s.IPInfo{}
		partialResolution := false
		if m, err := k8sStore.CachedClusterIPs(r.Context()); err != nil {
			partialResolution = true
		} else {
			ipMap = m
		}

		// Static exposure paths (NodePort/LB/Ingress/hostNetwork) per pod
		exposures := k8sStore.CachedPodExposures(r.Context())
		nodeIPMap := k8sStore.CachedNodeIPMap(r.Context())

		var topo TopologyResponse
		if history {
			now := time.Now()
			topo = buildTopology(r.Context(), k8sStore, k8sStore.TopologyHistory(now.Add(-span)), true, ipMap, nodeIPMap, exposures, k8sStore.PodVulnCounts(), partialResolution)
			topo.HistoryFrom = now.Add(-span).UTC().Format(time.RFC3339)
			topo.HistoryTo = now.UTC().Format(time.RFC3339)
		} else {
			topo = buildCiliumTopology(r.Context(), k8sStore, ipMap, nodeIPMap, exposures, k8sStore.PodVulnCounts(), partialResolution)
		}
		// What is quarantined and what is vulnerable are marked only for an
		// account whose role shows it those things.
		seesQuarantine := can(r, auth.AreaQuarantine, auth.LevelView)
		seesVulns := can(r, auth.AreaVulnerabilities, auth.LevelView)
		var quarantineStates map[string]string
		for i := range topo.Nodes {
			if !seesQuarantine {
				topo.Nodes[i].Quarantined = false
			}
			if topo.Nodes[i].Quarantined {
				// Read once, and only when the graph holds a quarantined pod.
				if quarantineStates == nil {
					quarantineStates = map[string]string{}
					pods, _ := k8sStore.ListQuarantined(r.Context())
					for _, p := range pods {
						quarantineStates[p.Namespace+"/"+p.Pod] = p.State
					}
				}
				topo.Nodes[i].QuarantineState = quarantineStates[topo.Nodes[i].Namespace+"/"+topo.Nodes[i].Pod]
			}
			if !seesVulns {
				topo.Nodes[i].CriticalVulns = 0
			}
		}
		topo.HistoryDays = historyDays
		topo.UnavailableNodes, topo.UnavailableNodeNames = missingNodes, missingNames
		writeJSON(w, http.StatusOK, topo)
	}
}

func getInternalNetworks(k8sStore *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"networks": k8sStore.InternalNetworks()})
	}
}

func setInternalNetworks(k8sStore *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Networks []k8s.InternalNetwork `json:"networks"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		a := auditOf(r)
		a.turn()
		a.was(map[string]any{"networks": k8sStore.InternalNetworks()})
		saved, err := k8sStore.SetInternalNetworks(body.Networks)
		if errors.Is(err, k8s.ErrInvalidInternalNetworks) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		a.now(map[string]any{"networks": saved})
		writeJSON(w, http.StatusOK, map[string]any{"networks": saved})
	}
}

func getTopologyHistoryConfig(k8sStore *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, k8sStore.TopologyHistoryConfig())
	}
}

func setTopologyHistoryConfig(k8sStore *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var cfg k8s.TopoHistoryConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if cfg.Days < k8s.TopoHistoryMinDays || cfg.Days > k8s.TopoHistoryMaxDays {
			http.Error(w, fmt.Sprintf("days must be %d–%d", k8s.TopoHistoryMinDays, k8s.TopoHistoryMaxDays), http.StatusBadRequest)
			return
		}
		a := auditOf(r)
		a.turn()
		a.target("", "Topology history")
		a.was(k8sStore.TopologyHistoryConfig())
		if err := k8sStore.SetTopologyHistoryConfig(cfg); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		a.now(k8sStore.TopologyHistoryConfig())
		writeJSON(w, http.StatusOK, cfg)
	}
}

// flowDataSource names where the graph's flows come from: "cilium" for Hubble,
// which also sees L7, and "agent" for Sentinel's flow agents, which do not.
func flowDataSource(k8sStore *k8s.Store) string {
	if k8sStore != nil && k8sStore.FlowSource() == "agent" {
		return "agent"
	}
	return "cilium"
}

// buildCiliumTopology constructs a topology response from Cilium/Hubble flow data.
// It uses pod names directly from Hubble (no IP lookup needed for known pods).
func buildCiliumTopology(ctx context.Context, k8sStore *k8s.Store, ipMap map[string]k8s.IPInfo, nodeIPMap k8s.NodeIPMap, exposures map[string][]k8s.Exposure, podVulns map[string]k8s.VulnCounts, partialResolution bool) TopologyResponse {
	return buildTopology(ctx, k8sStore, k8sStore.ListCiliumTopoEntries(), false, ipMap, nodeIPMap, exposures, podVulns, partialResolution)
}

// buildTopology draws the graph from entries: the live buffer's, or with
// history set, those of a stretch of the past. The past differs in three ways.
// A pod that no longer exists stays, marked as gone, where the live graph drops
// it. A pair that was ever denied is drawn as denied, since finding a refusal
// nobody saw at the time is what looking back is for. And nothing is pruned
// from the live buffer on the strength of it.
func buildTopology(ctx context.Context, k8sStore *k8s.Store, entries []k8s.CiliumTopoEntry, history bool, ipMap map[string]k8s.IPInfo, nodeIPMap k8s.NodeIPMap, exposures map[string][]k8s.Exposure, podVulns map[string]k8s.VulnCounts, partialResolution bool) TopologyResponse {
	nodeSet := make(map[string]TopologyNode)
	now := time.Now()

	// A deleted pod would otherwise keep its edges for the rest of the window.
	// ipMap is already the set of pods that currently exist, so derive the
	// live set from it rather than making another API call.
	livePods := make(map[string]bool, len(ipMap))
	for _, info := range ipMap {
		if info.Kind == "pod" {
			livePods[info.Namespace+"/"+info.Name] = true
		}
	}
	// A pod's address, keyed the way an edge names it. Hubble supplies the pod
	// name without an address, so resolving by name alone left the IP blank —
	// while an entry that had to be resolved by address carried one. Whichever of
	// the two landed in the node set first decided whether Pod Detail showed an IP
	// at all, and map iteration order made that vary between polls.
	podIP := make(map[string]string, len(livePods))
	for _, info := range ipMap {
		if info.Kind == "pod" {
			podIP[info.Namespace+"/"+info.Name] = info.IP
		}
	}
	// An empty ipMap means the lookup failed, not that the cluster has no pods.
	// Pruning on that would wipe the whole graph, so only prune when it loaded.
	canPrune := len(livePods) > 0
	// The pods on the host network, which ipMap leaves out: an address there
	// would be the node's. Added after the line above, so that they alone do
	// not stand for a list of pods that loaded.
	for id, ip := range nodeIPMap.HostPods {
		livePods[id] = true
		podIP[id] = ip
	}
	missing := func(ns, pod string) bool {
		return canPrune && pod != "" && !livePods[ns+"/"+pod]
	}
	gone := func(ns, pod string) bool {
		return !history && missing(ns, pod)
	}

	// One edge per (src, dst, blocked) pair — ports are aggregated into a
	// breakdown list instead of fanning out into parallel edges.
	type edgeKey struct {
		src, dst string
		blocked  bool
	}
	type edgeVal struct {
		count       int
		healthProbe bool
		lastSeen    time.Time
		firstSeen   time.Time
		destIP      string
		deniedBy    string
		ports       map[string]int
		l7Type      string
		httpMethod  string
		httpURL     string
		httpStatus  uint32
		dnsQuery    string
	}
	edgeMap := make(map[edgeKey]*edgeVal)

	// isWorld says Cilium identified this source as outside the cluster. It
	// outranks the address, because inbound NodePort traffic forwarded across
	// nodes arrives SNATed to the ingress node's cilium_host: the IP reads as a
	// node while the identity still reads reserved:world. Labelling that as the
	// node invites the conclusion that the node initiated it.
	resolveID := func(pod, ns, ip string, isWorld bool) (string, TopologyNode) {
		if pod != "" {
			id := ns + "/" + pod
			node := TopologyNode{ID: id, Label: pod, Pod: pod, Namespace: ns, Kind: "pod", IP: podIP[id]}
			if history && missing(ns, pod) {
				// The address it had: the one its flows carried.
				node.Gone, node.IP = true, ip
				node.Finished = nodeIPMap.FinishedPods[id]
			}
			return id, node
		}
		if ip == "" {
			return "", TopologyNode{}
		}
		// Link-local before anything else: it is the most specific thing that can
		// be known about an address, and it rules out every other reading.
		// Classifying it as external was not merely a wrong label — it made the pod
		// light up with "receiving external traffic without any declared exposure
		// path", a security warning about traffic that by definition never came
		// from outside.
		if k8s.IsLinkLocal(ip) {
			id := "ll:" + ip
			label := ip
			if ip == metadataServiceIP {
				label = "cloud metadata"
			}
			return id, TopologyNode{ID: id, Label: label, Kind: "linklocal", IP: ip}
		}
		if isWorld {
			id := "ext:" + ip
			node := TopologyNode{ID: id, Label: ip, Kind: "external", IP: ip}
			// Say whose address it is, so the IP is not mistaken for the client's.
			if nodeName, ok := nodeIPMap.IPToName[ip]; ok {
				node.Label = "world via " + nodeName
				node.ViaNode = nodeName
			}
			return id, node
		}
		// A node address, physical or cilium_host → show as "node" kind.
		if nodeName, ok := nodeIPMap.IPToName[ip]; ok {
			id := "node:" + ip
			return id, TopologyNode{ID: id, Label: nodeName, Kind: "node", IP: ip}
		}
		// Check if it's in pod CIDR but not a known pod (e.g. cilium_host interface) → skip
		if k8s.IPInCIDRs(ip, nodeIPMap.PodCIDRs) {
			return "", TopologyNode{}
		}
		// Try ipMap for pod IPs. Service ClusterIPs are intentionally not
		// rendered — a VIP is neither a real source nor a real destination.
		if info, ok := ipMap[ip]; ok {
			if info.Kind != "pod" {
				return "", TopologyNode{}
			}
			id := info.Namespace + "/" + info.Name
			return id, TopologyNode{ID: id, Label: info.Name, Pod: info.Name, Namespace: info.Namespace, Kind: "pod", IP: info.IP}
		}
		id := "ext:" + ip
		return id, TopologyNode{ID: id, Label: ip, Kind: "external", IP: ip}
	}

	staleKeys := make([]string, 0)
	for _, e := range entries {
		// Drop connections whose pod endpoint has since been deleted — the
		// workload is gone, so the edge no longer describes the cluster.
		if gone(e.SrcNs, e.SrcPod) || gone(e.DstNs, e.DstPod) {
			staleKeys = append(staleKeys, e.Key)
			continue
		}
		// A denial is over the moment the same connection is answered: the
		// policy that refused it no longer does. Not a refused request, which
		// is refused on a connection that is answered all along.
		if !history && e.Verdict == "dropped" && e.L7Type == "" && e.Answered.After(e.LastSeen) {
			continue
		}
		// And when the policy named for it is gone, with no other in its
		// place: nothing is left to refuse the connection.
		if !history && e.Verdict == "dropped" && e.Attributed &&
			k8sStore.AttributeFlowDenial(ctx, e.SrcNs, e.SrcPod, e.DstNs, e.DstPod, e.Direction) == "" {
			continue
		}
		srcID, srcNode := resolveID(e.SrcPod, e.SrcNs, e.SrcIP, e.SrcIsWorld)
		if srcID == "" {
			continue // skip: node-internal IP (cilium_host etc.)
		}
		dstID, dstNode := resolveID(e.DstPod, e.DstNs, e.DstIP, false)
		if dstID == "" {
			continue // skip: node-internal IP
		}

		// Cilium's own plumbing between nodes — inter-node health probing and
		// tunnel chatter. Never a workload's traffic, so it is not drawn.
		if srcNode.Kind == "node" && dstNode.Kind == "node" {
			continue
		}

		// A pod on the host network answers at its node's address, so what
		// reaches the node on a port that pod declares is the pod's: an
		// ingress router is where traffic from outside lands. Decided after
		// the check above, which keeps the nodes' own traffic with each other
		// off the graph whichever of their pods it is for.
		dstPod, dstNs := e.DstPod, e.DstNs
		if dstNode.Kind == "node" {
			if l, ok := nodeIPMap.HostListener(e.DstIP, e.Protocol, e.Port); ok {
				dstPod, dstNs = l.Name, l.Namespace
				dstID = l.Namespace + "/" + l.Name
				dstNode = TopologyNode{ID: dstID, Label: l.Name, Pod: l.Name, Namespace: l.Namespace, Kind: "pod", IP: l.IP}
			}
		}

		if _, ok := nodeSet[srcID]; !ok {
			nodeSet[srcID] = srcNode
		}
		if _, ok := nodeSet[dstID]; !ok {
			nodeSet[dstID] = dstNode
		}

		blocked := e.Verdict == "dropped"
		key := edgeKey{srcID, dstID, blocked}
		ev := edgeMap[key]
		if ev == nil {
			ev = &edgeVal{destIP: e.DstIP, ports: make(map[string]int)}
			edgeMap[key] = ev
		}
		ev.count += e.Count
		if e.LastSeen.After(ev.lastSeen) {
			ev.lastSeen = e.LastSeen
		}
		if !e.FirstSeen.IsZero() && (ev.firstSeen.IsZero() || e.FirstSeen.Before(ev.firstSeen)) {
			ev.firstSeen = e.FirstSeen
		}
		// Name the policy behind a denial. Hubble supplies it for explicit deny
		// rules; for default-deny it has nothing to report, so fall back to the
		// policies that govern this pod in this direction.
		if blocked && ev.deniedBy == "" {
			ev.deniedBy = e.PolicyName
			if ev.deniedBy == "" {
				ev.deniedBy = k8sStore.AttributeFlowDenial(ctx, e.SrcNs, e.SrcPod, e.DstNs, e.DstPod, e.Direction)
			}
		}
		if e.Port != "" {
			ev.ports[normalizePort(e.Port)+"/"+e.Protocol] += e.Count
			if e.HealthProbe || (srcNode.Kind == "node" && dstPod != "" &&
				k8sStore.IsHealthProbe(ctx, srcNode.Label, dstNs, dstPod, e.Port)) {
				ev.healthProbe = true
			}
		}
		if e.L7Type != "" {
			ev.l7Type = e.L7Type
			if e.HTTPMethod != "" {
				ev.httpMethod = e.HTTPMethod
			}
			if e.HTTPURL != "" {
				ev.httpURL = e.HTTPURL
			}
			if e.HTTPStatus > 0 {
				ev.httpStatus = e.HTTPStatus
			}
			if e.DNSQuery != "" {
				ev.dnsQuery = e.DNSQuery
			}
		}
	}

	// One verdict per pair. Recency alone is wrong: an L7 denial means the
	// connection was permitted and only the request was refused, so Hubble reports
	// an allowed L3/L4 flow AND a dropped L7 flow for the same pair, both live.
	// Picking the newer one flips between them and mostly shows the allow, hiding
	// the denial entirely.
	//
	// So a denial still arriving wins outright, and only one that has stopped
	// gives way to the traffic that replaced it. Anything past the buffer window
	// is gone already, which is what lets this be generous.
	type pairTimes struct{ blocked, allowed time.Time }
	pairs := make(map[string]*pairTimes, len(edgeMap))
	for k, ev := range edgeMap {
		id := k.src + "|" + k.dst
		p := pairs[id]
		if p == nil {
			p = &pairTimes{}
			pairs[id] = p
		}
		if k.blocked {
			if ev.lastSeen.After(p.blocked) {
				p.blocked = ev.lastSeen
			}
		} else if ev.lastSeen.After(p.allowed) {
			p.allowed = ev.lastSeen
		}
	}

	// Evict them from the buffer too, so the memory is not held until the TTL
	// and the work is not repeated on every poll.
	if len(staleKeys) > 0 {
		k8sStore.PruneCiliumTopo(staleKeys)
	}

	workloads := k8sStore.CachedPodWorkloads(ctx)
	services := k8sStore.PodServiceNames(ctx)
	nodes := make([]TopologyNode, 0, len(nodeSet))
	for _, n := range nodeSet {
		if n.Kind == "pod" {
			if w, ok := workloads[n.ID]; ok {
				n.Workload = &w
			}
			n.Services = services[n.ID]
			if exp := exposures[n.ID]; len(exp) > 0 {
				n.Exposures = exp
			}
			n.Quarantined = k8sStore.IsQuarantined(ctx, n.Namespace, n.Pod)
			n.CriticalVulns = podVulns[n.ID].Critical
		}
		// Not an address a node put in place of the client's: whose network
		// the client is in is not known from it.
		if n.Kind == "external" && n.ViaNode == "" {
			n.Network = k8sStore.InternalNetworkOf(n.IP)
		}
		nodes = append(nodes, n)
	}

	edges := make([]TopologyEdge, 0, len(edgeMap))
	for k, ev := range edgeMap {
		p := pairs[k.src+"|"+k.dst]
		// A tie goes to the denial: of the two it is the one worth surfacing.
		showBlocked := !p.blocked.IsZero() &&
			(history || now.Sub(p.blocked) < denialStillLive || !p.allowed.After(p.blocked))
		if k.blocked != showBlocked {
			continue
		}
		suffix := ""
		if k.blocked {
			suffix = ":blocked"
		}
		lastSeen, since := "", ""
		if history {
			lastSeen = ev.lastSeen.UTC().Format(time.RFC3339)
		} else if !ev.firstSeen.IsZero() {
			since = ev.firstSeen.UTC().Format(time.RFC3339)
		}
		// What went through beside the denial. A port that was also refused is
		// left out: Cilium reports a request refused at the destination as
		// forwarded where it left the source, and that is not a port that works.
		var allowedPorts []PortStat
		if k.blocked {
			if av := edgeMap[edgeKey{k.src, k.dst, false}]; av != nil {
				through := make(map[string]int, len(av.ports))
				for port, c := range av.ports {
					if _, refused := ev.ports[port]; !refused {
						through[port] = c
					}
				}
				if len(through) > 0 {
					allowedPorts = portStats(through)
				}
			}
		}
		edges = append(edges, TopologyEdge{
			LastSeen:     lastSeen,
			Since:        since,
			AllowedPorts: allowedPorts,
			ID:           k.src + "->" + k.dst + suffix,
			Source:       k.src,
			Target:       k.dst,
			DestIP:       ev.destIP,
			Count:        ev.count,
			Blocked:      k.blocked,
			DeniedBy:     ev.deniedBy,
			HealthProbe:  ev.healthProbe,
			Ports:        portStats(ev.ports),
			L7Type:       ev.l7Type,
			HTTPMethod:   ev.httpMethod,
			HTTPURL:      ev.httpURL,
			HTTPStatus:   ev.httpStatus,
			DNSQuery:     ev.dnsQuery,
		})
	}

	// Both come out of maps, so without this the order changes on every poll.
	// The UI compares payloads to decide whether anything changed before it
	// re-lays the graph out — shuffled order made every poll look like news, and
	// the re-layout threw away wherever the reader had dragged the nodes.
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })

	return TopologyResponse{
		Nodes:             nodes,
		Edges:             edges,
		HasNetworkEvents:  len(edges) > 0,
		FlowsEverSeen:     k8sStore.EverSawCiliumFlow(),
		PartialResolution: partialResolution,
		DataSource:        flowDataSource(k8sStore),
	}
}
