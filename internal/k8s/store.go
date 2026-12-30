package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/yaml"

	"github.com/cooloo9871/K8s_Sentinel/internal/eventloss"
	"github.com/cooloo9871/K8s_Sentinel/internal/policy"
)

const annotationCreatedBy = "sentinel.io/created-by"

// PolicyRecord is a policy as returned by the list/get API.
type PolicyRecord struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Scope     string `json:"scope"` // "cluster" or "namespaced"
	Mode      string `json:"mode"`  // "Monitoring", "Protect", or "Mixed"
	// True when a selector that reports has no condition at all, so it matches
	// every call to its hook. Protect leaves such a selector reporting.
	Unconditional bool `json:"unconditional,omitempty"`
	// Why Tetragon is not applying the policy, when an agent failed to load it.
	Inactive string `json:"inactive,omitempty"`
	// Whether Tetragon loaded the policy is not known yet: an agent is still
	// loading it, or has not been asked since it changed.
	Pending bool `json:"pending,omitempty"`
	// How many pods it selects now; not said when that could not be read.
	// See policy_pods.go.
	Pods      *int         `json:"pods,omitempty"`
	selection podSelection `json:"-"`
	// The workloads it selected and no longer selects all the running pods
	// of: see coverage.go.
	Lost []LostWorkload `json:"lost,omitempty"`
	// Which object this is, and which version of it: what the agents said of
	// an earlier one is not said of this one.
	UID        string `json:"-"`
	Generation int64  `json:"-"`
	// The version an editor read: an edit that names another is refused.
	ResourceVersion string `json:"resourceVersion,omitempty"`
	// The workload ("Kind/name") an image lock was made for. Sentinel writes
	// such a policy's list itself, so it is not edited by hand.
	ImageLock string `json:"imageLock,omitempty"`
	// The image an image lock in Protect keeps from starting: its files are
	// not on the list, and are only read once a container of it runs.
	ImageBlocked string `json:"imageBlocked,omitempty"`
	// The policy records the Tetragon agent writing its own log of events.
	OwnLog bool `json:"ownLog,omitempty"`
	// A change of the policy that is under way, and why its last change was
	// not made: see bridge.go.
	Change     *PolicyChange `json:"change,omitempty"`
	NotChanged string        `json:"notChanged,omitempty"`
	// That change can be made without a bridge: see ApplyWithoutBridge.
	CanApply  bool         `json:"canApply,omitempty"`
	Offer     *PolicyOffer `json:"offer,omitempty"`
	CreatedBy string       `json:"createdBy"` // sentinel username or "k8s-apply"
	CreatedAt string       `json:"createdAt"`
	RawYAML   string       `json:"rawYaml"`
}

// Store manages TracingPolicy and TracingPolicyNamespaced CRDs.
type Store struct {
	client dynamic.Interface
	// An interface, not *kubernetes.Clientset, so tests can inject a fake. Only
	// CoreV1/AppsV1/NetworkingV1 are used, all of which it covers.
	typed      kubernetes.Interface
	restCfg    *rest.Config // for procNames only
	Discovery  *DiscoveryProfileStore
	Templates  *TemplateStore
	containers *containerResolver
	lineage    *containerLineage
	hostConns  *hostConns
	// Every connection by the hour, on disk; see topo_history.go. Unset until
	// StartTopologyHistory, and then a *topoHistory.
	topoHistory atomic.Value
	// Address ranges outside the cluster that are the organisation's own.
	internalNets internalNetworks
	// What the flow agents report, on its way to the flow stream.
	agentFlows chan CiliumFlow
	// What takes the audit forwarders' posts; see SetAuditHandler.
	auditHandler http.Handler

	policyLoads policyLoads
	bridges     bridges
	bridgeKeys  bridgeKeys

	// The security events of every agent's stream, and the denials made
	// from flows, on their way to the Security Events store.
	tetragonQueue *securityEventQueue
	// What that queue had to give up, by severity.
	tetragonLost *eventloss.Counter
	// Closed when the streams have ended and nothing more will be queued.
	tetragonEnded chan struct{}

	// Ingestion health — whether each stream is actually connected and
	// delivering events, so a source can be shown as blind rather than falsely
	// healthy when its pod is merely Ready.
	ingestion *IngestionHealth
	// The times no stream was open to a node's agent; see unrecorded.go.
	unrecorded *unrecordedPeriods
	// The label the agents' pods were found by, which is what is watched.
	tetragonSelector atomic.Value
	// Without Cilium: the flow agents' records are translated here.
	flowAgent *flowTranslator
	// Which source the flows come from: "hubble", "agent", or "" while
	// neither has been found.
	flowSource atomic.Value

	// Cilium/Hubble fan-out broadcast
	ciliumMu   sync.RWMutex
	ciliumSubs map[chan CiliumFlow]struct{}

	// Cilium topology buffer — unique connections from Hubble flows, kept for
	// ciliumTopoWindow
	ciliumTopoMu      sync.RWMutex
	ciliumTopo        map[string]CiliumTopoEntry // key: "srcID|dstID|port|protocol|verdict"
	ciliumTopoCleanup uint64                     // triggers lazy eviction every N updates
	// Connection requests waiting to be answered: see holdOpening.
	openings map[string]opening
	// Whether any flow has ever arrived, which the window cannot answer. A
	// cluster that has been quiet for 15 minutes looks identical to one where
	// Hubble delivers nothing, and only one of those is a problem.
	ciliumFlowSeen bool

	// ListClusterIPs cache
	ipCacheMu     sync.RWMutex
	ipCacheData   map[string]IPInfo
	ipCacheExpiry time.Time
	ipCacheTTL    time.Duration

	// Pod exposure cache (NodePort/LB/Ingress/hostNetwork paths)
	exposureMu     sync.RWMutex
	exposureData   map[string][]Exposure
	exposureExpiry time.Time

	// Which workload each pod belongs to: see CachedPodWorkloads.
	// The ports above 32767 that a pod's containers or a Service declare, as
	// "namespace/pod|port/PROTOCOL": see declaredPort.
	declaredMu      sync.Mutex
	declared        map[string]bool
	declaredExpiry  time.Time
	declaredLoading bool

	workloadMu     sync.Mutex
	workloadData   map[string]Workload
	workloadExpiry time.Time

	// Every pod as the Tracing Policies select them: see policy_pods.go.
	podsRead podsCache
	podsNow  func() time.Time // the clock, for tests

	// Which workloads each policy has selected: see coverage.go.
	coverage coverage

	// Policy attribution cache (CNP selectors + pod labels), used to name the
	// policy behind a denial Hubble could not correlate
	attrMu     sync.RWMutex
	attrData   *attributionData
	attrExpiry time.Time
	attrReread time.Time
	// Pods already reported as missing from the attribution cache, so the warning
	// is logged once each rather than once per flow.
	warnedPods sync.Map

	// Node address map cache — see CachedNodeIPMap.
	nodeIPMu     sync.RWMutex
	nodeIPData   *NodeIPMap
	nodeIPExpiry time.Time
	// The pod range of the whole cluster, read once: it is set when the
	// cluster is made.
	clusterPodCIDRs []string

	// Vulnerability overview cache — see VulnerabilityOverview.
	vulnMu      sync.RWMutex
	vulnRefresh sync.Mutex
	vulnData    VulnOverview
	vulnExpiry  time.Time
	vulnPods    map[string]VulnCounts
	vulnBg      atomic.Bool

	// Image locks that keep a new image from starting — see MarkImageBlocked.
	imageBlocked sync.Map
	// Policy name to when it last recorded the agent's own log; see MarkOwnLog.
	ownLogAt sync.Map
	// Read and written only under vulnRefresh.
	vulnReports       []reportSummary
	vulnReportsExpiry time.Time
	vulnFailures      map[string]scanFailure
}

// NewStore creates a Store wrapping the given clients. templatesFile is the
// persistence path for custom policy templates (derived from DATA_DIR).
// Events are collected over the Tetragon and Hubble gRPC APIs, which the Store
// reaches by dialling pod IPs. The rest.Config is for the one thing those do
// not carry, read by exec in the Tetragon container: see procNames.
func NewStore(client dynamic.Interface, typed kubernetes.Interface, restCfg *rest.Config, templatesFile string) *Store {
	s := &Store{
		client:       client,
		typed:        typed,
		restCfg:      restCfg,
		Discovery:    NewDiscoveryProfileStore(),
		Templates:    NewTemplateStore(templatesFile),
		containers:   newContainerResolver(),
		lineage:      newContainerLineage(),
		hostConns:    newHostConns(),
		agentFlows:   make(chan CiliumFlow, 512),
		tetragonLost: eventloss.New("security events not recorded"),
		ciliumSubs:   make(map[chan CiliumFlow]struct{}),
		ciliumTopo:   make(map[string]CiliumTopoEntry),
		openings:     make(map[string]opening),
		ipCacheTTL:   30 * time.Second,
		ingestion:    NewIngestionHealth(),
		unrecorded:   newUnrecordedPeriods(),
		flowAgent:    newFlowTranslator(),
	}
	s.tetragonQueue = newSecurityEventQueue(maxQueuedBytes, func(e TetragonEvent) {
		s.tetragonLost.Add(e.Namespace, e.Severity(), 1, "more arrived than could be stored")
		// And on the node it came from, where the Event Sources page counts.
		s.ingestion.AddTetragonLost(e.NodeName, 1)
	})
	return s
}

// Ingestion exposes the live ingestion-health tracker, which records whether
// each stream is actually connected and delivering.
func (s *Store) Ingestion() *IngestionHealth { return s.ingestion }

// ── Security events on their way to the store ───────────────────────────────

// QueueSecurityEvent hands the store-to-be an event as a stream does.
func (s *Store) QueueSecurityEvent(e TetragonEvent) { s.tetragonQueue.push(e) }

// NextSecurityEvent returns the security event that has waited longest, and
// waits for one. It returns false when ctx has ended and none waits.
func (s *Store) NextSecurityEvent(ctx context.Context) (TetragonEvent, bool) {
	return s.tetragonQueue.Pop(ctx)
}

// LastSecurityEvents returns what still waits once the streams have ended, for
// a store that is stopping. The streams are given a moment to end.
func (s *Store) LastSecurityEvents() []TetragonEvent {
	if s.tetragonEnded != nil {
		select {
		case <-s.tetragonEnded:
		case <-time.After(3 * time.Second):
		}
	}
	var out []TetragonEvent
	for {
		e, ok := s.tetragonQueue.TryPop()
		if !ok {
			return out
		}
		out = append(out, e)
	}
}

// SecurityEventsLost is how many security events were received and could not
// wait to be stored, since Sentinel started.
func (s *Store) SecurityEventsLost() eventloss.Counts { return s.tetragonLost.Counts() }

// SecurityEventsLostIn is SecurityEventsLost for an account limited to the
// namespaces allowed.
func (s *Store) SecurityEventsLostIn(allowed func(namespace string) bool) eventloss.Counts {
	return s.tetragonLost.CountsIn(allowed)
}

// StartTetragonBroadcast starts a single Tetragon event stream and queues its
// security events for the store. Reconnects automatically on error.
func (s *Store) StartTetragonBroadcast(ctx context.Context) {
	s.tetragonEnded = make(chan struct{})
	go s.unrecorded.run(ctx)
	go func() {
		defer close(s.tetragonEnded)
		// Which nodes were being recorded, and until when.
		defer s.unrecorded.save(true)
		for {
			if ctx.Err() != nil {
				return
			}
			events := make(chan TetragonEvent, 512)
			go func() {
				defer close(events)
				if err := s.streamTetragonEvents(ctx, events, s.unrecorded); err != nil && ctx.Err() == nil {
					log.Printf("tetragon-broadcast: stream error: %v", err)
				}
			}()
			for evt := range events {
				s.QueueSecurityEvent(evt)
			}
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
		}
	}()
}

// ── Cilium fan-out ─────────────────────────────────────────────────────────

func (s *Store) SubscribeCilium() (<-chan CiliumFlow, func()) {
	ch := make(chan CiliumFlow, 256)
	s.ciliumMu.Lock()
	s.ciliumSubs[ch] = struct{}{}
	s.ciliumMu.Unlock()
	return ch, func() {
		s.ciliumMu.Lock()
		delete(s.ciliumSubs, ch)
		s.ciliumMu.Unlock()
		close(ch)
	}
}

func (s *Store) broadcastCilium(f CiliumFlow) {
	s.ciliumMu.RLock()
	defer s.ciliumMu.RUnlock()
	for ch := range s.ciliumSubs {
		select {
		case ch <- f:
		default:
		}
	}
}

// ciliumTopoWindow is how far back the topology looks. The graph shows what is
// happening now, so a connection that has stopped drops off rather than being
// drawn as though it were live. Long enough that periodic traffic — a workload
// that polls every few minutes — does not make its edge flicker in and out.
const ciliumTopoWindow = 15 * time.Minute

// updateCiliumTopo merges a flow into the topology buffer.
func topoEndID(ns, pod, ip string) string {
	if pod == "" {
		return "ext:" + ip
	}
	return ns + "/" + pod
}

func topoPort(p uint32) string {
	if p == 0 {
		return ""
	}
	// Collapse ephemeral client-side ports (Linux default range starts at
	// 32768) into one bucket so the buffer doesn't grow per connection — but
	// not the ports Sentinel itself dials to collect events, which are real
	// server ports that happen to sit in that range.
	port := fmt.Sprintf("%d", p)
	if p >= 32768 && !IsMonitoringPort(port) {
		return "dynamic"
	}
	return port
}

// dstPort is the port a connection to a pod is kept under. One above 32767
// is kept as itself where the pod's containers or a Service that selects it
// declare it, gRPC's 50051 for one: that is a port something listens on, and a
// rule can name it.
func (s *Store) dstPort(namespace, pod string, p uint32, protocol string) string {
	port := topoPort(p)
	if port == "dynamic" && pod != "" && s.declaredPort(namespace, pod, p, protocol) {
		return strconv.FormatUint(uint64(p), 10)
	}
	return port
}

func declaredKey(namespace, pod string, port int32, protocol corev1.Protocol) string {
	if protocol == "" {
		protocol = corev1.ProtocolTCP
	}
	return namespace + "/" + pod + "|" + strconv.Itoa(int(port)) + "/" + string(protocol)
}

// declaredPort reports whether a pod declares a port. What is declared is
// read again every thirty seconds, off the path the flows arrive on. Only the
// first read is waited for, or every restart would record a while of declared
// ports as any other high port.
func (s *Store) declaredPort(namespace, pod string, port uint32, protocol string) bool {
	s.declaredMu.Lock()
	defer s.declaredMu.Unlock()
	if s.typed != nil && !s.declaredLoading && time.Now().After(s.declaredExpiry) {
		s.declaredLoading = true
		if s.declaredExpiry.IsZero() {
			s.declaredMu.Unlock()
			s.loadDeclaredPorts()
			s.declaredMu.Lock()
		} else {
			go s.loadDeclaredPorts()
		}
	}
	return s.declared[declaredKey(namespace, pod, int32(port), corev1.Protocol(protocol))]
}

func (s *Store) loadDeclaredPorts() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	found, ok := map[string]bool{}, false
	if pods, err := s.typed.CoreV1().Pods("").List(ctx, fromCache); err == nil {
		ok = true
		for _, p := range pods.Items {
			for _, c := range append(append([]corev1.Container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
				for _, port := range c.Ports {
					if port.ContainerPort >= 32768 {
						found[declaredKey(p.Namespace, p.Name, port.ContainerPort, port.Protocol)] = true
					}
				}
			}
		}
	}
	// A Service's targetPort, by number or by name, as its EndpointSlices
	// have worked it out for each pod behind it.
	if slices, err := s.typed.DiscoveryV1().EndpointSlices("").List(ctx, fromCache); err == nil {
		for _, slice := range slices.Items {
			for _, port := range slice.Ports {
				if port.Port == nil || *port.Port < 32768 {
					continue
				}
				protocol := corev1.ProtocolTCP
				if port.Protocol != nil {
					protocol = *port.Protocol
				}
				for _, ep := range slice.Endpoints {
					if ep.TargetRef != nil && ep.TargetRef.Kind == "Pod" {
						found[declaredKey(slice.Namespace, ep.TargetRef.Name, *port.Port, protocol)] = true
					}
				}
			}
		}
	}
	s.declaredMu.Lock()
	defer s.declaredMu.Unlock()
	if ok {
		s.declared = found
	}
	s.declaredExpiry, s.declaredLoading = time.Now().Add(30*time.Second), false
}

// markAnswered notes, on the denial of the connection this flow answers, that
// the same connection has since got through. f runs from the answering end.
func (s *Store) markAnswered(f CiliumFlow) {
	key := topoEndID(f.DstNs, f.DstPod, f.DstIP) + "|" + topoEndID(f.SrcNs, f.SrcPod, f.SrcIP) + "|" + s.dstPort(f.SrcNs, f.SrcPod, f.SrcPort, "TCP") + "|TCP|dropped"
	s.ciliumTopoMu.Lock()
	defer s.ciliumTopoMu.Unlock()
	if entry, ok := s.ciliumTopo[key]; ok {
		entry.Answered = time.Now()
		s.ciliumTopo[key] = entry
	}
}

// opening is a connection request that was let through and not yet answered,
// with how many times Hubble reported it on its way.
type opening struct {
	flow CiliumFlow
	n    int
	at   time.Time
}

const (
	openingWait = 15 * time.Second
	openingsMax = 20000
)

func openingKey(srcIP string, srcPort uint32, dstIP string, dstPort uint32) string {
	return fmt.Sprintf("%s:%d>%s:%d", srcIP, srcPort, dstIP, dstPort)
}

// holdOpening keeps a connection request back until its answer is seen. A
// request to a port nobody listens on, or to a host that is not there, is let
// through by every policy and then goes unanswered; drawn, it reads as a
// connection that works. The same request refused at its destination is also
// reported as let through where it left the source. Neither is a connection.
// One that is answered is drawn then, and counted as many times as it was
// reported.
func (s *Store) holdOpening(f CiliumFlow) {
	key := openingKey(f.SrcIP, f.SrcPort, f.DstIP, f.DstPort)
	now := time.Now()
	s.ciliumTopoMu.Lock()
	defer s.ciliumTopoMu.Unlock()
	o, held := s.openings[key]
	if !held && len(s.openings) >= openingsMax {
		for k, v := range s.openings {
			if now.Sub(v.at) > openingWait {
				delete(s.openings, k)
			}
		}
		if len(s.openings) >= openingsMax {
			return
		}
	}
	if !held || now.Sub(o.at) > openingWait {
		o = opening{flow: f}
	}
	o.n++
	o.at = now
	s.openings[key] = o
}

// answerOpening draws the request this flow answers, if one is waiting. f runs
// from the answering end.
func (s *Store) answerOpening(f CiliumFlow) {
	key := openingKey(f.DstIP, f.DstPort, f.SrcIP, f.SrcPort)
	s.ciliumTopoMu.Lock()
	o, held := s.openings[key]
	delete(s.openings, key)
	s.ciliumTopoMu.Unlock()
	if !held || time.Since(o.at) > openingWait {
		return
	}
	o.flow.Opening = false
	for i := 0; i < o.n; i++ {
		s.updateCiliumTopo(o.flow)
	}
}

func (s *Store) updateCiliumTopo(f CiliumFlow) {
	// Only store flows that are actually forwarded or dropped — skip TRACED,
	// TRANSLATED, ERROR and other intermediate observation-point verdicts.
	if f.Verdict != "allowed" && f.Verdict != "dropped" {
		return
	}
	// Reply-direction flows never define an edge — an edge's direction is the
	// connection-initiation direction (conntrack request side). Replies of
	// pod-initiated egress arrive as ext→pod with no source pod and would
	// invert the topology: a pod curling an external site appeared to RECEIVE
	// external traffic, falsely triggering the undeclared-exposure warning.
	// Genuine inbound requests (world→pod) carry is_reply=false and are kept.
	if f.IsReply {
		if f.Answered {
			s.markAnswered(f)
			s.answerOpening(f)
		}
		return
	}
	if f.Opening {
		s.holdOpening(f)
		return
	}
	// Neighbour discovery, router adverts, multicast and broadcast: the
	// network talking to itself, never a workload's connection.
	if networkChatter(f.SrcIP) || networkChatter(f.DstIP) {
		return
	}
	// An ICMP error names the reporter as the source, so an edge built from one
	// says something reached the pod when in fact the pod's own packet failed to
	// reach somewhere else. Same reasoning as replies: only the request side
	// defines a connection.
	if f.IsICMPError() {
		return
	}
	if f.SrcPod == "" && f.SrcIP == "" {
		return
	}
	if f.DstPod == "" && f.DstIP == "" {
		return
	}
	srcID := topoEndID(f.SrcNs, f.SrcPod, f.SrcIP)
	dstID := topoEndID(f.DstNs, f.DstPod, f.DstIP)
	port := s.dstPort(f.DstNs, f.DstPod, f.DstPort, f.Protocol)
	// The verdict is part of the identity. Leaving it out let a later allowed
	// flow overwrite a denial in place, turning a blocked edge green on the
	// graph while the policy was still denying — and it made the handler's
	// "blocked wins over allowed" rule unreachable, since only one of the two
	// could ever be in the buffer.
	// The protocol too: TCP 53 and UDP 53 are two ports.
	key := srcID + "|" + dstID + "|" + port + "|" + f.Protocol + "|" + f.Verdict
	// Whether a policy that exists can be named for a denial, asked while it
	// is being denied: the policy may be gone by the time the graph is read.
	attributed := false
	if f.Verdict == "dropped" {
		named := func() bool {
			return s.AttributeFlowDenial(context.Background(), f.SrcNs, f.SrcPod, f.DstNs, f.DstPod, f.Direction) != ""
		}
		// A policy applied a moment ago denies at once and is not among the
		// ones last read. A denial nothing explains has them read again.
		attributed = f.PolicyName != "" || named() || (s.rereadAttribution() && named())
	}
	// What each pod belongs to, asked while the pod is there: the flow agents
	// give an address and no more, and the pod may be gone when this is read.
	if (f.SrcPod != "" && f.SrcOwner == "") || (f.DstPod != "" && f.DstOwner == "") {
		owners := s.CachedPodWorkloads(context.Background())
		if w, ok := owners[f.SrcNs+"/"+f.SrcPod]; ok && f.SrcOwner == "" {
			f.SrcOwner = w.Kind + "/" + w.Name
		}
		if w, ok := owners[f.DstNs+"/"+f.DstPod]; ok && f.DstOwner == "" {
			f.DstOwner = w.Kind + "/" + w.Name
		}
	}

	s.ciliumTopoMu.Lock()
	entry := s.ciliumTopo[key]
	entry.Key = key
	entry.SrcID, entry.DstID = srcID, dstID
	entry.SrcPod, entry.SrcNs = f.SrcPod, f.SrcNs
	entry.DstPod, entry.DstNs = f.DstPod, f.DstNs
	entry.SrcIP, entry.DstIP = f.SrcIP, f.DstIP
	entry.SrcIsWorld = f.SrcIsWorld
	if f.SrcOwner != "" {
		entry.SrcOwner = f.SrcOwner
	}
	if f.DstOwner != "" {
		entry.DstOwner = f.DstOwner
	}
	if f.SrcEntity != "" {
		entry.SrcEntity = f.SrcEntity
	}
	if f.DstEntity != "" {
		entry.DstEntity = f.DstEntity
	}
	entry.Port, entry.Protocol = port, f.Protocol
	entry.Verdict = f.Verdict
	if f.Verdict == "dropped" {
		// Not every drop for the same pair carries correlation data, so only
		// overwrite when this flow actually names something. Assigning
		// unconditionally let a later uncorrelated drop blank out a name already
		// resolved, and the graph's "Blocked by policy" lost its policy.
		if f.PolicyName != "" {
			entry.PolicyName = f.PolicyName
		}
		if f.Direction != "" {
			entry.Direction = f.Direction
		}
		entry.Attributed = entry.Attributed || attributed
	}
	entry.Count++
	entry.LastSeen = time.Now()
	if entry.FirstSeen.IsZero() {
		entry.FirstSeen = entry.LastSeen
	}
	if f.L7Type != "" {
		entry.L7Type = f.L7Type
		if f.HTTPMethod != "" {
			entry.HTTPMethod = f.HTTPMethod
		}
		if f.HTTPURL != "" {
			entry.HTTPURL = f.HTTPURL
		}
		if f.HTTPStatus > 0 {
			entry.HTTPStatus = f.HTTPStatus
		}
		if f.DNSQuery != "" {
			entry.DNSQuery = f.DNSQuery
		}
	}
	s.ciliumTopo[key] = entry
	s.ciliumFlowSeen = true
	if h, _ := s.topoHistory.Load().(*topoHistory); h != nil {
		h.add(entry, entry.LastSeen)
	}

	// Lazy cleanup every 2000 updates — removes entries past the window.
	s.ciliumTopoCleanup++
	if s.ciliumTopoCleanup%2000 == 0 {
		cutoff := time.Now().Add(-ciliumTopoWindow)
		for k, e := range s.ciliumTopo {
			if !e.LastSeen.After(cutoff) {
				delete(s.ciliumTopo, k)
			}
		}
	}
	s.ciliumTopoMu.Unlock()
}

// PruneCiliumTopo removes the given entries from the buffer. Used to evict
// connections whose pod endpoints no longer exist, rather than holding them
// until they fall out of the window.
func (s *Store) PruneCiliumTopo(keys []string) {
	if len(keys) == 0 {
		return
	}
	s.ciliumTopoMu.Lock()
	for _, k := range keys {
		delete(s.ciliumTopo, k)
	}
	s.ciliumTopoMu.Unlock()
}

// PruneBlockedFor drops the recorded denials involving a pod.
//
// Used when quarantine is lifted. Those drops are the ones Sentinel itself
// caused, and releasing the pod is the moment it knows they have stopped —
// there is no reason to wait for evidence. Left to age out instead, the graph
// went on reporting "Blocked by policy" for up to the whole fifteen-minute
// window after the pod was already reachable, and could name no policy for it
// either: the one that dropped the traffic no longer selects the pod.
func (s *Store) PruneBlockedFor(namespace, pod string) {
	if pod == "" {
		return
	}
	s.ciliumTopoMu.Lock()
	defer s.ciliumTopoMu.Unlock()
	for k, e := range s.ciliumTopo {
		if e.Verdict != "dropped" {
			continue
		}
		if (e.SrcNs == namespace && e.SrcPod == pod) || (e.DstNs == namespace && e.DstPod == pod) {
			delete(s.ciliumTopo, k)
		}
	}
}

// ListCiliumTopoEntries returns the topology entries seen within the window.
func (s *Store) ListCiliumTopoEntries() []CiliumTopoEntry {
	cutoff := time.Now().Add(-ciliumTopoWindow)
	s.ciliumTopoMu.RLock()
	defer s.ciliumTopoMu.RUnlock()
	out := make([]CiliumTopoEntry, 0, len(s.ciliumTopo))
	for _, e := range s.ciliumTopo {
		if e.LastSeen.After(cutoff) {
			out = append(out, e)
		}
	}
	return out
}

// HasCiliumTopoData returns true when there is recent Cilium topology data.
func (s *Store) HasCiliumTopoData() bool {
	cutoff := time.Now().Add(-ciliumTopoWindow)
	s.ciliumTopoMu.RLock()
	defer s.ciliumTopoMu.RUnlock()
	for _, e := range s.ciliumTopo {
		if e.LastSeen.After(cutoff) {
			return true
		}
	}
	return false
}

// EverSawCiliumFlow reports whether any flow has been recorded since startup,
// regardless of the window. Tells a quiet cluster apart from one where Hubble is
// not delivering.
func (s *Store) EverSawCiliumFlow() bool {
	s.ciliumTopoMu.RLock()
	defer s.ciliumTopoMu.RUnlock()
	return s.ciliumFlowSeen
}

// FlowSource says where network flows come from: "hubble" on a cluster with
// Cilium, "agent" where Sentinel's flow agents are installed instead, and
// "none" while neither has been found.
func (s *Store) FlowSource() string {
	if v, _ := s.flowSource.Load().(string); v != "" {
		return v
	}
	return "none"
}

// StartCiliumBroadcast streams network flows and fans them out to all
// subscribers: from Hubble where the cluster runs Cilium, otherwise from the
// flow agents where those are installed. Cilium is asked for first, so a
// cluster that has it behaves as it always did.
func (s *Store) StartCiliumBroadcast(ctx context.Context) {
	go func() {
		// Looked for again every minute: either may be installed after
		// Sentinel, and a lookup that failed once at startup used to switch flow
		// collection off until the next restart.
		stream := s.StreamCiliumFlows
		for logged := false; ; {
			if s.DetectCilium(ctx) {
				s.flowSource.Store("hubble")
				log.Printf("cilium-broadcast: Cilium detected, starting flow stream")
				break
			}
			if s.detectFlowAgent(ctx) {
				s.flowSource.Store("agent")
				s.ingestion.SetFlowSource("agent")
				stream = s.streamAgentFlows
				log.Printf("cilium-broadcast: flow agents detected, starting the collector")
				break
			}
			if !logged {
				log.Printf("cilium-broadcast: Cilium not detected, will keep looking")
				logged = true
			}
			// Record it so the UI shows Hubble ingestion as off rather than
			// silently omitting it — "not detected" is itself a finding.
			s.ingestion.MarkHubbleError(fmt.Errorf("Cilium not detected"))
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
		for {
			if ctx.Err() != nil {
				return
			}
			flows := make(chan CiliumFlow, 512)
			go func() {
				defer close(flows)
				if err := stream(ctx, flows); err != nil && ctx.Err() == nil {
					log.Printf("cilium-broadcast: stream error: %v", err)
				}
			}()
			for f := range flows {
				if s.isMasqueradedCopy(ctx, f) {
					continue
				}
				s.nameHostSource(ctx, &f)
				s.updateCiliumTopo(f)
				// Only broadcast flows that pass the topology filter so SSE
				// subscribers don't receive TRACED/TRANSLATED noise.
				if f.Verdict == "allowed" || f.Verdict == "dropped" {
					s.broadcastCilium(f)
				}
				// Network policy denials are security events: publish them on the
				// shared bus so the security store, webhook alerts and syslog
				// forwarding all pick them up without each subscribing to Cilium.
				if evt, ok := s.SynthesizePolicyDenyEvent(ctx, f); ok {
					s.QueueSecurityEvent(evt)
				}
			}
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(15 * time.Second):
			}
		}
	}()
}

// ── ListClusterIPs with TTL cache ──────────────────────────────────────────

// CachedClusterIPs returns IP→IPInfo, refreshing at most every ipCacheTTL.
func (s *Store) CachedClusterIPs(ctx context.Context) (map[string]IPInfo, error) {
	s.ipCacheMu.RLock()
	if s.ipCacheData != nil && time.Now().Before(s.ipCacheExpiry) {
		data := s.ipCacheData
		s.ipCacheMu.RUnlock()
		return data, nil
	}
	s.ipCacheMu.RUnlock()

	// Cache miss — refresh
	fresh, err := s.ListClusterIPs(ctx)
	if err != nil {
		// Return stale data if available
		s.ipCacheMu.RLock()
		stale := s.ipCacheData
		s.ipCacheMu.RUnlock()
		if stale != nil {
			return stale, nil
		}
		return nil, err
	}

	s.ipCacheMu.Lock()
	s.ipCacheData = fresh
	s.ipCacheExpiry = time.Now().Add(s.ipCacheTTL)
	s.ipCacheMu.Unlock()
	return fresh, nil
}

// List returns all cluster-wide and namespaced policies.
func (s *Store) List(ctx context.Context) ([]PolicyRecord, error) {
	var records []PolicyRecord

	// Not fromCache: the editor navigates straight back to this list after
	// applying, and a watch cache lagging by a moment reads as the save failing.
	clusterList, err := s.client.Resource(tracingPolicyGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list TracingPolicy: %w", err)
	}
	for _, item := range clusterList.Items {
		// Sentinel's own, for telling the pods on the host network apart. It
		// is not a rule anyone wrote, and is kept as it is.
		if item.GetName() == hostConnPolicyName || s.isBridge(&item) {
			continue
		}
		r, err := toRecord(item, "cluster")
		if err != nil {
			return nil, err
		}
		r.selection = selectionOf(&item)
		records = append(records, r)
	}

	nsList, err := s.client.Resource(tracingPolicyNamespacedGVR).Namespace("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list TracingPolicyNamespaced: %w", err)
	}
	for _, item := range nsList.Items {
		// A bridge is part of a change of another policy, and nobody's policy.
		// Only one Sentinel made: see isBridge.
		if s.isBridge(&item) {
			continue
		}
		r, err := toRecord(item, "namespaced")
		if err != nil {
			return nil, err
		}
		r.selection = selectionOf(&item)
		records = append(records, r)
	}

	return records, nil
}

// Get returns a single policy by name and optional namespace.
func (s *Store) Get(ctx context.Context, name, namespace string) (PolicyRecord, error) {
	var item *unstructured.Unstructured
	var err error
	scope := "cluster"

	if namespace != "" {
		scope = "namespaced"
		item, err = s.client.Resource(tracingPolicyNamespacedGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	} else {
		item, err = s.client.Resource(tracingPolicyGVR).Get(ctx, name, metav1.GetOptions{})
	}
	if err != nil {
		return PolicyRecord{}, fmt.Errorf("get policy %q: %w", name, err)
	}
	if s.isBridge(item) {
		return PolicyRecord{}, fmt.Errorf("get policy %q: not found", name)
	}
	return toRecord(*item, scope)
}

// Apply creates a policy from a TracingPolicy struct, or changes the one
// there is. It reports whether a change was started that goes on by itself:
// see apply.
func (s *Store) Apply(ctx context.Context, tp policy.TracingPolicy, createdBy, read string) (changing bool, err error) {
	data, err := json.Marshal(tp)
	if err != nil {
		return false, fmt.Errorf("marshal policy: %w", err)
	}
	obj := &unstructured.Unstructured{}
	if err := json.Unmarshal(data, &obj.Object); err != nil {
		return false, fmt.Errorf("unmarshal to unstructured: %w", err)
	}
	return s.apply(ctx, obj, createdBy, read)
}

// ErrStale is for a manifest that was read before the policy was last
// changed: applying it would put what was read then over that change.
var ErrStale = errors.New("The policy was changed since it was opened. Open it again.")

// ApplyRaw applies a raw YAML string to the cluster, detecting scope from the namespace field.
func (s *Store) ApplyRaw(ctx context.Context, rawYAML string, createdBy, read string) (changing bool, err error) {
	jsonBytes, err := yaml.YAMLToJSON([]byte(rawYAML))
	if err != nil {
		return false, fmt.Errorf("invalid YAML: %w", err)
	}
	obj := &unstructured.Unstructured{}
	if err := json.Unmarshal(jsonBytes, &obj.Object); err != nil {
		return false, fmt.Errorf("unmarshal YAML: %w", err)
	}

	// The YAML editor shows the object as the cluster returned it, so an edited
	// manifest carries server-owned metadata. Create refuses a resourceVersion
	// outright — before the AlreadyExists that routes to Update — so without
	// this an edit could never save, while the same YAML passed kubectl edit.
	// The update paths below re-read the current resourceVersion themselves.
	//
	// The version it carries is the one it was read at: an edit made from
	// what was read before someone else's change is refused (see apply). An
	// editor whose text no longer carries it says it in read.
	if v := obj.GetResourceVersion(); v != "" {
		read = v
	}
	obj.SetResourceVersion("")
	obj.SetUID("")
	obj.SetManagedFields(nil)
	return s.apply(ctx, obj, createdBy, read)
}

// Delete removes a policy by name and optional namespace. held says what
// keeps it in the cluster after that, when something does: it is being
// deleted then, and not gone.
func (s *Store) Delete(ctx context.Context, name, namespace string) (held string, err error) {
	// Its bridge first: left for a moment after the policy, it would go on
	// stopping what the policy was deleted to let through.
	ri := s.policies(namespace)
	orig, err := ri.Get(ctx, name, metav1.GetOptions{})
	if err == nil && s.isBridge(orig) {
		return "", fmt.Errorf("delete policy %q: not found", name)
	}
	if err == nil {
		if _, err := s.dropBridgeOf(ctx, namespace, orig, "the policy was deleted"); err != nil {
			return "", fmt.Errorf("delete policy %q: %w", name, err)
		}
	}
	if err := ri.Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
		return "", fmt.Errorf("delete policy %q: %w", name, err)
	}
	if orig != nil {
		s.coverage.deletedInSentinel(covKey(namespace, name), string(orig.GetUID()))
	}
	if now, err := ri.Get(ctx, name, metav1.GetOptions{}); err == nil && orig != nil && now.GetUID() == orig.GetUID() {
		if held = heldBy(now); held == "" {
			held = "it is still there"
		}
	}
	return held, nil
}

// noisyLabelPrefixes are auto-generated labels that are not useful as pod selectors.
var noisyLabelPrefixes = []string{
	"pod-template-hash",
	"controller-revision-hash",
	"statefulset.kubernetes.io/pod-name",
	// These change with every rollout or name one pod or one run: a policy
	// selecting on them stops matching without anything saying so.
	"pod-template-generation",
	"apps.kubernetes.io/pod-index",
	"job-name",
	"controller-uid",
	"batch.kubernetes.io/",
}

// GetPodLabels returns the meaningful labels of a pod, filtering auto-generated noise.
func (s *Store) GetPodLabels(ctx context.Context, namespace, name string) (map[string]string, error) {
	pod, err := s.typed.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("get pod %s/%s: %w", namespace, name, err)
	}
	labels := make(map[string]string)
outer:
	for k, v := range pod.Labels {
		for _, noisy := range noisyLabelPrefixes {
			if strings.HasPrefix(k, noisy) {
				continue outer
			}
		}
		labels[k] = v
	}
	return labels, nil
}

// ListNamespaces returns all namespace names in the cluster.
func (s *Store) ListNamespaces(ctx context.Context) ([]string, error) {
	list, err := s.client.Resource(namespaceGVR).List(ctx, fromCache)
	if err != nil {
		return nil, fmt.Errorf("list namespaces: %w", err)
	}
	names := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		names = append(names, item.GetName())
	}
	return names, nil
}

// IPInfo holds the resolved identity for a cluster IP.
type IPInfo struct {
	IP        string
	Name      string
	Namespace string
	Kind      string // "pod" | "service"
	// A pod's node, as its spec names it.
	Node string
}

// ListClusterIPs returns a map of IP → IPInfo for all pods and services in the cluster.
// Used by the network topology handler to resolve destination IPs to workload names.
func (s *Store) ListClusterIPs(ctx context.Context) (map[string]IPInfo, error) {
	result := make(map[string]IPInfo)

	pods, podErr := s.typed.CoreV1().Pods("").List(ctx, fromCache)
	if podErr == nil {
		for _, p := range pods.Items {
			// Skip hostNetwork pods — they share the node IP, which causes
			// connections to other processes on the same node (e.g. kube-apiserver)
			// to be misattributed to this pod.
			if p.Spec.HostNetwork {
				continue
			}
			// A finished pod keeps its address in status after the address has
			// been given to another pod, and would take that pod's place here.
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			if p.Status.PodIP != "" {
				result[p.Status.PodIP] = IPInfo{
					IP:        p.Status.PodIP,
					Name:      p.Name,
					Namespace: p.Namespace,
					Kind:      "pod",
					Node:      p.Spec.NodeName,
				}
			}
		}
	}

	svcs, svcErr := s.typed.CoreV1().Services("").List(ctx, fromCache)
	if svcErr == nil {
		for _, svc := range svcs.Items {
			if svc.Spec.ClusterIP != "" && svc.Spec.ClusterIP != "None" {
				result[svc.Spec.ClusterIP] = IPInfo{
					IP:        svc.Spec.ClusterIP,
					Name:      svc.Name,
					Namespace: svc.Namespace,
					Kind:      "service",
				}
			}
		}
	}

	if podErr != nil && svcErr != nil {
		return nil, fmt.Errorf("list cluster IPs: pods: %v; services: %v", podErr, svcErr)
	}

	return result, nil
}

// NodeIPMap holds per-node information for topology IP classification.
type NodeIPMap struct {
	// Node IP → nodeName, covering both the physical addresses and cilium_host.
	// cilium_host used to be hidden instead, which silently dropped any edge it
	// appeared on — including inbound NodePort traffic, which Cilium SNATs to the
	// ingress node's cilium_host when the backend pod is on another node. Naming
	// the node is truthful: the traffic did arrive through it.
	IPToName map[string]string
	PodCIDRs []string // all pod CIDRs across all nodes
	// The pods on the host network, by the node and port each says it listens
	// on. Such a pod has the node's address and no other, so the port is the
	// one thing that tells its traffic from the node's own.
	hostListeners map[string]IPInfo
	// Every running pod on the host network, "namespace/name" to its node's
	// address. They are in no map of pod addresses, having none of their own.
	HostPods map[string]string
	// "namespace/name" of the pods that ran to an end and are still there: a
	// Job's, mostly. Neither running nor deleted.
	FinishedPods map[string]bool
	// The NodePorts kube-proxy refuses. "protocol/port" is refused on every
	// node, to everyone: the Service has no pod that is ready. "node/protocol/
	// port" is refused on that node to what comes from outside the cluster:
	// the Service keeps to the pods of the node (externalTrafficPolicy Local)
	// and the node has none.
	refusedPorts map[string]bool
}

// refuses says whether the address is a node's and the port one kube-proxy
// refuses there, to a client outside the cluster or to any.
func (m NodeIPMap) refuses(addr, protocol string, port uint32, outside bool) bool {
	name, node := m.IPToName[addr]
	if !node {
		return false
	}
	p := protocol + "/" + strconv.FormatUint(uint64(port), 10)
	return m.refusedPorts[p] || (outside && m.refusedPorts[name+"/"+p])
}

func hostListenerKey(node, protocol, port string) string {
	return node + "/" + protocol + "/" + port
}

// HostListener is the pod on the host network that an address and port lead
// to: the one pod on that node that declares the port. Where no pod declares
// it, or more than one does, there is no saying, and the traffic stays the
// node's.
func (m NodeIPMap) HostListener(ip, protocol, port string) (IPInfo, bool) {
	node, ok := m.IPToName[ip]
	if !ok {
		return IPInfo{}, false
	}
	info, ok := m.hostListeners[hostListenerKey(node, protocol, port)]
	return info, ok
}

// hostListeners reads the ports the pods on the host network declare.
func hostListeners(pods []corev1.Pod) map[string]IPInfo {
	out := map[string]IPInfo{}
	shared := map[string]bool{}
	for _, p := range pods {
		if !p.Spec.HostNetwork || p.Spec.NodeName == "" || p.Status.Phase != corev1.PodRunning {
			continue
		}
		for _, c := range p.Spec.Containers {
			for _, port := range c.Ports {
				protocol := string(port.Protocol)
				if protocol == "" {
					protocol = "TCP"
				}
				key := hostListenerKey(p.Spec.NodeName, protocol, strconv.Itoa(int(port.ContainerPort)))
				if prev, taken := out[key]; taken && (prev.Name != p.Name || prev.Namespace != p.Namespace) {
					shared[key] = true
					continue
				}
				out[key] = IPInfo{IP: p.Status.HostIP, Name: p.Name, Namespace: p.Namespace, Kind: "pod"}
			}
		}
	}
	for key := range shared {
		delete(out, key)
	}
	return out
}

// CachedNodeIPMap returns the node address map, refreshed at most every 30
// seconds like the other lookups.
//
// It was the one uncached list on the topology path, so it ran twice — nodes and
// CiliumNodes — on every poll of every open tab, while everything else beside it
// was served from a cache. Node addresses change when a node joins or leaves,
// which is not something worth two API calls a minute per viewer.
func (s *Store) CachedNodeIPMap(ctx context.Context) NodeIPMap {
	s.nodeIPMu.RLock()
	if s.nodeIPData != nil && time.Now().Before(s.nodeIPExpiry) {
		d := *s.nodeIPData
		s.nodeIPMu.RUnlock()
		return d
	}
	s.nodeIPMu.RUnlock()

	fresh := s.ListNodeIPMap(ctx)
	// An empty map means the lookup failed. Caching that would classify every
	// node address as external for the next 30 seconds.
	if len(fresh.IPToName) == 0 {
		return fresh
	}
	s.nodeIPMu.Lock()
	s.nodeIPData = &fresh
	s.nodeIPExpiry = time.Now().Add(30 * time.Second)
	s.nodeIPMu.Unlock()
	return fresh
}

// ListNodeIPMap returns node IPs — physical and cilium_host — and pod CIDRs,
// used to tell node addresses from external ones in the topology graph.
func (s *Store) ListNodeIPMap(ctx context.Context) NodeIPMap {
	result := NodeIPMap{IPToName: make(map[string]string)}
	if s.typed == nil {
		return result
	}
	nodes, err := s.typed.CoreV1().Nodes().List(ctx, fromCache)
	if err == nil {
		for _, node := range nodes.Items {
			for _, addr := range node.Status.Addresses {
				if addr.Type == corev1.NodeInternalIP || addr.Type == corev1.NodeExternalIP {
					result.IPToName[addr.Address] = node.Name
				}
			}
			if node.Spec.PodCIDR != "" {
				result.PodCIDRs = append(result.PodCIDRs, node.Spec.PodCIDR)
			}
			result.PodCIDRs = append(result.PodCIDRs, node.Spec.PodCIDRs...)
			ovnNodeAddresses(&result, node.Name, node.Annotations)
			calicoNodeAddresses(&result, node.Name, node.Annotations)
		}
	}
	if pods, err := s.typed.CoreV1().Pods("").List(ctx, fromCache); err == nil {
		result.hostListeners = hostListeners(pods.Items)
		result.HostPods = map[string]string{}
		result.FinishedPods = map[string]bool{}
		for _, p := range pods.Items {
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				result.FinishedPods[p.Namespace+"/"+p.Name] = true
			}
			if p.Spec.HostNetwork && p.Status.Phase == corev1.PodRunning {
				result.HostPods[p.Namespace+"/"+p.Name] = p.Status.HostIP
			}
		}
	}

	if err == nil {
		result.refusedPorts = s.refusedNodePorts(ctx, nodes.Items)
	}

	// Cilium uses cluster-pool IPAM by default and does NOT populate
	// node.Spec.PodCIDR. The authoritative per-node pod CIDRs and the
	// cilium_host (CiliumInternalIP) addresses live in the CiliumNode CR.
	if s.client != nil {
		// Calico gives out addresses in blocks of its own and leaves each
		// node the range Kubernetes numbered for it, which no pod is in. The
		// cluster's range holds them all. Not asked for on Cilium, whose own
		// say is below.
		if s.FlowSource() == "agent" {
			s.nodeIPMu.Lock()
			if len(s.clusterPodCIDRs) == 0 {
				s.clusterPodCIDRs = s.GetClusterCIDR(ctx).PodCIDRs
			}
			result.PodCIDRs = append(result.PodCIDRs, s.clusterPodCIDRs...)
			s.nodeIPMu.Unlock()
		}
		cnList, cnErr := s.client.Resource(ciliumNodeGVR).List(ctx, fromCache)
		if cnErr == nil {
			for _, cn := range cnList.Items {
				spec, _, _ := unstructured.NestedMap(cn.Object, "spec")
				if spec == nil {
					continue
				}
				// spec.addresses[] — collect CiliumInternalIP as skip targets
				if addrs, ok := spec["addresses"].([]interface{}); ok {
					for _, a := range addrs {
						addr, ok := a.(map[string]interface{})
						if !ok {
							continue
						}
						ipType, _ := addr["type"].(string)
						ip, _ := addr["ip"].(string)
						if ip == "" {
							continue
						}
						if ipType == "CiliumInternalIP" {
							result.IPToName[ip] = cn.GetName()
						}
					}
				}
				// spec.ipam.podCIDRs[] — authoritative pod CIDRs
				if podCIDRs, _, _ := unstructured.NestedStringSlice(cn.Object, "spec", "ipam", "podCIDRs"); len(podCIDRs) > 0 {
					result.PodCIDRs = append(result.PodCIDRs, podCIDRs...)
				}
			}
		}
	}
	return result
}

// refusedNodePorts lists the NodePorts kube-proxy refuses: of a Service with no
// ready pod behind it, and of one that keeps to its own node's pods on each
// node that has none. It refuses in the packet filter, where a network policy
// drops too, and the kernel gives one cause for both.
func (s *Store) refusedNodePorts(ctx context.Context, nodes []corev1.Node) map[string]bool {
	svcs, err := s.typed.CoreV1().Services("").List(ctx, fromCache)
	if err != nil {
		return nil
	}
	slices, err := s.typed.DiscoveryV1().EndpointSlices("").List(ctx, fromCache)
	if err != nil {
		return nil
	}
	backed := map[string]bool{} // "namespace/service", and the same with "/node"
	for _, slice := range slices.Items {
		svc := slice.Namespace + "/" + slice.Labels[discoveryv1.LabelServiceName]
		for _, ep := range slice.Endpoints {
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			backed[svc] = true
			if ep.NodeName != nil {
				backed[svc+"/"+*ep.NodeName] = true
			}
		}
	}
	refused := map[string]bool{}
	for _, svc := range svcs.Items {
		key := svc.Namespace + "/" + svc.Name
		for _, p := range svc.Spec.Ports {
			if p.NodePort == 0 {
				continue
			}
			port := portProtocol(p) + "/" + strconv.Itoa(int(p.NodePort))
			if !backed[key] {
				refused[port] = true
			} else if svc.Spec.ExternalTrafficPolicy == corev1.ServiceExternalTrafficPolicyLocal {
				for _, n := range nodes {
					if !backed[key+"/"+n.Name] {
						refused[n.Name+"/"+port] = true
					}
				}
			}
		}
	}
	return refused
}

// calicoNodeAddresses adds the addresses Calico gives a node on its tunnels.
// What the node itself sends to a pod on another node carries one of them as
// its source: a connection from a pod on the host network, and one that came
// in by a NodePort. They are inside the pod network and are no pod's.
func calicoNodeAddresses(result *NodeIPMap, node string, annotations map[string]string) {
	for _, key := range []string{"IPv4IPIPTunnelAddr", "IPv4VXLANTunnelAddr", "IPv6VXLANTunnelAddr", "IPv4WireguardInterfaceAddr"} {
		if ip := net.ParseIP(annotations["projectcalico.org/"+key]); ip != nil {
			result.IPToName[ip.String()] = node
		}
	}
}

// ovnNodeAddresses adds what OVN-Kubernetes says of a node, which like Cilium
// does not fill node.Spec.PodCIDR: the node's pod subnets, and the two
// addresses of the node itself that pod traffic carries.
//
// A node reaches its own pods (the kubelet's probes) from the second address
// of its subnet, and reaches pods on other nodes from an address in OVN's join
// network numbered after the node's id. Neither is in the node's status, and
// without them every node shows up as a handful of unknown addresses. The join
// network is OVN's default, 100.64.0.0/16; where a cluster changed it, those
// addresses stay as they are, unnamed.
func ovnNodeAddresses(result *NodeIPMap, node string, annotations map[string]string) {
	var subnets map[string]json.RawMessage
	if json.Unmarshal([]byte(annotations["k8s.ovn.org/node-subnets"]), &subnets) != nil {
		return
	}
	for _, raw := range subnets {
		var cidrs []string
		if json.Unmarshal(raw, &cidrs) != nil {
			var one string // older releases wrote one subnet, not a list
			if json.Unmarshal(raw, &one) != nil {
				continue
			}
			cidrs = []string{one}
		}
		for _, cidr := range cidrs {
			ip, _, err := net.ParseCIDR(cidr)
			if err != nil {
				continue
			}
			result.PodCIDRs = append(result.PodCIDRs, cidr)
			mgmt := append(net.IP(nil), ip...)
			mgmt[len(mgmt)-1] += 2
			result.IPToName[mgmt.String()] = node
		}
	}
	if id, err := strconv.Atoi(annotations["k8s.ovn.org/node-id"]); err == nil && id > 0 && id < 65535 {
		result.IPToName[net.IPv4(100, 64, byte(id>>8), byte(id)).String()] = node
	}
}

// IsLinkLocal reports whether the address is link-local — 169.254.0.0/16 or
// fe80::/10. RFC 3927 addresses are not routable beyond the local link, so one
// can never be a client from outside the cluster, whatever else is unknown
// about it.
func IsLinkLocal(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.IsLinkLocalUnicast()
}

// IPInCIDRs returns true when ip falls within any of the given CIDR ranges.
func IPInCIDRs(ip string, cidrs []string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

// Enforcing counts the policies that kill, among all of them. A policy that
// kills on some selectors and reports on others counts: it is enforcing.
func (s *Store) Enforcing(ctx context.Context) (enforcing, total int, err error) {
	records, err := s.List(ctx)
	if err != nil {
		return 0, 0, err
	}
	for _, r := range records {
		if r.Mode != "Monitoring" {
			enforcing++
		}
	}
	return enforcing, len(records), nil
}

// StopEnforcing sets every policy to Monitoring: the one switch that is worth
// having for all policies at once, for when enforcement is what is hurting.
// The other direction is made one policy at a time, each after it has been
// watched, and is not offered wholesale.
func (s *Store) StopEnforcing(ctx context.Context) (left []string, err error) {
	// No change takes a step while this runs: the look that is under way
	// leaves the rest of its changes be (see passBridges), and each of them is
	// ended here.
	s.bridges.urgent.Add(1)
	s.bridges.pass.Lock()
	s.bridges.urgent.Add(-1)
	defer s.bridges.pass.Unlock()
	items, err := s.listAll(ctx)
	if err != nil {
		return nil, err
	}
	return s.stopEnforcing(ctx, items)
}

// listAll reads every tracing policy of both kinds as the cluster has it,
// the bridges among them.
func (s *Store) listAll(ctx context.Context) ([]unstructured.Unstructured, error) {
	cluster, err := s.client.Resource(tracingPolicyGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list TracingPolicy: %w", err)
	}
	namespaced, err := s.client.Resource(tracingPolicyNamespacedGVR).Namespace("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list TracingPolicyNamespaced: %w", err)
	}
	return append(cluster.Items, namespaced.Items...), nil
}

// How many policies Set all to Monitoring switches side by side. The client's
// own limit of requests a second is over all of them.
var setAllAtOnce = 4

// stopEnforcing sets the policies among items to Monitoring: those that
// enforce, and those with a change under way, which is ended. A policy in
// Monitoring with no change under way costs no request. The caller holds
// bridges.pass.
func (s *Store) stopEnforcing(ctx context.Context, items []unstructured.Unstructured) (left []string, err error) {
	bridges := map[string]*unstructured.Unstructured{}
	for i := range items {
		if b := &items[i]; s.isBridge(b) {
			bridges[b.GetNamespace()+"/"+b.GetAnnotations()[annotationBridgeForUID]] = b
		}
	}
	type one struct{ obj, bridge *unstructured.Unstructured }
	var first, then []one
	for i := range items {
		obj := &items[i]
		if obj.GetName() == hostConnPolicyName && obj.GetNamespace() == "" || s.isBridge(obj) {
			continue
		}
		o := one{obj, bridges[obj.GetNamespace()+"/"+string(obj.GetUID())]}
		switch {
		case enforces(obj) || o.bridge != nil && enforces(o.bridge):
			first = append(first, o)
		case o.bridge != nil:
			then = append(then, o)
		}
	}
	// Every one of them, also after one that could not be switched: this is
	// the switch for when enforcement is what is hurting. What enforces goes
	// first.
	var (
		mu     sync.Mutex
		failed []error
		wg     sync.WaitGroup
	)
	todo := make(chan one)
	for range setAllAtOnce {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for o := range todo {
				bridge, err := s.stopOne(ctx, o.obj, o.bridge)
				mu.Lock()
				if err != nil {
					failed = append(failed, fmt.Errorf("policy %q: %w", o.obj.GetName(), err))
				}
				if bridge != "" {
					left = append(left, strings.TrimPrefix(bridge, "/"))
				}
				mu.Unlock()
			}
		}()
	}
	for _, o := range append(first, then...) {
		todo <- o
	}
	close(todo)
	wg.Wait()
	sort.Strings(left)
	// What the cluster said is for the log. The answer is what is still in
	// force, by name: read again every time and with no look at the bridges
	// under way, since a change that ended meanwhile can have left its
	// bridge in Protect with no write of this having failed.
	if len(failed) > 0 {
		log.Printf("set all to Monitoring: %v", errors.Join(failed...))
	}
	records, err := s.List(ctx)
	if err != nil {
		return left, errors.Join(append(failed, err)...)
	}
	var still []string
	for _, r := range records {
		if r.Mode != "Monitoring" {
			still = append(still, strings.TrimPrefix(policyKey(r.Namespace, r.Name), "/"))
		}
	}
	if len(still) == 0 {
		return left, nil
	}
	return left, &ErrStillEnforcing{Names: still}
}

// enforces reports whether a policy has an action a switch to Monitoring
// would rewrite.
func enforces(obj *unstructured.Unstructured) bool {
	changed, _ := rewriteActions(obj.DeepCopy().Object, policy.ActionPost)
	return changed > 0
}

// stopOne sets one policy to Monitoring, as it was listed, and ends its change
// (left is the bridge when it stays in the cluster, in Monitoring).
func (s *Store) stopOne(ctx context.Context, obj, bridge *unstructured.Unstructured) (left string, err error) {
	ri := s.policies(obj.GetNamespace())
	var stays error
	// Written at once, whatever change is under way. A bridge that will not
	// go is said, and the policy is switched all the same.
	listed := bridge == nil
	if bridge != nil {
		left, stays = s.dropBridge(ctx, obj.GetNamespace(), obj, bridge, "ended by Set all to Monitoring")
	}
	for try := 0; ; try++ {
		// As it is now: the end of its change may have been written on it,
		// and the list it came from is a moment old.
		if !listed {
			if obj, err = ri.Get(ctx, obj.GetName(), metav1.GetOptions{}); err != nil {
				return left, errors.Join(stays, err)
			}
		}
		listed = false
		if changed, _ := rewriteActions(obj.Object, policy.ActionPost); changed == 0 {
			return left, stays
		}
		if _, err = ri.Update(ctx, obj, metav1.UpdateOptions{}); !k8serrors.IsConflict(err) || try == 3 {
			return left, errors.Join(stays, err)
		}
	}
}

// ErrStillEnforcing names the policies that Set all to Monitoring could not
// switch.
type ErrStillEnforcing struct{ Names []string }

func (e *ErrStillEnforcing) Error() string {
	return "Still in Protect: " + strings.Join(e.Names, ", ") + "."
}

// modeAction is the Tetragon action a mode applies.
func modeAction(mode string) string {
	if mode == "Protect" {
		return policy.ActionSigkill
	}
	return policy.ActionPost
}

// probeFields are the spec sections that can carry selectors with actions.
// kprobes is the only one Sentinel's own builder produces, but a policy written
// by hand can use any of them and a mode switch has to reach all of it.
var probeFields = []string{"kprobes", "tracepoints", "uprobes", "lsmhooks"}

// setPolicyAction rewrites one policy's enforcement actions in the cluster.
//
// The object is fetched and edited in place. Going through policy.TracingPolicy
// instead — marshal the struct, apply it back — was silently destructive: that
// struct models only podSelector and kprobes, so switching the mode deleted
// every field it does not know about. A policy applied with kubectl carrying
// tracepoints, enforcers, matchNamespaces, tags or message lost them, and
// nothing said so until the policy stopped doing what it was written to do.
func (s *Store) setPolicyAction(ctx context.Context, name, namespace, action string) (left string, err error) {
	var ri dynamic.ResourceInterface = s.client.Resource(tracingPolicyGVR)
	if namespace != "" {
		ri = s.client.Resource(tracingPolicyNamespacedGVR).Namespace(namespace)
	}
	obj, err := ri.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	// Written at once, whatever change is under way: this is the switch for
	// when enforcement is what is hurting. A bridge to Protect would go on
	// killing until the next look at it.
	// A bridge that will not go is said, and the policy is switched all the
	// same.
	left, stays := s.dropBridgeOf(ctx, namespace, obj, "ended by Set all to Monitoring")
	// As it is now: the end of its change may have been written on it.
	if obj, err = ri.Get(ctx, name, metav1.GetOptions{}); err != nil {
		return left, errors.Join(stays, err)
	}
	changed, held := rewriteActions(obj.Object, action)
	if changed == 0 {
		if held > 0 && stays == nil {
			return left, ErrUnconditional
		}
		return left, stays // nothing to switch — leave the object untouched
	}
	if _, err = ri.Update(ctx, obj, metav1.UpdateOptions{}); err != nil && stays == nil {
		return left, err
	}
	return left, errors.Join(stays, err)
}

// ErrUnconditional says a policy was asked to enforce and has nothing that can:
// every selector it reports from matches every call to its hook.
var ErrUnconditional = errors.New("policy has no conditions to enforce on")

// unconditional reports whether a selector names nothing to match on. Such a
// selector fires on every call to its hook, which is what a policy that only
// observes is made of: "report every exec". Turned to Sigkill it kills every
// process in every pod the policy selects, so a switch to Protect leaves it be.
func unconditional(sel map[string]any) bool {
	for k, v := range sel {
		if k == "matchActions" {
			continue
		}
		if list, ok := v.([]any); ok && len(list) == 0 {
			continue
		}
		if v != nil {
			return false
		}
	}
	return true
}

// rewriteActions sets every enforcement action in the object to action, in place,
// and reports how many it changed and how many it held back: going to Sigkill,
// the Post of a selector with no conditions stays as it is. Going back to Post
// has no such exception, so a policy already killing everything can be undone.
//
// Only actions that are already Post or Sigkill are touched. The others —
// Override, Signal, FollowFD, NoPost — say something a mode switch has no
// business rewriting, and the previous code overwrote them all indiscriminately.
func rewriteActions(obj map[string]any, action string) (changed, held int) {
	spec, ok := obj["spec"].(map[string]any)
	if !ok {
		return 0, 0
	}
	for _, field := range probeFields {
		probes, _ := spec[field].([]any)
		for _, p := range probes {
			pm, ok := p.(map[string]any)
			if !ok {
				continue
			}
			sels, _ := pm["selectors"].([]any)
			for _, sel := range sels {
				sm, ok := sel.(map[string]any)
				if !ok {
					continue
				}
				acts, _ := sm["matchActions"].([]any)
				for _, a := range acts {
					am, ok := a.(map[string]any)
					if !ok {
						continue
					}
					cur, _ := am["action"].(string)
					if cur != policy.ActionPost && cur != policy.ActionSigkill {
						continue
					}
					if action == policy.ActionSigkill && cur == policy.ActionPost && unconditional(sm) {
						held++
						continue
					}
					if cur != action {
						am["action"] = action
						changed++
					}
				}
			}
		}
	}
	return changed, held
}

// hasUnconditional reports whether a switch to Protect would hold anything back.
func hasUnconditional(obj map[string]any) bool {
	probe, _ := runtime.DeepCopyJSONValue(obj).(map[string]any)
	_, held := rewriteActions(probe, policy.ActionSigkill)
	return held > 0
}

func setCreatedByAnnotation(obj *unstructured.Unstructured, createdBy string) {
	if createdBy == "" {
		return
	}
	ann := obj.GetAnnotations()
	if ann == nil {
		ann = map[string]string{}
	}
	ann[annotationCreatedBy] = createdBy
	obj.SetAnnotations(ann)
}

func preserveCreatedBy(obj, existing *unstructured.Unstructured) {
	if v := existing.GetAnnotations()[annotationCreatedBy]; v != "" {
		ann := obj.GetAnnotations()
		if ann == nil {
			ann = map[string]string{}
		}
		ann[annotationCreatedBy] = v
		obj.SetAnnotations(ann)
	}
}

// apply makes a policy, or changes the one there is under its name: cluster
// scoped without a namespace. A policy that is there is not written over at
// once: Tetragon would unload it and load it again, and stop nothing
// meanwhile. The change is started (see beginChange) and goes on by itself;
// changing says so. Nothing is started for content that is there already.
// read is the version the policy was read at by whoever edited it, when they
// say: one that is no longer the policy's is refused with ErrStale.
func (s *Store) apply(ctx context.Context, obj *unstructured.Unstructured, createdBy, read string) (changing bool, err error) {
	if reserved(obj) {
		return false, ErrReserved
	}
	ri := s.policies(obj.GetNamespace())
	setCreatedByAnnotation(obj, createdBy)
	_, err = ri.Create(ctx, obj, metav1.CreateOptions{})
	if err == nil || !k8serrors.IsAlreadyExists(err) {
		return false, err
	}
	existing, err := ri.Get(ctx, obj.GetName(), metav1.GetOptions{})
	if err != nil {
		return false, err
	}
	if read != "" && read != existing.GetResourceVersion() {
		return false, ErrStale
	}
	obj.SetResourceVersion(existing.GetResourceVersion())
	preserveCreatedBy(obj, existing)
	keepMark(obj, existing)
	if specHash(obj) == specHash(existing) && metaOf(obj) == metaOf(existing) {
		// As asked already, unless it is being made something else.
		if current, err := s.bridgeOf(ctx, obj.GetNamespace(), string(existing.GetUID())); err != nil {
			return false, err
		} else if current != nil {
			return false, &ErrChanging{By: current.GetAnnotations()[annotationBridgeBy]}
		}
		return false, nil
	}
	return s.beginChange(ctx, existing, obj, true, "edit", detectMode(existing.Object), detectMode(obj.Object), createdBy)
}

func toRecord(item unstructured.Unstructured, scope string) (PolicyRecord, error) {
	rawJSON, err := json.Marshal(item.Object)
	if err != nil {
		return PolicyRecord{}, err
	}
	rawYAML, err := yaml.JSONToYAML(rawJSON)
	if err != nil {
		return PolicyRecord{}, err
	}
	createdAt := ""
	if ts := item.GetCreationTimestamp(); !ts.IsZero() {
		createdAt = ts.UTC().Format("2006-01-02T15:04:05Z")
	}
	createdBy := "k8s-apply"
	if v := item.GetAnnotations()[annotationCreatedBy]; v != "" {
		createdBy = v
	}
	return PolicyRecord{
		Name:            item.GetName(),
		Namespace:       item.GetNamespace(),
		Scope:           scope,
		UID:             string(item.GetUID()),
		Generation:      item.GetGeneration(),
		ResourceVersion: item.GetResourceVersion(),
		Mode:            detectMode(item.Object),
		Unconditional:   hasUnconditional(item.Object),
		ImageLock:       item.GetAnnotations()[annotationImageLock],
		CreatedBy:       createdBy,
		CreatedAt:       createdAt,
		RawYAML:         string(rawYAML),
	}, nil
}

// detectMode returns "Monitoring", "Protect", or "Mixed" from the policy's
// actions. It walks the same spec sections the mode switch writes, so what the
// list column reports and what flipping the mode changes cannot disagree —
// reading kprobes alone made a hand-written tracepoint policy that kills report
// itself as Monitoring.
//
// Actions other than Post and Sigkill are deliberately not counted: they say
// nothing about enforcement mode.
func detectMode(obj map[string]any) string {
	spec, ok := obj["spec"].(map[string]any)
	if !ok {
		return "Monitoring"
	}
	post, kill := 0, 0
	for _, field := range probeFields {
		probes, _ := spec[field].([]any)
		for _, p := range probes {
			pm, ok := p.(map[string]any)
			if !ok {
				continue
			}
			sels, _ := pm["selectors"].([]any)
			for _, sel := range sels {
				sm, ok := sel.(map[string]any)
				if !ok {
					continue
				}
				acts, _ := sm["matchActions"].([]any)
				for _, a := range acts {
					am, ok := a.(map[string]any)
					if !ok {
						continue
					}
					switch act, _ := am["action"].(string); act {
					case policy.ActionSigkill:
						kill++
					case policy.ActionPost:
						post++
					}
				}
			}
		}
	}
	if kill == 0 {
		return "Monitoring"
	}
	if post == 0 {
		return "Protect"
	}
	return "Mixed"
}

// SetPolicyMode updates the enforcement actions in a single policy.
func (s *Store) SetPolicyMode(ctx context.Context, name, namespace, mode string) error {
	_, err := s.setPolicyAction(ctx, name, namespace, modeAction(mode))
	return err
}

// ListServicePodNames returns a map of "namespace/serviceName" → pod names
// for all services in the cluster, using the Endpoints API.
func (s *Store) ListServicePodNames(ctx context.Context) (map[string][]string, error) {
	if s.typed == nil {
		return nil, nil
	}
	// EndpointSlice, not Endpoints. The older API is deprecated as of Kubernetes
	// 1.33, and a single Endpoints object truncates at 1000 addresses — which
	// would silently drop the rest of a large Service's pods out of exposure
	// detection, the one place a missing pod reads as "not reachable".
	list, err := s.typed.DiscoveryV1().EndpointSlices("").List(ctx, fromCache)
	if err != nil {
		return nil, err
	}
	result := make(map[string][]string, len(list.Items))
	seen := make(map[string]bool)
	for _, slice := range list.Items {
		svc := slice.Labels[discoveryv1.LabelServiceName]
		if svc == "" {
			continue // not backing a Service
		}
		key := slice.Namespace + "/" + svc
		for _, ep := range slice.Endpoints {
			if ep.TargetRef == nil || ep.TargetRef.Kind != "Pod" {
				continue
			}
			// Readiness is deliberately not consulted: a pod that is momentarily
			// unready is still configured to be reached this way, and exposure is
			// a question about configuration.
			//
			// A Service spans several slices, so the same pod can be listed twice
			// and would otherwise produce the exposure twice.
			if id := key + "/" + ep.TargetRef.Name; !seen[id] {
				seen[id] = true
				result[key] = append(result[key], ep.TargetRef.Name)
			}
		}
	}
	return result, nil
}

// SeedHostListenersForTest sets the pods on the host network. Test-only, for
// the packages that build on the map and cannot fill it themselves.
func (m *NodeIPMap) SeedHostListenersForTest(pods []corev1.Pod) {
	m.hostListeners = hostListeners(pods)
}

// SeedCiliumTopoForTest replaces the topology buffer. Test-only: the buffer is
// otherwise filled by the Hubble stream, which a unit test has no way to drive.
func (s *Store) SeedCiliumTopoForTest(entries []CiliumTopoEntry) {
	s.ciliumTopoMu.Lock()
	s.ciliumTopo = make(map[string]CiliumTopoEntry, len(entries))
	for _, e := range entries {
		s.ciliumTopo[e.Key] = e
	}
	s.ciliumFlowSeen = len(entries) > 0
	s.ciliumTopoMu.Unlock()
}
