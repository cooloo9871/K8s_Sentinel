package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"path"
	"strings"
	"sync"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
)

// podEndpoint is a running pod reachable over gRPC: its name for logging, its
// IP to dial. Each Tetragon agent only observes its own node, so every one is
// connected to.
type podEndpoint struct {
	Name string
	IP   string
	Node string // the node this agent runs on; the ingestion-health key
	// When the pod was made, by the API server's clock: the same for as long
	// as the pod is.
	Created time.Time
}

// tetragonGRPCPort is where the Tetragon agent's gRPC server listens. The
// install sets tetragon.grpc.address=0.0.0.0:54321 so it is reachable on the
// pod network; the default localhost bind is not.
func tetragonGRPCPort() string {
	return envOr("TETRAGON_GRPC_PORT", "54321")
}

// IsMonitoringPort reports whether a port is one Sentinel itself dials to
// collect events — the Tetragon gRPC API. It is a real destination port but
// sits in the ephemeral range (54321), so the topology must not collapse it to
// "dynamic" the way it does genuine client-side ports.
func IsMonitoringPort(port string) bool {
	return port == tetragonGRPCPort()
}

// TetragonEvent is the shape carried on the shared runtime-security event bus.
// Most events originate from Tetragon kprobes, but Cilium network policy
// denials are synthesized into the same shape so that retention, alerting and
// syslog forwarding all work off one stream. Source records the origin.
type TetragonEvent struct {
	// "exec" | "kprobe" | "tracepoint" | "uprobe" | "lsm" | "policy-deny".
	// The four hook kinds are what a TracingPolicy can attach to; they differ
	// in how the trigger point is named, and Function carries that name in one
	// string whichever kind it is.
	Type       string  `json:"type"`
	Source     string  `json:"source"` // "" (Tetragon) | "cilium" | "flow-agent"
	Time       string  `json:"time"`
	NodeName   string  `json:"nodeName"`
	Namespace  string  `json:"namespace"`
	Pod        string  `json:"pod"`
	Container  string  `json:"container"`
	Binary     string  `json:"binary"`
	Arguments  string  `json:"arguments"`
	ParentBin  string  `json:"parentBin"`
	Action     string  `json:"action"` // "monitor" | "kill" | "deny"
	PolicyName string  `json:"policyName"`
	Function   string  `json:"function"`
	FilePath   string  `json:"filePath"`             // file/path from file kprobes
	FileOp     string  `json:"fileOp"`               // "read", "write", "mmap-read", "mmap-write", "truncate"
	NetDest    string  `json:"netDest"`              // destination "addr:port" from network kprobes
	NetSrc     string  `json:"netSrc"`               // source "addr:port" from network kprobes
	DropReason string  `json:"dropReason,omitempty"` // Cilium kernel drop reason, e.g. POLICY_DENIED
	ProcessUID *uint32 `json:"processUid,omitempty"`
	// Of a "protection-lost" event, which no agent sent: see coverage.go.
	Lost *LostDetail `json:"lost,omitempty"`
	// Of a "rollout-blocked" event, which no agent sent either: see rollout.go.
	Rollout *RolloutDetail `json:"rollout,omitempty"`
}

// Severity classifies an event for retention, alerting and display. Actions
// that actually prevented something — a process killed, a packet dropped —
// are critical; pure observations are warnings.
func (e TetragonEvent) Severity() string {
	// A workload a policy no longer selects: what is lost is what the policy
	// did, blocking or recording.
	if e.Lost != nil {
		if e.Lost.Mode == "Monitoring" {
			return "warning"
		}
		return "critical"
	}
	if e.Blocked() || e.Rollout != nil {
		return "critical"
	}
	return "warning"
}

// Blocked reports whether the event represents traffic or execution that was
// prevented rather than merely observed.
func (e TetragonEvent) Blocked() bool {
	return e.Action == "kill" || e.Action == "deny"
}

// IsSecurityEvent reports whether the event belongs in the security event
// stream (persisted, alerted on, forwarded to syslog) as opposed to the raw
// process-discovery stream.
// Every origin carries a policy name by construction: hook events without one
// come from the base sensor and belong to process discovery, and policy
// denials are only synthesized when Hubble can name the denying policy.
func (e TetragonEvent) IsSecurityEvent() bool {
	return (e.HookKind() != "" || e.Type == "policy-deny" || e.Type == EventProtectionLost || e.Type == EventRolloutBlocked) && e.PolicyName != ""
}

// HookKind names the hook that produced the event — kprobe, tracepoint, uprobe
// or lsm — and is empty for everything else: an exec from the base sensor and a
// policy denial synthesized from Hubble are not hooks. The one place the hook
// kinds are enumerated.
func (e TetragonEvent) HookKind() string {
	switch e.Type {
	case "kprobe", "tracepoint", "uprobe", "lsm":
		return e.Type
	}
	return ""
}

// agentRelistEvery is how often the agents are listed, whatever the watch on
// them says: it is what finds them when the watch is refused or has broken.
var agentRelistEvery = 30 * time.Second

// redialAfter is how long each dial of an agent waits for the one before it. A
// stream that ends is dialled again at once: an agent that restarted in place
// is sending events from the moment it listens. A second apart for the half
// minute an agent may take to load its programs before it listens, since
// nothing says when it does: its pod is running all the while and has no
// readiness probe. One that keeps failing is dialled every ten seconds, as it
// always was.
var redialAfter = func() []time.Duration {
	after := []time.Duration{0, 500 * time.Millisecond}
	for range 30 {
		after = append(after, time.Second)
	}
	return append(after, 2*time.Second, 5*time.Second, 10*time.Second)
}()

// agentKeepalive is how a connection to an agent that has died without being
// closed is found out: a node that lost power, a network that dropped the
// connection. Sentinel only reads on it, so nothing else would say so until
// the kernel's own two hours were over, and the node went unrecorded and was
// shown as connected all that time.
//
// The kernel asks first: after ten seconds without a packet, every five
// seconds, and gives the connection up when nothing has answered for twenty
// (gRPC sets that last limit, to its own Timeout). The other end's kernel
// answers, so no agent can take it amiss, and one that is only quiet answers
// for ever.
//
// gRPC's own ping asks the agent's process, and finds one that is stopped
// while its kernel answers. It may not be sent often: Tetragon starts its gRPC
// server with no keepalive policy (cmd/tetragon/main.go, v1.2 to v1.8), which
// in gRPC is "no ping within five minutes of the last", and a third ping that
// is too early closes the connection as too_many_pings. That would end the
// stream of every quiet agent. So: every five and a half minutes.
var (
	agentKeepalive    = keepalive.ClientParameters{Time: 5*time.Minute + 30*time.Second, Timeout: 20 * time.Second}
	agentTCPKeepalive = net.KeepAliveConfig{Enable: true, Idle: 10 * time.Second, Interval: 5 * time.Second, Count: 3}
)

// agentDialOptions are for the connections the agents' events are read on.
func agentDialOptions() []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithKeepaliveParams(agentKeepalive),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{KeepAliveConfig: agentTCPKeepalive}).DialContext(ctx, "tcp", addr)
		}),
	}
}

// agentStream is the stream kept open to one agent.
type agentStream struct {
	cancel context.CancelFunc
	// Its pod has changed: it is dialled now, and on the schedule from its
	// start. An agent started again in place keeps its pod and its address.
	kick chan struct{}
}

// StreamTetragonEvents streams events from ALL Tetragon pods concurrently over
// their gRPC APIs. In a multi-node cluster each pod only sees its own node's
// events, so every one is connected to for complete cluster coverage.
func (s *Store) StreamTetragonEvents(ctx context.Context, out chan<- TetragonEvent) error {
	return s.streamTetragonEvents(ctx, out, nil)
}

// streamTetragonEvents is StreamTetragonEvents, for the streams whose events
// are stored too: periods is given the times a node has none of those.
// Behavior Discovery and a page that follows the events live have streams of
// their own, and what those miss is missing from no list.
func (s *Store) streamTetragonEvents(ctx context.Context, out chan<- TetragonEvent, periods *unrecordedPeriods) error {
	if s.typed == nil {
		return fmt.Errorf("kubernetes clients not initialised")
	}

	pods, err := s.findAllTetragonPods(ctx)
	if err != nil {
		periods.looking()
		s.closeGoneNodes(ctx, periods, nil)
		return err
	}
	// Sentinel was not looking until now. An agent among these that cannot be
	// read has not been since its pod was made, or since Sentinel stopped.
	for _, p := range pods {
		periods.found(p.Node, p.Created)
	}
	periods.looking()

	// Each agent has its own stream and its own reconnect loop. Ending every
	// stream when one ended meant a single agent that could not be dialled tore
	// the healthy ones down every ten seconds.
	//
	// The agents are watched, and dialled when they run: a restarted agent is a
	// new pod with a new address, and listing them every half minute left what
	// it stopped in that time in no list. They are still listed, for a watch
	// that is refused or has broken.
	agents := make(map[string]podEndpoint, len(pods)) // by pod name
	for _, p := range pods {
		agents[p.Name] = p
	}
	changes := make(chan watch.Event)
	go s.watchTetragonPods(ctx, changes)

	running := map[podEndpoint]agentStream{}
	var wg sync.WaitGroup
	defer wg.Wait()
	defer func() {
		for _, st := range running {
			st.cancel()
		}
	}()
	relist := time.NewTicker(agentRelistEvery)
	defer relist.Stop()
	for {
		alive := make(map[podEndpoint]bool, len(agents))
		for _, p := range agents {
			alive[p] = true
			if _, ok := running[p]; ok {
				continue
			}
			// One that was not there before: not read from now, until its
			// stream opens.
			periods.found(p.Node, time.Time{})
			podCtx, cancel := context.WithCancel(ctx)
			st := agentStream{cancel: cancel, kick: make(chan struct{}, 1)}
			running[p] = st
			wg.Add(1)
			go func(p podEndpoint) {
				defer wg.Done()
				s.streamFromPodUntilDone(ctx, podCtx, p, st.kick, periods, out, &wg)
			}(p)
		}
		for p, st := range running {
			if !alive[p] {
				st.cancel()
				delete(running, p)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case ev := <-changes:
			pod, ok := ev.Object.(*corev1.Pod)
			if !ok {
				continue
			}
			p, dialable := agentEndpoint(pod)
			if ev.Type == watch.Deleted || !dialable {
				delete(agents, pod.Name)
				continue
			}
			agents[pod.Name] = p
			// A container that restarted keeps its pod and its address.
			if st, ok := running[p]; ok {
				select {
				case st.kick <- struct{}{}:
				default:
				}
			}
		case <-relist.C:
			// A list that fails keeps the streams there are.
			if next, err := s.findAllTetragonPods(ctx); err == nil {
				agents = make(map[string]podEndpoint, len(next))
				for _, p := range next {
					agents[p.Name] = p
				}
			}
			s.closeGoneNodes(ctx, periods, agents)
		}
	}
}

// watchTetragonPods sends every change to an agent's pod, until ctx ends. A
// watch that ends is opened again, and begins with the pods there are.
func (s *Store) watchTetragonPods(ctx context.Context, changes chan<- watch.Event) {
	for {
		pause := 10 * time.Second
		sel, _ := s.tetragonSelector.Load().(string)
		w, err := s.typed.CoreV1().Pods(tetragonNamespace()).Watch(ctx, metav1.ListOptions{LabelSelector: sel})
		if err == nil {
			pause = time.Second
			for ev := range w.ResultChan() {
				select {
				case changes <- ev:
				case <-ctx.Done():
					w.Stop()
					return
				}
			}
			w.Stop()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

// streamLife is what a stream to an agent went through: when it opened, if it
// did, and when its last message came, if any did.
type streamLife struct {
	opened, heard time.Time
}

// streamFromPodUntilDone keeps one agent's stream open, dialling again on the
// schedule of redialAfter when it ends, until ctx is cancelled: the agent's pod
// is gone, or, with all the streams, Sentinel is stopping.
func (s *Store) streamFromPodUntilDone(all, ctx context.Context, p podEndpoint, kick <-chan struct{}, periods *unrecordedPeriods, out chan<- TetragonEvent, placing *sync.WaitGroup) {
	stream := p.Name + "/" + p.IP
	for try := 0; ; {
		var life streamLife
		if err := s.streamFromPod(ctx, p, stream, periods, &life, out, placing); err != nil && ctx.Err() == nil {
			log.Printf("tetragon-stream: pod %s: %v", p.Name, err)
		}
		// Sentinel stopping is not a period yet: what it was streaming from is
		// written down as it is, for the Sentinel that starts next.
		if all.Err() != nil {
			return
		}
		try++
		if !life.opened.IsZero() {
			if time.Since(life.opened) >= streamLasted {
				try = 0
			}
			if periods.ended(p.Node, stream, life.heard) && ctx.Err() != nil {
				s.ingestion.MarkTetragonClosed(p.Node)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-kick:
			// Its container was started again, perhaps: it will listen in a
			// moment, which is what the start of the schedule is for.
			try = 0
		case <-time.After(redialAfter[min(try, len(redialAfter)-1)]):
		}
	}
}

func (s *Store) streamFromPod(ctx context.Context, pod podEndpoint, name string, periods *unrecordedPeriods, life *streamLife, out chan<- TetragonEvent, placing *sync.WaitGroup) error {
	conn, err := dialGRPC("TETRAGON_GRPC", pod.IP+":"+tetragonGRPCPort(), agentDialOptions()...)
	if err != nil {
		if ctx.Err() == nil { // not a mark for our own cancellation
			s.ingestion.MarkTetragonError(pod.Node, err)
		}
		return fmt.Errorf("dial %s: %w", pod.Name, err)
	}
	defer conn.Close()

	stream, err := tetragon.NewFineGuidanceSensorsClient(conn).GetEvents(ctx, &tetragon.GetEventsRequest{})
	if err != nil {
		if ctx.Err() == nil {
			s.ingestion.MarkTetragonError(pod.Node, err)
		}
		return fmt.Errorf("GetEvents %s: %w", pod.Name, err)
	}
	// The stream is open; from here the agent is genuinely reachable, which
	// pod readiness alone never told us.
	s.ingestion.MarkTetragonConnected(pod.Node)
	life.opened = periods.opened(pod.Node, name)
	// Whatever started while nothing was listening is in no event, only in
	// the agent's cache.
	s.lineage.askSeed(pod)

	for {
		resp, err := stream.Recv()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.ingestion.MarkTetragonError(pod.Node, err)
			return fmt.Errorf("recv from %s: %w", pod.Name, err)
		}
		// A received message means the stream is live and delivering, the
		// heartbeat that distinguishes a quiet cluster from a broken one.
		s.ingestion.MarkTetragonEvent(pod.Node)
		life.heard = time.Now()
		proc, parent, exited := eventProcesses(resp)
		if exited {
			s.lineage.exited(proc, parent, time.Now())
			continue
		}
		// The gRPC message is bridged through the same parser the CLI JSON used,
		// by marshaling it exactly as `tetra getevents -o json` does.
		line, err := marshalJSON(resp)
		if err != nil {
			continue
		}
		evt, ok := parseTetragonLog(line)
		if !ok {
			continue
		}
		if s.twin(&evt, proc.GetExecId()+"|"+evt.Function+"|"+evt.FilePath+"|"+evt.NetDest, time.Now()) {
			continue
		}
		if evt.isOwnExportWrite() {
			s.ownLogAt.Store(evt.PolicyName, time.Now())
			continue
		}
		// Sentinel's own policy: who opened a connection from the host
		// network, which is for naming flows and is nobody's security event.
		if evt.PolicyName == hostConnPolicyName {
			s.hostConns.record(evt, time.Now())
			continue
		}
		own := runtimeContainerID(proc.GetBinary(), proc.GetArguments())
		if evt.Pod == "" {
			// Tetragon could not say which pod: the process tree can.
			cid := s.lineage.place(proc, parent)
			// A hook firing in the runtime itself is the runtime about to
			// become the container's process, an execve of its entrypoint.
			if cid == "" && evt.HookKind() != "" {
				cid = own
				// "runc init" names no container; what started it does.
				if cid == "" && parent != nil && isContainerRuntime(proc.GetBinary()) {
					cid = runtimeContainerID(parent.GetBinary(), parent.GetArguments())
				}
				// What the runtime does to itself on the way in, starting its
				// own sealed copy or reading its own files, is not the
				// workload's. Only what it becomes is: the entrypoint.
				if cid != "" && runtimesOwn(evt) {
					continue
				}
			}
			if cid == "" {
				if evt.Type == "exec" {
					continue // a process of the node
				}
				// Several forks down, the way up the tree may be in events that
				// have not arrived yet: those of the process's siblings.
				if proc.GetParentExecId() != "" {
					s.deliverOnceTraced(ctx, evt, proc, parent, out, placing)
					continue
				}
			} else if !s.placeInPod(ctx, &evt, cid) {
				if s.lineage.isNoPods(cid) {
					if evt.Type == "exec" {
						continue
					}
				} else {
					// A container that started this instant is not in its
					// pod's status yet.
					s.deliverOncePlaced(ctx, evt, cid, out, placing)
					continue
				}
			}
		} else if isRuntimeInItsContainer(proc) && (evt.Type == "exec" || runtimesOwn(evt)) {
			// The runtime entering the container, and under a policy that
			// watches every exec, the runtime starting its own sealed copy on
			// the way in. What it starts next, the workload's command, is kept.
			continue
		}
		// Only in the agent's own namespace: anywhere else the mark is just
		// something a process chose to have on its command line. Whatever kind
		// of event it is: under a policy that watches every exec or every file,
		// the script's commands were listed as the agent's security events.
		if evt.Namespace == tetragonNamespace() && isOwnProcNames(proc, parent) {
			continue
		}
		select {
		case out <- evt:
		case <-ctx.Done():
			return nil
		}
	}
}

// runtimesOwn reports whether a hook fired on the runtime going about its own
// business, which is left out of what the workload did. Not when the policy
// stopped it there: a file rule in Protect on a file the runtime reads on its
// way in (/etc/passwd, for the user to run as) kills every exec into the
// container and every start of it, and with the event left out nothing said
// why.
func runtimesOwn(evt TetragonEvent) bool {
	return isContainerRuntime(evt.Binary) && evt.Action != "kill" && evt.Action != "deny"
}

// placeInPod fills in the pod a container belongs to, and reports whether it
// could.
func (s *Store) placeInPod(ctx context.Context, evt *TetragonEvent, containerID string) bool {
	pod, ns, ctr := s.containers.resolve(ctx, s, containerID)
	if pod == "" {
		return false
	}
	evt.Pod, evt.Namespace, evt.Container = pod, ns, ctr
	return true
}

// pendingPlacements bounds the events waiting for their container to show up
// in a pod's status.
var pendingPlacements = make(chan struct{}, 512)

// deliverOncePlaced holds an event until the API server lists its container,
// which for one that has just started is a moment after its first process
// runs. Given up on, an exec is dropped and anything else is delivered as it
// is: an event without a pod is still an event.
//
// placing counts the waits, for the caller that closes out to wait them out.
func (s *Store) deliverOncePlaced(ctx context.Context, evt TetragonEvent, containerID string, out chan<- TetragonEvent, placing *sync.WaitGroup) {
	send := func() {
		select {
		case out <- evt:
		case <-ctx.Done():
		}
	}
	select {
	case pendingPlacements <- struct{}{}:
	default:
		if evt.Type != "exec" {
			send()
		}
		return
	}
	placing.Add(1)
	go func() {
		defer placing.Done()
		defer func() { <-pendingPlacements }()
		for _, wait := range []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second} {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			if s.placeInPod(ctx, &evt, containerID) {
				send()
				return
			}
		}
		// Not one of a pod's: a container something else on the node runs, or
		// one whose pod is gone. The events that follow do not wait.
		s.lineage.noPods(containerID)
		if evt.Type != "exec" {
			send()
		}
	}()
}

// tracedAfter is how long an event waits for the rest of its process's way up
// the tree. The siblings that complete it are started in the same breath.
const tracedAfter = 300 * time.Millisecond

// deliverOnceTraced holds an event from a hook whose process nothing places
// yet, asks the process tree once more, and delivers it either way: placed in
// its pod, or as it is. A process of the node comes this way too and loses only
// the wait.
func (s *Store) deliverOnceTraced(ctx context.Context, evt TetragonEvent, proc, parent *tetragon.Process, out chan<- TetragonEvent, placing *sync.WaitGroup) {
	send := func() {
		select {
		case out <- evt:
		case <-ctx.Done():
		}
	}
	select {
	case pendingPlacements <- struct{}{}:
	default:
		send()
		return
	}
	placing.Add(1)
	go func() {
		defer placing.Done()
		defer func() { <-pendingPlacements }()
		select {
		case <-ctx.Done():
			return
		case <-time.After(tracedAfter):
		}
		if cid := s.lineage.place(proc, parent); cid != "" && s.placeInPod(ctx, &evt, cid) {
			if evt.Namespace == tetragonNamespace() && isOwnProcNames(proc, parent) {
				return
			}
		}
		send()
	}()
}

// isOwnExportWrite reports the agent writing its own export log.
//
// Tetragon appends every event it records to /var/log/tetragon/. Under a
// policy that watches file writes everywhere, each of those appends is itself
// an event, which is appended in turn: one row that is refreshed for as long as
// anything at all happens on the node, sits at the top of the list for good,
// and says nothing about the workloads. Only this is dropped. The agent
// touching any other file is reported like any other process.
func (e TetragonEvent) isOwnExportWrite() bool {
	return path.Base(e.Binary) == "tetragon" && strings.HasPrefix(e.FilePath, "/var/log/tetragon/")
}

// MarkOwnLog sets, on each policy that recorded the agent writing its own log
// in the last two minutes, that it does. Leaving those events out of the list
// is not the end of them: the agent makes one for every event it writes,
// without end, cannot send them all, and drops what the workloads did along
// with them. The policy is what has to change, and only its owner can.
func (s *Store) MarkOwnLog(records []PolicyRecord) {
	for i := range records {
		if at, ok := s.ownLogAt.Load(records[i].Name); ok && time.Since(at.(time.Time)) < 2*time.Minute {
			records[i].OwnLog = true
		}
	}
}

// agentEndpoint is where an agent's pod is dialled, and whether it can be:
// only a running pod with an address. A pending one has none and would fail
// the connection on every reconnect.
func agentEndpoint(p *corev1.Pod) (podEndpoint, bool) {
	if p.Status.Phase != corev1.PodRunning || p.Status.PodIP == "" {
		return podEndpoint{}, false
	}
	node := p.Spec.NodeName
	if node == "" {
		node = p.Name // fall back so the key is never empty
	}
	return podEndpoint{Name: p.Name, IP: p.Status.PodIP, Node: node, Created: p.CreationTimestamp.UTC()}, true
}

func (s *Store) findAllTetragonPods(ctx context.Context) ([]podEndpoint, error) {
	for _, sel := range []string{"app.kubernetes.io/name=tetragon", "app=tetragon"} {
		list, err := s.typed.CoreV1().Pods(tetragonNamespace()).List(ctx, metav1.ListOptions{
			LabelSelector:   sel,
			ResourceVersion: fromCache.ResourceVersion,
		})
		if err != nil {
			continue
		}
		var pods []podEndpoint
		for _, p := range list.Items {
			if e, ok := agentEndpoint(&p); ok {
				pods = append(pods, e)
			}
		}
		if len(pods) > 0 {
			s.tetragonSelector.Store(sel)
			return pods, nil
		}
	}
	// Not where it was expected: a Tetragon installed before Sentinel, or by a
	// version that put it in kube-system. Found once and remembered.
	if s.locateTetragon(ctx) {
		return s.findAllTetragonPods(ctx)
	}
	return nil, fmt.Errorf("no Tetragon pods found in namespace %q (set TETRAGON_NAMESPACE if installed elsewhere)", tetragonNamespace())
}

// parseTetragonLog parses a single JSON line from tetra getevents -o json.
func parseTetragonLog(line string) (TetragonEvent, bool) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return TetragonEvent{}, false
	}

	evt := TetragonEvent{
		Time:     anyStr(raw, "time"),
		NodeName: anyStr(raw, "node_name", "nodeName"),
	}

	// process_exec — base sensor, no TracingPolicy needed.
	// Used by Behavior Discovery to learn process behaviors per pod.
	if execData := anyMap(raw, "process_exec", "processExec"); execData != nil {
		proc := anyMap(execData, "process")
		if proc == nil {
			return TetragonEvent{}, false
		}
		fillProcess(&evt, proc)
		// One without a pod is kept: the stream places it, or drops it.
		if evt.Binary == "" {
			return TetragonEvent{}, false
		}
		evt.Type = "exec"
		evt.Action = "monitor"
		if parent := anyMap(execData, "parent"); parent != nil {
			var p TetragonEvent
			fillProcess(&p, parent)
			evt.ParentBin = p.Binary
		}
		return evt, true
	}

	// The other hook kinds a TracingPolicy can attach to. Same process context
	// and pipeline as a kprobe; only the naming of the trigger point differs,
	// and Function carries it in one string so deduplication, filtering and the
	// detail panel work identically. Their arguments are not decoded — every
	// hook's args mean something different, and a generic dump is noise.
	if tp := anyMap(raw, "process_tracepoint", "processTracepoint"); tp != nil {
		hookEvent(&evt, "tracepoint", tp)
		evt.Function = strings.Trim(anyStr(tp, "subsys")+"/"+anyStr(tp, "event"), "/")
		return evt, true
	}
	if up := anyMap(raw, "process_uprobe", "processUprobe"); up != nil {
		hookEvent(&evt, "uprobe", up)
		evt.Function = strings.Trim(anyStr(up, "path")+":"+anyStr(up, "symbol"), ":")
		return evt, true
	}
	if lsm := anyMap(raw, "process_lsm", "processLsm"); lsm != nil {
		hookEvent(&evt, "lsm", lsm)
		evt.Function = anyStr(lsm, "function_name", "functionName")
		// The object of the call, for the hooks whose args carry one — LSM
		// reuses the kprobe argument shapes, so the same decoders apply. Left
		// undecoded, the detail panel's File and Destination stay blank and the
		// only clue is the process's own command line.
		if args, ok := lsm["args"].([]any); ok {
			switch evt.Function {
			case "file_open":
				if p := fileArgPath(args, 0); p != "" {
					evt.FilePath, evt.FileOp = p, "open"
				}
			case "file_permission":
				evt.FilePath, evt.FileOp = filePermissionArgs(args)
			case "socket_connect", "socket_bind":
				evt.NetDest = sockaddrArgDest(args)
			}
		}
		return evt, true
	}

	// process_kprobe — triggered only by active TracingPolicies.
	kp := anyMap(raw, "process_kprobe", "processKprobe")
	if kp == nil {
		return TetragonEvent{}, false
	}

	hookEvent(&evt, "kprobe", kp)
	evt.Function = anyStr(kp, "function_name", "functionName")

	// Parse file path and operation for file-monitoring kprobes.
	if args, ok := kp["args"].([]any); ok {
		switch evt.Function {
		case "security_file_permission":
			evt.FilePath, evt.FileOp = filePermissionArgs(args)
		case "security_mmap_file":
			evt.FilePath = fileArgPath(args, 0)
			if prot := uint32Arg(args, 1); prot&0x02 != 0 {
				evt.FileOp = "mmap-write"
			} else if prot&0x01 != 0 {
				evt.FileOp = "mmap-read"
			}
		case "security_path_truncate":
			evt.FilePath = pathArgPath(args, 0)
			evt.FileOp = "truncate"
		case "tcp_connect":
			evt.NetDest, evt.NetSrc = sockArgEndpoints(args, 0)
		case "inet_csk_accept":
			// kretprobe: return value (accepted socket) may be in args[0]
			evt.NetDest, evt.NetSrc = sockArgEndpoints(args, 0)
		}
	}
	// For kretprobes, Tetragon puts the return value in process_kprobe["return"]
	// as a single KprobeArgument object (map[string]any), not a slice.
	// Wrap it in a slice so sockArgEndpoints can process it at index 0.
	if evt.NetDest == "" && evt.Function == "inet_csk_accept" {
		if retVal, ok := kp["return"]; ok {
			evt.NetDest, evt.NetSrc = sockArgEndpoints([]any{retVal}, 0)
		}
		// Fallback: some versions use an array field
		if evt.NetDest == "" {
			for _, key := range []string{"returnArgs", "return_action"} {
				if retArgs, ok := kp[key].([]any); ok {
					evt.NetDest, evt.NetSrc = sockArgEndpoints(retArgs, 0)
					if evt.NetDest != "" {
						break
					}
				}
			}
		}
	}

	// For execve kprobes the matching is on args[0] (the binary being executed),
	// not on process.binary (which is the calling process, e.g. bash).
	// Function name varies by arch: sys_execve, __x64_sys_execve, __arm64_sys_execve, etc.
	if strings.Contains(evt.Function, "execve") {
		if args, ok := kp["args"].([]any); ok && len(args) > 0 {
			if arg0, ok := args[0].(map[string]any); ok {
				if execBin := anyStr(arg0, "string_arg", "stringArg"); execBin != "" {
					evt.ParentBin = evt.Binary // keep caller as parent
					evt.Binary = execBin
				}
			}
		}
	}

	// At security_bprm_check the file about to be run is the argument, and the
	// process is still the one starting it. An Image Lockdown reads the file
	// itself; a process rule reads the path it was started by, as a string.
	if evt.Function == "security_bprm_check" {
		if args, ok := kp["args"].([]any); ok && len(args) > 0 {
			if arg0, ok := args[0].(map[string]any); ok {
				execBin := anyStr(arg0, "string_arg", "stringArg")
				if b := anyMap(arg0, "linux_binprm_arg", "linuxBinprmArg"); b != nil {
					execBin = anyStr(b, "path")
				}
				if execBin != "" {
					evt.ParentBin = evt.Binary
					evt.Binary = execBin
				}
			}
		}
	}

	return evt, true
}

// hookAction turns Tetragon's action string into this store's verb. Sigkill
// killed the process outright; Signal sends one (enforcement uses 9) and
// NotifyEnforcer hands the kill to the enforcer program; Override forced the
// call to return an error, blocking the operation without killing anything.
// Every one of them prevented something, and must read as blocked rather than
// as a pure observation.
func hookAction(action string) string {
	a := strings.ToUpper(action)
	switch {
	case strings.Contains(a, "SIGKILL"), strings.Contains(a, "SIGNAL"),
		strings.Contains(a, "NOTIFYENFORCER"):
		return "kill"
	case strings.Contains(a, "OVERRIDE"):
		return "deny"
	default:
		return "monitor"
	}
}

// hookEvent fills what every hook kind shares — the process context, the
// policy that fired, and the action taken — so the four branches cannot drift
// on any of them.
func hookEvent(evt *TetragonEvent, kind string, hook map[string]any) {
	evt.Type = kind
	fillProcessWithParentFallback(evt, hook)
	evt.PolicyName = anyStr(hook, "policy_name", "policyName")
	evt.Action = hookAction(anyStr(hook, "action"))
}

// filePermissionArgs decodes the (file, mask) pair that both file_permission
// hooks carry — the security_file_permission kprobe and the LSM hook use the
// same shape and the same mask values: 4 is read, 2 is write.
func filePermissionArgs(args []any) (path, op string) {
	path = fileArgPath(args, 0)
	if v := intArg(args, 1); v == 4 {
		op = "read"
	} else if v == 2 {
		op = "write"
	}
	return path, op
}

// fillProcessWithParentFallback fills the process context, falling back to the
// parent — the calling shell or container entrypoint — when the process itself
// has no pod yet (e.g. execve before the new binary is tracked).
func fillProcessWithParentFallback(evt *TetragonEvent, hook map[string]any) {
	fillProcess(evt, anyMap(hook, "process"))
	if evt.Pod == "" {
		var parentEvt TetragonEvent
		fillProcess(&parentEvt, anyMap(hook, "parent"))
		if parentEvt.Pod != "" {
			evt.Namespace = parentEvt.Namespace
			evt.Pod = parentEvt.Pod
			evt.Container = parentEvt.Container
		}
	}
}

func fillProcess(evt *TetragonEvent, proc map[string]any) {
	if proc == nil {
		return
	}
	evt.Binary = anyStr(proc, "binary")
	evt.Arguments = anyStr(proc, "arguments")
	// uid=0 (root) is the proto3 default value and is omitted from JSON;
	// treat absent uid as 0. Non-zero UIDs are always present in the JSON.
	uid := uint32(0)
	if v, ok := proc["uid"]; ok {
		if n, ok := v.(float64); ok {
			uid = uint32(n)
		}
	}
	evt.ProcessUID = &uid
	pod := anyMap(proc, "pod")
	if pod == nil {
		return
	}
	evt.Namespace = anyStr(pod, "namespace")
	evt.Pod = anyStr(pod, "name")
	if c := anyMap(pod, "container"); c != nil {
		evt.Container = anyStr(c, "name")
	}
}

func anyStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func sockArgEndpoints(args []any, idx int) (dest, src string) {
	if idx >= len(args) {
		return "", ""
	}
	arg, ok := args[idx].(map[string]any)
	if !ok {
		return "", ""
	}
	sock := anyMap(arg, "sock_arg", "sockArg")
	if sock == nil {
		return "", ""
	}
	formatAddr := func(addrKey, portKey string) string {
		addr := anyStr(sock, addrKey)
		if addr == "" {
			return ""
		}
		if port, ok := sock[portKey].(float64); ok && port > 0 {
			return fmt.Sprintf("%s:%d", addr, int(port))
		}
		return addr
	}
	return formatAddr("daddr", "dport"), formatAddr("saddr", "sport")
}

// sockaddrArgDest finds the sockaddr argument and formats its address:port.
// LSM socket hooks receive a sockaddr rather than a sock, and the field names
// vary by Tetragon version (addr/port, sin_addr/sin_port) — all are accepted.
func sockaddrArgDest(args []any) string {
	for _, a := range args {
		arg, ok := a.(map[string]any)
		if !ok {
			continue
		}
		sa := anyMap(arg, "sockaddr_arg", "sockaddrArg")
		if sa == nil {
			continue
		}
		addr := anyStr(sa, "addr", "sin_addr", "sinAddr")
		// An AF_UNIX peer or an unrecognised field name — the address may sit
		// in the next argument, so keep scanning rather than giving up.
		if addr == "" {
			continue
		}
		for _, k := range []string{"port", "sin_port", "sinPort"} {
			if p, ok := sa[k].(float64); ok && p > 0 {
				return fmt.Sprintf("%s:%d", addr, int(p))
			}
		}
		return addr
	}
	return ""
}

func fileArgPath(args []any, idx int) string {
	if idx >= len(args) {
		return ""
	}
	arg, ok := args[idx].(map[string]any)
	if !ok {
		return ""
	}
	if f := anyMap(arg, "file_arg", "fileArg"); f != nil {
		return anyStr(f, "path")
	}
	return ""
}

func pathArgPath(args []any, idx int) string {
	if idx >= len(args) {
		return ""
	}
	arg, ok := args[idx].(map[string]any)
	if !ok {
		return ""
	}
	if p := anyMap(arg, "path_arg", "pathArg"); p != nil {
		return anyStr(p, "path")
	}
	return ""
}

func intArg(args []any, idx int) int {
	if idx >= len(args) {
		return 0
	}
	arg, ok := args[idx].(map[string]any)
	if !ok {
		return 0
	}
	for _, k := range []string{"int_arg", "intArg"} {
		if v, ok := arg[k].(float64); ok {
			return int(v)
		}
	}
	return 0
}

func uint32Arg(args []any, idx int) uint32 {
	if idx >= len(args) {
		return 0
	}
	arg, ok := args[idx].(map[string]any)
	if !ok {
		return 0
	}
	for _, k := range []string{"uint32_arg", "uint32Arg"} {
		if v, ok := arg[k].(float64); ok {
			return uint32(v)
		}
	}
	return 0
}

func anyMap(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if sub, ok := v.(map[string]any); ok {
				return sub
			}
		}
	}
	return nil
}
