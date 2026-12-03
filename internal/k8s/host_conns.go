package k8s

import (
	"context"
	"log"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// A pod on the host network sends from its node's address, and from a port the
// kernel picked: nothing in a packet says which pod it was. Tetragon knows,
// because it sees the process that opened the connection. Sentinel keeps one
// tracing policy of its own that reports those connections, and gives each
// flow that leaves a node the pod that opened it.

// hostConnPolicyName is the policy, and how its events are told from every
// other: they are plumbing, and are kept out of the security events.
const hostConnPolicyName = "sentinel-host-connections"

// hostConnIdle is how long a connection is remembered after it was last seen.
// A flow is reported some seconds after the connection opens, and a
// connection that stays open is reported again and again, each time renewing
// it.
const hostConnIdle = 5 * time.Minute

// hostConnPolicy watches TCP connections opened in the node's network
// namespace by the processes of pods. The pod selector is one every pod
// matches; having one at all is what leaves out the node's own processes,
// the kubelet and its probes among them.
func hostConnPolicy() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "cilium.io/v1alpha1",
		"kind":       "TracingPolicy",
		"metadata":   map[string]interface{}{"name": hostConnPolicyName},
		"spec": map[string]interface{}{
			"podSelector": map[string]interface{}{
				"matchExpressions": []interface{}{map[string]interface{}{
					"key":      "sentinel.io/no-such-label",
					"operator": "DoesNotExist",
				}},
			},
			"kprobes": []interface{}{map[string]interface{}{
				"call":    "tcp_connect",
				"syscall": false,
				"args":    []interface{}{map[string]interface{}{"index": int64(0), "type": "sock"}},
				"selectors": []interface{}{map[string]interface{}{
					"matchNamespaces": []interface{}{map[string]interface{}{
						"namespace": "Net",
						"operator":  "In",
						"values":    []interface{}{"host_ns"},
					}},
					// What a pod says to its own node over loopback never
					// leaves it, and is in no flow.
					"matchArgs": []interface{}{map[string]interface{}{
						"index":    int64(0),
						"operator": "NotDAddr",
						"values":   []interface{}{"127.0.0.0/8"},
					}},
				}},
			}},
		},
	}}
}

// StartHostConnectionTracking keeps the policy in place. Looked at again
// every minute: Tetragon may be installed after Sentinel, and the policy may
// be deleted by someone who did not know whose it was.
func (s *Store) StartHostConnectionTracking(ctx context.Context) {
	if s.client == nil {
		return
	}
	go func() {
		var said string
		for {
			err := s.ensureHostConnPolicy(ctx)
			if msg := ""; err != nil {
				// Once per reason, not once a minute.
				if msg = err.Error(); msg != said {
					log.Printf("host-connections: %v", err)
				}
				said = msg
			} else {
				said = ""
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
	}()
}

func (s *Store) ensureHostConnPolicy(ctx context.Context) error {
	_, err := s.client.Resource(tracingPolicyGVR).Get(ctx, hostConnPolicyName, metav1.GetOptions{})
	if err == nil || !k8serrors.IsNotFound(err) {
		return err
	}
	_, err = s.client.Resource(tracingPolicyGVR).Create(ctx, hostConnPolicy(), metav1.CreateOptions{})
	if k8serrors.IsAlreadyExists(err) {
		return nil
	}
	return err
}

type hostConn struct {
	ns, pod string
	dest    string // "addr:port" as the process dialled it
	seen    time.Time
}

// hostConns remembers who opened what, by the node and the source port.
type hostConns struct {
	mu     sync.Mutex
	byPort map[string][]hostConn
	swept  time.Time

	// Its own lock: asked for from inside lookup, which holds the other.
	svcMu         sync.Mutex
	svcPods       map[string][]string
	svcPodsExpiry time.Time
}

func newHostConns() *hostConns {
	return &hostConns{byPort: map[string][]hostConn{}}
}

func hostConnKey(node string, port uint32) string {
	return node + "/" + strconv.FormatUint(uint64(port), 10)
}

// record takes one event of the policy.
func (h *hostConns) record(evt TetragonEvent, now time.Time) {
	i := strings.LastIndex(evt.NetSrc, ":")
	if evt.Pod == "" || evt.NodeName == "" || evt.NetDest == "" || i < 0 {
		return
	}
	port, err := strconv.ParseUint(evt.NetSrc[i+1:], 10, 16)
	if err != nil || port == 0 {
		return
	}
	key := hostConnKey(evt.NodeName, uint32(port))
	c := hostConn{ns: evt.Namespace, pod: evt.Pod, dest: evt.NetDest, seen: now}

	h.mu.Lock()
	defer h.mu.Unlock()
	conns := h.byPort[key]
	for j := range conns {
		if conns[j].dest == c.dest {
			conns[j] = c // the port was used again for the same place
			return
		}
	}
	h.byPort[key] = append(conns, c)

	if now.Sub(h.swept) > time.Minute {
		h.swept = now
		for k, conns := range h.byPort {
			kept := conns[:0]
			for _, c := range conns {
				if now.Sub(c.seen) <= hostConnIdle {
					kept = append(kept, c)
				}
			}
			if len(kept) == 0 {
				delete(h.byPort, k)
			} else {
				h.byPort[k] = kept
			}
		}
	}
}

// lookup names the pod that opened a connection from a node's port to dest.
// The connection is known by where it was dialled. One dialled to a Service
// arrives somewhere else, at a pod behind it: reaches says whether a dialled
// address is a Service the flow's destination is behind.
//
// The port alone is not enough. The node's own processes are in no event, and
// one of them given the same port a moment later would be taken for the pod.
func (h *hostConns) lookup(node string, port uint32, dest string, reaches func(dialled string) bool, now time.Time) (ns, pod string, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	conns := h.byPort[hostConnKey(node, port)]
	for i, c := range conns {
		if now.Sub(c.seen) > hostConnIdle {
			continue
		}
		if c.dest == dest || reaches(c.dest) {
			conns[i].seen = now
			return c.ns, c.pod, true
		}
	}
	return "", "", false
}

// nameHostSource gives a flow that left a node the pod that opened it, where
// Tetragon saw the connection being opened.
func (s *Store) nameHostSource(ctx context.Context, f *CiliumFlow) {
	if f.SrcPod != "" || f.SrcPort == 0 || f.IsReply || f.Protocol != "TCP" {
		return
	}
	node, ok := s.CachedNodeIPMap(ctx).IPToName[f.SrcIP]
	if !ok {
		return
	}
	reaches := func(dialled string) bool {
		i := strings.LastIndex(dialled, ":")
		if i < 0 || f.DstPod == "" {
			return false
		}
		ips, _ := s.CachedClusterIPs(ctx)
		svc := ips[strings.Trim(dialled[:i], "[]")]
		return svc.Kind == "service" &&
			slices.Contains(s.cachedServicePods(ctx)[svc.Namespace+"/"+svc.Name], f.DstNs+"/"+f.DstPod)
	}
	if ns, pod, ok := s.hostConns.lookup(node, f.SrcPort, hostPort(f.DstIP, f.DstPort), reaches, time.Now()); ok {
		f.SrcNs, f.SrcPod = ns, pod
	}
}

// cachedServicePods is each Service's pods, "namespace/service" to
// "namespace/pod", read at most every thirty seconds.
func (s *Store) cachedServicePods(ctx context.Context) map[string][]string {
	h := s.hostConns
	h.svcMu.Lock()
	defer h.svcMu.Unlock()
	if time.Now().Before(h.svcPodsExpiry) {
		return h.svcPods
	}
	// Kept for thirty seconds whether or not the read worked: this is asked
	// for every flow, and a failing API is not to be asked that often.
	h.svcPodsExpiry = time.Now().Add(30 * time.Second)
	if names, err := s.ListServicePodNames(ctx); err == nil {
		h.svcPods = make(map[string][]string, len(names))
		for svc, pods := range names {
			ns, _, _ := strings.Cut(svc, "/")
			for _, pod := range pods {
				h.svcPods[svc] = append(h.svcPods[svc], ns+"/"+pod)
			}
		}
	}
	return h.svcPods
}

// hostPort writes an address and port the way Tetragon's events do.
func hostPort(ip string, port uint32) string {
	return ip + ":" + strconv.FormatUint(uint64(port), 10)
}
