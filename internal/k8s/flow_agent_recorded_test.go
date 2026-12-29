package k8s

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/cooloo9871/K8s_Sentinel/internal/pbflow"
)

// What the flow agents of real clusters sent, replayed. Each directory under
// testdata/flowagent is one cluster of two nodes, running the same cases:
//
//	cluster.json     its pods, Services and nodes
//	records.jsonl.gz every record of both agents that touches the cases, in
//	                 the order they arrived
//	truth.tsv        each connection that was made, with the port it left from
//	expect.tsv       what Sentinel is to make of each case
//
// testdata/flowagent/README.md says how they were recorded.

// The kernel all the recorded clusters ran on (6.8) numbers its causes so.
var recordedCauses = map[string]uint32{"SKB_DROP_REASON_NETFILTER_DROP": 11, "OVS_DROP_EXPLICIT": 0x30003}

// A connection of truth.tsv.
type recordedConn struct {
	group string // "case\tfrom"
	port  uint32 // the port it left from; 0 where it never connected
}

type recordedRun struct {
	ips   map[string]IPInfo
	nodes NodeIPMap
	flows []CiliumFlow // what translate kept, in order
	conns []recordedConn
}

func replayRecorded(t *testing.T, dir string) recordedRun {
	t.Helper()
	var run recordedRun

	var list struct{ Items []json.RawMessage }
	data, err := os.ReadFile(filepath.Join(dir, "cluster.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &list); err != nil {
		t.Fatal(err)
	}
	var objs []runtime.Object
	for _, raw := range list.Items {
		var kind struct{ Kind string }
		_ = json.Unmarshal(raw, &kind)
		var o runtime.Object
		switch kind.Kind {
		case "Pod":
			o = &corev1.Pod{}
		case "Service":
			o = &corev1.Service{}
		case "Node":
			o = &corev1.Node{}
		default:
			continue
		}
		if err := json.Unmarshal(raw, o); err != nil {
			t.Fatal(err)
		}
		objs = append(objs, o)
	}
	s := &Store{typed: k8sfake.NewSimpleClientset(objs...)}
	if run.ips, err = s.ListClusterIPs(context.Background()); err != nil {
		t.Fatal(err)
	}
	run.nodes = s.ListNodeIPMap(context.Background())

	f, err := os.Open(filepath.Join(dir, "records.jsonl.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := newFlowTranslator()
	lines := bufio.NewScanner(gz)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var line struct {
			Received time.Time
			Record   json.RawMessage
		}
		if err := json.Unmarshal(lines.Bytes(), &line); err != nil {
			t.Fatal(err)
		}
		r := &pbflow.Record{}
		if err := protojson.Unmarshal(line.Record, r); err != nil {
			t.Fatal(err)
		}
		if agent := pbAddr(r.GetAgentIp()); !tr.knows(agent) {
			tr.setCauses(agent, recordedCauses)
		}
		if flow, ok := tr.translate(r, run.ips, run.nodes, line.Received); ok {
			run.flows = append(run.flows, flow)
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}

	truth, err := os.ReadFile(filepath.Join(dir, "truth.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(truth)), "\n") {
		c := strings.Split(l, "\t")
		port, _ := strconv.Atoi(c[4])
		run.conns = append(run.conns, recordedConn{group: c[0] + "\t" + c[1], port: uint32(port)})
	}
	return run
}

// end names one end of a flow the way the graph would.
func (run recordedRun) end(ns, pod, ip string) string {
	if pod != "" {
		return ns + "/" + pod
	}
	if n, ok := run.nodes.IPToName[ip]; ok {
		return "node " + n[strings.LastIndex(n, "-")+1:]
	}
	if info := run.ips[ip]; info.Kind == "service" {
		return "service " + info.Namespace + "/" + info.Name
	}
	if IPInCIDRs(ip, run.nodes.PodCIDRs) {
		return "an address of the pod network that is no pod's"
	}
	return "outside"
}

// Where the cases that never connect were headed, and so have no port to be
// found by: the pod and port a policy or nobody listening kept them from.
var recordedTargets = map[string]string{
	"denied-svc-w": "ft/locked-w:8080", "denied-pod-w": "ft/locked-w:8080",
	"denied-svc-c": "ft/locked-c:8080", "denied-pod-c": "ft/locked-c:8080",
	"hostnet-denied-svc-w": "ft/locked-w:8080", "hostnet-denied-svc-c": "ft/locked-c:8080",
	"refused-web-w": "ft/web-w:9", "refused-web-c": "ft/web-c:9",
	"egress-denied-svc-w": "ft/web-w:8080", "egress-denied-pod-w": "ft/web-w:8080",
	"egress-denied-svc-c": "ft/web-c:8080", "egress-denied-pod-c": "ft/web-c:8080",
	"anp-denied-svc-w": "ft/web-w:8080", "anp-denied-svc-c": "ft/web-c:8080", "anp-denied-pod-c": "ft/web-c:8080",
}

// What each of the cases' clients is recorded as. The two on the host network
// have their node's addresses and no other.
var sources = map[string]string{
	"client-w": "ft/client-w", "client-c": "ft/client-c", "boxed-w": "ft/boxed-w", "fenced-w": "ft/fenced-w",
	"host-w": "node worker", "host-c": "node plane", "outside": "outside",
}

// outcomes says, for every case, what was recorded of its connections:
// "<from> > <to>:<port> <verdict> x<connections>", one for each different
// thing, or "nothing".
func (run recordedRun) outcomes() map[string]string {
	// A port is a connection's only together with the client it left: ports
	// come round again.
	type left struct {
		from string
		port uint32
	}
	groupOf := map[left]string{}
	var groups []string
	for _, c := range run.conns {
		if c.port != 0 {
			groupOf[left{sources[c.group[strings.Index(c.group, "\t")+1:]], c.port}] = c.group
		}
		if len(groups) == 0 || groups[len(groups)-1] != c.group {
			groups = append(groups, c.group)
		}
	}
	// group → what was recorded → the ports it was recorded for
	seen := map[string]map[string]map[uint32]bool{}
	add := func(group, what string, port uint32) {
		if seen[group] == nil {
			seen[group] = map[string]map[uint32]bool{}
		}
		if seen[group][what] == nil {
			seen[group][what] = map[uint32]bool{}
		}
		seen[group][what][port] = true
	}
	// Every client looked the Services' names up, and the lookups are cases of
	// their own: one for the DNS pods of each node.
	dns := map[string]bool{}
	for _, f := range run.flows {
		if f.IsReply || (f.Protocol != "TCP" && f.Protocol != "UDP") {
			continue
		}
		src, dst := run.end(f.SrcNs, f.SrcPod, f.SrcIP), run.end(f.DstNs, f.DstPod, f.DstIP)
		if f.L7Type == "DNS" && strings.HasPrefix(src, "ft/client-") {
			node := run.ips[f.DstIP].Node
			g := "dns-on-" + node[strings.LastIndex(node, "-")+1:] + "\t" + f.SrcPod
			if f.DstNs != "kube-system" || f.DstPort != 53 {
				add(g, fmt.Sprintf("%s > %s:%d %s", src, dst, f.DstPort, f.Verdict), 0)
			} else if f.DNSRcode != "" {
				dns[g+"\tanswered"] = true
			} else {
				dns[g+"\tasked"] = true
			}
			continue
		}
		what := fmt.Sprintf("%s > %s:%d %s", src, dst, f.DstPort, f.Verdict)
		// A node has connections of its own, to the pods it probes, and their
		// ports are not the cases'.
		if strings.HasPrefix(src, "node ") && f.DstPod != "" && f.DstNs != "ft" {
			continue
		}
		if g, ok := groupOf[left{src, f.SrcPort}]; ok && f.Protocol == "TCP" {
			add(g, what, f.SrcPort)
			continue
		}
		if g, ok := groupOf[left{dst, f.DstPort}]; ok && f.Protocol == "TCP" && f.SrcPort < 32768 {
			add(g, "BACKWARDS "+what, f.DstPort)
			continue
		}
		to := fmt.Sprintf("%s:%d", dst, f.DstPort)
		claimed := false
		for _, g := range groups {
			name, from, _ := strings.Cut(g, "\t")
			mine := src == sources[from]
			switch {
			case recordedTargets[name] == to && mine,
				name == "nobody-there" && f.DstIP == "10.244.250.250" && mine,
				name == "empty-svc" && mine && f.Protocol == "TCP" && f.DstPort == 80 && f.DstIP != "10.244.250.250",
				strings.HasPrefix(name, "udp-svc-") && mine && f.Protocol == "UDP" && (f.DstPort == 81 || f.DstPort == 8081) &&
					strings.HasSuffix(dst, strings.TrimPrefix(name, "udp-svc-")),
				strings.HasPrefix(name, "udp-anp-denied-") && mine && f.Protocol == "UDP" && (f.DstPort == 81 || f.DstPort == 8081) &&
					dst == "ft/"+strings.TrimPrefix(name, "udp-anp-denied-"),
				strings.HasPrefix(name, "udp-denied-") && mine && f.Protocol == "UDP" && f.DstPort == 8081 &&
					dst == "ft/"+strings.TrimPrefix(name, "udp-denied-"):
				add(g, what, f.SrcPort)
				claimed = true
			}
		}
		// Whatever else reached the servers of the cases: connections whose
		// source address and port were rewritten on the way.
		if !claimed && f.Protocol == "TCP" && strings.HasPrefix(dst, "ft/") && f.DstPort != 9 {
			add("(source rewritten)\t"+dst, what, f.SrcPort)
		}
	}
	out := map[string]string{}
	for _, g := range groups {
		out[g] = "nothing"
	}
	for g := range dns {
		g, how, _ := cutLast(g)
		add(g, fmt.Sprintf("ft/%s > the DNS pod:53 allowed, %s", g[strings.Index(g, "\t")+1:], how), 0)
	}
	for g, whats := range seen {
		var parts []string
		for what, ports := range whats {
			if ports[0] {
				parts = append(parts, what)
				continue
			}
			parts = append(parts, fmt.Sprintf("%s x%d", what, len(ports)))
		}
		sort.Strings(parts)
		out[g] = strings.Join(parts, "; ")
	}
	return out
}

func cutLast(s string) (string, string, bool) {
	i := strings.LastIndex(s, "\t")
	return s[:i], s[i+1:], true
}

func TestRecordedClusters(t *testing.T) {
	dirs, _ := filepath.Glob("testdata/flowagent/*/records.jsonl.gz")
	if len(dirs) == 0 {
		t.Fatal("no recorded cluster")
	}
	for _, d := range dirs {
		dir := filepath.Dir(d)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			run := replayRecorded(t, dir)
			got := run.outcomes()

			// One connection, one verdict: from one node only, and never as its
			// own return traffic.
			type conn struct {
				src, dst, proto, verdict string
				srcPort, dstPort         uint32
			}
			from := map[conn]string{}
			for _, f := range run.flows {
				if f.IsReply {
					continue
				}
				c := conn{f.SrcIP, f.DstIP, f.Protocol, f.Verdict, f.SrcPort, f.DstPort}
				if node, ok := from[c]; ok && node != f.NodeName {
					t.Errorf("%+v is recorded from %s and from %s", c, node, f.NodeName)
				}
				from[c] = f.NodeName
			}
			for c := range from {
				back := conn{c.dst, c.src, c.proto, c.verdict, c.dstPort, c.srcPort}
				if _, ok := from[back]; ok && c.proto == "TCP" && c.srcPort > c.dstPort {
					t.Errorf("%+v is recorded in both directions", c)
				}
			}

			path := filepath.Join(dir, "expect.tsv")
			if os.Getenv("UPDATE_RECORDED") != "" {
				var keys []string
				for g := range got {
					keys = append(keys, g)
				}
				sort.Strings(keys)
				var b strings.Builder
				for _, g := range keys {
					b.WriteString(g + "\t" + got[g] + "\n")
				}
				if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			wanted := map[string]bool{}
			for _, l := range strings.Split(strings.TrimSpace(string(want)), "\n") {
				c := strings.SplitN(l, "\t", 3)
				g := c[0] + "\t" + c[1]
				wanted[g] = true
				if got[g] != c[2] {
					t.Errorf("%s from %s:\n got  %s\n want %s", c[0], c[1], got[g], c[2])
				}
			}
			for g, what := range got {
				if !wanted[g] {
					t.Errorf("%s: recorded and not expected: %s", strings.ReplaceAll(g, "\t", " "), what)
				}
			}
		})
	}
}
