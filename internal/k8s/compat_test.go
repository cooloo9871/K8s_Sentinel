package k8s

import (
	"bufio"
	"os"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// The files under testdata/compat are what a release of each tool really
// produced, taken from a running cluster and named for the release. Sentinel
// reads these formats and none of them is promised to it. When a tool is
// upgraded, a sample from the new release is added beside the old one: a test
// that then fails is the format having changed, found here and not in
// somebody's cluster. docs/install.md lists the releases covered.

func compatLines(t *testing.T, name string) []string {
	t.Helper()
	f, err := os.Open("testdata/compat/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// One denied connection and one that got through, as Hubble told them: the
// refusal, the request, its answer, and a packet of the conversation.
func TestCompatHubbleFlows(t *testing.T) {
	for _, file := range []string{"hubble-1.19.5.jsonl"} {
		lines := compatLines(t, file)
		if len(lines) != 4 {
			t.Fatalf("%s: %d lines, want 4", file, len(lines))
		}
		var got [4]CiliumFlow
		for i, l := range lines {
			f, ok := parseCiliumFlow(l)
			if !ok {
				t.Fatalf("%s line %d: not parsed", file, i+1)
			}
			f.Time = ""
			got[i] = f
		}
		ends := func(f CiliumFlow, reply bool) CiliumFlow {
			f.SrcNs, f.SrcPod, f.SrcIP = "sentinel-compat", "blocked", "10.0.0.122"
			f.DstNs, f.DstPod, f.DstIP = "sentinel-compat", "web", "10.0.1.181"
			if reply {
				f.SrcPod, f.DstPod, f.SrcIP, f.DstIP = f.DstPod, f.SrcPod, f.DstIP, f.SrcIP
			}
			f.Protocol, f.NodeName = "TCP", "w1"
			return f
		}
		want := [4]CiliumFlow{
			ends(CiliumFlow{Verdict: "dropped", SrcPort: 48162, DstPort: 80, DropReason: "POLICY_DENIED", Direction: "ingress"}, false),
			ends(CiliumFlow{Verdict: "allowed", SrcPort: 55226, DstPort: 80, Direction: "egress", Opening: true}, false),
			ends(CiliumFlow{Verdict: "allowed", SrcPort: 80, DstPort: 55226, Direction: "ingress", IsReply: true, Answered: true}, true),
			ends(CiliumFlow{Verdict: "allowed", SrcPort: 55226, DstPort: 80, Direction: "egress"}, false),
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s line %d:\n got %+v\nwant %+v", file, i+1, got[i], want[i])
			}
		}
		if !got[0].IsPolicyDenial() {
			t.Errorf("%s: the refusal is not read as a policy denial", file)
		}
	}
}

// A process started in a pod, and a connection opened from the host network
// that a tracing policy reported.
func TestCompatTetragonEvents(t *testing.T) {
	for _, file := range []string{"tetragon-1.8.0.jsonl"} {
		lines := compatLines(t, file)
		if len(lines) != 2 {
			t.Fatalf("%s: %d lines, want 2", file, len(lines))
		}
		exec, ok := parseTetragonLog(lines[0])
		if !ok || exec.Type != "exec" || exec.Namespace != "sentinel-compat" || exec.Pod != "blocked" || exec.Container != "c" ||
			exec.Binary != "/bin/wget" || exec.Arguments != "-q -T 2 -O /dev/null http://10.0.1.181/" || exec.NodeName != "m1" || exec.Action != "monitor" {
			t.Errorf("%s exec = %+v, %v", file, exec, ok)
		}
		conn, ok := parseTetragonLog(lines[1])
		if !ok || conn.Type != "kprobe" || conn.Function != "tcp_connect" || conn.PolicyName != "sentinel-host-connections" ||
			conn.Namespace != "kube-system" || conn.Container != "cilium-agent" || conn.Binary != "/usr/bin/cilium-agent" ||
			conn.NetSrc != "192.0.2.10:56942" || conn.NetDest != "192.0.2.11:4240" || conn.Action != "monitor" {
			t.Errorf("%s kprobe = %+v, %v", file, conn, ok)
		}
	}
}

// A workload's report, with one finding of each severity left in it. The
// counts are the report's own, for all of its findings.
func TestCompatTrivyOperatorReport(t *testing.T) {
	for _, file := range []string{"trivy-operator-0.36.1-report.json"} {
		raw, err := os.ReadFile("testdata/compat/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var u unstructured.Unstructured
		if err := u.UnmarshalJSON(raw); err != nil {
			t.Fatal(err)
		}
		r, ok := parseReportSummary(u)
		if !ok {
			t.Fatalf("%s: not parsed", file)
		}
		if r.namespace != "kube-system" || r.ownerKind != "ReplicaSet" || r.ownerName != "coredns-589f44dc88" || r.container != "coredns" {
			t.Errorf("%s owner = %s %s/%s %s", file, r.ownerKind, r.namespace, r.ownerName, r.container)
		}
		if want := (VulnCounts{Critical: 1, High: 26, Medium: 13, Low: 1, Unknown: 72}); r.counts != want {
			t.Errorf("%s counts = %+v, want %+v", file, r.counts, want)
		}
		if r.fixable != 4 || r.fixableCritical != 1 || r.fixableHigh != 1 || len(r.findings) != 5 {
			t.Errorf("%s fixable = %d (%d critical, %d high) of %d findings", file, r.fixable, r.fixableCritical, r.fixableHigh, len(r.findings))
		}
		if r.registry != "registry.k8s.io" || r.repository != "coredns/coredns" || r.tag != "v1.14.2" || r.updated.IsZero() {
			t.Errorf("%s image = %s/%s:%s, updated %v", file, r.registry, r.repository, r.tag, r.updated)
		}
		if !r.scannedImage("registry.k8s.io/coredns/coredns:v1.14.2") {
			t.Errorf("%s: not matched to the image it scanned", file)
		}
	}
}
