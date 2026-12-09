package k8s

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/rand"
)

const (
	trivyOperatorSelector = "app.kubernetes.io/name=trivy-operator"
	// What Trivy Operator logs once per container of a scan job that failed.
	// The job is deleted right after, so the log is the only place it is said.
	scanFailureMsg     = "Scan job container"
	scanFailureMaxLen  = 600
	scanFailureTimeout = 20 * time.Second
)

// trivyScanJobName is the name Trivy Operator gives the job that scans a
// workload: a hash of the object it files the report under. Its failure log
// names the job and nothing else, so this is how a failure finds its workload.
// The hashed text is what the operator's own hasher prints for its
// kube.ObjectRef; an operator that changes it yields no match, and no reason
// is shown.
func trivyScanJobName(kind, name, namespace string) string {
	h := fnv.New32a()
	fmt.Fprintf(h, "(kube.ObjectRef){Kind:(kube.Kind)%s Name:(string)%s Namespace:(string)%s}", kind, name, namespace)
	return "scan-vulnerabilityreport-" + rand.SafeEncodeString(fmt.Sprint(h.Sum32()))
}

// scanFailureReason picks the line worth showing out of a failed scan
// container's termination message, which is the tail of Trivy's whole output.
func scanFailureReason(reason, message string) string {
	lines := strings.Split(message, "\n")
	out := ""
	for i := len(lines) - 1; i >= 0 && out == ""; i-- {
		_, fatal, ok := strings.Cut(lines[i], "\tFATAL\t")
		if !ok {
			continue
		}
		out = strings.TrimPrefix(fatal, "Fatal error\t")
		// Trivy tries the local runtimes before the registry and lists every
		// attempt. Only the registry's answer says anything about the image.
		for _, l := range lines[i+1:] {
			if remote, ok := strings.CutPrefix(strings.TrimSpace(l), "* remote error: "); ok {
				out = remote
				break
			}
		}
	}
	if out == "" {
		// Killed before Trivy could say why: OOMKilled, DeadlineExceeded.
		out = reason
	}
	out = strings.TrimSpace(strings.ReplaceAll(out, "\t", " "))
	if len(out) > scanFailureMaxLen {
		out = out[:scanFailureMaxLen] + "..."
	}
	return out
}

type scanFailure struct {
	at     string
	reason string
}

// parseScanFailures reads a Trivy Operator log into "job name|container" →
// the newest failure of that container's scan.
func parseScanFailures(r io.Reader, into map[string]scanFailure) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if !strings.Contains(string(line), scanFailureMsg) {
			continue
		}
		var e struct {
			Ts        string `json:"ts"`
			Msg       string `json:"msg"`
			Job       string `json:"job"`
			Container string `json:"container"`
			Reason    string `json:"status.reason"`
			Message   string `json:"status.message"`
		}
		if json.Unmarshal(line, &e) != nil || e.Msg != scanFailureMsg || e.Container == "" {
			continue
		}
		job := e.Job[strings.LastIndex(e.Job, "/")+1:]
		text := scanFailureReason(e.Reason, e.Message)
		if job == "" || text == "" {
			continue
		}
		key := job + "|" + e.Container
		if prev, ok := into[key]; ok && prev.at > e.Ts {
			continue
		}
		into[key] = scanFailure{at: e.Ts, reason: text}
	}
}

// scanFailures is why Trivy Operator's scans failed, as far as its log still
// says. Best-effort: an operator Sentinel may not read the log of, or one that
// logs differently, leaves the workloads unscanned without a reason, as before.
func (s *Store) scanFailures(ctx context.Context) map[string]scanFailure {
	ctx, cancel := context.WithTimeout(ctx, scanFailureTimeout)
	defer cancel()
	out := map[string]scanFailure{}
	pods, err := s.typed.CoreV1().Pods("").List(ctx, metav1.ListOptions{LabelSelector: trivyOperatorSelector, ResourceVersion: "0"})
	if err != nil {
		return out
	}
	for _, p := range pods.Items {
		stream, err := s.typed.CoreV1().Pods(p.Namespace).GetLogs(p.Name, &corev1.PodLogOptions{}).Stream(ctx)
		if err != nil {
			continue
		}
		parseScanFailures(stream, out)
		stream.Close()
	}
	return out
}
