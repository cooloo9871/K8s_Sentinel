package k8s

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// Job names Trivy Operator 0.36.1 gave these two ReplicaSets.
func TestTrivyScanJobName(t *testing.T) {
	for _, c := range []struct{ name, want string }{
		{"istiod-5688cf5cb9", "scan-vulnerabilityreport-75f8f69b7f"},
		{"istio-ingressgateway-5fdd5ff474", "scan-vulnerabilityreport-6dd5d969bf"},
	} {
		if got := trivyScanJobName("ReplicaSet", c.name, "istio-system"); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// A line as Trivy Operator 0.36.1 writes it, stack trace cut short.
const scanFailureLine = `{"level":"error","ts":"2026-12-09T05:22:20Z","logger":"reconciler.scan job","msg":"Scan job container","job":"sentinel-system/scan-vulnerabilityreport-75f8f69b7f","container":"discovery","status.reason":"Error","status.message":"2026-12-09T05:22:17Z\tINFO\t[vuln] Vulnerability scanning is enabled\n\n2026-12-09T05:22:18Z\tFATAL\tFatal error\trun error: image scan error: scan error: unable to initialize a scan service: unable to initialize container image: unable to find the specified image \"registry.example/release/pilot:1.30.3\" in [\"docker\" \"containerd\" \"podman\" \"remote\"]: 4 errors occurred:\n\t* docker error: unable to inspect the image (registry.example/release/pilot:1.30.3): failed to connect to the docker API\n\t* containerd error: containerd socket not found: /run/containerd/containerd.sock\n\t* podman error: unable to initialize Podman client\n\t* remote error: GET https://registry.example/v2/auth: DENIED: Unauthenticated request.\n\n\n","stacktrace":"x"}`

func TestParseScanFailures(t *testing.T) {
	log := strings.Join([]string{
		`{"level":"info","ts":"2026-12-09T01:00:00Z","msg":"Starting workers"}`,
		`{"level":"error","ts":"2026-12-09T02:15:41Z","msg":"Scan job container","job":"sentinel-system/scan-vulnerabilityreport-75f8f69b7f","container":"discovery","status.reason":"OOMKilled","status.message":""}`,
		scanFailureLine,
		`not json but mentions Scan job container`,
	}, "\n")
	got := map[string]scanFailure{}
	parseScanFailures(strings.NewReader(log), got)

	if len(got) != 1 {
		t.Fatalf("got %d failures, want 1: %v", len(got), got)
	}
	want := "GET https://registry.example/v2/auth: DENIED: Unauthenticated request."
	if f := got["scan-vulnerabilityreport-75f8f69b7f|discovery"]; f.reason != want {
		t.Errorf("reason = %q, want the newest, the registry's answer", f.reason)
	}
}

func TestScanFailureReason(t *testing.T) {
	for _, c := range []struct{ reason, message, want string }{
		{"OOMKilled", "", "OOMKilled"},
		{"Error", "2026-12-09T05:22:18Z\tFATAL\tFatal error\tinit error: DB error: failed to download vulnerability DB\n", "init error: DB error: failed to download vulnerability DB"},
	} {
		if got := scanFailureReason(c.reason, c.message); got != c.want {
			t.Errorf("%q: got %q, want %q", c.reason, got, c.want)
		}
	}
}

// The reason belongs to the image that has no report, found by the object
// Trivy Operator scans: the ReplicaSet, not the Deployment the list shows.
func TestVulnUnscannedImageCarriesScanError(t *testing.T) {
	pods := []corev1.Pod{vulnPod("istio-system", "istiod-5688cf5cb9-abcde", "ReplicaSet", "istiod-5688cf5cb9",
		ctr("discovery", "registry.example/release/pilot:1.30.3"), ctr("other", "registry.example/other:1"))}
	rsOwner := map[string]string{"istio-system/istiod-5688cf5cb9": "istiod"}
	failures := map[string]scanFailure{"scan-vulnerabilityreport-75f8f69b7f|discovery": {reason: "denied"}}

	w := findWorkload(t, firstOf(buildVulnOverview(pods, rsOwner, nil, nil, nil, failures, vulnNow)), "Deployment", "istiod")

	for _, img := range w.Images {
		want := map[string]string{"discovery": "denied", "other": ""}[img.Container]
		if img.ScanError != want {
			t.Errorf("%s: scanError = %q, want %q", img.Container, img.ScanError, want)
		}
	}
}
