package security

import (
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

func lostEvent(workload, policy, mode string, at time.Time) k8s.TetragonEvent {
	return k8s.TetragonEvent{
		Type: k8s.EventProtectionLost, Function: k8s.EventProtectionLost, Time: at.Format(time.RFC3339Nano),
		Namespace: "shop", Pod: "Deployment/" + workload, PolicyName: policy,
		Lost: &k8s.LostDetail{Kind: "Deployment", Name: workload, PolicyNamespace: "shop", Mode: mode,
			NotSelected: 1, Of: 3, Selector: "tier=web", PodLabels: "tier=frontend", Since: at.Format(time.RFC3339)},
	}
}

// A workload a policy no longer selects is a security event: Critical for a
// policy that protects, Warning for one that only monitors, one row for each
// workload and policy, kept with what it says about the workload.
func TestProtectionLostIsKeptAsASecurityEvent(t *testing.T) {
	path := t.TempDir() + "/events.json"
	s := NewStore(path)
	now := time.Now().UTC()
	s.Add(lostEvent("web", "web-allow", "Protect", now))
	s.Add(lostEvent("api", "web-allow", "Mixed", now))
	s.Add(lostEvent("web", "web-watch", "Monitoring", now))
	s.WaitForFlush()

	for _, store := range []*Store{s, NewStore(path)} {
		got := map[string]string{}
		for _, e := range store.List() {
			if e.Lost == nil {
				t.Fatalf("%s lost what it says about the workload", e.Pod)
			}
			if e.Lost.NotSelected != 1 || e.Lost.Of != 3 || e.Lost.Selector != "tier=web" || e.Lost.PodLabels != "tier=frontend" {
				t.Errorf("%s: %+v", e.Pod, *e.Lost)
			}
			got[e.PolicyName+" "+e.Pod] = e.Severity
		}
		want := map[string]string{
			"web-allow Deployment/web": "critical", "web-allow Deployment/api": "critical", "web-watch Deployment/web": "warning",
		}
		if len(got) != len(want) {
			t.Fatalf("events = %v, want %v", got, want)
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s = %q, want %q", k, got[k], v)
			}
		}
	}
}
