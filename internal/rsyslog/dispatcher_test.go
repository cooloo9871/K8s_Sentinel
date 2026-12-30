package rsyslog

import (
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// The syslog type= field says what the rule governs, and SIEM rules key on it.
// This was the fourth divergent copy of the classifier — it forwarded LSM and
// tracepoint events as type=process while the badge, CSV and alerts said
// File/Network/Kernel.
func TestSecurityRuleTypeAgreesWithTheUI(t *testing.T) {
	cases := map[string]string{
		"tcp_connect":              "network",
		"inet_csk_accept":          "network",
		"socket_connect":           "network",
		"cilium-egress-deny":       "network",
		"security_file_permission": "file",
		"security_mmap_file":       "file",
		"file_open":                "file",
		"__x64_sys_execve":         "process",
		"raw_syscalls/sys_enter":   "kernel",
		"bpf":                      "kernel",
		"protection-lost":          "protection-lost",
		"rollout-blocked":          "rollout-blocked",
		// Events with no function predate the hook kinds; keep their label.
		"": "process",
	}
	for fn, want := range cases {
		if got := securityRuleType(fn); got != want {
			t.Errorf("securityRuleType(%q) = %q, want %q", fn, got, want)
		}
	}
}

// A workload a policy no longer selects is forwarded with what a SIEM rule
// would key on: the policy, its mode and how many pods.
func TestTheSyslogLineOfProtectionLost(t *testing.T) {
	got := buildMessage(k8s.TetragonEvent{
		Type: k8s.EventProtectionLost, Function: k8s.EventProtectionLost,
		Namespace: "shop", Pod: "Deployment/web", PolicyName: "web-allow",
		Lost: &k8s.LostDetail{Kind: "Deployment", Name: "web", Mode: "Protect", NotSelected: 1, Of: 3},
	}, "critical")
	want := "severity=CRITICAL type=protection-lost namespace=shop pod=Deployment/web policy=web-allow mode=Protect not_selected=1 running=3"
	if !strings.HasPrefix(got, want) {
		t.Errorf("line = %q, want it to begin %q", got, want)
	}
	got = buildMessage(k8s.TetragonEvent{
		Type: k8s.EventProtectionLost, Function: k8s.EventProtectionLost, Pod: "22 workloads", PolicyName: "all",
		Lost: &k8s.LostDetail{Mode: "Protect", NotSelected: 40, Of: 41, Count: 22, PolicyGone: true},
	}, "critical")
	want = "severity=CRITICAL type=protection-lost namespace= pod= policy=all mode=Protect not_selected=40 running=41 workloads=22"
	if !strings.HasPrefix(got, want) {
		t.Errorf("line = %q, want it to begin %q", got, want)
	}
}

// A rollout a policy blocks is forwarded with the workload, the policy, the
// image and what was stopped.
func TestTheSyslogLineOfRolloutBlocked(t *testing.T) {
	got := buildMessage(k8s.TetragonEvent{
		Type: k8s.EventRolloutBlocked, Function: k8s.EventRolloutBlocked,
		Namespace: "shop", Pod: "Deployment/web", PolicyName: "web-allow",
		Rollout: &k8s.RolloutDetail{Kind: "Deployment", Name: "web", Mode: "Protect", NewImage: "registry.example/shop/web:2.5.0",
			Stopped: []k8s.StoppedProgram{{Name: "/bin/date", Count: 14}, {Name: "/bin/ash", Count: 6}}, Restarting: 2, Serving: 3},
	}, "critical")
	want := "severity=CRITICAL type=rollout-blocked namespace=shop pod=Deployment/web policy=web-allow image=registry.example/shop/web:2.5.0 stopped=/bin/date,/bin/ash restarting=2 running=3"
	if !strings.HasPrefix(got, want) {
		t.Errorf("line = %q, want it to begin %q", got, want)
	}
}
