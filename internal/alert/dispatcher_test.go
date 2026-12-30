package alert

import (
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// The label says what the rule governs. Content wins — a decoded destination
// or path is unambiguous — and only process hooks fall back to "Process Rule";
// everything else is a kernel hook, not an execution.
func TestRuleTypeLabelsWhatTheRuleGoverns(t *testing.T) {
	cases := []struct {
		name string
		p    WebhookPayload
		want string
	}{
		{"network by destination", WebhookPayload{NetDest: "10.0.0.5:443"}, "Network Rule"},
		{"file by path", WebhookPayload{FilePath: "/etc/shadow", Function: "file_open"}, "File Rule"},
		{"process by function", WebhookPayload{Function: "__x64_sys_execve"}, "Process Rule"},
		// A raw tracepoint with nothing decoded is not an execution — labelling
		// it "Process Rule" sent readers hunting for one.
		{"tracepoint falls to kernel", WebhookPayload{Function: "raw_syscalls/sys_enter"}, "Kernel Rule"},
		{"undecoded lsm falls to kernel", WebhookPayload{Function: "bpf"}, "Kernel Rule"},
		// Events with no function at all predate the hook kinds; keep their
		// historical label.
		{"no function stays process", WebhookPayload{}, "Process Rule"},
		{"a workload a policy no longer selects", WebhookPayload{Function: k8s.EventProtectionLost, Lost: &k8s.LostDetail{}}, "Protection lost"},
		{"a rollout a policy blocks", WebhookPayload{Function: k8s.EventRolloutBlocked, Rollout: &k8s.RolloutDetail{}}, "Rollout blocked"},
	}
	for _, c := range cases {
		if got := ruleType(c.p); got != c.want {
			t.Errorf("%s: ruleType = %q, want %q", c.name, got, c.want)
		}
	}
}

// The message of a workload a policy no longer selects says which workload,
// how many of its pods, and the selector beside the labels the pods carry.
func TestTheMessageOfProtectionLost(t *testing.T) {
	p := WebhookPayload{
		RuleName: "all", Severity: "critical", Namespace: "shop", Pod: "Deployment/web", PolicyName: "web-allow",
		Function: k8s.EventProtectionLost,
		Lost:     &k8s.LostDetail{Kind: "Deployment", Name: "web", Mode: "Protect", NotSelected: 1, Of: 3, Selector: "tier=web", PodLabels: "tier=frontend"},
	}
	got := buildSlackText(p)
	for _, want := range []string{
		"*Rule:* Protection lost", "*Policy:* `web-allow`", "*Workload:* Deployment `shop/web`",
		"*Not selected:* 1 of 3 pods", "*Selector:* `tier=web`", "*Pod labels:* `tier=frontend`",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the message lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "*Pod:*") || strings.Contains(got, "*Process:*") {
		t.Errorf("the message speaks of a pod or a process:\n%s", got)
	}
	p.Lost.PolicyGone = true
	if got := buildSlackText(p); !strings.Contains(got, "*Policy deleted*") || strings.Contains(got, "*Selector:*") {
		t.Errorf("of a policy that was deleted:\n%s", got)
	}
	// Several workloads at once: counted and named, as far as the event names them.
	p.Pod, p.Namespace = "3 workloads", ""
	p.Lost = &k8s.LostDetail{Mode: "Protect", NotSelected: 5, Of: 6, Count: 3, PolicyGone: true, Workloads: []k8s.LostWorkload{
		{Kind: "StatefulSet", Name: "db", Namespace: "data"}, {Kind: "Deployment", Name: "web", Namespace: "shop"}}}
	got = buildSlackText(p)
	for _, want := range []string{"*Workloads:* 3: StatefulSet data/db, Deployment shop/web, and 1 more", "*Not selected:* 5 of 6 pods", "*Policy deleted*"} {
		if !strings.Contains(got, want) {
			t.Errorf("the message lacks %q:\n%s", want, got)
		}
	}
}

// The message of a rollout a policy blocks says which workload, which image,
// what was stopped and how many pods are left.
func TestTheMessageOfRolloutBlocked(t *testing.T) {
	got := buildSlackText(WebhookPayload{
		RuleName: "all", Severity: "critical", Namespace: "shop", Pod: "Deployment/web", PolicyName: "web-allow",
		Function: k8s.EventRolloutBlocked,
		Rollout: &k8s.RolloutDetail{Kind: "Deployment", Name: "web", Mode: "Protect",
			OldImage: "registry.example/shop/web:2.4.0", NewImage: "registry.example/shop/web:2.5.0",
			Stopped: []k8s.StoppedProgram{{Name: "/bin/date", Count: 14}, {Name: "/bin/ash", Count: 6}}, Restarting: 2, Serving: 3},
	})
	for _, want := range []string{
		"*Rule:* Rollout blocked", "*Policy:* `web-allow`", "*Workload:* Deployment `shop/web`",
		"*Image:* `registry.example/shop/web:2.4.0` → `registry.example/shop/web:2.5.0`",
		"*Killed in new pods:* `/bin/date` ×14, `/bin/ash` ×6", "*New pods:* 2 restarting", "*Old pods:* 3 running",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the message lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "*Pod:*") {
		t.Errorf("the message speaks of a pod:\n%s", got)
	}
}
