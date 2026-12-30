package security

import (
	"strconv"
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

// With the memory of what the policies selected gone, the losses that stand
// are those the stored events tell of: each workload of an event of several,
// and none that somebody dismissed. That is kept with the events.
func TestLossesAreRecalledFromTheEvents(t *testing.T) {
	path := t.TempDir() + "/events.json"
	s := NewStore(path)
	now := time.Now().UTC()
	s.Add(lostEvent("web", "web-allow", "Protect", now.Add(-time.Hour)))
	s.Add(lostEvent("api", "web-allow", "Protect", now.Add(-time.Minute)))
	gone := lostEvent("cart", "cart-allow", "Protect", now)
	gone.Lost.PolicyGone = true
	s.Add(gone)
	s.Add(k8s.TetragonEvent{
		Type: k8s.EventProtectionLost, Function: k8s.EventProtectionLost, Time: now.Format(time.RFC3339Nano), Pod: "2 workloads", PolicyName: "all",
		Lost: &k8s.LostDetail{Mode: "Protect", Count: 2, Since: now.Format(time.RFC3339), Workloads: []k8s.LostWorkload{
			{Kind: "StatefulSet", Name: "db", Namespace: "data"}, {Kind: "Deployment", Name: "web", Namespace: "shop"}}},
	})
	s.LostDismissed("shop", "web-allow", k8s.LostWorkload{Kind: "Deployment", Name: "api", Namespace: "shop"})
	s.LostDismissed("", "all", k8s.LostWorkload{Kind: "StatefulSet", Name: "db", Namespace: "data"})
	s.LostDismissed("", "all", k8s.LostWorkload{Kind: "StatefulSet", Name: "db", Namespace: "data"})
	s.WaitForFlush()
	for _, store := range []*Store{s, NewStore(path)} {
		var got []string
		for _, l := range store.LostRecalled() {
			got = append(got, l.PolicyNamespace+"/"+l.Policy+": "+l.LostWorkload.String()+" since "+l.Since)
		}
		want := []string{
			"/all: Deployment shop/web since " + now.Format(time.RFC3339),
			"shop/web-allow: Deployment shop/web since " + now.Add(-time.Hour).Format(time.RFC3339),
		}
		if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Errorf("recalled %q, want %q", got, want)
		}
	}
}

// A policy that loses workloads in several namespaces at one look raises
// events of one time and policy, and of one name where the workloads are
// named alike or as many: each is an event of its own to whoever lists them.
func TestLostEventsOfOneLookAreToldApart(t *testing.T) {
	s := NewStore(t.TempDir() + "/events.json")
	now := time.Now().UTC()
	for _, namespace := range []string{"shop", "data"} {
		e := lostEvent("web", "all", "Protect", now)
		e.Namespace = namespace
		s.Add(e)
		e.Pod, e.Lost.Count = "2 workloads", 2
		s.Add(e)
	}
	s.WaitForFlush()
	ids := map[string]bool{}
	for _, e := range s.List() {
		ids[e.ID] = true
	}
	if len(s.List()) != 4 || len(ids) != 4 {
		t.Errorf("%d events with %d ids, want 4 and 4", len(s.List()), len(ids))
	}
}

// A policy of the whole cluster that is deleted outside raises an event in
// each namespace at once. Those are Sentinel's own word about a policy, and
// take no place of what was recorded in the cluster: a deleted policy does
// not push the evidence out. They have a limit of their own.
func TestLostEventsPushNoRecordedEventOut(t *testing.T) {
	for _, mode := range []string{"Protect", "Monitoring"} {
		s := NewStore(t.TempDir() + "/events.json")
		old := time.Now().UTC().Add(-time.Hour)
		action := map[string]string{"Protect": "kill", "Monitoring": "monitor"}[mode]
		for i := 0; i < 250; i++ {
			s.Add(k8s.TetragonEvent{Type: "kprobe", Function: "security_bprm_creds_from_file", Action: action, Time: old.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
				Namespace: "shop", Pod: "web-" + strconv.Itoa(i), Binary: "/bin/sh", PolicyName: "web-allow"})
		}
		now := time.Now().UTC()
		for i := 0; i < 400; i++ {
			e := lostEvent("web", "all", mode, now)
			e.Namespace, e.Pod, e.Lost.Count, e.Lost.PolicyNamespace = "team-"+strconv.Itoa(i), "2 workloads", 2, ""
			s.Add(e)
		}
		s.WaitForFlush()
		for _, store := range []*Store{s, NewStore(s.path)} {
			recorded, lost := 0, 0
			list := store.List()
			for _, e := range list {
				if e.Lost == nil {
					recorded++
				} else {
					lost++
				}
			}
			if recorded != 250 || lost != maxOwnEvents {
				t.Errorf("%s: %d recorded events left of 250, %d Protection lost events kept, want %d", mode, recorded, lost, maxOwnEvents)
			}
			// The newest are kept, and stand first.
			if list[0].Namespace != "team-399" || list[0].Lost == nil {
				t.Errorf("%s: the first is %s %s", mode, list[0].Namespace, list[0].Pod)
			}
		}
	}
}

// A policy of the whole cluster and one of a namespace may share a name: when
// both lose the same workload at one look, those are two events.
func TestTwoPoliciesOfOneNameAreTwoEvents(t *testing.T) {
	s := NewStore(t.TempDir() + "/events.json")
	now := time.Now().UTC()
	a := lostEvent("web", "web-allow", "Protect", now)
	b := lostEvent("web", "web-allow", "Protect", now)
	b.Lost.PolicyNamespace = ""
	s.Add(a)
	s.Add(b)
	s.WaitForFlush()
	list := s.List()
	if len(list) != 2 || list[0].ID == list[1].ID || list[0].Count != 1 || list[1].Count != 1 {
		t.Fatalf("events = %+v", list)
	}
	if Fingerprint(a) == Fingerprint(b) {
		t.Error("an alert rule takes the second for a repeat of the first")
	}
}
