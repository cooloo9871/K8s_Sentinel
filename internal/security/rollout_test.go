package security

import (
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// A rollout a policy blocks is a Critical security event, kept with what it
// says of the workload, also by a Sentinel started again.
func TestRolloutBlockedIsKeptAsASecurityEvent(t *testing.T) {
	path := t.TempDir() + "/events.json"
	s := NewStore(path)
	now := time.Now().UTC()
	s.Add(k8s.TetragonEvent{
		Type: k8s.EventRolloutBlocked, Function: k8s.EventRolloutBlocked, Time: now.Format(time.RFC3339Nano),
		Namespace: "shop", Pod: "Deployment/web", PolicyName: "web-allow",
		Rollout: &k8s.RolloutDetail{Kind: "Deployment", Name: "web", PolicyNamespace: "shop", Mode: "Protect", Version: "6d5f7c8b9",
			OldImage: "registry.example/shop/web:2.4.0", NewImage: "registry.example/shop/web:2.5.0",
			Stopped: []k8s.StoppedProgram{{Name: "/bin/date", Count: 14}}, Restarting: 2, Serving: 3, Since: now.Format(time.RFC3339)},
	})
	s.WaitForFlush()
	for _, store := range []*Store{s, NewStore(path)} {
		list := store.List()
		if len(list) != 1 {
			t.Fatalf("events = %+v", list)
		}
		e := list[0]
		if e.Severity != "critical" || e.Pod != "Deployment/web" || e.PolicyName != "web-allow" || e.Rollout == nil {
			t.Fatalf("event = %+v", e)
		}
		if r := e.Rollout; r.Version != "6d5f7c8b9" || r.NewImage != "registry.example/shop/web:2.5.0" || len(r.Stopped) != 1 ||
			r.Stopped[0] != (k8s.StoppedProgram{Name: "/bin/date", Count: 14}) || r.Restarting != 2 || r.Serving != 3 {
			t.Errorf("rollout = %+v", *r)
		}
	}
}

// A Sentinel that starts again is told what the stored events say: the
// rollouts that were reported, so that none is reported twice.
func TestStoredEventsAreRecalledForRollouts(t *testing.T) {
	s := NewStore(t.TempDir() + "/events.json")
	now := time.Now().UTC()
	s.Add(k8s.TetragonEvent{
		Type: k8s.EventRolloutBlocked, Function: k8s.EventRolloutBlocked, Time: now.Format(time.RFC3339Nano),
		Namespace: "shop", Pod: "Deployment/web", PolicyName: "web-allow",
		Rollout: &k8s.RolloutDetail{Kind: "Deployment", Name: "web", PolicyNamespace: "shop", Mode: "Protect", Version: "6d5f7c8b9",
			Stopped: []k8s.StoppedProgram{{Name: "/bin/date", Count: 1}}, Restarting: 1, Since: now.Format(time.RFC3339)},
	})
	s.Add(k8s.TetragonEvent{Type: "kprobe", Function: "security_bprm_check", Action: "monitor", Time: now.Format(time.RFC3339Nano),
		Namespace: "shop", Pod: "web-1", Binary: "/bin/ls", PolicyName: "web-watch"})
	s.WaitForFlush()
	store := k8s.NewStore(nil, nil, nil, "")
	s.Recall(store)
	got := store.RolloutsBlocked()
	if len(got) != 1 || got[0].Policy != "web-allow" || got[0].PolicyNamespace != "shop" || got[0].Namespace != "shop" || got[0].Name != "web" || got[0].Version != "6d5f7c8b9" {
		t.Errorf("recalled = %+v", got)
	}
}

// A policy of the whole cluster that blocks workloads of one name in two
// namespaces at one look raises two events, each one of its own in a list.
func TestRolloutsOfOneLookAreToldApart(t *testing.T) {
	s := NewStore(t.TempDir() + "/events.json")
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, namespace := range []string{"shop", "data"} {
		s.Add(k8s.TetragonEvent{Type: k8s.EventRolloutBlocked, Function: k8s.EventRolloutBlocked, Time: now,
			Namespace: namespace, Pod: "Deployment/web", PolicyName: "all",
			Rollout: &k8s.RolloutDetail{Kind: "Deployment", Name: "web", Mode: "Protect", Version: "6d5f7c8b9"}})
	}
	if list := s.List(); len(list) != 2 || list[0].ID == list[1].ID {
		t.Errorf("events = %+v", list)
	}
}
