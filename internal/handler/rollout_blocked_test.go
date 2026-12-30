package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// blockRollouts gives web in both namespaces a second version, whose one pod
// (web-1) is killed by web-allow as it starts.
func (s *lostServer) blockRollouts() {
	s.mu.Lock()
	for i, p := range s.pods {
		p = p.DeepCopy()
		p.Labels["controller-revision-hash"] = "web-1"
		if p.Name == "web-1" {
			p.Labels["controller-revision-hash"] = "web-2"
			p.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
			p.Status.ContainerStatuses[0].LastTerminationState = corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
				ExitCode: 137, StartedAt: metav1.NewTime(s.now.Add(-2 * time.Second)), FinishedAt: metav1.NewTime(s.now)}}
		}
		s.pods[i] = p
	}
	for _, ns := range []string{"team-a", "team-b"} {
		s.sets = append(s.sets, map[string]any{
			"metadata": map[string]any{"namespace": ns, "name": "web", "generation": 2},
			"status":   map[string]any{"updateRevision": "web-2"},
		})
	}
	s.mu.Unlock()
	for _, ns := range []string{"team-a", "team-b"} {
		// web-allow kills.
		ri := s.dyn.Resource(lostGVR(ns)).Namespace(ns)
		obj, err := ri.Get(context.Background(), "web-allow", metav1.GetOptions{})
		if err != nil {
			s.t.Fatal(err)
		}
		obj.Object["spec"].(map[string]any)["kprobes"] = []any{map[string]any{"call": "security_bprm_check", "selectors": []any{
			map[string]any{"matchActions": []any{map[string]any{"action": "Sigkill"}}},
		}}}
		if _, err := ri.Update(context.Background(), obj, metav1.UpdateOptions{}); err != nil {
			s.t.Fatal(err)
		}
		s.store.QueueSecurityEvent(k8s.TetragonEvent{Type: "kprobe", Function: "security_bprm_check", Action: "kill",
			Time: s.now.Format(time.RFC3339Nano), Namespace: ns, Pod: "web-1", Container: "app", Binary: "/bin/date", PolicyName: "web-allow"})
	}
	s.look(1)
}

func (s *lostServer) blocked(c *http.Cookie) []string {
	s.t.Helper()
	w := do(s.h, c, http.MethodGet, "/api/rollouts-blocked", "")
	if w.Code != http.StatusOK {
		s.t.Fatalf("rollouts blocked = %d %s", w.Code, w.Body)
	}
	var list []k8s.RolloutBlocked
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		s.t.Fatal(err)
	}
	out := []string{}
	for _, b := range list {
		out = append(out, fmt.Sprintf("%s/%s: %s %s/%s %s ×%d, %d restarting, %d running", b.PolicyNamespace, b.Policy,
			b.Kind, b.Namespace, b.Name, b.Stopped[0].Name, b.Stopped[0].Count, b.Restarting, b.Serving))
	}
	return out
}

// A rollout a policy blocks is a security event, stands in the list of them,
// and is on the policy. An account limited to namespaces is told of the
// workloads of its namespaces.
func TestABlockedRolloutIsListedAndMarked(t *testing.T) {
	s := newLostServer(t)
	s.reported()
	s.blockRollouts()
	// The kills themselves, and one event for each rollout.
	sameStrings(t, "reported", s.reported(), []string{
		"web-allow: team-a StatefulSet/web", "web-allow: team-a web-1", "web-allow: team-b StatefulSet/web", "web-allow: team-b web-1",
	})
	a := "team-a/web-allow: StatefulSet team-a/web /bin/date ×1, 1 restarting, 1 running"
	b := "team-b/web-allow: StatefulSet team-b/web /bin/date ×1, 1 restarting, 1 running"
	sameStrings(t, "the whole cluster", s.blocked(s.whole), []string{a, b})
	sameStrings(t, "somebody who may only look", s.blocked(s.viewer), []string{a, b})
	sameStrings(t, "limited to team-a", s.blocked(s.limited), []string{a})

	for _, path := range []string{"/api/policies", "/api/policies?only=pods"} {
		marks := func(c *http.Cookie) map[string]string {
			w := do(s.h, c, http.MethodGet, path, "")
			if w.Code != http.StatusOK {
				t.Fatalf("%s = %d %s", path, w.Code, w.Body)
			}
			var records []k8s.PolicyRecord
			if path != "/api/policies" {
				var counts struct{ Counts []k8s.PodCount }
				if err := json.Unmarshal(w.Body.Bytes(), &counts); err != nil {
					t.Fatal(err)
				}
				for _, c := range counts.Counts {
					records = append(records, k8s.PolicyRecord{Namespace: c.Namespace, Name: c.Name, Blocks: c.Blocks})
				}
			} else if err := json.Unmarshal(w.Body.Bytes(), &records); err != nil {
				t.Fatal(err)
			}
			out := map[string]string{}
			for _, r := range records {
				out[r.Namespace+"/"+r.Name] = fmt.Sprint(r.Blocks)
			}
			return out
		}
		got := marks(s.whole)
		if got["team-a/web-allow"] != "[{StatefulSet web team-a}]" || got["team-b/web-allow"] != "[{StatefulSet web team-b}]" || got["/every-web"] != "[]" {
			t.Errorf("%s, the whole cluster: %v", path, got)
		}
		got = marks(s.limited)
		if len(got) != 1 || got["team-a/web-allow"] != "[{StatefulSet web team-a}]" {
			t.Errorf("%s, limited to team-a: %v", path, got)
		}
	}

	// Nothing of it is anybody's doing in Sentinel.
	if e := s.lastEntry(); e != nil {
		t.Errorf("an entry in the Audit Log: %+v", e)
	}
}
