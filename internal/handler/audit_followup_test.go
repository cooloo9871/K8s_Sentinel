package handler

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
)

// The Audit Log's retention period is a setting like the others: only an
// account that manages the system changes it, never to less than 180 days,
// the change is an entry with the value before and after, and it can be made
// on a full volume, where it is what frees room.
func TestTheAuditLogsRetentionPeriod(t *testing.T) {
	s := newAuditServer(t)
	if got := s.get("/api/audit/retention"); !strings.Contains(got, `"days":0`) {
		t.Fatalf("before it is set: %s", got)
	}
	if w, _ := s.as("viewer", http.MethodPut, "/api/audit/retention", map[string]int{"days": 365}); w.Code != http.StatusForbidden {
		t.Errorf("a view-only account sets it: %d", w.Code)
	}
	for _, days := range []int{1, 179, -5} {
		if w, _ := s.as("root", http.MethodPut, "/api/audit/retention", map[string]int{"days": days}); w.Code != http.StatusBadRequest {
			t.Errorf("%d days: %d %s", days, w.Code, w.Body)
		}
	}
	e := s.do(http.MethodPut, "/api/audit/retention", map[string]int{"days": 365})
	s.want(e, kindRetention, verbChange, "", "Audit log", "days: 0 → 365")
	e = s.do(http.MethodPut, "/api/audit/retention", map[string]int{"days": 180})
	s.want(e, kindRetention, verbChange, "", "Audit log", "days: 365 → 180")

	// A day from long ago, and the volume full: the setting is taken, the day
	// goes, and the log says both.
	old := filepath.Join(s.dir, "audit", "2020-01-01.jsonl")
	if err := os.WriteFile(old, []byte(`{"id":"2020-01-01T00:00:00Z-0","time":"2020-01-01T00:00:00Z","user":"root","action":"x","method":"PUT","path":"/","status":200}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s.space.Free = 1 << 20
	if w, _ := s.as("root", http.MethodPut, "/api/settings/session-ttl", map[string]string{"sessionTTL": "1h"}); w.Code != http.StatusInsufficientStorage {
		t.Fatalf("another setting on a full volume: %d", w.Code)
	}
	e = s.do(http.MethodPut, "/api/audit/retention", map[string]int{"days": 200})
	s.want(e, kindRetention, verbChange, "", "Audit log", "days: 180 → 200")
	if _, err := os.Stat(old); err == nil {
		t.Error("the old day is still on file")
	}
	removed := s.log.Page(context.Background(), audit.Query{Kinds: []string{audit.KindLog}}).Entries
	if len(removed) != 1 || removed[0].Action != audit.ActionExpired || removed[0].Name != "2020-01-01" {
		t.Errorf("the log says of the removal: %+v", removed)
	}
}

// A syslog destination can take the Audit Log, alone or beside the events.
func TestASyslogDestinationTakesTheAuditLog(t *testing.T) {
	s := newAuditServer(t)
	cfg := map[string]any{"name": "siem", "host": "192.0.2.5", "port": 514, "protocol": "tcp", "facility": 16, "eventTypes": []string{"audit"}, "enabled": false}
	if w, _ := s.as("root", http.MethodPost, "/api/rsyslog", cfg); w.Code != http.StatusCreated {
		t.Errorf("the Audit Log alone: %d %s", w.Code, w.Body)
	}
	cfg["eventTypes"] = []string{"audit", "security"}
	if w, _ := s.as("root", http.MethodPost, "/api/rsyslog", cfg); w.Code != http.StatusBadRequest {
		t.Errorf("events with no severity: %d %s", w.Code, w.Body)
	}
	cfg["severities"] = []string{"critical"}
	if w, _ := s.as("root", http.MethodPost, "/api/rsyslog", cfg); w.Code != http.StatusCreated {
		t.Errorf("the Audit Log and events: %d %s", w.Code, w.Body)
	}
	cfg["eventTypes"] = []string{}
	if w, _ := s.as("root", http.MethodPost, "/api/rsyslog", cfg); w.Code != http.StatusBadRequest {
		t.Errorf("no event type: %d %s", w.Code, w.Body)
	}
	// An alert rule does not: it is for events.
	rule := map[string]any{"name": "r", "webhookURL": s.hook, "eventTypes": []string{"audit"}, "severities": []string{"critical"}}
	if w, _ := s.as("root", http.MethodPost, "/api/alerts", rule); w.Code != http.StatusBadRequest {
		t.Errorf("an alert rule for the Audit Log: %d %s", w.Code, w.Body)
	}
}

// The lab run of v0.96.0. A quarantine and a release say what they changed on
// the pod, and the first quarantine on a cluster says that it made the
// cluster-wide policy.
func TestQuarantineSaysWhatItChanged(t *testing.T) {
	s := newAuditServer(t)
	s.typed.Resources = append(s.typed.Resources, &metav1.APIResourceList{
		GroupVersion: "cilium.io/v2", APIResources: []metav1.APIResource{{Name: "ciliumclusterwidenetworkpolicies"}},
	})
	for _, name := range []string{"web-1", "web-2"} {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop"}}
		if _, err := s.typed.CoreV1().Pods("shop").Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	frozen := time.Now()
	e := s.do(http.MethodPost, "/api/quarantine", map[string]string{"namespace": "shop", "pod": "web-1"})
	s.want(e, kindPod, verbQuarantine, "shop", "web-1",
		"label: ∅ → sentinel.io/quarantine=true",
		"quarantinedBy: ∅ → root",
		"policy: ∅ → CiliumClusterwideNetworkPolicy sentinel-quarantine")
	at := ""
	for _, c := range e.Changes {
		if c.Path == "quarantinedAt" && c.After != nil {
			at = *c.After
		}
	}
	if when, err := time.Parse(time.RFC3339, at); err != nil || when.Before(frozen.Add(-time.Minute)) {
		t.Errorf("when it was quarantined: %q", at)
	}
	// The policy is there now: the second quarantine did not make it.
	e = s.do(http.MethodPost, "/api/quarantine", map[string]string{"namespace": "shop", "pod": "web-2"})
	s.want(e, kindPod, verbQuarantine, "shop", "web-2", "label: ∅ → sentinel.io/quarantine=true")
	for _, c := range e.Changes {
		if c.Path == "policy" {
			t.Errorf("the second quarantine says of the policy: %+v", changes(e))
		}
	}
	e = s.do(http.MethodDelete, "/api/quarantine/shop/web-1", nil)
	s.want(e, kindPod, verbRelease, "shop", "web-1",
		"label: sentinel.io/quarantine=true → ∅",
		"quarantinedBy: root → ∅",
		"quarantinedAt: "+at+" → ∅")
}
