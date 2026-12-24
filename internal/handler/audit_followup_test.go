package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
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
	// A body that does not say is not a wish to keep the log for ever.
	if w, _ := s.as("root", http.MethodPut, "/api/audit/retention", map[string]int{}); w.Code != http.StatusBadRequest {
		t.Errorf("no days: %d %s", w.Code, w.Body)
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
	if whole, _ := s.log.Get(removed[0].ID); !strings.Contains(strings.Join(changes(&whole), "\n"), "setBy: ∅ → root") {
		t.Errorf("the removal does not say whose setting it was: %v", changes(&whole))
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

// The review of the forwarding. An account that manages the notifications and
// may not read the Audit Log could point a destination at itself and be sent
// all of it.
func TestOnlyWhoMayReadTheAuditLogSendsItOn(t *testing.T) {
	s := newAuditServer(t)
	s.do(http.MethodPost, "/api/roles", map[string]any{"name": "notify", "permissions": map[string]string{"notifications": "manage"}})
	if err := s.users.Create("nt1", "longenough", auth.Role("notify"), nil); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{"name": "mine", "host": "192.0.2.5", "port": 514, "protocol": "tcp", "facility": 16, "eventTypes": []string{"audit"}, "enabled": false}
	w, e := s.as("nt1", http.MethodPost, "/api/rsyslog", cfg)
	if w.Code != http.StatusForbidden || e == nil || e.Status != http.StatusForbidden || e.User != "nt1" || e.Name != "mine" {
		t.Fatalf("it makes a destination for the Audit Log: %d %s, entry %+v", w.Code, w.Body, e)
	}
	// What it could do before, it can do still.
	cfg["eventTypes"], cfg["severities"] = []string{"security"}, []string{"critical"}
	w, _ = s.as("nt1", http.MethodPost, "/api/rsyslog", cfg)
	if w.Code != http.StatusCreated {
		t.Fatalf("a destination for events: %d %s", w.Code, w.Body)
	}
	var own struct{ ID string }
	json.Unmarshal(w.Body.Bytes(), &own)
	cfg["eventTypes"] = []string{"security", "audit"}
	if w, e := s.as("nt1", http.MethodPut, "/api/rsyslog/"+own.ID, cfg); w.Code != http.StatusForbidden || e == nil {
		t.Errorf("it adds the Audit Log to its destination: %d, entry %+v", w.Code, e)
	}
	// Nor does it turn one that takes the Audit Log to itself, or end it.
	cfg["name"] = "siem"
	w, _ = s.as("root", http.MethodPost, "/api/rsyslog", cfg)
	var siem struct{ ID string }
	json.Unmarshal(w.Body.Bytes(), &siem)
	cfg["host"], cfg["eventTypes"] = "192.0.2.66", []string{"security"}
	if w, e := s.as("nt1", http.MethodPut, "/api/rsyslog/"+siem.ID, cfg); w.Code != http.StatusForbidden || e == nil {
		t.Errorf("it changes a destination that takes the Audit Log: %d, entry %+v", w.Code, e)
	}
	if w, e := s.as("nt1", http.MethodDelete, "/api/rsyslog/"+siem.ID, nil); w.Code != http.StatusForbidden || e == nil {
		t.Errorf("it deletes a destination that takes the Audit Log: %d, entry %+v", w.Code, e)
	}
	if w, _ := s.as("root", http.MethodDelete, "/api/rsyslog/"+siem.ID, nil); w.Code != http.StatusNoContent {
		t.Errorf("an administrator deletes it: %d", w.Code)
	}
}

// A quarantine that made the cluster-wide policy and then failed, as for a
// pod that is gone, left the policy with no entry saying it was made.
func TestAQuarantineThatFailsSaysItMadeThePolicy(t *testing.T) {
	s := newAuditServer(t)
	s.typed.Resources = append(s.typed.Resources, &metav1.APIResourceList{
		GroupVersion: "cilium.io/v2", APIResources: []metav1.APIResource{{Name: "ciliumclusterwidenetworkpolicies"}},
	})
	w, e := s.as("root", http.MethodPost, "/api/quarantine", map[string]string{"namespace": "shop", "pod": "gone"})
	if w.Code != http.StatusBadRequest || e == nil || e.Status != http.StatusBadRequest {
		t.Fatalf("a pod that is not there: %d, entry %+v", w.Code, e)
	}
	if got := changes(e); len(got) != 1 || got[0] != "policy: ∅ → CiliumClusterwideNetworkPolicy sentinel-quarantine" {
		t.Errorf("the entry says of the policy: %v", got)
	}
	// The second time the policy is there, and nothing was made.
	_, e = s.as("root", http.MethodPost, "/api/quarantine", map[string]string{"namespace": "shop", "pod": "gone"})
	if e == nil || len(e.Changes) != 0 {
		t.Errorf("the second failure: %+v", e)
	}
}
