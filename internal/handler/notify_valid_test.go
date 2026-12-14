package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/cooloo9871/K8s_Sentinel/internal/alert"
	"github.com/cooloo9871/K8s_Sentinel/internal/rsyslog"
)

func TestAnAlertRuleThatCouldNeverSendIsRefused(t *testing.T) {
	good := alert.AlertRule{Name: "a", WebhookURL: "https://hooks.example/x", EventTypes: []string{"security"}, Severities: []string{"critical"}}
	if err := validAlertRule(good); err != nil {
		t.Fatalf("a whole rule was refused: %v", err)
	}
	for name, change := range map[string]func(*alert.AlertRule){
		"no event type":    func(r *alert.AlertRule) { r.EventTypes = nil },
		"no severity":      func(r *alert.AlertRule) { r.Severities = nil },
		"unknown type":     func(r *alert.AlertRule) { r.EventTypes = []string{"audit"} },
		"unknown severity": func(r *alert.AlertRule) { r.Severities = []string{"info"} },
		"not a URL":        func(r *alert.AlertRule) { r.WebhookURL = "not a url" },
		"no host":          func(r *alert.AlertRule) { r.WebhookURL = "https://" },
		"other scheme":     func(r *alert.AlertRule) { r.WebhookURL = "ftp://hooks.example/x" },
		"blank name":       func(r *alert.AlertRule) { r.Name = " " },
	} {
		r := good
		change(&r)
		if validAlertRule(r) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestASyslogConfigThatCouldNeverSendIsRefused(t *testing.T) {
	good := rsyslog.Config{Name: "s", Host: "10.0.0.1", Port: 514, Protocol: "udp", EventTypes: []string{"admission"}, Severities: []string{"warning"}}
	if err := validSyslogConfig(good); err != nil {
		t.Fatalf("a whole config was refused: %v", err)
	}
	defaults := good
	defaults.Port, defaults.Protocol = 0, ""
	if err := validSyslogConfig(defaults); err != nil {
		t.Fatalf("a config that leaves port and protocol to their defaults was refused: %v", err)
	}
	for name, change := range map[string]func(*rsyslog.Config){
		"port too high":  func(c *rsyslog.Config) { c.Port = 99999 },
		"negative port":  func(c *rsyslog.Config) { c.Port = -1 },
		"other protocol": func(c *rsyslog.Config) { c.Protocol = "sctp" },
		"no host":        func(c *rsyslog.Config) { c.Host = "" },
		"no event type":  func(c *rsyslog.Config) { c.EventTypes = nil },
		"no severity":    func(c *rsyslog.Config) { c.Severities = nil },
	} {
		c := good
		change(&c)
		if validSyslogConfig(c) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAPolicyStillBoundIsNotDeleted(t *testing.T) {
	s := vapStore()
	if err := write(t, s, nil, "policy", policyYAML("bound", "")); err != nil {
		t.Fatal(err)
	}
	if err := write(t, s, nil, "binding", bindingYAML("bound-binding", "bound", "")); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Delete("/api/vap/{name}", deleteVAP(s))
	del := func() int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/vap/bound", nil))
		return w.Code
	}
	if got := del(); got != http.StatusConflict {
		t.Fatalf("deleting a bound policy answered %d, want 409", got)
	}
	if _, err := s.GetVAP(t.Context(), "bound"); err != nil {
		t.Fatalf("the bound policy is gone: %v", err)
	}
	if err := s.DeleteVAPBinding(t.Context(), "bound-binding"); err != nil {
		t.Fatal(err)
	}
	if got := del(); got != http.StatusNoContent {
		t.Fatalf("deleting an unbound policy answered %d, want 204", got)
	}
}
