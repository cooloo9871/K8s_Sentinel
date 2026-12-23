package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/cooloo9871/K8s_Sentinel/internal/alert"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/delivery"
)

// alertRuleStatus is a rule and whether its alerts have been reaching its
// webhook.
type alertRuleStatus struct {
	alert.AlertRule
	Delivery *delivery.Status `json:"delivery,omitempty"`
}

func listAlerts(store *alert.Store, dispatcher *alert.Dispatcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rules := store.List()
		// A webhook URL is a credential: whoever holds it can post to the
		// channel. Only an account that can edit it is shown it.
		if !can(r, auth.AreaNotifications, auth.LevelManage) {
			for i := range rules {
				rules[i].WebhookURL = alert.RedactURL(rules[i].WebhookURL)
			}
		}
		out := make([]alertRuleStatus, len(rules))
		for i, rule := range rules {
			out[i] = alertRuleStatus{AlertRule: rule}
			if dispatcher != nil {
				out[i].Delivery = dispatcher.Delivery(rule.ID)
			}
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// validWebhookURL refuses what could never be posted to.
func validWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("webhook URL must start with http:// or https:// and name a host")
	}
	return nil
}

// validAlertRule refuses a rule that could never send anything: a rule matches
// only the event types and severities it lists, so an empty list matches none.
func validAlertRule(rule alert.AlertRule) error {
	if strings.TrimSpace(rule.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if err := validWebhookURL(rule.WebhookURL); err != nil {
		return err
	}
	return validFilters(rule.EventTypes, rule.Severities)
}

func validFilters(eventTypes, severities []string) error {
	for _, t := range eventTypes {
		if t != "security" && t != "admission" {
			return fmt.Errorf("unknown event type %q", t)
		}
	}
	for _, s := range severities {
		if s != "warning" && s != "critical" {
			return fmt.Errorf("unknown severity %q", s)
		}
	}
	if len(eventTypes) == 0 {
		return fmt.Errorf("choose at least one event type")
	}
	if len(severities) == 0 {
		return fmt.Errorf("choose at least one severity")
	}
	return nil
}

func createAlert(store *alert.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var rule alert.AlertRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := validAlertRule(rule); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rule.ID = fmt.Sprintf("alert-%d", time.Now().UnixMilli())
		auditOf(r).target("", rule.Name)
		auditOf(r).on(rule.ID)
		if err := store.Create(rule); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		auditOf(r).now(rule)
		writeJSON(w, http.StatusCreated, rule)
	}
}

func updateAlert(store *alert.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		var rule alert.AlertRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := validAlertRule(rule); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rule.ID = id
		auditOf(r).on(id)
		if old, found := store.Get(id); found {
			auditOf(r).was(old)
		}
		auditOf(r).target("", rule.Name)
		if !store.Update(rule) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		auditOf(r).now(rule)
		writeJSON(w, http.StatusOK, rule)
	}
}

func deleteAlert(store *alert.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		auditOf(r).on(id)
		if old, found := store.Get(id); found {
			auditOf(r).target("", old.Name)
			auditOf(r).was(old)
		}
		if !store.Delete(id) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func testAlert(disp *alert.Dispatcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			WebhookURL string `json:"webhookURL"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.WebhookURL == "" {
			http.Error(w, "webhookURL required", http.StatusBadRequest)
			return
		}
		if err := validWebhookURL(body.WebhookURL); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		auditOf(r).now(body)
		auditOf(r).reachesOut()
		if err := disp.SendTest(body.WebhookURL); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
