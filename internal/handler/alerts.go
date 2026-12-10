package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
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

func createAlert(store *alert.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var rule alert.AlertRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if rule.Name == "" || rule.WebhookURL == "" {
			http.Error(w, "name and webhookURL required", http.StatusBadRequest)
			return
		}
		rule.ID = fmt.Sprintf("alert-%d", time.Now().UnixMilli())
		if err := store.Create(rule); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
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
		rule.ID = id
		if !store.Update(rule) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, rule)
	}
}

func deleteAlert(store *alert.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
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
		if err := disp.SendTest(body.WebhookURL); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
