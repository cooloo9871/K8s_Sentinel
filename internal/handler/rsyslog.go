package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/cooloo9871/K8s_Sentinel/internal/delivery"
	"github.com/cooloo9871/K8s_Sentinel/internal/rsyslog"
)

// rsyslogStatus is a config and whether its messages have been reaching its
// server.
type rsyslogStatus struct {
	rsyslog.Config
	Delivery *delivery.Status `json:"delivery,omitempty"`
}

func listRsyslog(store *rsyslog.Store, dispatcher *rsyslog.Dispatcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfgs := store.List()
		out := make([]rsyslogStatus, len(cfgs))
		for i, cfg := range cfgs {
			out[i] = rsyslogStatus{Config: cfg}
			if dispatcher != nil {
				out[i].Delivery = dispatcher.Delivery(cfg.ID)
			}
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func createRsyslog(store *rsyslog.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var cfg rsyslog.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if cfg.Name == "" || cfg.Host == "" {
			http.Error(w, "name and host required", http.StatusBadRequest)
			return
		}
		cfg.ID = fmt.Sprintf("rsyslog-%d", time.Now().UnixMilli())
		if err := store.Create(cfg); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusCreated, cfg)
	}
}

func updateRsyslog(store *rsyslog.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		var cfg rsyslog.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		cfg.ID = id
		if !store.Update(cfg) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	}
}

func deleteRsyslog(store *rsyslog.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		if !store.Delete(id) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func testRsyslog(disp *rsyslog.Dispatcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var cfg rsyslog.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if cfg.Host == "" {
			http.Error(w, "host required", http.StatusBadRequest)
			return
		}
		if cfg.Port == 0 {
			cfg.Port = 514
		}
		if cfg.Protocol == "" {
			cfg.Protocol = "udp"
		}
		if err := disp.TestSend(cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		msg := "TCP test message sent successfully."
		if cfg.Protocol == "udp" {
			msg = "UDP packet sent; delivery unconfirmed (UDP is fire-and-forget)."
		}
		writeJSON(w, http.StatusOK, map[string]string{"message": msg})
	}
}
