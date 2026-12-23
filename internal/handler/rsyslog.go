package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/delivery"
	"github.com/cooloo9871/K8s_Sentinel/internal/rsyslog"
)

// rsyslogStatus is a config and whether its messages have been reaching its
// server.
type rsyslogStatus struct {
	rsyslog.Config
	Delivery *delivery.Status `json:"delivery,omitempty"`
	// AuditLog is there when the destination has not taken the Audit Log up
	// to its end.
	AuditLog *rsyslog.AuditState `json:"auditLog,omitempty"`
}

// mayForwardAudit refuses a change to a destination that takes the Audit Log
// from an account that may not read the Audit Log: it would be sent all of
// it. The refusal is written down like any other.
func mayForwardAudit(w http.ResponseWriter, r *http.Request, cfgs ...rsyslog.Config) bool {
	for _, c := range cfgs {
		if c.MatchesEventType(rsyslog.EventAudit) && !can(r, auth.AreaSystem, auth.LevelView) {
			writeError(w, http.StatusForbidden, "this account's role does not allow sending the Audit Log on: it takes System")
			return false
		}
	}
	return true
}

func listRsyslog(store *rsyslog.Store, dispatcher *rsyslog.Dispatcher, forward *rsyslog.AuditForwarder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfgs := store.List()
		out := make([]rsyslogStatus, len(cfgs))
		for i, cfg := range cfgs {
			out[i] = rsyslogStatus{Config: cfg}
			if dispatcher != nil {
				out[i].Delivery = dispatcher.Delivery(cfg.ID)
			}
			out[i].AuditLog = forward.State(cfg.ID)
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// validSyslogTarget refuses an address nothing can be sent to. Port 0 and an
// empty protocol stand for the defaults the store fills in.
func validSyslogTarget(cfg rsyslog.Config) error {
	if strings.TrimSpace(cfg.Host) == "" {
		return fmt.Errorf("host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return fmt.Errorf("port must be 1–65535")
	}
	if cfg.Protocol != "" && cfg.Protocol != "udp" && cfg.Protocol != "tcp" {
		return fmt.Errorf("protocol must be udp or tcp")
	}
	return nil
}

func validSyslogConfig(cfg rsyslog.Config) error {
	if strings.TrimSpace(cfg.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if err := validSyslogTarget(cfg); err != nil {
		return err
	}
	// The Audit Log is sent whole: the severities and the rest are for events.
	var events []string
	for _, t := range cfg.EventTypes {
		if t != rsyslog.EventAudit {
			events = append(events, t)
		}
	}
	if len(events) == 0 && len(cfg.EventTypes) > 0 {
		return nil
	}
	return validFilters(events, cfg.Severities)
}

func createRsyslog(store *rsyslog.Store, forward *rsyslog.AuditForwarder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var cfg rsyslog.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := validSyslogConfig(cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		cfg.ID = fmt.Sprintf("rsyslog-%d", time.Now().UnixMilli())
		auditOf(r).target("", cfg.Name)
		if !mayForwardAudit(w, r, cfg) {
			return
		}
		auditOf(r).on(cfg.ID)
		if cfg.MatchesEventType(rsyslog.EventAudit) {
			forward.Begin(cfg.ID)
		}
		if err := store.Create(cfg); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if saved, found := store.Get(cfg.ID); found {
			auditOf(r).now(saved)
		}
		writeJSON(w, http.StatusCreated, cfg)
	}
}

func updateRsyslog(store *rsyslog.Store, forward *rsyslog.AuditForwarder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		var cfg rsyslog.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := validSyslogConfig(cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		cfg.ID = id
		auditOf(r).on(id)
		auditOf(r).target("", cfg.Name)
		old, found := store.Get(id)
		if !mayForwardAudit(w, r, old, cfg) {
			return
		}
		if found {
			auditOf(r).was(old)
			if cfg.MatchesEventType(rsyslog.EventAudit) {
				forward.Begin(id)
			}
		}
		if !store.Update(cfg) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if saved, found := store.Get(id); found {
			auditOf(r).now(saved)
		}
		writeJSON(w, http.StatusOK, cfg)
	}
}

func deleteRsyslog(store *rsyslog.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		auditOf(r).on(id)
		if old, found := store.Get(id); found {
			auditOf(r).target("", old.Name)
			if !mayForwardAudit(w, r, old) {
				return
			}
			auditOf(r).was(old)
		}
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
		if err := validSyslogTarget(cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if cfg.Port == 0 {
			cfg.Port = 514
		}
		if cfg.Protocol == "" {
			cfg.Protocol = "udp"
		}
		auditOf(r).target("", cfg.Name)
		auditOf(r).now(cfg)
		auditOf(r).reachesOut()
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
