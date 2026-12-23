package handler

import (
	"encoding/json"
	"net/http"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
)

// auditRetention is for how many days the Audit Log keeps a day; 0 is for
// ever.
type auditRetention struct {
	Days int `json:"days"`
}

func getAuditRetention(store *audit.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, auditRetention{store.Retention()})
	}
}

func setAuditRetention(store *audit.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var cfg auditRetention
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if cfg.Days != 0 && cfg.Days < audit.MinRetentionDays {
			http.Error(w, "days must be at least 180, or 0 to keep the log for ever", http.StatusBadRequest)
			return
		}
		a := auditOf(r)
		a.turn()
		a.target("", "Audit log")
		a.was(auditRetention{store.Retention()})
		if err := store.SetRetention(cfg.Days); err != nil {
			a.now(auditRetention{store.Retention()})
			writeError(w, http.StatusInternalServerError, "The retention period is in effect and could not be saved: "+err.Error())
			return
		}
		a.now(auditRetention{store.Retention()})
		writeJSON(w, http.StatusOK, cfg)
	}
}
