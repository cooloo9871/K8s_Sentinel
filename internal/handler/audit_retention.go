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
		// days has to be there: a body without it is not a wish to keep the
		// log for ever.
		var body struct {
			Days *int `json:"days"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Days == nil {
			http.Error(w, "days is required: 180 or more, or 0 to keep the log for ever", http.StatusBadRequest)
			return
		}
		cfg := auditRetention{*body.Days}
		if cfg.Days != 0 && cfg.Days < audit.MinRetentionDays {
			http.Error(w, "The log is kept for 180 days or more, or for ever.", http.StatusBadRequest)
			return
		}
		a := auditOf(r)
		a.turn()
		a.target("", "Audit log")
		a.was(auditRetention{store.Retention()})
		if err := store.SetRetention(cfg.Days, claimsFromCtx(r).Username); err != nil {
			a.now(auditRetention{store.Retention()})
			writeError(w, http.StatusInternalServerError, "The retention period could not be saved, and is as it was: "+err.Error())
			return
		}
		a.now(auditRetention{store.Retention()})
		writeJSON(w, http.StatusOK, cfg)
	}
}
