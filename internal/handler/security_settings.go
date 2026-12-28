package handler

import (
	"encoding/json"
	"net/http"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
)

func getSecurityRetention(store *security.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, store.GetRetention())
	}
}

func setSecurityRetention(store *security.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var cfg security.RetentionConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if cfg.MaxWarnings < 1 || cfg.MaxWarnings > 5000 {
			http.Error(w, "maxWarnings must be 1–5000", http.StatusBadRequest)
			return
		}
		if cfg.MaxCriticals < 1 || cfg.MaxCriticals > 2000 {
			http.Error(w, "maxCriticals must be 1–2000", http.StatusBadRequest)
			return
		}
		if cfg.TTLDays < 1 || cfg.TTLDays > 90 {
			http.Error(w, "ttlDays must be 1–90", http.StatusBadRequest)
			return
		}
		a := auditOf(r)
		a.turn()
		a.target("", "Security events")
		a.was(store.GetRetention())
		store.SetRetention(cfg)
		a.now(store.GetRetention())
		writeJSON(w, http.StatusOK, cfg) // echo back validated cfg directly
	}
}

func getAdmissionRetention(store *admission.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, store.GetRetention())
	}
}

func setAdmissionRetention(store *admission.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			admission.RetentionConfig
			MaxEvents int `json:"maxEvents"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		cfg := body.RetentionConfig
		// Up to v0.98.0 there was one number, maxEvents: it is each severity's.
		if cfg.MaxWarnings == 0 && cfg.MaxCriticals == 0 {
			cfg.MaxWarnings, cfg.MaxCriticals = body.MaxEvents, body.MaxEvents
		}
		if cfg.MaxWarnings < 1 || cfg.MaxWarnings > admission.MaxPerSeverity {
			writeError(w, http.StatusBadRequest, "maxWarnings must be 1–5000")
			return
		}
		if cfg.MaxCriticals < 1 || cfg.MaxCriticals > admission.MaxPerSeverity {
			writeError(w, http.StatusBadRequest, "maxCriticals must be 1–5000")
			return
		}
		if cfg.TTLDays < 1 || cfg.TTLDays > 365 {
			writeError(w, http.StatusBadRequest, "ttlDays must be 1–365")
			return
		}
		a := auditOf(r)
		a.turn()
		a.target("", "Admission events")
		a.was(store.GetRetention())
		store.SetRetention(cfg)
		a.now(store.GetRetention())
		writeJSON(w, http.StatusOK, cfg)
	}
}
