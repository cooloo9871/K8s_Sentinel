package handler

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// getMode says how many tracing policies are enforcing, out of how many.
func getMode(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		enforcing, total, err := store.Enforcing(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read policies"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"protect": enforcing, "total": total})
	}
}

// setMode sets every tracing policy to Monitoring. Protect is not accepted
// here: a policy is made to enforce on its own, at /api/policies/{name}/mode.
func setMode(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
		if req.Mode != "Monitoring" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Only Monitoring can be set for all policies at once. Set Protect on each policy."})
			return
		}
		auditOf(r).turn()
		// Which policies this changes: the ones that were not in Monitoring.
		was, now := map[string]string{}, map[string]string{}
		if records, err := store.List(r.Context()); err == nil {
			for _, p := range records {
				if p.Mode == req.Mode {
					continue
				}
				key := p.Name
				if p.Namespace != "" {
					key = p.Namespace + "/" + p.Name
				}
				was[key], now[key] = p.Mode, req.Mode
			}
		}
		left, err := store.StopEnforcing(r.Context())
		if err != nil {
			// The others were switched all the same: the entry lists those,
			// and the answer says what is still in force.
			if records, lerr := store.List(r.Context()); lerr == nil {
				for _, p := range records {
					if p.Mode != req.Mode {
						key := p.Name
						if p.Namespace != "" {
							key = p.Namespace + "/" + p.Name
						}
						delete(was, key)
						delete(now, key)
					}
				}
				auditOf(r).names()
				auditOf(r).was(was)
				auditOf(r).now(now)
				auditOf(r).didPartOf()
			}
			// By name when the names are known; else what the cluster said,
			// which the entry does not quote.
			var still *k8s.ErrStillEnforcing
			if !errors.As(err, &still) {
				auditOf(r).cause(err)
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Not every policy was set to Monitoring. " + err.Error()})
			return
		}
		// The fields are policy names: one called detect-secret-access is not
		// a secret.
		// A temporary policy that could not be removed was set to Monitoring
		// instead, and is a policy in the list from now on: said like the rest.
		for _, key := range left {
			was[key], now[key] = "Protect", req.Mode
		}
		auditOf(r).names()
		auditOf(r).was(was)
		auditOf(r).now(now)
		writeJSON(w, http.StatusOK, map[string]any{"mode": req.Mode, "left": left})
	}
}
