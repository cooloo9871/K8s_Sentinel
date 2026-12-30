package handler

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

func listQuarantined(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pods, err := store.ListQuarantined(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, inScope(scopeOf(r), pods, func(p k8s.QuarantinedPod) string { return p.Namespace }))
	}
}

func quarantinePod(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Namespace string `json:"namespace"`
			Pod       string `json:"pod"`
			// Keep through rollouts. Absent, as from a script written before
			// there was keep, the pod stays in its Deployment as it always did.
			Keep bool `json:"keep"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "namespace and pod are required")
			return
		}
		if refuseOutside(w, r, body.Namespace) {
			return
		}
		auditOf(r).target(body.Namespace, body.Pod)
		was, now, err := store.Quarantine(r.Context(), body.Namespace, body.Pod, claimsFromCtx(r).Username, body.Keep)
		if err != nil {
			if now.Policy != "" {
				auditOf(r).was(was)
				auditOf(r).now(now)
				auditOf(r).didPartOf()
			}
			auditOf(r).cause(err)
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		auditOf(r).was(was)
		auditOf(r).now(now)
		w.WriteHeader(http.StatusNoContent)
	}
}

func releasePod(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ns, pod := chi.URLParam(r, "namespace"), chi.URLParam(r, "pod")
		if refuseOutside(w, r, ns) {
			return
		}
		auditOf(r).target(ns, pod)
		was, now, err := store.Release(r.Context(), ns, pod)
		if err != nil {
			auditOf(r).cause(err)
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		auditOf(r).was(was)
		auditOf(r).now(now)
		w.WriteHeader(http.StatusNoContent)
	}
}

// keepable answers the quarantine dialog: is keep offered for this pod.
func keepable(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ns, pod := chi.URLParam(r, "namespace"), chi.URLParam(r, "pod")
		if refuseOutside(w, r, ns) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"keepable": store.Keepable(r.Context(), ns, pod)})
	}
}

// keepPod takes a pod that is already quarantined out of its Deployment.
func keepPod(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ns, pod := chi.URLParam(r, "namespace"), chi.URLParam(r, "pod")
		if refuseOutside(w, r, ns) {
			return
		}
		auditOf(r).target(ns, pod)
		was, now, err := store.Keep(r.Context(), ns, pod)
		if err != nil {
			auditOf(r).cause(err)
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		auditOf(r).was(was)
		auditOf(r).now(now)
		w.WriteHeader(http.StatusNoContent)
	}
}
