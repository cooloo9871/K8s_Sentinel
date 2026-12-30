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
			// "keep": keep a pod that is quarantined already, and do nothing
			// else. What Keep on the Quarantine list asks: see k8s.Store.Keep.
			Only string `json:"only"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "namespace and pod are required")
			return
		}
		if refuseOutside(w, r, body.Namespace) {
			return
		}
		auditOf(r).target(body.Namespace, body.Pod)
		if body.Only != "" {
			keepOnly(store, w, r, body.Namespace, body.Pod, body.Only)
			return
		}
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
		if !body.Keep {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// The pod is quarantined. Whether it is kept as well is the answer.
		writeJSON(w, http.StatusOK, keepResult{
			Kept: now.NotKept == "", NotKept: now.NotKept, NotApplicable: now.NotKept == k8s.NotADeployments,
		})
	}
}

// keepOnly keeps a pod that is quarantined already. It is the same request as
// a quarantine, so that it is allowed whenever a quarantine is, and its own
// entry in the Audit Log. A pod that is not quarantined is refused and left
// as it is: the row it was asked from was older than somebody's release.
func keepOnly(store *k8s.Store, w http.ResponseWriter, r *http.Request, namespace, pod, only string) {
	if only != "keep" {
		writeError(w, http.StatusBadRequest, `only: "keep" is the one value there is`)
		return
	}
	auditOf(r).as(verbChange, "Keep quarantined pod")
	was, now, not, err := store.Keep(r.Context(), namespace, pod)
	if err != nil {
		auditOf(r).cause(err)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if not != "" {
		writeError(w, http.StatusBadRequest, "not kept: "+not)
		return
	}
	auditOf(r).was(was)
	auditOf(r).now(now)
	writeJSON(w, http.StatusOK, keepResult{Kept: true})
}

// keepResult is what a quarantine with keep answers. NotApplicable is the one
// reason that is no failure: the pod is no Deployment's, so nothing rolls it
// out.
type keepResult struct {
	Kept          bool   `json:"kept"`
	NotKept       string `json:"notKept,omitempty"`
	NotApplicable bool   `json:"notApplicable,omitempty"`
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

// keepable answers the quarantine dialog: is keep offered for this pod. It
// reads one pod and one ReplicaSet, and waits for no list: see bounded.
func keepable(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ns, pod := chi.URLParam(r, "namespace"), chi.URLParam(r, "pod")
		if refuseOutside(w, r, ns) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"keepable": store.Keepable(r.Context(), ns, pod)})
	}
}
