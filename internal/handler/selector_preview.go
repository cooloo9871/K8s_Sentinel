package handler

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/policy"
)

// selectorPreview answers "which pods would this selector govern" for the
// policy forms, so a selector that matches nothing (or everything) is caught
// before Apply rather than after the policy silently governs the wrong set.
func selectorPreview(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Namespace   string            `json:"namespace"`
			MatchLabels map[string]string `json:"matchLabels"`
			// Set by the Tracing Policy form, with the containers it names:
			// the answer is then the pods that policy would select, worked
			// out as the policy list counts them.
			Tracing *struct {
				Containers []string `json:"containers"`
			} `json:"tracing"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		// No namespace is every namespace.
		if refuseOutside(w, r, req.Namespace) {
			return
		}
		if req.Tracing != nil {
			var spec policy.TracingPolicySpec
			spec.PodSelector, spec.ContainerSelector = policy.Selectors(policy.PolicyFormInput{
				PodSelector: req.MatchLabels, Containers: req.Tracing.Containers,
			})
			raw, err := json.Marshal(spec)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			selected, err := store.PodsSelectedBy(r.Context(), req.Namespace, raw)
			if errors.Is(err, k8s.ErrInvalidSelector) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, selected)
			return
		}
		total, pods, containers, err := store.SelectPods(r.Context(), req.Namespace, req.MatchLabels)
		if errors.Is(err, k8s.ErrInvalidSelector) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"total": total, "pods": pods, "containers": containers})
	}
}
