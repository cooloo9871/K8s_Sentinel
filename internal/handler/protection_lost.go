package handler

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"sigs.k8s.io/yaml"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/policy"
)

// Workloads a Tracing Policy selected and no longer selects all the running
// pods of: see k8s/coverage.go. Each is a workload's, and an account limited
// to namespaces sees and dismisses those of its namespaces, whatever policy
// lost them.

func listProtectionLost(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, inScope(scopeOf(r), store.ProtectionLost(), func(l k8s.ProtectionLost) string { return l.Namespace }))
	}
}

// dismissProtectionLost makes Sentinel forget that a policy selected a
// workload: the answer to a warning about a move that was meant.
func dismissProtectionLost(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Policy          string `json:"policy"`
			PolicyNamespace string `json:"policyNamespace"`
			Kind            string `json:"kind"`
			Name            string `json:"name"`
			Namespace       string `json:"namespace"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Policy == "" || req.Kind == "" || req.Name == "" || req.Namespace == "" {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		if refuseOutside(w, r, req.Namespace) {
			return
		}
		workload := k8s.LostWorkload{Kind: req.Kind, Name: req.Name, Namespace: req.Namespace}
		a := auditOf(r)
		a.target(req.PolicyNamespace, req.Policy)
		a.as(verbDismiss, "Dismiss protection warning: "+workload.String())
		if !store.DismissProtectionLost(req.PolicyNamespace, req.Policy, workload) {
			writeError(w, http.StatusNotFound, "this warning has ended")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "dismissed"})
	}
}

// specOfRequest is the spec, as JSON, of the policy a save would write.
func specOfRequest(req createPolicyRequest) ([]byte, bool) {
	if req.Source == "yaml" {
		var manifest map[string]any
		if yaml.Unmarshal([]byte(req.RawYAML), &manifest) != nil {
			return nil, false
		}
		return k8s.SpecOf(manifest), true
	}
	if req.Form == nil {
		return nil, false
	}
	action := req.Action
	if action == "" {
		action = policy.ActionPost
	}
	tp, err := policy.Build(*req.Form, action)
	if err != nil {
		return nil, false
	}
	spec, err := json.Marshal(tp.Spec)
	return spec, err == nil
}

// stopsSelecting answers what the editor asks before it saves: the workloads
// the policy selects now and would no longer select. The body is the save's,
// with the policy's name and namespace beside it.
func stopsSelecting(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
			createPolicyRequest
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		if refuseOutside(w, r, req.Namespace) {
			return
		}
		lost := []k8s.LostWorkload{}
		if spec, ok := specOfRequest(req.createPolicyRequest); ok {
			// What cannot be told is not asked about: the save goes on.
			if found, err := store.StopsSelecting(r.Context(), req.Namespace, req.Name, spec); err == nil && found != nil {
				lost = found
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"stopsSelecting": lost})
	}
}

// meantInSentinel stands before the routes that change a Tracing Policy. A
// workload a policy stops selecting because somebody saved the policy that
// way in Sentinel, or deleted it, is not reported as lost: they were asked.
// The entry of such a save says which workloads.
func meantInSentinel(store *k8s.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			route := chi.RouteContext(r.Context()).RoutePattern()
			name, namespace := chi.URLParam(r, "name"), r.URL.Query().Get("namespace")
			var stops []k8s.LostWorkload
			switch r.Method + " " + route {
			case "PUT /api/policies/{name}":
				body, err := io.ReadAll(r.Body)
				if err != nil {
					writeError(w, http.StatusBadRequest, "bad request")
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				var req createPolicyRequest
				if json.Unmarshal(body, &req) == nil {
					if _, pinned := r.URL.Query()["namespace"]; !pinned {
						namespace = policyNamespace(req)
					}
					// Only of a save the account may make: see updatePolicy.
					if spec, ok := specOfRequest(req); ok && scopeOf(r).allows(namespace) && scopeOf(r).allows(policyNamespace(req)) {
						stops, _ = store.StopsSelecting(r.Context(), namespace, name, spec)
					}
				}
				if len(stops) > 0 {
					names := make([]string, len(stops))
					for i, s := range stops {
						names[i] = s.String()
					}
					auditOf(r).as(verbChange, "Update tracing policy. No longer selects: "+strings.Join(names, ", "))
				}
			case "DELETE /api/policies/{name}":
			default:
				next.ServeHTTP(w, r)
				return
			}
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)
			if status := ww.Status(); status != 0 && status >= 300 {
				return
			}
			if r.Method == http.MethodDelete {
				store.MeantToDelete(namespace, name)
				return
			}
			store.MeantToStopSelecting(namespace, name, stops)
		})
	}
}
