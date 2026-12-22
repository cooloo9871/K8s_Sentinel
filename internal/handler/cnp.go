package handler

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/go-chi/chi/v5"
	"sigs.k8s.io/yaml"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// policyKind is which family of network policy a request is about; Cilium's
// unless it says Kubernetes'.
func policyKind(r *http.Request) string {
	if r.URL.Query().Get("kind") == k8s.KindKubernetes {
		return k8s.KindKubernetes
	}
	return k8s.KindCilium
}

// manifestKind is the family and scope a manifest kind stands for.
func manifestKind(kind string) (family, scope string) {
	switch kind {
	case "NetworkPolicy":
		return k8s.KindKubernetes, "namespace"
	case "CiliumClusterwideNetworkPolicy":
		return k8s.KindCilium, "cluster"
	}
	return k8s.KindCilium, "namespace"
}

// listCNP returns every network policy plus an availability flag, so the UI can
// distinguish "no policies yet" from "none could be listed", and which
// families there are, so it does not offer one the cluster does not have.
func listCNP(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		records, kinds, err := store.ListCNP(r.Context())
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"available": false,
				"kinds":     kinds,
				"policies":  []k8s.CNPRecord{},
				"message":   err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"available": true,
			"kinds":     kinds,
			"policies":  inScope(scopeOf(r), records, func(p k8s.CNPRecord) string { return p.Namespace }),
		})
	}
}

func getCNP(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		kind := policyKind(r)
		scope := r.URL.Query().Get("scope")
		if scope != "cluster" || kind == k8s.KindKubernetes {
			scope = "namespace"
		}
		ns := r.URL.Query().Get("namespace")
		if scope == "namespace" && ns == "" {
			writeError(w, http.StatusBadRequest, "namespace is required for namespaced policies")
			return
		}
		if scope == "cluster" {
			ns = ""
		}
		if refuseOutside(w, r, ns) {
			return
		}
		rec, err := store.GetCNP(r.Context(), kind, scope, ns, chi.URLParam(r, "name"))
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, rec)
	}
}

// applyCNP creates or updates from raw YAML; the kind in the manifest decides
// whether the policy is Cilium's or Kubernetes', and namespaced or cluster-wide.
func applyCNP(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RawYaml string `json:"rawYaml"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RawYaml == "" {
			writeError(w, http.StatusBadRequest, "rawYaml is required")
			return
		}
		if !checkManifestName(w, r, body.RawYaml) {
			return
		}
		// Renaming is refused above; moving does the same damage sideways, and
		// so does switching the kind. An edit sends the namespace and scope the
		// policy opened from — a manifest saying otherwise would create a copy
		// elsewhere and leave the original in place, while the UI said the edit
		// was saved.
		var manifest struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		parsed := yaml.Unmarshal([]byte(body.RawYaml), &manifest) == nil
		family, scope := manifestKind(manifest.Kind)
		// The policy that isolates quarantined pods is Sentinel's to write. Edited
		// here it could let them all back on the network while every page still
		// called them quarantined, by an account whose role has no say over
		// quarantine; made here under that name it would stand in for the real one.
		if parsed && manifest.Kind == "CiliumClusterwideNetworkPolicy" && manifest.Metadata.Name == k8s.QuarantinePolicyName {
			writeError(w, http.StatusConflict, "this policy is what isolates quarantined pods and is not edited; release them on the Quarantine page instead")
			return
		}
		// An account limited to namespaces writes namespaced policies, in its
		// namespaces. A manifest that cannot be read names none, and is refused.
		if !scopeOf(r).cluster() {
			if !parsed || (manifest.Kind != "CiliumNetworkPolicy" && manifest.Kind != "NetworkPolicy") {
				refuseOutside(w, r, "")
				return
			}
			if refuseOutside(w, r, manifest.Metadata.Namespace) {
				return
			}
		}
		if parsed {
			if want := r.URL.Query().Get("namespace"); want != "" {
				if got := manifest.Metadata.Namespace; got != "" && got != want {
					writeError(w, http.StatusBadRequest, fmt.Sprintf(
						"manifest is in namespace %q but this edits %q; moving would leave the original in place. Create a new policy instead", got, want))
					return
				}
			}
			if want := r.URL.Query().Get("scope"); want != "" && manifest.Kind != "" {
				if family != policyKind(r) || (scope == "cluster") != (want == "cluster") {
					writeError(w, http.StatusBadRequest, fmt.Sprintf(
						"manifest kind %s does not match the policy being edited; changing it would leave the original in place. Create a new policy instead", manifest.Kind))
					return
				}
			}
		}
		named := parsed && manifest.Metadata.Name != ""
		if scope == "cluster" {
			// A namespace written into a cluster-wide policy is not where it is.
			manifest.Metadata.Namespace = ""
		}
		// A create under a name that is taken replaced that policy without a
		// word, which for one that is enforcing is a rule swapped unseen. It is
		// looked for in the policy's turn, so that of two creates sent at once
		// the second finds the first.
		if named && chi.URLParam(r, "name") == "" {
			auditOf(r).target(manifest.Metadata.Namespace, manifest.Metadata.Name)
			if _, err := store.GetCNP(r.Context(), family, scope, manifest.Metadata.Namespace, manifest.Metadata.Name); err == nil {
				writeError(w, http.StatusConflict, fmt.Sprintf(
					"A network policy named %q already exists. Choose another name.", manifest.Metadata.Name))
				return
			}
		}
		if named {
			auditCNP(r, store, family, scope, manifest.Metadata.Namespace, manifest.Metadata.Name, true)
		}
		if err := store.ApplyCNPRaw(r.Context(), body.RawYaml, claimsFromCtx(r).Username); err != nil {
			auditOf(r).cause(err)
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if named {
			auditCNP(r, store, family, scope, manifest.Metadata.Namespace, manifest.Metadata.Name, false)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// auditCNP is auditPolicy for a network policy.
func auditCNP(r *http.Request, store *k8s.Store, family, scope, namespace, name string, before bool) {
	a := auditOf(r)
	a.target(namespace, name)
	rec, err := store.GetCNP(r.Context(), family, scope, namespace, name)
	a.read(before, rec.RawYAML, err)
}

func deleteCNP(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		kind := policyKind(r)
		scope := r.URL.Query().Get("scope")
		if scope != "cluster" || kind == k8s.KindKubernetes {
			scope = "namespace"
		}
		ns := r.URL.Query().Get("namespace")
		if scope == "namespace" && ns == "" {
			writeError(w, http.StatusBadRequest, "namespace is required for namespaced policies")
			return
		}
		if scope == "cluster" {
			ns = ""
		}
		if refuseOutside(w, r, ns) {
			return
		}
		// Deleting it from the policy list would lift every quarantine at once
		// while the pods still carried the label and every page still called
		// them quarantined.
		if scope == "cluster" && chi.URLParam(r, "name") == k8s.QuarantinePolicyName {
			writeError(w, http.StatusConflict, "this policy is what isolates quarantined pods; release them on the Quarantine page instead")
			return
		}
		auditCNP(r, store, kind, scope, ns, chi.URLParam(r, "name"), true)
		if err := store.DeleteCNP(r.Context(), kind, scope, ns, chi.URLParam(r, "name")); err != nil {
			auditOf(r).cause(err)
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
