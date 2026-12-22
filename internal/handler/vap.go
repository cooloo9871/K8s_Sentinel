package handler

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/go-chi/chi/v5"
	"sigs.k8s.io/yaml"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// nameTaken answers a create whose name is already in use, and reports whether
// it did. Creating under a taken name used to replace what was there without a
// word, which for a policy that is refusing things is a rule swapped unseen.
func nameTaken(w http.ResponseWriter, r *http.Request, rawYAML, what string, exists func(name string) bool) bool {
	if chi.URLParam(r, "name") != "" {
		return false // an edit
	}
	var manifest struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	if err := yaml.Unmarshal([]byte(rawYAML), &manifest); err != nil || manifest.Metadata.Name == "" {
		return false // let the store report why the YAML is unusable
	}
	if !exists(manifest.Metadata.Name) {
		return false
	}
	http.Error(w, fmt.Sprintf("%s named %q already exists. Choose another name.", what, manifest.Metadata.Name), http.StatusConflict)
	return true
}

// auditManifest says which cluster-wide object a request is about, by the
// name in the URL or else in the manifest, and gives the object as the cluster
// has it to one side of the entry: was, before the change, or now, after.
func auditManifest(r *http.Request, rawYAML string, get func(name string) (string, error), side func(*auditRec, any)) {
	name := chi.URLParam(r, "name")
	if name == "" {
		var manifest struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		}
		if yaml.Unmarshal([]byte(rawYAML), &manifest) != nil || manifest.Metadata.Name == "" {
			return
		}
		name = manifest.Metadata.Name
	}
	a := auditOf(r)
	a.target("", name)
	if raw, err := get(name); err == nil {
		side(a, audit.Manifest(raw))
	}
}

func listVAP(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		records, err := store.ListVAP(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if sc := scopeOf(r); !sc.cluster() {
			kept := []k8s.VAPRecord{}
			for _, rec := range records {
				if sc.manages(rec.Namespaces) {
					kept = append(kept, rec)
				}
			}
			records = kept
		}
		writeJSON(w, http.StatusOK, records)
	}
}

func getVAP(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		rec, err := store.GetVAP(r.Context(), name)
		if err != nil || !scopeOf(r).manages(rec.Namespaces) {
			http.Error(w, fmt.Sprintf("admission policy %q not found", name), http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, rec)
	}
}

// applied runs after a policy is stored: one that names vulnerabilities needs
// them looked up in the scan results before it can refuse anything.
func applyVAP(store *k8s.Store, applied func()) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RawYAML string `json:"rawYaml"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RawYAML == "" {
			http.Error(w, "rawYaml required", http.StatusBadRequest)
			return
		}
		if !checkManifestName(w, r, body.RawYAML) {
			return
		}
		if nameTaken(w, r, body.RawYAML, "An admission policy", func(name string) bool {
			_, err := store.GetVAP(r.Context(), name)
			return err == nil
		}) {
			return
		}
		if sc := scopeOf(r); !sc.cluster() {
			limited, err := limitPolicy(r.Context(), store, sc, body.RawYAML)
			if err != nil {
				writeRefusal(w, err)
				return
			}
			body.RawYAML = limited
		}
		policy := func(name string) (string, error) {
			rec, err := store.GetVAP(r.Context(), name)
			return rec.RawYAML, err
		}
		auditManifest(r, body.RawYAML, policy, (*auditRec).was)
		if err := store.ApplyVAPRaw(r.Context(), body.RawYAML, claimsFromCtx(r).Username); err != nil {
			auditOf(r).cause(err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		auditManifest(r, body.RawYAML, policy, (*auditRec).now)
		applied()
		writeJSON(w, http.StatusOK, map[string]string{"status": "applied"})
	}
}

func deleteVAP(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		if sc := scopeOf(r); !sc.cluster() {
			if rec, err := store.GetVAP(r.Context(), name); err != nil || !sc.manages(rec.Namespaces) {
				http.Error(w, fmt.Sprintf("admission policy %q is not this account's to delete", name), http.StatusForbidden)
				return
			}
		}
		// A binding left behind would name a policy that is gone and enforce
		// nothing, while the list still shows it.
		bindings, err := store.ListVAPBindings(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for _, b := range bindings {
			if b.PolicyName == name {
				http.Error(w, fmt.Sprintf("admission policy %q is used by binding %q; delete the binding first", name, b.Name), http.StatusConflict)
				return
			}
		}
		auditManifest(r, "", func(string) (string, error) {
			rec, err := store.GetVAP(r.Context(), name)
			return rec.RawYAML, err
		}, (*auditRec).was)
		if err := store.DeleteVAP(r.Context(), name); err != nil {
			auditOf(r).cause(err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listVAPBindings(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		records, err := store.ListVAPBindings(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if sc := scopeOf(r); !sc.cluster() {
			kept := []k8s.VAPBindingRecord{}
			for _, rec := range records {
				if sc.manages(rec.Namespaces) {
					kept = append(kept, rec)
				}
			}
			records = kept
		}
		writeJSON(w, http.StatusOK, records)
	}
}

func getVAPBinding(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		rec, err := store.GetVAPBinding(r.Context(), name)
		if err != nil || !scopeOf(r).manages(rec.Namespaces) {
			http.Error(w, fmt.Sprintf("binding %q not found", name), http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, rec)
	}
}

func applyVAPBinding(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RawYAML string `json:"rawYaml"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RawYAML == "" {
			http.Error(w, "rawYaml required", http.StatusBadRequest)
			return
		}
		if !checkManifestName(w, r, body.RawYAML) {
			return
		}
		if nameTaken(w, r, body.RawYAML, "A binding", func(name string) bool {
			_, err := store.GetVAPBinding(r.Context(), name)
			return err == nil
		}) {
			return
		}
		if sc := scopeOf(r); !sc.cluster() {
			limited, err := limitBinding(r.Context(), store, sc, body.RawYAML)
			if err != nil {
				writeRefusal(w, err)
				return
			}
			body.RawYAML = limited
		}
		binding := func(name string) (string, error) {
			rec, err := store.GetVAPBinding(r.Context(), name)
			return rec.RawYAML, err
		}
		auditManifest(r, body.RawYAML, binding, (*auditRec).was)
		if err := store.ApplyVAPBindingRaw(r.Context(), body.RawYAML, claimsFromCtx(r).Username); err != nil {
			auditOf(r).cause(err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		auditManifest(r, body.RawYAML, binding, (*auditRec).now)
		writeJSON(w, http.StatusOK, map[string]string{"status": "applied"})
	}
}

func deleteVAPBinding(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		if sc := scopeOf(r); !sc.cluster() {
			if rec, err := store.GetVAPBinding(r.Context(), name); err != nil || !sc.manages(rec.Namespaces) {
				http.Error(w, fmt.Sprintf("binding %q is not this account's to delete", name), http.StatusForbidden)
				return
			}
		}
		auditManifest(r, "", func(string) (string, error) {
			rec, err := store.GetVAPBinding(r.Context(), name)
			return rec.RawYAML, err
		}, (*auditRec).was)
		if err := store.DeleteVAPBinding(r.Context(), name); err != nil {
			auditOf(r).cause(err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
