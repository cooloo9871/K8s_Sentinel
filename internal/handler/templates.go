package handler

import (
	"encoding/json"
	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"net/http"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/go-chi/chi/v5"
)

// templateArea is the part of the product a category of template belongs
// to, which is the permission that reads and changes it.
var templateArea = map[string]auth.Area{
	k8s.TemplateTracing:   auth.AreaTracing,
	k8s.TemplateNetwork:   auth.AreaNetwork,
	k8s.TemplateAdmission: auth.AreaAdmission,
}

// The routes let through an account that may view, or manage, any one kind of
// policy. Which templates it then sees and changes is decided here, template
// by template.
func listTemplates(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		out := []k8s.CustomTemplate{}
		for _, t := range store.Templates.List() {
			if can(r, templateArea[t.Category], auth.LevelView) {
				out = append(out, t)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"templates": out})
	}
}

// fileTemplate reads the template's category from its manifest, and refuses
// one that is no policy Sentinel makes or that the account may not manage.
func fileTemplate(w http.ResponseWriter, r *http.Request, t *k8s.CustomTemplate) bool {
	t.Category = k8s.TemplateCategory(t.YAML)
	if t.Category == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the YAML must be a TracingPolicy, a network policy, or a ValidatingAdmissionPolicy or its binding"})
		return false
	}
	if !can(r, templateArea[t.Category], auth.LevelManage) {
		writeError(w, http.StatusForbidden, "your role does not manage this kind of policy")
		return false
	}
	return true
}

// auditTemplate is a template as the log records it: its YAML read as the
// manifest it is, so a change to it is named by the field that changed.
func auditTemplate(t k8s.CustomTemplate) any {
	tree := audit.Tree(t).(map[string]any)
	if manifest := audit.Manifest(t.YAML); manifest != nil {
		tree["yaml"] = manifest
	}
	return tree
}

func createTemplate(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var t k8s.CustomTemplate
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
		if t.ID == "" || t.Name == "" || t.YAML == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id, name and yaml are required"})
			return
		}
		if !fileTemplate(w, r, &t) {
			return
		}
		auditOf(r).target("", t.Name)
		auditOf(r).on(t.ID)
		if !store.Templates.Add(t) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "a template with this id already exists"})
			return
		}
		auditOf(r).now(auditTemplate(t))
		writeJSON(w, http.StatusCreated, t)
	}
}

func updateTemplate(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		var t k8s.CustomTemplate
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
		t.ID = id
		auditOf(r).on(id)
		// Both what it is and what it would become are the account's to manage.
		old, found := store.Templates.Get(id)
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "template not found"})
			return
		}
		auditOf(r).target("", old.Name)
		if !can(r, templateArea[old.Category], auth.LevelManage) {
			writeError(w, http.StatusForbidden, "your role does not manage this kind of policy")
			return
		}
		if !fileTemplate(w, r, &t) {
			return
		}
		if !store.Templates.Update(t) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "template not found"})
			return
		}
		auditOf(r).target("", t.Name)
		auditOf(r).was(auditTemplate(old))
		auditOf(r).now(auditTemplate(t))
		writeJSON(w, http.StatusOK, t)
	}
}

func deleteTemplate(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		auditOf(r).on(id)
		old, found := store.Templates.Get(id)
		if found {
			auditOf(r).target("", old.Name)
			auditOf(r).was(auditTemplate(old))
		}
		if found && !can(r, templateArea[old.Category], auth.LevelManage) {
			writeError(w, http.StatusForbidden, "your role does not manage this kind of policy")
			return
		}
		store.Templates.Delete(id)
		w.WriteHeader(http.StatusNoContent)
	}
}
