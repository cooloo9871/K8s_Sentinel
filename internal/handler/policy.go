package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/yaml"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/policy"
)

type createPolicyRequest struct {
	Source  string                  `json:"source"` // "form" or "yaml"
	Form    *policy.PolicyFormInput `json:"form,omitempty"`
	Action  string                  `json:"action,omitempty"` // "Post" or "Sigkill"
	RawYAML string                  `json:"rawYaml,omitempty"`
	// The version the editor read the policy at. Without it, and with none in
	// the manifest, an edit is taken whatever was changed meanwhile.
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

func listPolicies(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// What a list left open asks for by itself: only the numbers of pods,
		// which change without anyone changing a policy.
		if r.URL.Query().Get("only") == "pods" {
			counts, age, err := store.PodCounts(r.Context())
			if err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "failed to count pods"})
				return
			}
			counts = store.WithBlocked(store.WithLost(inScope(scopeOf(r), counts, func(c k8s.PodCount) string { return c.Namespace })))
			writeJSON(w, http.StatusOK, map[string]any{"age": age.Milliseconds(), "counts": counts})
			return
		}
		records, err := store.List(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list policies"})
			return
		}
		if records == nil {
			records = []k8s.PolicyRecord{}
		}
		// Before the account's namespaces are picked out: what is asked of the
		// agents is asked for every policy, whoever reads the list.
		store.MarkInactive(r.Context(), records)
		records = inScope(scopeOf(r), records, func(p k8s.PolicyRecord) string { return p.Namespace })
		store.MarkBlocked(records)
		store.MarkChanging(records)
		if !can(r, auth.AreaTracing, auth.LevelManage) {
			withoutOffers(records)
		}
		store.MarkOwnLog(records)
		// After the account's namespaces are picked out: a number is only
		// worked out for a policy the account may see.
		store.MarkSelected(r.Context(), records)
		store.MarkLost(records)
		writeJSON(w, http.StatusOK, records)
	}
}

func getPolicy(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		namespace := r.URL.Query().Get("namespace")
		if refuseOutside(w, r, namespace) {
			return
		}

		record, err := store.Get(r.Context(), name, namespace)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
			return
		}
		writeJSON(w, http.StatusOK, record)
	}
}

// auditPolicy says which tracing policy a request is about, and gives the
// policy as the cluster has it to one side of the entry: was, before the
// change, or now, after.
func auditPolicy(r *http.Request, store *k8s.Store, namespace, name string, before bool) {
	a := auditOf(r)
	a.target(namespace, name)
	rec, err := store.Get(r.Context(), name, namespace)
	a.read(before, rec.RawYAML, err)
}

func createPolicy(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createPolicyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}

		if refuseOutside(w, r, policyNamespace(req)) {
			return
		}
		createdBy := claimsFromCtx(r).Username
		// Creating under a name that is taken used to replace that policy
		// without a word: Behavior Discovery always proposes the same name for
		// a workload, so a second "Create Policy" swapped a tuned, enforcing
		// policy for a new monitoring one.
		if name, ns, ok := newPolicyIdentity(req); ok {
			auditOf(r).target(ns, name)
			if _, err := store.Get(r.Context(), name, ns); err == nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": fmt.Sprintf(
					"a policy named %q already exists; open it to edit it, or choose another name", name)})
				return
			}
		}
		if req.Source == "yaml" {
			if _, err := store.ApplyRaw(r.Context(), req.RawYAML, createdBy, ""); err != nil {
				auditOf(r).cause(err)
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			if name, ns, ok := newPolicyIdentity(req); ok {
				auditPolicy(r, store, ns, name, false)
			}
			writeJSON(w, http.StatusCreated, map[string]string{"status": "created"})
			return
		}

		if req.Form == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "form required"})
			return
		}
		action := req.Action
		if action == "" {
			action = policy.ActionPost
		}
		tp, err := policy.Build(*req.Form, action)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if _, err := store.Apply(r.Context(), tp, createdBy, ""); err != nil {
			if errors.Is(err, k8s.ErrReserved) {
				auditOf(r).cause(err)
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to apply policy"})
			return
		}
		auditPolicy(r, store, req.Form.Namespace, req.Form.Name, false)
		writeJSON(w, http.StatusCreated, map[string]string{"status": "created"})
	}
}

func updatePolicy(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createPolicyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}

		// The URL says which policy is being edited; the namespace it opened
		// from rides in the query ("" for a cluster-scoped one). A manifest or
		// form that renames the policy, moves it, or switches it between
		// TracingPolicy and TracingPolicyNamespaced would create a copy and
		// leave the original in place — while the UI said the edit was saved.
		urlName := chi.URLParam(r, "name")
		wantNs, nsPinned := "", false
		if v, ok := r.URL.Query()["namespace"]; ok {
			nsPinned = true
			if len(v) > 0 {
				wantNs = v[0]
			}
		}

		// Both where it is said to be and where the body would put it.
		if refuseOutside(w, r, wantNs) || refuseOutside(w, r, policyNamespace(req)) {
			return
		}

		// Where the policy is: as the URL says, or for a caller that does not
		// say, as the body does.
		ns := wantNs
		if !nsPinned {
			ns = policyNamespace(req)
		}
		auditOf(r).target(ns, urlName)

		// The editor's name rides along so a policy created before the
		// created-by annotation existed gets adopted on its first save here —
		// the store never overwrites an author that is already recorded.
		editor := usernameFromCtx(r)

		if req.Source == "yaml" {
			if !checkManifestName(w, r, req.RawYAML) {
				return
			}
			var manifest struct {
				Kind     string `json:"kind"`
				Metadata struct {
					Namespace string `json:"namespace"`
				} `json:"metadata"`
			}
			if nsPinned && yaml.Unmarshal([]byte(req.RawYAML), &manifest) == nil {
				if manifest.Kind != "" && (manifest.Kind == "TracingPolicyNamespaced") != (wantNs != "") {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf(
						"manifest kind %s does not match the policy being edited; changing it would leave the original in place. Create a new policy instead", manifest.Kind)})
					return
				}
				if manifest.Kind == "TracingPolicyNamespaced" && manifest.Metadata.Namespace != wantNs {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf(
						"manifest is in namespace %q but this edits %q; moving would leave the original in place. Create a new policy instead", manifest.Metadata.Namespace, wantNs)})
					return
				}
			}
			if refuseImageLock(w, r, store, urlName, wantNs) || refuseChanging(w, store, ns, urlName) {
				return
			}
			auditPolicy(r, store, ns, urlName, true)
			changing, err := store.ApplyRaw(r.Context(), req.RawYAML, editor, req.ResourceVersion)
			if err != nil {
				auditOf(r).cause(err)
				if !refusedAsChanging(w, err) {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				}
				return
			}
			answerChange(w, r, store, ns, urlName, changing)
			return
		}

		if req.Form == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "form required"})
			return
		}
		if got := strings.TrimSpace(req.Form.Name); got != "" && got != urlName {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf(
				"form names the policy %q but this edits %q; renaming would leave the original in place. Create a new policy instead", got, urlName)})
			return
		}
		if nsPinned && strings.TrimSpace(req.Form.Namespace) != wantNs {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf(
				"form puts the policy in namespace %q but this edits %q; moving would leave the original in place. Create a new policy instead", req.Form.Namespace, wantNs)})
			return
		}
		action := req.Action
		if action == "" {
			action = policy.ActionPost
		}
		tp, err := policy.Build(*req.Form, action)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if refuseImageLock(w, r, store, urlName, wantNs) || refuseChanging(w, store, ns, urlName) {
			return
		}
		auditPolicy(r, store, ns, urlName, true)
		changing, err := store.Apply(r.Context(), tp, editor, req.ResourceVersion)
		if err != nil {
			auditOf(r).cause(err)
			switch {
			case refusedAsChanging(w, err):
			case errors.Is(err, k8s.ErrReserved):
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			default:
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to apply policy"})
			}
			return
		}
		answerChange(w, r, store, ns, urlName, changing)
	}
}

// refusedAsChanging answers for a change of a policy that is being changed,
// or that was changed since whoever asks read it.
func refusedAsChanging(w http.ResponseWriter, err error) bool {
	if errors.Is(err, k8s.ErrStale) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return true
	}
	var changing *k8s.ErrChanging
	if !errors.As(err, &changing) {
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]string{"error": changing.Error()})
	return true
}

// answerChange answers for an edit that was taken. One that goes on by itself
// is not yet so: the entry gets the policy as it was asked for, how it ends is
// an entry of its own (see BridgeAudit), and the list says how far it is.
func answerChange(w http.ResponseWriter, r *http.Request, store *k8s.Store, namespace, name string, changing bool) {
	if !changing {
		auditPolicy(r, store, namespace, name, false)
		writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
		return
	}
	if raw, ok := store.Asked(r.Context(), name, namespace); ok {
		auditOf(r).now(audit.Manifest(raw))
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "changing"})
}

// applyWithoutBridge makes at once the change of a policy that waits for the
// nodes, or that was not made because they did not load its temporary policy.
func applyWithoutBridge(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		namespace := r.URL.Query().Get("namespace")
		if refuseOutside(w, r, namespace) {
			return
		}
		auditPolicy(r, store, namespace, name, true)
		err := store.ApplyWithoutBridge(r.Context(), name, namespace, usernameFromCtx(r))
		switch {
		case err == nil:
			auditPolicy(r, store, namespace, name, false)
			writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
		case errors.Is(err, k8s.ErrNotChanging), errors.Is(err, k8s.ErrChangedSince):
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		case k8serrors.IsNotFound(err):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
		default:
			auditOf(r).cause(err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
	}
}

// refuseImageLock answers for an edit of a policy whose list Sentinel writes.
func refuseImageLock(w http.ResponseWriter, r *http.Request, store *k8s.Store, name, namespace string) bool {
	rec, err := store.Get(r.Context(), name, namespace)
	if err != nil || rec.ImageLock == "" {
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]string{"error": "this policy's list is read from the workload's images and is not edited; switch its mode, or delete it"})
	return true
}

// refuseChanging answers for a change of a policy that is being changed.
func refuseChanging(w http.ResponseWriter, store *k8s.Store, namespace, name string) bool {
	by, changing := store.Changing(namespace, name)
	if !changing {
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]string{"error": (&k8s.ErrChanging{By: by}).Error()})
	return true
}

func deletePolicy(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		namespace := r.URL.Query().Get("namespace")
		if refuseOutside(w, r, namespace) {
			return
		}

		auditPolicy(r, store, namespace, name, true)
		held, err := store.Delete(r.Context(), name, namespace)
		if err != nil {
			auditOf(r).cause(err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete policy"})
			return
		}
		if held != "" {
			// Asked of the cluster, and not gone: not "deleted".
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "deleting", "held": held})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	}
}

func setPolicyMode(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		namespace := r.URL.Query().Get("namespace")
		if refuseOutside(w, r, namespace) {
			return
		}

		var req struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
		if req.Mode != "Monitoring" && req.Mode != "Protect" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mode must be Monitoring or Protect"})
			return
		}
		a := auditOf(r)
		a.target(namespace, name)
		if rec, err := store.Get(r.Context(), name, namespace); err == nil {
			a.was(map[string]string{"mode": rec.Mode})
		}
		started, err := store.BeginModeSwitch(r.Context(), name, namespace, req.Mode, usernameFromCtx(r))
		if err != nil {
			auditOf(r).cause(err)
			var changing *k8s.ErrChanging
			switch {
			case errors.Is(err, k8s.ErrUnconditional):
				writeJSON(w, http.StatusConflict, map[string]string{"error": "This policy has no conditions, so it matches every call it watches and stays in Monitoring. Protect would kill every process it sees."})
			case errors.As(err, &changing):
				writeJSON(w, http.StatusConflict, map[string]string{"error": changing.Error()})
			default:
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			}
			return
		}
		a.now(map[string]string{"mode": req.Mode})
		if started {
			// Asked for, and not yet so: how it ends is an entry of its own
			// (see BridgeAudit), and the list says how far it is.
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "changing"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
	}
}

func previewPolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Form   policy.PolicyFormInput `json:"form"`
		Action string                 `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	action := req.Action
	if action == "" {
		action = policy.ActionPost
	}
	tp, err := policy.Build(req.Form, action)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	b, err := yaml.Marshal(tp)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "marshal failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"yaml": string(b)})
}

func getClusterCIDR(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, store.GetClusterCIDR(r.Context()))
	}
}

// policyNamespace is the namespace a create or update would write to, as the
// store decides it: the one the form or the manifest names, and "" (the whole
// cluster) when it names none or cannot be read.
func policyNamespace(req createPolicyRequest) string {
	if req.Source != "yaml" {
		if req.Form == nil {
			return ""
		}
		return req.Form.Namespace
	}
	var manifest struct {
		Metadata struct {
			Namespace string `json:"namespace"`
		} `json:"metadata"`
	}
	if yaml.Unmarshal([]byte(req.RawYAML), &manifest) != nil {
		return ""
	}
	return manifest.Metadata.Namespace
}

// newPolicyIdentity is the name and namespace a create request would write to
// ("" for a cluster-scoped policy). False when the request does not say.
func newPolicyIdentity(req createPolicyRequest) (name, namespace string, ok bool) {
	if req.Source != "yaml" {
		if req.Form == nil || req.Form.Name == "" {
			return "", "", false
		}
		return req.Form.Name, req.Form.Namespace, true
	}
	var manifest struct {
		Kind     string `json:"kind"`
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
	}
	if yaml.Unmarshal([]byte(req.RawYAML), &manifest) != nil || manifest.Metadata.Name == "" {
		return "", "", false
	}
	if manifest.Kind != "TracingPolicyNamespaced" {
		return manifest.Metadata.Name, "", true
	}
	return manifest.Metadata.Name, manifest.Metadata.Namespace, true
}

// withoutOffers takes from the rows what only an account that may change a
// policy is offered.
func withoutOffers(records []k8s.PolicyRecord) {
	for i := range records {
		records[i].CanApply, records[i].Offer = false, nil
	}
}
