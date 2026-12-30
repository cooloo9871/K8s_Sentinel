package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/cooloo9871/K8s_Sentinel/internal/imagesig"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// Signed Images policies and their bindings: see internal/k8s/imagesig.go.
// They are written and limited as admission policies are (vap.go,
// vap_scope.go), and are checked here first, because what the cluster would
// drop without a word must be refused with one: a field of a later version
// that says an image is refused, while nothing refuses it.

// imageSigFailed answers for the cluster. A cluster without the kinds is told
// what it needs, with a status that is not the request's fault.
func imageSigFailed(w http.ResponseWriter, err error, status int) {
	if errors.Is(err, k8s.ErrImageSignatureKinds) {
		status = http.StatusServiceUnavailable
	}
	http.Error(w, err.Error(), status)
}

// onlyFields refuses what is in a map beyond the fields named.
func onlyFields(m map[string]any, where string, allowed ...string) error {
	for field := range m {
		known := false
		for _, a := range allowed {
			known = known || a == field
		}
		if !known {
			return refuse(http.StatusBadRequest, "%s.%s is not a field of this version. A Signed Images policy is stored and shown; nothing is admitted or refused by it yet.", where, field)
		}
	}
	return nil
}

func parseImageSig(rawYAML, kind string) (*unstructured.Unstructured, map[string]any, error) {
	// Wherever in the manifest it is: it would be stored in the cluster for
	// anyone who can read the policy. The answer does not repeat it.
	if strings.Contains(rawYAML, "PRIVATE KEY") {
		return nil, nil, refuse(http.StatusBadRequest, "This holds a private key, which is never accepted. Paste the public key (cosign.pub).")
	}
	obj, err := parseManifest(rawYAML, kind)
	if err != nil {
		return nil, nil, err
	}
	if obj.GetAPIVersion() != k8s.ImageSignatureAPIVersion {
		return nil, nil, refuse(http.StatusBadRequest, "apiVersion must be %s", k8s.ImageSignatureAPIVersion)
	}
	spec, _, _ := unstructured.NestedMap(obj.Object, "spec")
	return obj, spec, nil
}

// checkImagePolicy reads a policy and refuses one that could not be used:
// no image, no key, or a key that is not a public key.
func checkImagePolicy(rawYAML string) (*unstructured.Unstructured, error) {
	obj, spec, err := parseImageSig(rawYAML, k8s.ImageSignaturePolicyKind)
	if err != nil {
		return nil, err
	}
	if err := onlyFields(spec, "spec", "images", "keys"); err != nil {
		return nil, err
	}
	images, _ := spec["images"].([]any)
	if len(images) == 0 {
		return nil, refuse(http.StatusBadRequest, "spec.images: name at least one image, such as registry.example.com/team/*")
	}
	for i, v := range images {
		image, _ := v.(string)
		if _, err := imagesig.ParsePattern(image); err != nil {
			return nil, refuse(http.StatusBadRequest, "spec.images[%d]: %v", i, err)
		}
	}
	keys, _ := spec["keys"].([]any)
	if len(keys) == 0 {
		return nil, refuse(http.StatusBadRequest, "spec.keys: give at least one public key")
	}
	names, fingerprints := map[string]bool{}, map[string]string{}
	for i, v := range keys {
		key, _ := v.(map[string]any)
		if err := onlyFields(key, fmt.Sprintf("spec.keys[%d]", i), "name", "publicKey"); err != nil {
			return nil, err
		}
		name, _ := key["name"].(string)
		if name == "" {
			return nil, refuse(http.StatusBadRequest, "spec.keys[%d].name is required", i)
		}
		if names[name] {
			return nil, refuse(http.StatusBadRequest, "spec.keys: two keys are named %q", name)
		}
		names[name] = true
		text, _ := key["publicKey"].(string)
		fp, err := k8s.PublicKeyFingerprint(text)
		if err != nil {
			return nil, refuse(http.StatusBadRequest, "Key %q %v.", name, err)
		}
		if other, twice := fingerprints[fp]; twice {
			return nil, refuse(http.StatusBadRequest, "Keys %q and %q are the same key.", other, name)
		}
		fingerprints[fp] = name
	}
	return obj, nil
}

func checkImageBinding(rawYAML string) (*unstructured.Unstructured, error) {
	obj, spec, err := parseImageSig(rawYAML, k8s.ImageSignatureBindingKind)
	if err != nil {
		return nil, err
	}
	if err := onlyFields(spec, "spec", "policyName", "matchResources"); err != nil {
		return nil, err
	}
	if name, _ := spec["policyName"].(string); name == "" {
		return nil, refuse(http.StatusBadRequest, "spec.policyName is required")
	}
	match, _ := spec["matchResources"].(map[string]any)
	if err := onlyFields(match, "spec.matchResources", "namespaceSelector"); err != nil {
		return nil, err
	}
	// What the cluster would store and nothing could read afterwards.
	if _, err := k8s.ImageSignatureNamespaceSelector(obj.Object); err != nil {
		return nil, refuse(http.StatusBadRequest, "%v", err)
	}
	return obj, nil
}

// limitImagePolicy is limitPolicy for a Signed Images policy: it is marked for
// the account's namespaces, and stays whose it was.
func limitImagePolicy(ctx context.Context, store *k8s.Store, sc scope, obj *unstructured.Unstructured) error {
	name := obj.GetName()
	owner := []string(sc)
	existing, err := store.GetImageSignaturePolicy(ctx, name)
	switch {
	case err == nil:
		if !sc.manages(existing.Namespaces) {
			return refuse(http.StatusConflict, "A Signed Images policy named %q already exists. Choose another name.", name)
		}
		owner = existing.Namespaces
	case k8serrors.IsNotFound(err):
		bindings, err := store.ListImageSignatureBindings(ctx)
		if err != nil {
			return err
		}
		for _, b := range bindings {
			if b.PolicyName == name {
				return refuse(http.StatusConflict, "The name %q is already in use by a binding. Choose another name.", name)
			}
		}
		if asked := k8s.OwnerNamespaces(obj); len(asked) > 0 && sc.manages(asked) {
			owner = asked
		}
	default:
		return err
	}
	k8s.SetOwnerNamespaces(obj, owner)
	return nil
}

// limitImageBinding is limitBinding for a Signed Images binding: it names its
// namespaces, among the account's and its policy's.
func limitImageBinding(ctx context.Context, store *k8s.Store, sc scope, obj *unstructured.Unstructured) error {
	name := obj.GetName()
	if existing, err := store.GetImageSignatureBinding(ctx, name); err == nil {
		if !sc.manages(existing.Namespaces) {
			return refuse(http.StatusConflict, "A binding named %q already exists. Choose another name.", name)
		}
	} else if !k8serrors.IsNotFound(err) {
		return err
	}
	policyName, _, _ := unstructured.NestedString(obj.Object, "spec", "policyName")
	policy, err := store.GetImageSignaturePolicy(ctx, policyName)
	if errors.Is(err, k8s.ErrImageSignatureKinds) {
		return err
	}
	if err != nil || !sc.manages(policy.Namespaces) {
		return refuse(http.StatusForbidden, "Signed Images policy %q is not one this account can bind", policyName)
	}
	held, ok := k8s.PinnedNamespaces(obj)
	if !ok {
		return refuse(http.StatusForbidden, "this account's bindings must name the namespaces they apply in (Only these namespaces)")
	}
	for _, ns := range held {
		if !sc.allows(ns) {
			return refuse(http.StatusForbidden, "this account has no access to namespace %q", ns)
		}
		if !(scope(policy.Namespaces)).allows(ns) {
			return refuse(http.StatusForbidden, "Signed Images policy %q is not for namespace %q", policyName, ns)
		}
	}
	k8s.SetOwnerNamespaces(obj, held)
	return nil
}

// listedImagePolicy is a policy in the list, with what was last found of its
// images when someone has looked.
type listedImagePolicy struct {
	k8s.ImageSignaturePolicyRecord
	Found *imageCounts `json:"found,omitempty"`
	// BindingUnread says a binding of the policy is for no namespace because
	// its selector cannot be read: what was found is not all there is.
	BindingUnread bool `json:"bindingUnread,omitempty"`
}

func listImagePolicies(store *k8s.Store, signed *signedImages) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		records, err := store.ListImageSignaturePolicies(r.Context())
		if err != nil {
			imageSigFailed(w, err, http.StatusInternalServerError)
			return
		}
		if sc := scopeOf(r); !sc.cluster() {
			kept := []k8s.ImageSignaturePolicyRecord{}
			for _, rec := range records {
				if sc.manages(rec.Namespaces) {
					kept = append(kept, rec)
				}
			}
			records = kept
		}
		listed := make([]listedImagePolicy, len(records))
		// Without the Pods the list is still the list.
		c, _ := signed.cluster(r)
		for i, rec := range records {
			listed[i] = listedImagePolicy{ImageSignaturePolicyRecord: rec, Found: signed.found(r, rec, c), BindingUnread: len(c.bound[rec.Name].Unread) > 0}
		}
		writeJSON(w, http.StatusOK, listed)
	}
}

func getImagePolicy(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		rec, err := store.GetImageSignaturePolicy(r.Context(), name)
		if errors.Is(err, k8s.ErrImageSignatureKinds) {
			imageSigFailed(w, err, 0)
			return
		}
		if err != nil || !scopeOf(r).manages(rec.Namespaces) {
			http.Error(w, fmt.Sprintf("Signed Images policy %q not found", name), http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, rec)
	}
}

// applyImageSig is what the two apply routes share: read the manifest, check
// it, hold it to the account's namespaces, write it, and say so in the log.
func applyImageSig(w http.ResponseWriter, r *http.Request, what string,
	check func(string) (*unstructured.Unstructured, error),
	limit func(context.Context, scope, *unstructured.Unstructured) error,
	get func(name string) (string, error),
	apply func(ctx context.Context, rawYAML, createdBy string) error,
) {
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
	obj, err := check(body.RawYAML)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if nameTaken(w, r, body.RawYAML, what, func(name string) bool {
		_, err := get(name)
		return err == nil
	}) {
		return
	}
	if sc := scopeOf(r); !sc.cluster() {
		if err := limit(r.Context(), sc, obj); err != nil {
			if errors.Is(err, k8s.ErrImageSignatureKinds) {
				imageSigFailed(w, err, 0)
				return
			}
			writeRefusal(w, err)
			return
		}
	}
	raw, err := manifestYAML(obj)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	auditManifest(r, raw, get, true)
	if err := apply(r.Context(), raw, claimsFromCtx(r).Username); err != nil {
		auditOf(r).cause(err)
		imageSigFailed(w, err, http.StatusBadRequest)
		return
	}
	auditManifest(r, raw, get, false)
	writeJSON(w, http.StatusOK, map[string]string{"status": "applied"})
}

func applyImagePolicy(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		applyImageSig(w, r, "A Signed Images policy", checkImagePolicy,
			func(ctx context.Context, sc scope, obj *unstructured.Unstructured) error {
				return limitImagePolicy(ctx, store, sc, obj)
			},
			imagePolicyForAudit(store, r), store.ApplyImageSignaturePolicy)
	}
}

// imagePolicyForAudit reads a policy as the Audit Log keeps it.
func imagePolicyForAudit(store *k8s.Store, r *http.Request) func(string) (string, error) {
	return func(name string) (string, error) {
		rec, err := store.GetImageSignaturePolicy(r.Context(), name)
		return k8s.ImageSignatureAuditView(rec.RawYAML), err
	}
}

func deleteImagePolicy(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		if sc := scopeOf(r); !sc.cluster() {
			rec, err := store.GetImageSignaturePolicy(r.Context(), name)
			if errors.Is(err, k8s.ErrImageSignatureKinds) {
				imageSigFailed(w, err, http.StatusInternalServerError)
				return
			}
			if err != nil || !sc.manages(rec.Namespaces) {
				http.Error(w, fmt.Sprintf("Signed Images policy %q is not this account's to delete", name), http.StatusForbidden)
				return
			}
		}
		bindings, err := store.ListImageSignatureBindings(r.Context())
		if err != nil {
			imageSigFailed(w, err, http.StatusInternalServerError)
			return
		}
		for _, b := range bindings {
			if b.PolicyName == name {
				http.Error(w, fmt.Sprintf("Signed Images policy %q is used by binding %q; delete the binding first", name, b.Name), http.StatusConflict)
				return
			}
		}
		auditManifest(r, "", imagePolicyForAudit(store, r), true)
		if err := store.DeleteImageSignaturePolicy(r.Context(), name); err != nil {
			auditOf(r).cause(err)
			imageSigFailed(w, err, http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listImageBindings(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		records, err := store.ListImageSignatureBindings(r.Context())
		if err != nil {
			imageSigFailed(w, err, http.StatusInternalServerError)
			return
		}
		if sc := scopeOf(r); !sc.cluster() {
			kept := []k8s.ImageSignatureBindingRecord{}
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

func getImageBinding(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		rec, err := store.GetImageSignatureBinding(r.Context(), name)
		if errors.Is(err, k8s.ErrImageSignatureKinds) {
			imageSigFailed(w, err, 0)
			return
		}
		if err != nil || !scopeOf(r).manages(rec.Namespaces) {
			http.Error(w, fmt.Sprintf("binding %q not found", name), http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, rec)
	}
}

func imageBindingRaw(store *k8s.Store, r *http.Request) func(string) (string, error) {
	return func(name string) (string, error) {
		rec, err := store.GetImageSignatureBinding(r.Context(), name)
		return rec.RawYAML, err
	}
}

func applyImageBinding(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		applyImageSig(w, r, "A binding", checkImageBinding,
			func(ctx context.Context, sc scope, obj *unstructured.Unstructured) error {
				return limitImageBinding(ctx, store, sc, obj)
			},
			imageBindingRaw(store, r), store.ApplyImageSignatureBinding)
	}
}

func deleteImageBinding(store *k8s.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		if sc := scopeOf(r); !sc.cluster() {
			rec, err := store.GetImageSignatureBinding(r.Context(), name)
			if errors.Is(err, k8s.ErrImageSignatureKinds) {
				imageSigFailed(w, err, http.StatusInternalServerError)
				return
			}
			if err != nil || !sc.manages(rec.Namespaces) {
				http.Error(w, fmt.Sprintf("binding %q is not this account's to delete", name), http.StatusForbidden)
				return
			}
		}
		auditManifest(r, "", imageBindingRaw(store, r), true)
		if err := store.DeleteImageSignatureBinding(r.Context(), name); err != nil {
			auditOf(r).cause(err)
			imageSigFailed(w, err, http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
