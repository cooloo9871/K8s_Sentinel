package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/cooloo9871/K8s_Sentinel/internal/imagesig"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"
)

// Signed Images: which images must be signed, and by which keys. The rules are
// two kinds of Sentinel's own in the cluster (deploy/sentinel.yaml), so that
// what checks images can read them without Sentinel. Nothing reads them to
// admit or refuse anything yet: this version stores them and shows them.
const (
	ImageSignatureAPIVersion  = "sentinel.io/v1"
	ImageSignaturePolicyKind  = "ImageSignaturePolicy"
	ImageSignatureBindingKind = "ImageSignaturePolicyBinding"
)

var (
	imageSigPolicyGVR  = schema.GroupVersionResource{Group: "sentinel.io", Version: "v1", Resource: "imagesignaturepolicies"}
	imageSigBindingGVR = schema.GroupVersionResource{Group: "sentinel.io", Version: "v1", Resource: "imagesignaturepolicybindings"}
)

// ErrImageSignatureKinds is what reading or writing the rules fails with on a
// cluster that has Sentinel's image but not the manifest of the same version:
// the kinds are not defined, or Sentinel may not use them.
var ErrImageSignatureKinds = errors.New("Signed Images needs the resource kinds and permissions of this version. Apply its deploy/sentinel.yaml (kubectl apply -f deploy/sentinel.yaml); nothing else is affected until then.")

func imageSigErr(err error) error {
	if k8serrors.IsForbidden(err) || meta.IsNoMatchError(err) {
		return ErrImageSignatureKinds
	}
	// A kind that is not defined answers 404 like an object that is missing,
	// but for the resource: "the server could not find the requested resource".
	if k8serrors.IsNotFound(err) && strings.Contains(err.Error(), "could not find the requested resource") {
		return ErrImageSignatureKinds
	}
	return err
}

// ImageSignatureKey is a trusted key as the lists show it: its name and what
// tells it from another, not the key.
type ImageSignatureKey struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
}

type ImageSignaturePolicyRecord struct {
	Name      string              `json:"name"`
	Images    []string            `json:"images"`
	Keys      []ImageSignatureKey `json:"keys"`
	CreatedBy string              `json:"createdBy"`
	CreatedAt string              `json:"createdAt"`
	RawYAML   string              `json:"rawYaml"`
	// As for an admission policy: the namespaces it is for when an account
	// limited to namespaces made it. See vap_scope.go.
	Namespaces []string `json:"namespaces"`
	// PublicKeys are the keys that can be read, for checking with.
	PublicKeys []imagesig.Key `json:"-"`
}

type ImageSignatureBindingRecord struct {
	Name       string   `json:"name"`
	PolicyName string   `json:"policyName"`
	CreatedBy  string   `json:"createdBy"`
	CreatedAt  string   `json:"createdAt"`
	RawYAML    string   `json:"rawYaml"`
	Namespaces []string `json:"namespaces"`
	// Problem says why the binding is for no namespace: its selector cannot
	// be read. Empty for a binding that can.
	Problem string `json:"problem,omitempty"`
}

// ImageSignatureNamespaceSelector reads which namespaces a binding is for. A
// binding without a selector is for every namespace.
//
// One whose selector cannot be read is for no namespace at all, and says so
// wherever it is listed: a rule that applies somewhere its author did not
// write is worse than one that visibly applies nowhere. The resource kind and
// Sentinel both refuse such a selector, so this is a binding from before
// those rules, or one written with the rules taken out.
func ImageSignatureNamespaceSelector(binding map[string]any) (labels.Selector, error) {
	raw, found, err := unstructured.NestedMap(binding, "spec", "matchResources", "namespaceSelector")
	if err != nil {
		return labels.Nothing(), errors.New("spec.matchResources.namespaceSelector is not a label selector")
	}
	if !found {
		return labels.Everything(), nil
	}
	var sel metav1.LabelSelector
	if err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(raw, &sel, true); err != nil {
		return labels.Nothing(), errors.New("spec.matchResources.namespaceSelector is not a label selector")
	}
	out, err := metav1.LabelSelectorAsSelector(&sel)
	if err != nil {
		return labels.Nothing(), fmt.Errorf("spec.matchResources.namespaceSelector: %v", err)
	}
	return out, nil
}

// PublicKeyFingerprint checks that a text is one PEM public key and nothing
// else, and returns what names it: the SHA-256 of the key as
// `openssl pkey -pubin -outform DER | sha256sum` prints it.
//
// The error never repeats the text: what was pasted may be a private key.
func PublicKeyFingerprint(text string) (string, error) {
	k, err := imagesig.ParseKey("", text)
	return k.Fingerprint, err
}

// ImageSignatureAuditView is a policy as the Audit Log keeps it: each key by
// its fingerprint, so that an entry says which key came or went in one line.
func ImageSignatureAuditView(rawYAML string) string {
	var obj map[string]any
	if err := yaml.Unmarshal([]byte(rawYAML), &obj); err != nil {
		return rawYAML
	}
	keys, _, _ := unstructured.NestedSlice(obj, "spec", "keys")
	for _, k := range keys {
		if key, ok := k.(map[string]any); ok {
			text, _ := key["publicKey"].(string)
			if fp, err := PublicKeyFingerprint(text); err == nil {
				key["publicKey"] = fp
			} else {
				key["publicKey"] = "(not a public key)"
			}
		}
	}
	if len(keys) > 0 {
		_ = unstructured.SetNestedSlice(obj, keys, "spec", "keys")
	}
	out, err := yaml.Marshal(obj)
	if err != nil {
		return rawYAML
	}
	return string(out)
}

func (s *Store) ListImageSignaturePolicies(ctx context.Context) ([]ImageSignaturePolicyRecord, error) {
	list, err := s.client.Resource(imageSigPolicyGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, imageSigErr(err)
	}
	records := make([]ImageSignaturePolicyRecord, 0, len(list.Items))
	for _, item := range list.Items {
		records = append(records, toImageSignaturePolicyRecord(item))
	}
	return records, nil
}

func (s *Store) GetImageSignaturePolicy(ctx context.Context, name string) (ImageSignaturePolicyRecord, error) {
	item, err := s.client.Resource(imageSigPolicyGVR).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return ImageSignaturePolicyRecord{}, imageSigErr(err)
	}
	return toImageSignaturePolicyRecord(*item), nil
}

func (s *Store) ApplyImageSignaturePolicy(ctx context.Context, rawYAML, createdBy string) error {
	return s.applyImageSig(ctx, imageSigPolicyGVR, rawYAML, createdBy)
}

func (s *Store) DeleteImageSignaturePolicy(ctx context.Context, name string) error {
	return imageSigErr(s.client.Resource(imageSigPolicyGVR).Delete(ctx, name, metav1.DeleteOptions{}))
}

func (s *Store) ListImageSignatureBindings(ctx context.Context) ([]ImageSignatureBindingRecord, error) {
	list, err := s.client.Resource(imageSigBindingGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, imageSigErr(err)
	}
	records := make([]ImageSignatureBindingRecord, 0, len(list.Items))
	for _, item := range list.Items {
		records = append(records, toImageSignatureBindingRecord(item))
	}
	return records, nil
}

func (s *Store) GetImageSignatureBinding(ctx context.Context, name string) (ImageSignatureBindingRecord, error) {
	item, err := s.client.Resource(imageSigBindingGVR).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return ImageSignatureBindingRecord{}, imageSigErr(err)
	}
	return toImageSignatureBindingRecord(*item), nil
}

func (s *Store) ApplyImageSignatureBinding(ctx context.Context, rawYAML, createdBy string) error {
	return s.applyImageSig(ctx, imageSigBindingGVR, rawYAML, createdBy)
}

func (s *Store) DeleteImageSignatureBinding(ctx context.Context, name string) error {
	return imageSigErr(s.client.Resource(imageSigBindingGVR).Delete(ctx, name, metav1.DeleteOptions{}))
}

// applyImageSig creates the object or replaces the one of its name, keeping
// who made it and whose it is.
func (s *Store) applyImageSig(ctx context.Context, gvr schema.GroupVersionResource, rawYAML, createdBy string) error {
	obj := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(rawYAML), &obj.Object); err != nil {
		return fmt.Errorf("invalid YAML: %w", err)
	}
	setCreatedByAnnotation(obj, createdBy)
	obj.SetResourceVersion("")
	obj.SetUID("")
	obj.SetManagedFields(nil)
	existing, err := s.client.Resource(gvr).Get(ctx, obj.GetName(), metav1.GetOptions{})
	if k8serrors.IsNotFound(imageSigErr(err)) {
		_, err = s.client.Resource(gvr).Create(ctx, obj, metav1.CreateOptions{})
		return imageSigErr(err)
	}
	if err != nil {
		return imageSigErr(err)
	}
	obj.SetResourceVersion(existing.GetResourceVersion())
	preserveCreatedBy(obj, existing)
	keepOwnerNamespaces(obj, existing)
	_, err = s.client.Resource(gvr).Update(ctx, obj, metav1.UpdateOptions{})
	return imageSigErr(err)
}

func imageSigMeta(item unstructured.Unstructured) (createdBy, createdAt, rawYAML string) {
	createdBy = "k8s-apply"
	if v := item.GetAnnotations()[annotationCreatedBy]; v != "" {
		createdBy = v
	}
	if ts := item.GetCreationTimestamp(); !ts.IsZero() {
		createdAt = ts.UTC().Format("2006-01-02T15:04:05Z")
	}
	if rawJSON, err := json.Marshal(item.Object); err == nil {
		if out, err := yaml.JSONToYAML(rawJSON); err == nil {
			rawYAML = string(out)
		}
	}
	return
}

func toImageSignaturePolicyRecord(item unstructured.Unstructured) ImageSignaturePolicyRecord {
	rec := ImageSignaturePolicyRecord{Name: item.GetName(), Keys: []ImageSignatureKey{}, Namespaces: nonNilStrings(OwnerNamespaces(&item))}
	rec.CreatedBy, rec.CreatedAt, rec.RawYAML = imageSigMeta(item)
	images, _, _ := unstructured.NestedStringSlice(item.Object, "spec", "images")
	rec.Images = nonNilStrings(images)
	keys, _, _ := unstructured.NestedSlice(item.Object, "spec", "keys")
	for _, k := range keys {
		key, _ := k.(map[string]any)
		name, _ := key["name"].(string)
		text, _ := key["publicKey"].(string)
		// One written past Sentinel that is not a key has no fingerprint, which
		// the list shows as it is.
		pub, err := imagesig.ParseKey(name, text)
		if err == nil {
			rec.PublicKeys = append(rec.PublicKeys, pub)
		}
		rec.Keys = append(rec.Keys, ImageSignatureKey{Name: name, Fingerprint: pub.Fingerprint})
	}
	return rec
}

func toImageSignatureBindingRecord(item unstructured.Unstructured) ImageSignatureBindingRecord {
	rec := ImageSignatureBindingRecord{Name: item.GetName()}
	rec.CreatedBy, rec.CreatedAt, rec.RawYAML = imageSigMeta(item)
	rec.PolicyName, _, _ = unstructured.NestedString(item.Object, "spec", "policyName")
	var held []string
	if len(OwnerNamespaces(&item)) > 0 {
		held, _ = PinnedNamespaces(&item)
	}
	rec.Namespaces = nonNilStrings(held)
	if _, err := ImageSignatureNamespaceSelector(item.Object); err != nil {
		rec.Problem = "The binding is for no namespace: " + err.Error()
	}
	return rec
}

// ImageSignatureBound is where the bindings of a policy put it.
type ImageSignatureBound struct {
	// Namespaces are those the bindings that can be read are for.
	Namespaces map[string]bool
	// Unread names the bindings whose selector cannot be read. They are for
	// no namespace.
	Unread []string
}

// ImageSignatureBindingNamespaces says where each policy that has a binding
// is bound: the namespaces its bindings select, as the cluster's namespaces
// are labelled now. A policy without a binding is not in the answer. The
// second answer is the cluster's namespaces.
func (s *Store) ImageSignatureBindingNamespaces(ctx context.Context) (map[string]ImageSignatureBound, map[string]bool, error) {
	bindings, err := s.client.Resource(imageSigBindingGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, imageSigErr(err)
	}
	labelled := map[string]map[string]string{}
	if s.typed != nil {
		namespaces, err := s.typed.CoreV1().Namespaces().List(ctx, fromCache)
		if err != nil {
			return nil, nil, fmt.Errorf("list namespaces: %w", err)
		}
		for _, ns := range namespaces.Items {
			labelled[ns.Name] = ns.Labels
		}
	}
	names := map[string]bool{}
	for name := range labelled {
		names[name] = true
	}
	return imageSignatureBound(bindings.Items, labelled), names, nil
}

func imageSignatureBound(bindings []unstructured.Unstructured, namespaces map[string]map[string]string) map[string]ImageSignatureBound {
	out := map[string]ImageSignatureBound{}
	for _, b := range bindings {
		policy, _, _ := unstructured.NestedString(b.Object, "spec", "policyName")
		bound := out[policy]
		if bound.Namespaces == nil {
			bound.Namespaces = map[string]bool{}
		}
		sel, err := ImageSignatureNamespaceSelector(b.Object)
		if err != nil {
			bound.Unread = append(bound.Unread, b.GetName())
		}
		for name, set := range namespaces {
			if sel.Matches(labels.Set(set)) {
				bound.Namespaces[name] = true
			}
		}
		out[policy] = bound
	}
	return out
}
