package k8s

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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
}

type ImageSignatureBindingRecord struct {
	Name       string   `json:"name"`
	PolicyName string   `json:"policyName"`
	CreatedBy  string   `json:"createdBy"`
	CreatedAt  string   `json:"createdAt"`
	RawYAML    string   `json:"rawYaml"`
	Namespaces []string `json:"namespaces"`
}

// PublicKeyFingerprint checks that a text is one PEM public key and nothing
// else, and returns what names it: the SHA-256 of the key as
// `openssl pkey -pubin -outform DER | sha256sum` prints it.
//
// The error never repeats the text: what was pasted may be a private key.
func PublicKeyFingerprint(text string) (string, error) {
	if strings.Contains(text, "PRIVATE KEY") {
		return "", errors.New("is a private key. Paste the public key (cosign.pub); a private key is never needed here")
	}
	block, rest := pem.Decode([]byte(strings.TrimSpace(text)))
	if block == nil || block.Type != "PUBLIC KEY" || len(strings.TrimSpace(string(rest))) > 0 {
		return "", errors.New("must be one PEM public key, from -----BEGIN PUBLIC KEY----- to -----END PUBLIC KEY-----")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", errors.New("is not a public key that can be read")
	}
	switch key.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey, ed25519.PublicKey:
	default:
		return "", errors.New("must be an ECDSA, RSA or Ed25519 key")
	}
	sum := sha256.Sum256(block.Bytes)
	return "SHA256:" + hex.EncodeToString(sum[:]), nil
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
		fp, _ := PublicKeyFingerprint(text)
		rec.Keys = append(rec.Keys, ImageSignatureKey{Name: name, Fingerprint: fp})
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
	return rec
}
