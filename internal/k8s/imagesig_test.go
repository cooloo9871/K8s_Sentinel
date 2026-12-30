package k8s

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func pemOf(t *testing.T, kind string, der []byte) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func TestPublicKeyFingerprint(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rs, _ := rsa.GenerateKey(rand.Reader, 2048)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	for name, pub := range map[string]any{"ECDSA": &ec.PublicKey, "RSA": &rs.PublicKey, "Ed25519": edPub} {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(der)
		want := "SHA256:" + hex.EncodeToString(sum[:])
		// As a person pastes it: with blank lines around it.
		got, err := PublicKeyFingerprint("\n" + pemOf(t, "PUBLIC KEY", der) + "\n")
		if err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", name, got, err, want)
		}
	}

	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	edDER, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	pubDER, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	public := pemOf(t, "PUBLIC KEY", pubDER)
	for name, text := range map[string]string{
		"a private key":                      pemOf(t, "PRIVATE KEY", ecDER),
		"an RSA private key":                 pemOf(t, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rs)),
		"an encrypted cosign private key":    pemOf(t, "ENCRYPTED SIGSTORE PRIVATE KEY", edDER),
		"a private key after the public one": public + pemOf(t, "PRIVATE KEY", ecDER),
		"two public keys":                    public + public,
		"a certificate":                      pemOf(t, "CERTIFICATE", pubDER),
		"not a key inside":                   pemOf(t, "PUBLIC KEY", []byte("not a key at all")),
		"plain text":                         "release-2026",
		"nothing":                            "",
	} {
		fp, err := PublicKeyFingerprint(text)
		if err == nil || fp != "" {
			t.Errorf("%s was taken for a public key (%q)", name, fp)
			continue
		}
		if strings.Contains(name, "private") && !strings.Contains(err.Error(), "is a private key") {
			t.Errorf("%s: the answer does not say it is a private key: %v", name, err)
		}
		// Whatever was pasted, the answer does not carry it.
		for _, line := range strings.Split(text, "\n") {
			if len(line) > 20 && !strings.HasPrefix(line, "-----") && strings.Contains(err.Error(), line) {
				t.Errorf("%s: the error repeats what was pasted: %v", name, err)
			}
		}
	}
}

func TestImageSignatureAuditViewNamesKeysByFingerprint(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	fp, _ := PublicKeyFingerprint(pemOf(t, "PUBLIC KEY", der))
	raw := "apiVersion: sentinel.io/v1\nkind: ImageSignaturePolicy\nmetadata:\n  name: p\nspec:\n  images: [\"registry.example.com/*\"]\n  keys:\n    - name: release\n      publicKey: |\n"
	for _, line := range strings.Split(strings.TrimSpace(pemOf(t, "PUBLIC KEY", der)), "\n") {
		raw += "        " + line + "\n"
	}
	view := ImageSignatureAuditView(raw)
	if !strings.Contains(view, "publicKey: "+fp) || strings.Contains(view, "BEGIN PUBLIC KEY") {
		t.Errorf("the view does not name the key by its fingerprint alone:\n%s", view)
	}
}

// A cluster that has the image of this version and the manifest of an earlier
// one answers "no such kind" or "not allowed": both are told apart from an
// object that is missing, and say what to do.
func TestImageSignatureKindsMissing(t *testing.T) {
	gvr := schema.GroupVersionResource{Group: "sentinel.io", Version: "v1", Resource: "imagesignaturepolicies"}
	for name, refusal := range map[string]error{
		"the kind is not defined": k8serrors.NewGenericServerResponse(404, "get", gvr.GroupResource(), "p", "404 page not found", 0, true),
		"Sentinel may not use it": k8serrors.NewForbidden(gvr.GroupResource(), "", errors.New("no")),
	} {
		client := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{gvr: "ImageSignaturePolicyList"})
		client.PrependReactor("*", "*", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, refusal })
		s := NewStore(client, nil, nil, "")
		if _, err := s.ListImageSignaturePolicies(context.Background()); !errors.Is(err, ErrImageSignatureKinds) {
			t.Errorf("%s: list = %v", name, err)
		}
		if _, err := s.GetImageSignaturePolicy(context.Background(), "p"); !errors.Is(err, ErrImageSignatureKinds) {
			t.Errorf("%s: get = %v", name, err)
		}
		if err := s.ApplyImageSignaturePolicy(context.Background(), "apiVersion: sentinel.io/v1\nkind: ImageSignaturePolicy\nmetadata:\n  name: p\n", "tester"); !errors.Is(err, ErrImageSignatureKinds) {
			t.Errorf("%s: apply = %v", name, err)
		}
	}
	// One that is merely not there is not found, as ever.
	client := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{gvr: "ImageSignaturePolicyList"})
	if _, err := NewStore(client, nil, nil, "").GetImageSignaturePolicy(context.Background(), "p"); !k8serrors.IsNotFound(err) || errors.Is(err, ErrImageSignatureKinds) {
		t.Errorf("a missing policy = %v, want not found", err)
	}
}
