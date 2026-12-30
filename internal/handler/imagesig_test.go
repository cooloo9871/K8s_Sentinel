package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stesting "k8s.io/client-go/testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/imagesig"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// keyPair is a key made for the test: its public half as a person pastes it,
// its fingerprint, and its private half as cosign.key would hold one.
func keyPair(t *testing.T) (public, fingerprint, private string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	privDER, _ := x509.MarshalPKCS8PrivateKey(key)
	public = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	private = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	fingerprint, err = k8s.PublicKeyFingerprint(public)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func indent(text, by string) string {
	return by + strings.ReplaceAll(strings.TrimSpace(text), "\n", "\n"+by) + "\n"
}

// imagePolicyYAML is a policy with one key per name and text given in turn.
func imagePolicyYAML(name string, keys ...string) string {
	out := "apiVersion: sentinel.io/v1\nkind: ImageSignaturePolicy\nmetadata:\n  name: " + name + "\nspec:\n  images:\n    - registry.example.com/shop/*\n  keys:\n"
	for i := 0; i+1 < len(keys); i += 2 {
		out += "    - name: " + keys[i] + "\n      publicKey: |\n" + indent(keys[i+1], "        ")
	}
	return out
}

func imageBindingYAML(name, policy, rest string) string {
	return "apiVersion: sentinel.io/v1\nkind: ImageSignaturePolicyBinding\nmetadata:\n  name: " + name + "\nspec:\n  policyName: " + policy + "\n" + rest
}

func rawYAML(raw string) map[string]string { return map[string]string{"rawYaml": raw} }

func TestSignedImagesAreStoredListedAndAudited(t *testing.T) {
	s := newAuditServer(t)
	first, firstFP, _ := keyPair(t)
	second, secondFP, _ := keyPair(t)

	e := s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("signed-shop", "release-2026", first)))
	s.want(e, kindAdmission, verbCreate, "", "signed-shop",
		"spec.keys[0].name: ∅ → release-2026", "spec.keys[0].publicKey: ∅ → "+firstFP, "spec.images: ∅ → registry.example.com/shop/*")
	if e.Action != "Create Signed Images policy" {
		t.Errorf("action = %q", e.Action)
	}
	e = s.do(http.MethodPut, "/api/signed-images/policies/signed-shop", rawYAML(imagePolicyYAML("signed-shop", "release-2026", first, "release-2027", second)))
	s.want(e, kindAdmission, verbChange, "", "signed-shop", "spec.keys[1].name: ∅ → release-2027", "spec.keys[1].publicKey: ∅ → "+secondFP)
	// The log names a key; it does not keep one.
	if found := s.grep("BEGIN PUBLIC KEY"); found != "" {
		t.Errorf("the audit log holds a key in full: %s", found)
	}

	var policies []k8s.ImageSignaturePolicyRecord
	if err := json.Unmarshal([]byte(s.get("/api/signed-images/policies")), &policies); err != nil || len(policies) != 1 {
		t.Fatalf("list = %v, %v", policies, err)
	}
	p := policies[0]
	if p.Name != "signed-shop" || p.CreatedBy != "root" || len(p.Keys) != 2 || p.Keys[1].Name != "release-2027" || p.Keys[1].Fingerprint != secondFP || len(p.Images) != 1 {
		t.Errorf("the list shows %+v", p)
	}

	e = s.do(http.MethodPost, "/api/signed-images/bindings", rawYAML(imageBindingYAML("signed-shop-prod", "signed-shop", only("shop"))))
	s.want(e, kindBinding, verbCreate, "", "signed-shop-prod", "spec.policyName: ∅ → signed-shop")
	if w, _ := s.as("root", http.MethodPost, "/api/signed-images/bindings", rawYAML(imageBindingYAML("signed-shop-prod", "signed-shop", ""))); w.Code != http.StatusConflict {
		t.Errorf("a second binding of the name = %d %s", w.Code, w.Body)
	}
	// A policy that is bound stays.
	if w, _ := s.as("root", http.MethodDelete, "/api/signed-images/policies/signed-shop", nil); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "signed-shop-prod") {
		t.Errorf("deleting a bound policy = %d %s", w.Code, w.Body)
	}
	s.want(s.do(http.MethodDelete, "/api/signed-images/bindings/signed-shop-prod", nil), kindBinding, verbDelete, "", "signed-shop-prod", "spec.policyName: signed-shop → ∅")
	s.want(s.do(http.MethodDelete, "/api/signed-images/policies/signed-shop", nil), kindAdmission, verbDelete, "", "signed-shop", "spec.keys[1].publicKey: "+secondFP+" → ∅")
}

// A private key is never taken, wherever in the manifest it is, and nothing of
// it is answered, stored or written down.
func TestAPrivateKeyIsNeverAcceptedOrLogged(t *testing.T) {
	s := newAuditServer(t)
	public, _, private := keyPair(t)
	body := strings.Split(strings.TrimSpace(private), "\n")[1] // a line of the key itself
	for name, raw := range map[string]string{
		"as the key":           imagePolicyYAML("leak", "release", private),
		"after the public key": imagePolicyYAML("leak", "release", public+private),
		"in an annotation":     strings.Replace(imagePolicyYAML("leak", "release", public), "  name: leak\n", "  name: leak\n  annotations:\n    note: |\n"+indent(private, "      "), 1),
		"in a binding":         imageBindingYAML("leak", "p", "  matchResources:\n    namespaceSelector:\n      matchLabels:\n        note: \""+body+"\"\n  note: |\n"+indent(private, "    ")),
	} {
		path := "/api/signed-images/policies"
		if strings.Contains(raw, "PolicyBinding") {
			path = "/api/signed-images/bindings"
		}
		w, _ := s.as("root", http.MethodPost, path, rawYAML(raw))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "private key") {
			t.Errorf("%s: %d %s, want 400 naming the private key", name, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), body) {
			t.Errorf("%s: the answer repeats the key", name)
		}
	}
	if list := s.get("/api/signed-images/policies"); strings.TrimSpace(list) != "[]" {
		t.Errorf("something was stored: %s", list)
	}
	if found := s.grep(body); found != "" {
		t.Errorf("the audit log holds the private key: %s", found)
	}
	// Nor in anything else Sentinel keeps.
	_ = filepath.Walk(s.dir, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			if data, _ := os.ReadFile(path); strings.Contains(string(data), body) {
				t.Errorf("%s holds the private key", path)
			}
		}
		return nil
	})
}

// This version stores the rules and shows them. What a later one adds to say
// an image is refused is turned away with a reason: the cluster would drop the
// field without a word and leave a rule that reads as if it were enforced.
func TestSignedImagesSayNothingOfEnforcement(t *testing.T) {
	s := newAuditServer(t)
	public, _, _ := keyPair(t)
	good := imagePolicyYAML("p", "release", public)
	for name, c := range map[string]struct{ path, raw, field string }{
		"failure policy":     {"/api/signed-images/policies", strings.Replace(good, "spec:\n", "spec:\n  failurePolicy: Fail\n", 1), "spec.failurePolicy"},
		"exceptions":         {"/api/signed-images/policies", strings.Replace(good, "spec:\n", "spec:\n  exceptions: []\n", 1), "spec.exceptions"},
		"validation actions": {"/api/signed-images/bindings", imageBindingYAML("b", "p", "  validationActions: [Deny]\n"), "spec.validationActions"},
	} {
		w, _ := s.as("root", http.MethodPost, c.path, rawYAML(c.raw))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), c.field+" is not a field of this version") || !strings.Contains(w.Body.String(), "nothing is admitted or refused by it yet") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	for name, raw := range map[string]string{
		"no image":            strings.Replace(good, "    - registry.example.com/shop/*\n", "", 1),
		"an image with a URL": strings.Replace(good, "registry.example.com/shop/*", "https://registry.example.com/shop/*", 1),
		"no key":              imagePolicyYAML("p"),
		"a key that is text":  imagePolicyYAML("p", "release", "not a key"),
		"two keys of a name":  imagePolicyYAML("p", "release", public, "release", public),
		"another kind":        strings.Replace(good, "ImageSignaturePolicy", "ValidatingAdmissionPolicy", 1),
		"another API version": strings.Replace(good, "sentinel.io/v1", "sentinel.io/v2", 1),
	} {
		if w, _ := s.as("root", http.MethodPost, "/api/signed-images/policies", rawYAML(raw)); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, w.Code, w.Body)
		}
	}
	if list := s.get("/api/signed-images/policies"); strings.TrimSpace(list) != "[]" {
		t.Errorf("something was stored: %s", list)
	}
}

// Upgraded by image alone, the cluster has neither the kinds nor the right to
// use them. Sentinel says what is needed, and the rest of the page is as it was.
func TestSignedImagesOnAClusterWithoutTheKinds(t *testing.T) {
	gr := schema.GroupResource{Group: "sentinel.io", Resource: "imagesignaturepolicies"}
	public, _, _ := keyPair(t)
	for name, refusal := range map[string]error{
		"no such kind": k8serrors.NewGenericServerResponse(404, "list", gr, "", "404 page not found", 0, true),
		"no access":    k8serrors.NewForbidden(gr, "", nil),
	} {
		s := newAuditServer(t)
		s.dyn.PrependReactor("*", "imagesignaturepolicies", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, refusal })
		s.dyn.PrependReactor("*", "imagesignaturepolicybindings", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, refusal })
		for _, req := range [][2]string{
			{http.MethodGet, "/api/signed-images/policies"}, {http.MethodGet, "/api/signed-images/bindings"},
			{http.MethodPost, "/api/signed-images/policies"}, {http.MethodPost, "/api/signed-images/bindings"},
		} {
			var body any
			if req[0] == http.MethodPost {
				body = rawYAML(imagePolicyYAML("p", "release", public))
				if strings.HasSuffix(req[1], "bindings") {
					body = rawYAML(imageBindingYAML("b", "p", ""))
				}
			}
			w, _ := s.as("root", req[0], req[1], body)
			if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "kubectl apply -f deploy/sentinel.yaml") {
				t.Errorf("%s: %s %s = %d %s, want 503 saying what to apply", name, req[0], req[1], w.Code, w.Body)
			}
		}
		if w, _ := s.as("root", http.MethodGet, "/api/vap", nil); w.Code != http.StatusOK {
			t.Errorf("%s: the admission policies are not listed any more: %d %s", name, w.Code, w.Body)
		}
		s.do(http.MethodPost, "/api/vap", rawYAML(vapYAML("Fail")))
	}
}

func TestALimitedAccountsSignedImages(t *testing.T) {
	s := newAuditServer(t)
	for name, namespaces := range map[string][]string{"team-a": {"team-a", "team-a2"}, "team-b": {"team-b"}} {
		if err := s.users.Create(name, "longenough", auth.RoleAdmin, namespaces); err != nil {
			t.Fatal(err)
		}
	}
	public, _, _ := keyPair(t)
	send := func(account, method, path, raw string) (int, string) {
		var body any
		if raw != "" {
			body = rawYAML(raw)
		}
		w, _ := s.as(account, method, path, body)
		return w.Code, w.Body.String()
	}
	policies, bindings := "/api/signed-images/policies", "/api/signed-images/bindings"

	if code, msg := send("root", http.MethodPost, policies, imagePolicyYAML("cluster-rule", "release", public)); code != http.StatusOK {
		t.Fatal(code, msg)
	}
	if code, msg := send("team-a", http.MethodPost, policies, imagePolicyYAML("team-rule", "release", public)); code != http.StatusOK {
		t.Fatal(code, msg)
	}

	// It is marked with the account's namespaces, and listed for it alone.
	var own []k8s.ImageSignaturePolicyRecord
	_, list := send("team-a", http.MethodGet, policies, "")
	if err := json.Unmarshal([]byte(list), &own); err != nil || len(own) != 1 || own[0].Name != "team-rule" || strings.Join(own[0].Namespaces, ",") != "team-a,team-a2" {
		t.Errorf("team-a sees %s", list)
	}
	if _, list := send("team-b", http.MethodGet, policies, ""); strings.TrimSpace(list) != "[]" {
		t.Errorf("team-b sees %s", list)
	}
	for _, name := range []string{"cluster-rule", "team-rule"} {
		if code, _ := send("team-b", http.MethodGet, policies+"/"+name, ""); code != http.StatusNotFound {
			t.Errorf("team-b reads %s: %d", name, code)
		}
		if code, _ := send("team-b", http.MethodDelete, policies+"/"+name, ""); code != http.StatusForbidden {
			t.Errorf("team-b deletes %s: %d", name, code)
		}
		// Not replaced under its name either, and told the name is taken.
		if code, msg := send("team-b", http.MethodPost, policies, imagePolicyYAML(name, "mine", public)); code != http.StatusConflict || !strings.Contains(msg, "already exists") {
			t.Errorf("team-b creates over %s: %d %s", name, code, msg)
		}
		if code, _ := send("team-b", http.MethodPut, policies+"/"+name, imagePolicyYAML(name, "mine", public)); code != http.StatusConflict {
			t.Errorf("team-b edits %s: %d", name, code)
		}
	}
	// A save by the form, which does not carry the mark, leaves it whose it was.
	if code, msg := send("team-a", http.MethodPut, policies+"/team-rule", imagePolicyYAML("team-rule", "release", public)); code != http.StatusOK {
		t.Error(code, msg)
	}
	if code, msg := send("root", http.MethodPut, policies+"/team-rule", imagePolicyYAML("team-rule", "release", public)); code != http.StatusOK {
		t.Error(code, msg)
	}
	if _, list := send("team-a", http.MethodGet, policies, ""); !strings.Contains(list, `"namespaces":["team-a","team-a2"]`) {
		t.Errorf("after two saves team-a sees %s", list)
	}

	for _, c := range []struct {
		name, raw string
		want      int
	}{
		{"its own policy in its namespace", imageBindingYAML("ok", "team-rule", only("team-a")), http.StatusOK},
		{"every namespace", imageBindingYAML("b1", "team-rule", ""), http.StatusForbidden},
		{"all but some", imageBindingYAML("b2", "team-rule", "  matchResources:\n    namespaceSelector:\n      matchExpressions:\n        - key: kubernetes.io/metadata.name\n          operator: NotIn\n          values: [kube-system]\n"), http.StatusForbidden},
		{"a label anyone can set", imageBindingYAML("b3", "team-rule", "  matchResources:\n    namespaceSelector:\n      matchLabels:\n        team: a\n"), http.StatusForbidden},
		{"a namespace that is not its own", imageBindingYAML("b4", "team-rule", only("team-a", "team-b")), http.StatusForbidden},
		{"the cluster's policy", imageBindingYAML("b5", "cluster-rule", only("team-a")), http.StatusForbidden},
		{"a policy that does not exist", imageBindingYAML("b6", "nothing", only("team-a")), http.StatusForbidden},
		{"a binding of a later version", imageBindingYAML("b7", "team-rule", "  validationActions: [Deny]\n"+only("team-a")), http.StatusBadRequest},
		{"its own policy, a second of its", imageBindingYAML("ok2", "team-rule", only("team-a2")), http.StatusOK},
		{"over the first, to somewhere else", imageBindingYAML("ok", "team-rule", only("team-b")), http.StatusConflict},
	} {
		if code, msg := send("team-a", http.MethodPost, bindings, c.raw); code != c.want {
			t.Errorf("binding %s: %d %s, want %d", c.name, code, msg, c.want)
		}
	}
	if _, list := send("team-b", http.MethodGet, bindings, ""); strings.TrimSpace(list) != "[]" {
		t.Errorf("team-b sees bindings %s", list)
	}
	if code, _ := send("team-b", http.MethodDelete, bindings+"/ok", ""); code != http.StatusForbidden {
		t.Errorf("team-b deletes team-a's binding: %d", code)
	}
	// A name a binding already waits for cannot be taken to fill it.
	if code, msg := send("root", http.MethodPost, bindings, imageBindingYAML("waiting", "later-rule", "")); code != http.StatusOK {
		t.Fatal(code, msg)
	}
	if code, msg := send("team-a", http.MethodPost, policies, imagePolicyYAML("later-rule", "release", public)); code != http.StatusConflict {
		t.Errorf("filling a waiting binding: %d %s", code, msg)
	}
	// Viewing is not managing.
	if code, _ := send("viewer", http.MethodPost, policies, imagePolicyYAML("v", "release", public)); code != http.StatusForbidden {
		t.Errorf("a viewer creates a policy: %d", code)
	}
	if code, _ := send("viewer", http.MethodGet, policies, ""); code != http.StatusOK {
		t.Errorf("a viewer lists policies: %d", code)
	}
}

// What the cluster would store and nothing could use is refused with the
// reason: a pattern that matches more than it says, a key too short to
// trust, a selector no one can read.
func TestSignedImagesTakeOnlyWhatCanBeUsed(t *testing.T) {
	s := newAuditServer(t)
	public, _, _ := keyPair(t)
	policies, bindings := "/api/signed-images/policies", "/api/signed-images/bindings"
	withImage := func(name, pattern string) map[string]string {
		quoted, _ := json.Marshal(pattern)
		return rawYAML(strings.Replace(imagePolicyYAML(name, "release", public), "registry.example.com/shop/*", string(quoted), 1))
	}

	for i, pattern := range []string{"*", "nginx", "registry.example.com/team/app", "registry.example.com:5000/team/*", "registry.example.com/*"} {
		if w, _ := s.as("root", http.MethodPost, policies, withImage("ok-"+string(rune('a'+i)), pattern)); w.Code != http.StatusOK {
			t.Errorf("%q: %d %s", pattern, w.Code, w.Body)
		}
	}
	for _, pattern := range []string{
		"registry.example.com/team*", "harbor.example.com*", "**", "*/*", "r/x,y", "r/x\ry", "r/x\u00a0y",
		"nginx:1.27", "registry.example.com/app@sha256:" + strings.Repeat("a", 64), "Registry.example.com/app", " ",
	} {
		w, _ := s.as("root", http.MethodPost, policies, withImage("bad", pattern))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "spec.images[0]: "+imagesig.PatternRule) {
			t.Errorf("%q: %d %s", pattern, w.Code, w.Body)
		}
	}
	if w, _ := s.as("root", http.MethodPost, policies, withImage("bad", "registry.example.com")); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "write registry.example.com/*") {
		t.Errorf("a host alone: %d %s", w.Code, w.Body)
	}

	short, _ := rsa.GenerateKey(rand.Reader, 1024)
	shortDER, _ := x509.MarshalPKIXPublicKey(&short.PublicKey)
	shortPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: shortDER}))
	if w, _ := s.as("root", http.MethodPost, policies, rawYAML(imagePolicyYAML("bad", "release", shortPEM))); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `Key "release" is an RSA key of 1024 bits; 2048 or more are needed.`) {
		t.Errorf("a short RSA key: %d %s", w.Code, w.Body)
	}
	if w, _ := s.as("root", http.MethodPost, policies, rawYAML(imagePolicyYAML("bad", "release-2026", public, "release-2027", public))); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `Keys "release-2026" and "release-2027" are the same key.`) {
		t.Errorf("one key under two names: %d %s", w.Code, w.Body)
	}

	selector := func(expressions string) map[string]string {
		return rawYAML(imageBindingYAML("b", "ok-a", "  matchResources:\n    namespaceSelector:\n"+expressions))
	}
	for name, sel := range map[string]string{
		"In without values":     "      matchExpressions:\n        - key: kubernetes.io/metadata.name\n          operator: In\n          values: []\n",
		"an empty key":          "      matchExpressions:\n        - key: ''\n          operator: In\n          values: [shop]\n",
		"Exists with values":    "      matchExpressions:\n        - key: team\n          operator: Exists\n          values: [a]\n",
		"an unknown operator":   "      matchExpressions:\n        - key: team\n          operator: Matches\n          values: [a]\n",
		"a label no one has":    "      matchLabels:\n        'not a label': x\n",
		"a value no label has":  "      matchLabels:\n        team: 'a b'\n",
		"a field of its own":    "      matchNames: [shop]\n",
		"not a selector at all": "      - shop\n",
	} {
		if w, _ := s.as("root", http.MethodPost, bindings, selector(sel)); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "spec.matchResources.namespaceSelector") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if list := s.get(bindings); strings.TrimSpace(list) != "[]" {
		t.Errorf("a binding was stored: %s", list)
	}
	for name, sel := range map[string]string{
		"In":      "      matchExpressions:\n        - key: kubernetes.io/metadata.name\n          operator: In\n          values: [shop]\n",
		"Exists":  "      matchExpressions:\n        - key: team\n          operator: Exists\n",
		"labels":  "      matchLabels:\n        team: a\n        example.com/tier: ''\n",
		"nothing": "      {}\n",
	} {
		if w, _ := s.as("root", http.MethodPut, bindings+"/b", selector(sel)); w.Code != http.StatusOK {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

// One that is in the cluster all the same, written before these rules or
// with them taken out, is for no namespace, and the list says so.
func TestABindingWhoseSelectorCannotBeReadIsForNoNamespace(t *testing.T) {
	s := newAuditServer(t)
	gvr := schema.GroupVersionResource{Group: "sentinel.io", Version: "v1", Resource: "imagesignaturepolicybindings"}
	for name, selector := range map[string]any{
		"readable":   map[string]any{"matchLabels": map[string]any{"team": "a"}},
		"unreadable": map[string]any{"matchExpressions": []any{map[string]any{"key": "team", "operator": "In", "values": []any{}}}},
	} {
		obj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "sentinel.io/v1", "kind": "ImageSignaturePolicyBinding", "metadata": map[string]any{"name": name},
			"spec": map[string]any{"policyName": "p", "matchResources": map[string]any{"namespaceSelector": selector}},
		}}
		if _, err := s.dyn.Resource(gvr).Create(t.Context(), obj, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	var list []k8s.ImageSignatureBindingRecord
	if err := json.Unmarshal([]byte(s.get("/api/signed-images/bindings")), &list); err != nil || len(list) != 2 {
		t.Fatalf("%v %v", list, err)
	}
	for _, b := range list {
		if unreadable := b.Name == "unreadable"; unreadable != strings.HasPrefix(b.Problem, "The binding is for no namespace: spec.matchResources.namespaceSelector") {
			t.Errorf("%s: problem %q", b.Name, b.Problem)
		}
	}
}

// With the kinds missing, an account limited to namespaces is told what to
// apply as everyone else is, not that the object is not its own.
func TestALimitedAccountOnAClusterWithoutTheKinds(t *testing.T) {
	s := newAuditServer(t)
	if err := s.users.Create("team-a", "longenough", auth.RoleAdmin, []string{"team-a"}); err != nil {
		t.Fatal(err)
	}
	refusal := k8serrors.NewForbidden(schema.GroupResource{Group: "sentinel.io", Resource: "imagesignaturepolicies"}, "", nil)
	s.dyn.PrependReactor("*", "imagesignaturepolicies", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, refusal })
	s.dyn.PrependReactor("*", "imagesignaturepolicybindings", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, refusal })
	for _, path := range []string{"/api/signed-images/policies/p", "/api/signed-images/bindings/b"} {
		if w, _ := s.as("team-a", http.MethodDelete, path, nil); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "kubectl apply -f deploy/sentinel.yaml") {
			t.Errorf("DELETE %s = %d %s", path, w.Code, w.Body)
		}
	}
}
