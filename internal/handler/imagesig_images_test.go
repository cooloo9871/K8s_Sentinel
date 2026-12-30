package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/imagesig"
)

// fakeSurvey answers for the images it has an answer for, once someone has
// looked, and remembers how it was asked.
type fakeSurvey struct {
	mu      sync.Mutex
	answers map[string]imagesig.Result // by image name
	looked  map[string]bool
	looks   int
	agains  int
	againAt time.Time
}

func (f *fakeSurvey) Look(_ []imagesig.Key, images []imagesig.Image, again bool) (map[imagesig.Image]imagesig.Result, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.looks++
	if again {
		f.agains++
	}
	found, asking := map[imagesig.Image]imagesig.Result{}, 0
	for _, im := range images {
		f.looked[im.Name] = true
		if r, ok := f.answers[im.Name]; ok {
			found[im] = r
		} else {
			asking++
		}
	}
	return found, asking
}

func (f *fakeSurvey) Peek(_ []imagesig.Key, images []imagesig.Image) map[imagesig.Image]imagesig.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	found := map[imagesig.Image]imagesig.Result{}
	for _, im := range images {
		if r, ok := f.answers[im.Name]; ok && f.looked[im.Name] {
			found[im] = r
		}
	}
	return found
}

func (f *fakeSurvey) AgainAt(_ []imagesig.Key, images []imagesig.Image) time.Time {
	return f.againAt
}

func (s *auditServer) runs(namespace, name, image string) {
	s.t.Helper()
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: image}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	if _, err := s.typed.CoreV1().Pods(namespace).Create(s.t.Context(), pod, metav1.CreateOptions{}); err != nil {
		s.t.Fatal(err)
	}
}

// started says what the node reports the Pod's container runs.
func (s *auditServer) started(namespace, name, imageID string) {
	s.t.Helper()
	pods := s.typed.CoreV1().Pods(namespace)
	pod, err := pods.Get(s.t.Context(), name, metav1.GetOptions{})
	if err != nil {
		s.t.Fatal(err)
	}
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", ImageID: imageID}}
	if _, err := pods.Update(s.t.Context(), pod, metav1.UpdateOptions{}); err != nil {
		s.t.Fatal(err)
	}
}

func (s *auditServer) imagesOf(account, policy, query string) imagesPage {
	s.t.Helper()
	w, _ := s.as(account, http.MethodGet, "/api/signed-images/policies/"+policy+"/images"+query, nil)
	if w.Code != http.StatusOK {
		s.t.Fatalf("images of %s as %s: %d %s", policy, account, w.Code, w.Body)
	}
	var page imagesPage
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		s.t.Fatal(err)
	}
	return page
}

var checkedAt = time.Date(2026, 12, 30, 4, 5, 6, 0, time.UTC)

// The cluster of these tests, and what its registries would say.
func shopCluster(t *testing.T) *auditServer {
	s := newAuditServer(t)
	s.runs("shop", "cart", "registry.example.com/shop/cart:1.9")
	s.runs("shop", "fx", "registry.example.com/shop/fx:latest")
	s.runs("shop", "ledger", "registry.example.com/shop/ledger:3")
	s.runs("shop", "search", "registry.example.com/shop/search:5")
	s.runs("shop", "new", "registry.example.com/shop/new:1")
	s.runs("shop", "proxy", "nginx:1.29")
	s.runs("pay", "api", "registry.example.com/shop/pay-api:7")
	s.runs("pay", "evil", "registry.example.com/shop-evil/x:1")
	s.images.answers = map[string]imagesig.Result{
		"registry.example.com/shop/cart:1.9":  {Status: imagesig.Signed, Key: "release", Digest: "sha256:" + strings.Repeat("a", 64), At: checkedAt},
		"registry.example.com/shop/fx:latest": {Status: imagesig.NotSigned, Reason: "No signature", At: checkedAt},
		"registry.example.com/shop/ledger:3":  {Status: imagesig.NotSigned, Reason: "1 signature, none by one of the policy's keys", At: checkedAt},
		"registry.example.com/shop/search:5":  {Status: imagesig.NotChecked, Code: imagesig.CodeCredentials, Reason: "The registry wants a login; enter the registry with a username and password under Registries", At: checkedAt},
		"registry.example.com/shop/pay-api:7": {Status: imagesig.NotChecked, Code: imagesig.CodeTimeout, Reason: "The registry did not answer in time", At: checkedAt},
	}
	return s
}

func TestWhichRunningImagesAreSigned(t *testing.T) {
	s := shopCluster(t)
	key, _, _ := keyPair(t)
	s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("shop", "release", key)))

	page := s.imagesOf("root", "shop", "")
	got := map[string]imageRow{}
	var order []string
	for _, row := range page.Rows {
		got[row.Namespace+"/"+row.Name] = row
		order = append(order, row.Result)
	}
	at := "2026-12-30T04:05:06Z"
	want := map[string]imageRow{
		"shop/cart":   {Result: "signed", Image: "registry.example.com/shop/cart:1.9", Digest: "sha256:" + strings.Repeat("a", 64), Namespace: "shop", Kind: "Pod", Name: "cart", Key: "release", CheckedAt: at, ByTag: true},
		"shop/fx":     {Result: "not-signed", Image: "registry.example.com/shop/fx:latest", Namespace: "shop", Kind: "Pod", Name: "fx", Reason: "No signature", CheckedAt: at, ByTag: true},
		"shop/ledger": {Result: "not-signed", Image: "registry.example.com/shop/ledger:3", Namespace: "shop", Kind: "Pod", Name: "ledger", Reason: "1 signature, none by one of the policy's keys", CheckedAt: at, ByTag: true},
		// What to enter, and for which registry, is with the line.
		"shop/search": {Result: "not-checked", Image: "registry.example.com/shop/search:5", Namespace: "shop", Kind: "Pod", Name: "search", Reason: "The registry wants a login; enter the registry with a username and password under Registries", Registry: "registry.example.com", CheckedAt: at, ByTag: true},
		"pay/api":     {Result: "not-checked", Image: "registry.example.com/shop/pay-api:7", Namespace: "pay", Kind: "Pod", Name: "api", Reason: "The registry did not answer in time", CheckedAt: at, ByTag: true},
		// No answer yet is not an answer.
		"shop/new": {Result: "checking", Image: "registry.example.com/shop/new:1", Namespace: "shop", Kind: "Pod", Name: "new"},
		// What the policy does not name is neither signed nor unsigned to it.
		"shop/proxy": {Result: "not-covered", Image: "nginx:1.29", Namespace: "shop", Kind: "Pod", Name: "proxy"},
		"pay/evil":   {Result: "not-covered", Image: "registry.example.com/shop-evil/x:1", Namespace: "pay", Kind: "Pod", Name: "evil"},
	}
	if !reflect.DeepEqual(got, want) {
		for k, w := range want {
			if !reflect.DeepEqual(got[k], w) {
				t.Errorf("%s:\n got %+v\nwant %+v", k, got[k], w)
			}
		}
		t.Errorf("%d lines, want %d", len(got), len(want))
	}
	if want := []string{"not-signed", "not-signed", "not-checked", "not-checked", "checking", "signed", "not-covered", "not-covered"}; !reflect.DeepEqual(order, want) {
		t.Errorf("order %v", order)
	}
	if want := (imageCounts{Images: 8, Signed: 1, NotSigned: 2, NotChecked: 2, Checking: 1, NotCovered: 2}); page.Counts != want {
		t.Errorf("counts %+v", page.Counts)
	}
	if page.Asking != 1 {
		t.Errorf("asking about %d", page.Asking)
	}
	if !reflect.DeepEqual(page.Namespaces, []string{"pay", "shop"}) || len(page.Problems) != 0 {
		t.Errorf("namespaces %v, problems %v", page.Namespaces, page.Problems)
	}
	// Nothing in it reads as if anything were refused.
	raw, _ := s.as("root", http.MethodGet, "/api/signed-images/policies/shop/images", nil)
	for _, word := range []string{"refus", "denied", "Deny", "block", "reject"} {
		if strings.Contains(raw.Body.String(), word) {
			t.Errorf("the answer says %q", word)
		}
	}
}

// The answer is about what runs when the node says what that is, and about
// what the tag points to now when it does not; the line tells which.
func TestAnAnswerSaysWhetherItIsOfWhatRuns(t *testing.T) {
	s := shopCluster(t)
	running := "sha256:" + strings.Repeat("b", 64)
	s.started("shop", "cart", "registry.example.com/shop/cart@"+running)
	// An image loaded into the node: its ID is no digest of the registry's.
	s.started("shop", "fx", "sha256:"+strings.Repeat("c", 64))
	key, _, _ := keyPair(t)
	s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("shop", "release", key)))
	for _, row := range s.imagesOf("root", "shop", "").Rows {
		switch row.Name {
		case "cart":
			if row.Digest != running || row.ByTag {
				t.Errorf("what runs: %+v", row)
			}
		case "fx":
			if row.Digest != "" || !row.ByTag {
				t.Errorf("an image the node loaded: %+v", row)
			}
		}
	}
}

func TestCheckingAgainIsAskedForAndNotAssumed(t *testing.T) {
	s := shopCluster(t)
	key, _, _ := keyPair(t)
	s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("shop", "release", key)))
	s.imagesOf("root", "shop", "")
	s.imagesOf("root", "shop", "?page=2&q=cart")
	if s.images.agains != 0 {
		t.Error("opening the page asked to check again")
	}
	s.imagesOf("root", "shop", "?refresh=1")
	if s.images.agains != 1 {
		t.Errorf("check again reached the survey %d times", s.images.agains)
	}
}

func TestManyImagesAreFilteredAndPaged(t *testing.T) {
	s := newAuditServer(t)
	for i := 0; i < 230; i++ {
		ns := "shop"
		if i%10 == 0 {
			ns = "pay"
		}
		image := fmt.Sprintf("registry.example.com/shop/app-%03d:1", i)
		s.runs(ns, fmt.Sprintf("app-%03d", i), image)
		status := imagesig.Signed
		if i%4 == 0 {
			status = imagesig.NotSigned
		}
		s.images.answers[image] = imagesig.Result{Status: status, At: checkedAt}
	}
	key, _, _ := keyPair(t)
	s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("shop", "release", key)))

	for _, tc := range []struct {
		query             string
		total, page, rows int
		first             string
	}{
		{"", 230, 1, 100, "app-000"},
		{"?page=2", 230, 2, 100, ""},
		{"?page=3", 230, 3, 30, ""},
		{"?page=99", 230, 3, 30, ""},
		{"?page=-4", 230, 1, 100, "app-000"},
		{"?result=not-signed", 58, 1, 58, "app-000"},
		{"?result=signed", 172, 1, 100, "app-010"},
		{"?result=signed,not-signed&page=3", 230, 3, 30, ""},
		{"?result=not-checked", 0, 1, 0, ""},
		{"?namespace=pay", 23, 1, 23, "app-000"},
		{"?namespace=pay&result=signed", 11, 1, 11, "app-010"},
		{"?q=APP-11", 10, 1, 10, "app-112"},
		{"?q=pod", 230, 1, 100, "app-000"},
		{"?q=nothing-of-the-kind", 0, 1, 0, ""},
	} {
		page := s.imagesOf("root", "shop", tc.query)
		if page.Total != tc.total || page.Page != tc.page || len(page.Rows) != tc.rows || page.PageSize != 100 {
			t.Errorf("%s: total %d page %d rows %d", tc.query, page.Total, page.Page, len(page.Rows))
		}
		if tc.first != "" && page.Rows[0].Name != tc.first {
			t.Errorf("%s: first line %s", tc.query, page.Rows[0].Name)
		}
		// The counts are of the policy, whatever is filtered.
		if page.Counts.Images != 230 || page.Counts.NotSigned != 58 {
			t.Errorf("%s: counts %+v", tc.query, page.Counts)
		}
	}
}

func TestALimitedAccountSeesTheImagesOfItsNamespaces(t *testing.T) {
	s := shopCluster(t)
	for name, namespaces := range map[string][]string{"shop-admin": {"shop"}, "pay-admin": {"pay"}} {
		if err := s.users.Create(name, "longenough", auth.RoleAdmin, namespaces); err != nil {
			t.Fatal(err)
		}
	}
	key, _, _ := keyPair(t)
	s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("everywhere", "release", key)))
	if w, _ := s.as("shop-admin", http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("shops", "release", key))); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}

	page := s.imagesOf("shop-admin", "shops", "")
	for _, row := range page.Rows {
		if row.Namespace != "shop" {
			t.Errorf("a line of namespace %s", row.Namespace)
		}
	}
	if page.Counts.Images != 6 || !reflect.DeepEqual(page.Namespaces, []string{"shop"}) {
		t.Errorf("counts %+v, namespaces %v", page.Counts, page.Namespaces)
	}
	if s.images.looked["registry.example.com/shop/pay-api:7"] {
		t.Error("an image of another namespace was asked about for a limited account")
	}
	// The policy is for its maker's namespaces, whoever looks.
	if page := s.imagesOf("root", "shops", ""); page.Counts.Images != 6 {
		t.Errorf("the whole-cluster account sees %d images of a policy for one namespace", page.Counts.Images)
	}
	// Not the cluster's policy, and not another account's.
	for account, policy := range map[string]string{"shop-admin": "everywhere", "pay-admin": "shops"} {
		if w, _ := s.as(account, http.MethodGet, "/api/signed-images/policies/"+policy+"/images", nil); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "registry.example.com") {
			t.Errorf("%s reads the images of %s: %d %s", account, policy, w.Code, w.Body)
		}
	}
	// And the same in the list.
	var list []listedImagePolicy
	w, _ := s.as("shop-admin", http.MethodGet, "/api/signed-images/policies", nil)
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 1 || list[0].Found == nil || list[0].Found.Images != 6 {
		t.Errorf("the list: %s", w.Body)
	}
}

func TestTheListSaysWhatWasFoundAndAsksNothing(t *testing.T) {
	s := shopCluster(t)
	key, _, _ := keyPair(t)
	s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("shop", "release", key)))
	list := func() listedImagePolicy {
		var got []listedImagePolicy
		if err := json.Unmarshal([]byte(s.get("/api/signed-images/policies")), &got); err != nil || len(got) != 1 {
			t.Fatalf("%v %v", got, err)
		}
		return got[0]
	}
	if got := list(); got.Found != nil || got.Name != "shop" || len(got.Keys) != 1 {
		t.Errorf("before anyone looked: %+v", got.Found)
	}
	if s.images.looks != 0 {
		t.Fatal("the list asked about images")
	}
	s.imagesOf("root", "shop", "")
	looks := s.images.looks
	if got := list().Found; got == nil || got.NotSigned != 2 || got.NotChecked != 2 || got.Signed != 1 {
		t.Errorf("after: %+v", got)
	}
	if s.images.looks != looks {
		t.Error("the list asked about images")
	}
}

// A policy stored before the rules, or past them: what cannot be read names
// no image and signs none, and the page says so.
func TestAStoredPolicyThatCannotBeReadNamesNothing(t *testing.T) {
	s := shopCluster(t)
	key, _, _ := keyPair(t)
	gvr := schema.GroupVersionResource{Group: "sentinel.io", Version: "v1", Resource: "imagesignaturepolicies"}
	store := func(name string, images []any, keys ...any) {
		obj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "sentinel.io/v1", "kind": "ImageSignaturePolicy", "metadata": map[string]any{"name": name},
			"spec": map[string]any{"images": images, "keys": keys},
		}}
		if _, err := s.dyn.Resource(gvr).Create(t.Context(), obj, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	good := map[string]any{"name": "release", "publicKey": key}
	bad := map[string]any{"name": "old", "publicKey": "not a key"}
	store("old-pattern", []any{"registry.example.com/shop/*/x:1.*", "registry.example.com/shop/cart"}, good)
	store("only-old-pattern", []any{"registry.example.com/sho*"}, good)
	store("old-key", []any{"registry.example.com/shop/*"}, good, bad)
	store("no-key", []any{"registry.example.com/shop/*"}, bad)

	page := s.imagesOf("root", "old-pattern", "")
	if len(page.Problems) != 1 || !strings.Contains(page.Problems[0], `"registry.example.com/shop/*/x:1.*" names no image`) {
		t.Errorf("problems %q", page.Problems)
	}
	if page.Counts.Signed != 1 || page.Counts.NotCovered != 7 {
		t.Errorf("counts %+v", page.Counts)
	}
	page = s.imagesOf("root", "only-old-pattern", "")
	if len(page.Problems) != 1 || page.Counts.NotCovered != 8 {
		t.Errorf("a pattern that cannot be read named something: %+v %q", page.Counts, page.Problems)
	}
	page = s.imagesOf("root", "old-key", "")
	if len(page.Problems) != 1 || !strings.Contains(page.Problems[0], "1 of the 2 keys cannot be read") || page.Counts.Signed != 1 {
		t.Errorf("%+v %q", page.Counts, page.Problems)
	}
	// Without a key nothing is called not signed: it is not known.
	page = s.imagesOf("root", "no-key", "")
	if page.Counts.NotChecked != 6 || page.Counts.NotSigned != 0 || page.Counts.Signed != 0 || page.Rows[0].Reason != "The policy has no public key that can be read" {
		t.Errorf("%+v %+v", page.Counts, page.Rows[0])
	}
}

func TestTheImagesOfAPolicyThatIsNotThere(t *testing.T) {
	s := shopCluster(t)
	if w, _ := s.as("root", http.MethodGet, "/api/signed-images/policies/none/images", nil); w.Code != http.StatusNotFound {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	// Reading is for whoever may read the page.
	key, _, _ := keyPair(t)
	s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("shop", "release", key)))
	if w, _ := s.as("viewer", http.MethodGet, "/api/signed-images/policies/shop/images", nil); w.Code != http.StatusOK {
		t.Errorf("a read-only account: %d %s", w.Code, w.Body)
	}
}

func (s *auditServer) namespace(name string, labels map[string]string) {
	s.t.Helper()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
	if _, err := s.typed.CoreV1().Namespaces().Create(s.t.Context(), ns, metav1.CreateOptions{}); err != nil {
		s.t.Fatal(err)
	}
}

func (s *auditServer) listedPolicy(name string) listedImagePolicy {
	s.t.Helper()
	var got []listedImagePolicy
	if err := json.Unmarshal([]byte(s.get("/api/signed-images/policies")), &got); err != nil {
		s.t.Fatal(err)
	}
	for _, p := range got {
		if p.Name == name {
			return p
		}
	}
	s.t.Fatalf("no policy %s in the list", name)
	return listedImagePolicy{}
}

func namespacesOf(page imagesPage) map[string]int {
	out := map[string]int{}
	for _, row := range page.Rows {
		out[row.Namespace]++
	}
	return out
}

// Once a policy has a binding, its page and its counts are of the namespaces
// the bindings select: where the rule is, not where it could be.
func TestOnceBoundThePageIsOfTheBoundNamespaces(t *testing.T) {
	s := shopCluster(t)
	s.namespace("shop", map[string]string{"team": "shop"})
	s.namespace("pay", map[string]string{"team": "pay"})
	key, _, _ := keyPair(t)
	s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("shop", "release", key)))
	selects := func(team string) string {
		return "  matchResources:\n    namespaceSelector:\n      matchLabels:\n        team: " + team + "\n"
	}

	// Without a binding: every namespace, as the policy could be bound.
	if got := namespacesOf(s.imagesOf("root", "shop", "")); got["shop"] != 6 || got["pay"] != 2 {
		t.Errorf("without a binding: %v", got)
	}

	// Bound where nothing is: no line, and nothing red in the list.
	s.do(http.MethodPost, "/api/signed-images/bindings", rawYAML(imageBindingYAML("nowhere", "shop", selects("nobody"))))
	page := s.imagesOf("root", "shop", "")
	if len(page.Rows) != 0 || page.Counts != (imageCounts{}) || len(page.Namespaces) != 0 {
		t.Errorf("bound to no namespace: counts %+v, %d lines, namespaces %v", page.Counts, len(page.Rows), page.Namespaces)
	}
	if got := s.listedPolicy("shop"); got.Found != nil {
		t.Errorf("bound to no namespace, the list says %+v", got.Found)
	}

	// Bound to one: that one.
	s.do(http.MethodPost, "/api/signed-images/bindings", rawYAML(imageBindingYAML("in-shop", "shop", selects("shop"))))
	page = s.imagesOf("root", "shop", "")
	if got := namespacesOf(page); got["shop"] != 6 || len(got) != 1 {
		t.Errorf("bound to shop: %v", got)
	}
	if page.Counts.NotChecked != 1 || page.Counts.NotSigned != 2 {
		t.Errorf("bound to shop: %+v", page.Counts)
	}
	if got := s.listedPolicy("shop").Found; got == nil || got.NotChecked != 1 || got.NotSigned != 2 {
		t.Errorf("bound to shop, the list says %+v", got)
	}

	// A second binding adds its namespaces; another policy's binding adds none.
	s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("other", "release", key)))
	s.do(http.MethodPost, "/api/signed-images/bindings", rawYAML(imageBindingYAML("others", "other", selects("pay"))))
	if got := namespacesOf(s.imagesOf("root", "shop", "")); len(got) != 1 {
		t.Errorf("another policy's binding: %v", got)
	}
	s.do(http.MethodPost, "/api/signed-images/bindings", rawYAML(imageBindingYAML("in-pay", "shop", selects("pay"))))
	if got := namespacesOf(s.imagesOf("root", "shop", "")); got["shop"] != 6 || got["pay"] != 2 {
		t.Errorf("bound to shop and to pay: %v", got)
	}

	// A binding without a selector is for every namespace.
	s.do(http.MethodPost, "/api/signed-images/bindings", rawYAML(imageBindingYAML("all", "other", "")))
	if got := namespacesOf(s.imagesOf("root", "other", "")); got["shop"] != 6 || got["pay"] != 2 {
		t.Errorf("bound without a selector: %v", got)
	}
}

// A binding whose selector cannot be read is for no namespace. The page says
// so, and the list does not let the policy pass for looked at and clean.
func TestABindingThatCannotBeReadIsSaidOnThePageAndInTheList(t *testing.T) {
	s := shopCluster(t)
	s.namespace("shop", nil)
	s.namespace("pay", nil)
	key, _, _ := keyPair(t)
	s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("shop", "release", key)))
	if s.listedPolicy("shop").BindingUnread {
		t.Error("without a binding the list says one cannot be read")
	}
	gvr := schema.GroupVersionResource{Group: "sentinel.io", Version: "v1", Resource: "imagesignaturepolicybindings"}
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "sentinel.io/v1", "kind": "ImageSignaturePolicyBinding", "metadata": map[string]any{"name": "old"},
		"spec": map[string]any{"policyName": "shop", "matchResources": map[string]any{"namespaceSelector": map[string]any{
			"matchExpressions": []any{map[string]any{"key": "team", "operator": "In", "values": []any{}}}}}},
	}}
	if _, err := s.dyn.Resource(gvr).Create(t.Context(), obj, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	page := s.imagesOf("root", "shop", "")
	want := `The binding "old" is for no namespace: its namespace selector cannot be read.`
	if len(page.Problems) != 1 || page.Problems[0] != want {
		t.Errorf("problems %q", page.Problems)
	}
	if len(page.Rows) != 0 {
		t.Errorf("%d lines for a policy bound nowhere that can be read", len(page.Rows))
	}
	if got := s.listedPolicy("shop"); !got.BindingUnread || got.Found != nil {
		t.Errorf("the list: unread %v, found %+v", got.BindingUnread, got.Found)
	}
}

// A registry an Admin entered with a login is asked only about what a node
// reports having pulled for the Pod. Otherwise whoever may write a Pod could
// name any image of that registry and read whether it is there and who
// signed it.
func TestALoginIsUsedOnlyForWhatANodePulled(t *testing.T) {
	s := shopCluster(t)
	if err := s.users.Create("shop-admin", "longenough", auth.RoleAdmin, []string{"shop"}); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("c", 64)
	s.runs("shop", "probe", "registry.example.com/shop/secret-of-another-team:1")
	s.started("shop", "cart", "registry.example.com/shop/cart@"+digest)
	key, _, _ := keyPair(t)
	if w, _ := s.as("shop-admin", http.MethodPost, "/api/signed-images/policies", rawYAML(imagePolicyYAML("shops", "release", key))); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	byName := func(page imagesPage) map[string]imageRow {
		out := map[string]imageRow{}
		for _, row := range page.Rows {
			out[row.Name] = row
		}
		return out
	}

	// Entered without a login: anyone could ask the registry the same.
	s.do(http.MethodPost, "/api/registries", map[string]any{"name": "open", "type": "docker", "url": "https://registry.example.com", "filters": []string{"a/*"}, "intervalDays": 7})
	s.imagesOf("shop-admin", "shops", "")
	if !s.images.looked["registry.example.com/shop/secret-of-another-team:1"] {
		t.Error("a registry entered without a login was not asked about an image by its tag")
	}

	// With a login.
	s.images.looked = map[string]bool{}
	s.do(http.MethodPost, "/api/registries", map[string]any{"name": "private", "type": "docker", "url": "https://registry.example.com", "username": "robot", "password": "Robot-Secret-1", "filters": []string{"a/*"}, "intervalDays": 7})
	for _, account := range []string{"shop-admin", "root"} {
		policy := "shops"
		rows := byName(s.imagesOf(account, policy, ""))
		probe := rows["probe"]
		if probe.Result != "not-checked" || probe.Reason != "No node has pulled this image for the Pod" || probe.Digest != "" || probe.Registry != "" || probe.CheckedAt != "" {
			t.Errorf("%s: an image no node pulled: %+v", account, probe)
		}
		if cart := rows["cart"]; cart.Result != "signed" || cart.Digest != digest {
			t.Errorf("%s: an image a node pulled: %+v", account, cart)
		}
	}
	if s.images.looked["registry.example.com/shop/secret-of-another-team:1"] || s.images.looked["registry.example.com/shop/fx:latest"] {
		t.Errorf("the login was used for an image no node pulled: %v", s.images.looked)
	}
	if !s.images.looked["registry.example.com/shop/cart:1.9"] {
		t.Error("the image a node pulled was not asked about")
	}
	// An image of another registry is asked about by its tag as before.
	if got := s.listedPolicy("shops").Found; got == nil || got.Signed != 1 || got.NotChecked != 5 {
		t.Errorf("the list: %+v", got)
	}
}

// The link to Registries is for a registry a person would enter there, not
// for a name of the cluster's own; and the page is told when checking again
// will next ask anything.
func TestWhatTheLineOffersToEnter(t *testing.T) {
	s := newAuditServer(t)
	s.namespace("default", nil)
	s.namespace("registry", nil)
	notEntered := " is not a public address, and the registry is not one entered under Registries"
	s.images.answers = map[string]imagesig.Result{}
	want := map[string]string{
		"harbor.internal/shop/app:1":                  "harbor.internal",
		"harbor.internal:8443/shop/app:1":             "harbor.internal:8443",
		"kubernetes.default/x/y:v1":                   "",
		"registry.registry:5000/a/b:1":                "",
		"registry.registry.svc/a/b:1":                 "",
		"registry.other.svc.cluster.local:5000/a/b:1": "",
		"reg.elsewhere.svc.example:5000/a/b:1":        "",
	}
	i := 0
	for image := range want {
		i++
		s.runs("default", fmt.Sprint("p", i), image)
		ref, _ := imagesig.ParseRef(image)
		s.images.answers[image] = imagesig.Result{Status: imagesig.NotChecked, Code: imagesig.CodeAddress, Reason: ref.Registry + notEntered, At: checkedAt}
	}
	key, _, _ := keyPair(t)
	s.do(http.MethodPost, "/api/signed-images/policies", rawYAML(strings.Replace(imagePolicyYAML("all", "release", key), "registry.example.com/shop/*", `"*"`, 1)))
	page := s.imagesOf("root", "all", "")
	if len(page.Rows) != len(want) {
		t.Fatalf("%d lines", len(page.Rows))
	}
	for _, row := range page.Rows {
		if row.Registry != want[row.Image] {
			t.Errorf("%s: offers to enter %q, want %q", row.Image, row.Registry, want[row.Image])
		}
	}

	if page.AgainAt != "" {
		t.Errorf("againAt %q when checking again would ask now", page.AgainAt)
	}
	s.images.againAt = checkedAt.Add(30 * time.Second)
	if got := s.imagesOf("root", "all", "").AgainAt; got != "2026-12-30T04:05:36Z" {
		t.Errorf("againAt %q", got)
	}
}
