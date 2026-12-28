package handler

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	k8stesting "k8s.io/client-go/testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
)

// What the review of this change found, each as the request that showed it.

// anonymous sends a request without a session.
func (s *auditServer) anonymous(method, path string, body any) *httptest.ResponseRecorder {
	data, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, strings.NewReader(string(data)))
	req.RemoteAddr = "203.0.113.7:999"
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	return w
}

func (s *auditServer) logBytes() int64 {
	var n int64
	_ = filepath.WalkDir(filepath.Join(s.dir, "audit"), func(_ string, d os.DirEntry, err error) error {
		if info, ierr := d.Info(); err == nil && ierr == nil && !d.IsDir() && d.Name() != "reserve" {
			n += info.Size()
		}
		return nil
	})
	return n
}

func (s *auditServer) successes() int {
	return len(s.log.Page(context.Background(), audit.Query{Result: "ok", Limit: 500}).Entries)
}

// Must-fix 1. The log is never trimmed, so nothing anyone sends removes an
// entry; what is left to bound is how much anyone can make it grow. Each
// built-in role and a caller without a session send as much and as large as
// they can: the changes made before are all still there, and the log has
// grown by little.
func TestNobodyCanPushOutOrBuryWhatWasChanged(t *testing.T) {
	huge := strings.Repeat("N", 900<<10)
	deep := strings.Repeat(`{"a":`, 100000) + "1" + strings.Repeat("}", 100000)
	for name, flood := range map[string]func(s *auditServer, i int){
		"a viewer, refused, with a name of 900 KB": func(s *auditServer, i int) {
			s.as("viewer", "POST", "/api/users", map[string]string{"username": huge})
		},
		"a viewer, refused, with a new name each time": func(s *auditServer, i int) {
			s.as("viewer", "POST", "/api/users", map[string]string{"username": fmt.Sprint("user-", i, huge[:4000])})
		},
		"a viewer, refused, with a manifest of 900 KB": func(s *auditServer, i int) {
			s.as("viewer", "POST", "/api/cnp", map[string]string{"rawYaml": strings.Replace(cnpYAML, "allow-web", fmt.Sprint("p", i, huge), 1)})
		},
		"a viewer, refused, on a path as long as it likes": func(s *auditServer, i int) {
			s.as("viewer", "DELETE", "/api/users/"+fmt.Sprint(i)+huge[:6000]+"?namespace="+huge[:6000], nil)
		},
		"a viewer, with a body nested 100000 deep": func(s *auditServer, i int) {
			s.as("viewer", "POST", "/api/users", fmt.Sprintf(`{"username":"u%d","x":%s}`, i, deep))
		},
		"a viewer changing its own password over and over": func(s *auditServer, i int) {
			if i < 6 { // each is a real change, and slow
				s.as("viewer", "PUT", "/api/users/viewer/password", map[string]string{"currentPassword": "longenough", "password": "longenough"})
			}
		},
		"an admin, refused by validation, with a name of 900 KB": func(s *auditServer, i int) {
			s.as("root", "POST", "/api/roles", map[string]any{"name": fmt.Sprint(i) + huge, "permissions": map[string]string{}})
		},
		"an admin, whose requests the cluster refuses": func(s *auditServer, i int) {
			s.as("root", "POST", "/api/cnp", map[string]string{"rawYaml": strings.Replace(cnpYAML, "kind: CiliumNetworkPolicy", fmt.Sprint("kind: K", i, huge[:5000]), 1)})
		},
		"nobody, failing to sign in under a name of 900 KB": func(s *auditServer, i int) {
			s.anonymous("POST", "/api/auth/login", map[string]string{"username": fmt.Sprint(i) + huge, "password": "x"})
		},
		"nobody, sending what needs a session": func(s *auditServer, i int) {
			s.anonymous("POST", "/api/users", map[string]string{"username": fmt.Sprint(i) + huge})
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newAuditServer(t)
			for i := 0; i < 40; i++ {
				s.do("PUT", "/api/settings/session-ttl", map[string]int{"sessionTTL": 1000 + i})
			}
			before := s.logBytes()
			for i := 0; i < 400; i++ {
				flood(s, i)
			}
			s.log.Flush()
			if got := s.successes(); got < 40 {
				t.Errorf("%d of the 40 changes are left", got)
			}
			// Thirty refusals a minute an account, and a count of the rest.
			if grew := s.logBytes() - before; grew > 64<<10 {
				t.Errorf("400 requests made the log grow by %d bytes", grew)
			}
			for _, e := range s.log.List() {
				if len(e.User) > 200 || len(e.Name) > 300 || len(e.Target) > 600 || len(e.Path) > 600 || len(e.Reason) > 400 {
					t.Fatalf("an entry holds what was sent at its length: user %d, name %d, target %d, path %d, reason %d bytes",
						len(e.User), len(e.Name), len(e.Target), len(e.Path), len(e.Reason))
				}
			}
		})
	}
}

// Must-fix 2a. A URL is recorded without the account in it, wherever it is.
// Must-fix 2c. In a manifest, what is known to carry a credential is not
// recorded, whatever the name of its field and whatever its type.
func TestAuditHoldsNoSecretOutOfAURLOrAManifest(t *testing.T) {
	s := newAuditServer(t)
	s.do("POST", "/api/registries", map[string]any{"name": "r", "type": "docker", "url": strings.Replace(s.registry, "http://", "http://reguser:Url-Secret-1@", 1), "filters": []string{"a/*"}, "intervalDays": 7})
	e := s.do("PUT", "/api/settings/directory", map[string]any{"url": "ldaps://binder:Url-Secret-3@dc.example.com", "baseDN": "DC=x"})
	if !has(changes(e), "url: ∅ → ldaps://dc.example.com") {
		t.Errorf("the directory's address without its account: %v", changes(e))
	}
	// Only the account in it changes: that it changed is said, not to what.
	e = s.do("PUT", "/api/settings/directory", map[string]any{"url": "ldaps://binder:Url-Secret-4@dc.example.com", "baseDN": "DC=x"})
	if !has(changes(e), "url: ldaps://dc.example.com → ldaps://dc.example.com (changed)") {
		t.Errorf("a change of the account in an address: %v", changes(e))
	}
	s.as("root", "POST", "/api/registries/test", map[string]any{"name": "t", "type": "docker", "url": "https://u:Url-Secret-5@registry.invalid/v2?access_token=Url-Secret-2", "filters": []string{"a/*"}})
	s.as("root", "POST", "/api/alerts/test", map[string]any{"webhookURL": "https://u:Url-Secret-6@hooks.invalid/T0/Url-Secret-7?k=Url-Secret-8"})

	manifest := `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: l7
  namespace: shop
  annotations:
    hook: https://hooks.example.com/services/T0/Manifest-Secret-1
    dsn: postgres://app:Manifest-Secret-2@db/x?sslkey=Manifest-Secret-3
    conn: "host=db user=app password=Manifest-Secret-4 dbname=x"
    run: "curl -H 'Authorization: Bearer Manifest-Secret-5-abcdef' --token Manifest-Secret-6 x"
spec:
  endpointSelector: {}
  egress:
    - toPorts:
        - ports: [{port: "80", protocol: TCP}]
          rules:
            http:
              - headerMatches:
                  - name: X-Auth
                    value: Manifest-Secret-7
                headers: ["X-Upstream: Manifest-Secret-8"]
  password: 1234509876
  token: {value: Manifest-Secret-9}
  apiKeys: [{id: Manifest-Secret-10}]
  env:
    - name: PLAIN_NAME
      value: Manifest-Secret-11
  stringData: {anything: Manifest-Secret-12}
`
	e = s.do("POST", "/api/cnp", map[string]string{"rawYaml": manifest})
	for _, want := range []string{
		"metadata.annotations.hook: ∅ → https://hooks.example.com/…",
		"spec.egress[0].toPorts[0].rules.http[0].headerMatches[0].name: ∅ → X-Auth",
		"spec.egress[0].toPorts[0].rules.http[0].headerMatches[0].value: ∅ → ∅ (set)",
		"spec.egress[0].toPorts[0].rules.http[0].headers: ∅ → X-Upstream: (withheld) (set)",
		"spec.password: ∅ → ∅ (set)",
		"spec.token: ∅ → ∅ (set)",
		"spec.env[0].name: ∅ → PLAIN_NAME",
	} {
		if !has(changes(e), want) {
			t.Errorf("no change %q among:\n  %s", want, strings.Join(changes(e), "\n  "))
		}
	}
	// The same through a template, which holds a manifest, and a tracing and
	// an admission policy.
	s.do("POST", "/api/templates", map[string]any{"id": "custom-1", "name": "t", "category": "network", "yaml": manifest})
	s.as("root", "POST", "/api/policies", map[string]string{"source": "yaml", "rawYaml": strings.Replace(tracingYAML, "spec:", "spec:\n  apiToken: Manifest-Secret-13\n  env: [{name: A, value: Manifest-Secret-14}]", 1)})
	s.as("root", "POST", "/api/vap", map[string]string{"rawYaml": strings.Replace(vapYAML("Fail"), "spec:", "spec:\n  clientSecret: Manifest-Secret-15", 1)})
	for i := 1; i <= 8; i++ {
		if at := s.grep(fmt.Sprint("Url-Secret-", i)); at != "" {
			t.Errorf("Url-Secret-%d is in %.300s", i, at)
		}
	}
	for i := 1; i <= 15; i++ {
		if at := s.grep(fmt.Sprint("Manifest-Secret-", i)); at != "" {
			t.Errorf("Manifest-Secret-%d is in %.300s", i, at)
		}
	}
	if at := s.grep("1234509876"); at != "" {
		t.Errorf("a number under a credential's name is in %.300s", at)
	}
}

// Must-fix 2b. The cluster refuses a manifest by quoting what it will not
// have. These are refusals as the API server words them; the entry says the
// cluster refused it, as what and which field, in none of its words.
func TestAuditDoesNotTakeTheClustersWordForIt(t *testing.T) {
	gk := schema.GroupKind{Group: "networking.k8s.io", Kind: "NetworkPolicy"}
	for name, c := range map[string]struct {
		refuse error
		want   string
	}{
		"a value that is not valid": {
			apierrors.NewInvalid(gk, "allow-web", field.ErrorList{field.Invalid(field.NewPath("spec", "podSelector", "matchLabels"), "Echoed Secret Value!", "a valid label must be an empty string or consist of alphanumeric characters")}),
			"refused by the cluster as Invalid: spec.podSelector.matchLabels (FieldValueInvalid)",
		},
		"an expression that does not compile": {
			apierrors.NewInvalid(schema.GroupKind{Group: "admissionregistration.k8s.io", Kind: "ValidatingAdmissionPolicy"}, "p", field.ErrorList{field.Invalid(field.NewPath("spec", "validations").Index(0).Child("expression"), "object.x == 'Echoed Secret Value!' &&",
				"compilation failed: ERROR: <input>:1:38: Syntax error: mismatched input '<EOF>'\n | object.x == 'Echoed Secret Value!' &&\n | .....................................^")}),
			"refused by the cluster as Invalid: spec.validations[0].expression (FieldValueInvalid)",
		},
		"an admission webhook that says no in its own words": {
			&apierrors.StatusError{ErrStatus: metav1.Status{Status: metav1.StatusFailure, Code: 400, Reason: metav1.StatusReasonBadRequest,
				Message: `admission webhook "policy.example.com" denied the request: label password=Echoed Secret Value! is not allowed`}},
			"refused by the cluster as BadRequest",
		},
		"a webhook that gives no reason at all": {
			&apierrors.StatusError{ErrStatus: metav1.Status{Status: metav1.StatusFailure, Code: 403, Message: `denied: Echoed Secret Value!`}},
			"refused by the cluster",
		},
		"not allowed to": {
			apierrors.NewForbidden(schema.GroupResource{Group: "cilium.io", Resource: "ciliumnetworkpolicies"}, "allow-web", fmt.Errorf("Echoed Secret Value!")),
			"refused by the cluster as Forbidden",
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newAuditServer(t)
			s.dyn.PrependReactor("*", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
				if a.GetVerb() == "create" || a.GetVerb() == "update" || a.GetVerb() == "patch" || a.GetVerb() == "delete" {
					return true, nil, c.refuse
				}
				return false, nil, nil
			})
			secretYAML := func(y string) map[string]string {
				return map[string]string{"source": "yaml", "rawYaml": strings.Replace(y, "metadata:", "metadata:\n  labels:\n    note: \"Echoed Secret Value!\"", 1)}
			}
			for route, body := range map[string]any{
				"POST /api/cnp":                                  secretYAML(cnpYAML),
				"PUT /api/cnp/allow-web?namespace=shop":          secretYAML(cnpYAML),
				"POST /api/policies":                             secretYAML(tracingYAML),
				"PUT /api/policies/watch-shells?namespace=shop":  secretYAML(tracingYAML),
				"POST /api/vap":                                  secretYAML(vapYAML("Fail")),
				"PUT /api/vap/verify-no-latest":                  secretYAML(vapYAML("Fail")),
				"POST /api/vap-bindings":                         secretYAML(bindingYAML2("Deny")),
				"PUT /api/vap-bindings/verify-no-latest-binding": secretYAML(bindingYAML2("Deny")),
				"POST /api/quarantine":                           map[string]string{"namespace": "shop", "pod": "Echoed Secret Value!"},
			} {
				method, path, _ := strings.Cut(route, " ")
				w, e := s.as("root", method, path, body)
				if e == nil {
					t.Errorf("%s: no entry (%d %s)", route, w.Code, w.Body)
					continue
				}
				if w.Code < 400 {
					t.Errorf("%s: %d, the cluster was to refuse it", route, w.Code)
				}
				if !strings.Contains(w.Body.String(), "Echoed Secret Value!") && !strings.Contains(route, "quarantine") && w.Code != http.StatusNotFound {
					t.Logf("%s: the account was told %s", route, w.Body)
				}
				if e.Reason != c.want && !strings.HasPrefix(route, "POST /api/quarantine") && w.Code != http.StatusNotFound {
					t.Errorf("%s: reason %q, want %q", route, e.Reason, c.want)
				}
			}
			if at := s.grep("Echoed Secret Value!"); at != "" && !strings.Contains(at, `"name":"Echoed Secret Value!"`) {
				t.Errorf("what the cluster quoted is in %.400s", at)
			}
		})
	}
}

// Should-fix 6. A change that was made and could not be read back says so,
// and does not say every field was removed.
func TestAChangeThatCouldNotBeReadBack(t *testing.T) {
	s := newAuditServer(t)
	s.do("POST", "/api/cnp", map[string]string{"rawYaml": cnpYAML})
	changed := false
	s.dyn.PrependReactor("*", "ciliumnetworkpolicies", func(a k8stesting.Action) (bool, runtime.Object, error) {
		switch a.GetVerb() {
		case "update", "patch":
			changed = true
		case "get":
			if changed {
				return true, nil, fmt.Errorf("context canceled")
			}
		}
		return false, nil, nil
	})
	e := s.do("PUT", "/api/cnp/allow-web?namespace=shop&scope=namespace", map[string]string{"rawYaml": strings.Replace(cnpYAML, `"80"`, `"8080"`, 1)})
	if len(e.Changes) != 0 || e.Objects != audit.ObjectsUnread || e.Before != "" || e.After != "" {
		t.Errorf("the entry says %v, objects %q", changes(e), e.Objects)
	}
}

// Should-fix 7. A policy's name is a name, whatever word is in it.
func TestSettingEveryPolicyToMonitoringNamesThem(t *testing.T) {
	s := newAuditServer(t)
	s.do("POST", "/api/policies", map[string]string{"source": "yaml", "rawYaml": strings.Replace(tracingYAML, "watch-shells", "detect-secret-token-access", 1)})
	s.do("PUT", "/api/policies/detect-secret-token-access/mode?namespace=shop", map[string]string{"mode": "Protect"})
	e := s.do("PUT", "/api/mode", map[string]string{"mode": "Monitoring"})
	if got := changes(e); len(got) != 1 || got[0] != "shop/detect-secret-token-access: Protect → Monitoring" {
		t.Errorf("changes: %v", got)
	}
	if !strings.Contains(e.Before, "Protect") || !strings.Contains(e.After, "Monitoring") {
		t.Errorf("before %q after %q", e.Before, e.After)
	}
}

// Should-fix 9. What the account was told is what the entry says: no word of
// it is taken out because the request carried that word.
func TestAReasonIsNotRewrittenByWhatWasSent(t *testing.T) {
	for _, password := range []string{"incorrect", "password", "current"} {
		s := newAuditServer(t)
		_, e := s.as("viewer", "PUT", "/api/users/viewer/password", map[string]string{"currentPassword": "not-it-" + password, "password": password})
		if e == nil || !strings.Contains(strings.ToLower(e.Reason), "current password is incorrect") {
			t.Errorf("with the new password %q the reason is %+v", password, e)
		}
	}
	s := newAuditServer(t)
	_, e := s.as("viewer", "POST", "/api/users", map[string]string{"username": "u", "x_token": "role", "y_secret": "does", "z_password": "allow"})
	if e == nil || strings.Contains(e.Reason, audit.Withheld) || e.Reason == "" {
		t.Errorf("a refusal emptied by who was refused: %+v", e)
	}
}

// A cluster-wide policy is in no namespace, whatever its manifest says.
func TestAClusterwidePolicyHasNoNamespace(t *testing.T) {
	s := newAuditServer(t)
	y := "apiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nmetadata:\n  name: verify-ccnp\n  namespace: default\nspec:\n  endpointSelector: {}\n"
	e := s.do("POST", "/api/cnp", map[string]string{"rawYaml": y})
	if e.Namespace != "" || e.Target != "verify-ccnp" {
		t.Errorf("recorded in namespace %q as %q", e.Namespace, e.Target)
	}
}

// A request refused before it was admitted is named from its body when the
// whole body is short (namedFrom); of a longer one nothing is read, and it is
// recorded without.
func TestWhatARefusedRequestWasAbout(t *testing.T) {
	s := newAuditServer(t)
	_, e := s.as("viewer", "POST", "/api/cnp", map[string]string{"rawYaml": cnpYAML})
	if e == nil || e.Namespace != "shop" || e.Name != "allow-web" || e.Status != 403 {
		t.Errorf("a refused create: %+v", e)
	}
	_, e = s.as("viewer", "POST", "/api/cnp", map[string]string{"pad": strings.Repeat("x", namedFrom), "rawYaml": cnpYAML})
	if e == nil || e.Name != "" || e.Status != 403 || e.Reason == "" {
		t.Errorf("a refused create longer than that: %+v", e)
	}
	// What is in the manifest is not read as a manifest.
	bomb := "a: &a [x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nmetadata:\n  name: named\n  namespace: shop\n"
	_, e = s.as("viewer", "POST", "/api/cnp", map[string]string{"rawYaml": bomb})
	if e == nil || e.Name != "named" || e.Namespace != "shop" {
		t.Errorf("a refused manifest: %+v", e)
	}
}

// The owner's decision: while the log cannot take an entry, what would be
// recorded in it is refused, and says why. Signing in, reading and the Audit
// Log go on, and so does what frees room or cannot wait.
func TestWhileTheLogCannotBeWritten(t *testing.T) {
	s := newAuditServer(t)
	s.do("POST", "/api/users", map[string]any{"username": "erin", "password": "longenough-1", "role": "viewer"})
	for state, change := range map[string]func(){
		"full":      func() { s.space.Free = 1 << 20 },
		"read-only": func() { s.space.ReadOnly = true },
	} {
		*s.space = audit.Space{Free: 10 << 30, Total: 20 << 30}
		s.do("PUT", "/api/settings/session-ttl", map[string]int{"sessionTTL": 4000 + len(state)})
		change()
		for _, route := range []string{
			"PUT /api/settings/session-ttl", "POST /api/users", "DELETE /api/users/erin", "POST /api/cnp", "POST /api/roles",
			"PUT /api/settings/directory", "POST /api/alerts", "PUT /api/users/erin/role", "POST /api/policies",
		} {
			method, path, _ := strings.Cut(route, " ")
			w, _ := s.as("root", method, path, map[string]any{"sessionTTL": 999, "username": "x", "role": "admin"})
			if w.Code != http.StatusInsufficientStorage || !strings.Contains(w.Body.String(), "audit log cannot be written") {
				t.Errorf("%s, %s: %d %s", state, route, w.Code, w.Body)
			}
		}
		if _, ok := s.users.Get("erin"); !ok {
			t.Fatalf("%s: a refused delete was carried out", state)
		}
		// What goes on.
		if w := s.anonymous("POST", "/api/auth/login", map[string]string{"username": "root", "password": "longenough"}); w.Code != http.StatusOK {
			t.Errorf("%s: signing in: %d %s", state, w.Code, w.Body)
		}
		var list auditList
		if err := json.Unmarshal([]byte(s.get("/api/audit")), &list); err != nil || len(list.Entries) == 0 || list.Usage.Blocked == "" {
			t.Errorf("%s: the Audit Log reads %d entries and says %q", state, len(list.Entries), list.Usage.Blocked)
		}
		s.get("/api/users")
		for _, route := range []string{"PUT /api/security-events/retention", "POST /api/quarantine", "DELETE /api/registries/none"} {
			method, path, _ := strings.Cut(route, " ")
			if w, _ := s.as("root", method, path, map[string]any{"namespace": "shop", "pod": "web"}); w.Code == http.StatusInsufficientStorage {
				t.Errorf("%s: %s is refused: %s", state, route, w.Body)
			}
		}
	}
	// There is room again: nothing needs restarting.
	*s.space = audit.Space{Free: 10 << 30, Total: 20 << 30}
	s.do("PUT", "/api/settings/session-ttl", map[string]int{"sessionTTL": 5000})
	if at := s.grep(`"sessionTTL","before":"400`); at == "" {
		t.Errorf("what was written before is not there")
	}
}

// Every route that is to be audited is behind the middleware: a request to it
// leaves an entry, whatever becomes of the request.
func TestEveryAuditedRouteLeavesAnEntry(t *testing.T) {
	for route, spec := range auditRoutes {
		// A log of its own: thirty refusals a minute are written for an
		// account, and most of these requests are refused.
		s := newAuditServer(t)
		method, pattern, _ := strings.Cut(route, " ")
		path := pathParam.ReplaceAllString(pattern, "x")
		var e *audit.Entry
		func() {
			defer func() { _ = recover() }()
			_, e = s.as("root", method, path, map[string]string{})
		}()
		if e == nil {
			if list := s.log.List(); len(list) > 0 && list[0].Action == spec.action {
				continue
			}
			t.Errorf("%s left no entry", route)
		} else if e.Action != spec.action && e.Verb != verbEnable && e.Verb != verbDisable {
			t.Errorf("%s left the entry %q, want %q", route, e.Action, spec.action)
		}
	}
	_ = chi.NewRouter
}

// The list is read a page at a time and filtered where the log is; the export
// is every entry the filter gives, a row a field.
func TestTheListAndTheExport(t *testing.T) {
	s := newAuditServer(t)
	for i := 0; i < 130; i++ {
		s.do("PUT", "/api/settings/session-ttl", map[string]int{"sessionTTL": 1000 + i})
	}
	s.do("POST", "/api/users", map[string]any{"username": "=cmd|' /C calc'!A0", "password": "longenough-1", "role": "viewer"})
	s.as("viewer", "POST", "/api/roles", map[string]any{"name": "x"})
	var first, second auditList
	if err := json.Unmarshal([]byte(s.get("/api/audit?limit=100")), &first); err != nil {
		t.Fatal(err)
	}
	if len(first.Entries) != 100 || first.Next == "" || first.Usage.Bytes == 0 || first.Usage.Total == 0 {
		t.Fatalf("the first page: %d entries, next %q, usage %+v", len(first.Entries), first.Next, first.Usage)
	}
	if strings.Join(first.Accounts, ",") != "root,viewer" || len(first.Kinds) < 15 || len(first.Verbs) < 10 {
		t.Errorf("what the filters offer: %v %v %v", first.Accounts, first.Kinds, first.Verbs)
	}
	if err := json.Unmarshal([]byte(s.get("/api/audit?limit=100&cursor="+first.Next)), &second); err != nil || len(second.Entries) != 32 || second.Next != "" {
		t.Errorf("the second page: %d entries, next %q", len(second.Entries), second.Next)
	}
	for query, want := range map[string]int{
		"user=viewer": 1, "result=failed": 1, "kind=User": 1, "kind=User&kind=Role": 2, "verb=Change&limit=500": 130, "q=calc": 1,
		"q=SESSION+TIMEOUT": 100, "from=2999-01-01T00:00:00Z": 0, "to=2999-01-01T00:00:00Z&from=2000-01-01T00:00:00Z&limit=500": 132,
	} {
		var page auditList
		_ = json.Unmarshal([]byte(s.get("/api/audit?"+query)), &page)
		if len(page.Entries) != want {
			t.Errorf("?%s: %d entries, want %d", query, len(page.Entries), want)
		}
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(s.get("/api/audit/export?kind=User&kind=Session+timeout"), "\ufeff"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	// A row a field: each change of the timeout is one, and the user was
	// created with several.
	if len(rows) < 1+130+3 || rows[0][0] != "Time" || len(rows[1]) != len(auditCSVHeader) {
		t.Fatalf("the export has %d rows", len(rows))
	}
	fields := map[string]string{}
	for _, row := range rows[1:] {
		if row[7] != "" && row[5] == "User" {
			fields[row[12]] = row[14]
			if row[7] != "'=cmd|' /C calc'!A0" {
				t.Errorf("a name that starts like a formula is exported as %q", row[7])
			}
		}
	}
	if fields["password"] != "(secret set)" || fields["role"] != "viewer" {
		t.Errorf("the fields of the user in the export: %v", fields)
	}
}

// Should-fix 10. An entry from before v0.96 is found by what it did.
func TestAnOldEntryIsDescribed(t *testing.T) {
	for _, c := range []struct{ action, target, kind, verb, namespace, name string }{
		{"Delete network policy", "shop/old-np", kindNetwork, verbDelete, "shop", "old-np"},
		{"Create user", "erin", kindUser, verbCreate, "", "erin"},
		{"Sign in", "192.0.2.4", kindSession, verbSignIn, "", ""},
		{"Something no longer done", "x", "", "", "", ""},
	} {
		e := audit.Entry{Action: c.action, Target: c.target}
		DescribeOldAuditEntry(&e)
		if e.Kind != c.kind || e.Verb != c.verb || e.Namespace != c.namespace || e.Name != c.name {
			t.Errorf("%s: %+v", c.action, e)
		}
	}
}

// A role that a group is mapped to is not deleted, and the entry says why.
func TestARoleInUseIsRecordedAsRefused(t *testing.T) {
	s := newAuditServer(t)
	s.do("POST", "/api/roles", map[string]any{"name": "racer", "permissions": map[string]string{"events": "view"}})
	s.do("PUT", "/api/settings/directory", map[string]any{"enabled": false, "mappings": []map[string]any{{"group": "Racers", "role": "racer", "wholeCluster": true}}})
	_, e := s.as("root", "DELETE", "/api/roles/racer", nil)
	if e == nil || e.Status != 409 || e.Name != "racer" || e.Reason != "1 Active Directory group has this role. Give it another role first." {
		t.Errorf("a role in use: %+v", e)
	}
}
