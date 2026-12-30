package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/alert"
	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/imagesig"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/registry"
	"github.com/cooloo9871/K8s_Sentinel/internal/rsyslog"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
	"github.com/cooloo9871/K8s_Sentinel/internal/vulngate"
)

// auditServer is the whole handler tree over stores in a temporary directory
// and a cluster that is not there, with a full admin "root" and an account
// "viewer" that may only look.
type auditServer struct {
	t        *testing.T
	h        http.Handler
	typed    *k8sfake.Clientset
	log      *audit.Store
	dir      string
	space    *audit.Space // the volume the log believes it is on
	frozen   *time.Time   // the time the log believes it is, when not now
	users    *auth.UserStore
	dyn      *dynfake.FakeDynamicClient
	registry string // the URL of a registry that answers
	hook     string // the URL of a webhook that answers
	secret   []byte
	images   *fakeSurvey // what is known of which images are signed
}

func newAuditServer(t *testing.T) *auditServer {
	t.Helper()
	return newAuditServerIn(t, t.TempDir())
}

// newAuditServerIn is one over a directory that is given, and stays.
func newAuditServerIn(t *testing.T, dir string) *auditServer {
	t.Helper()
	at := func(name string) string { return filepath.Join(dir, name) }
	users := auth.NewUserStore(at("users.json"))
	users.Delete("admin")
	for name, role := range map[string]auth.Role{"root": auth.RoleAdmin, "viewer": auth.RoleViewer} {
		if err := users.Create(name, "longenough", role, nil); err != nil {
			t.Fatal(err)
		}
	}
	lists := map[schema.GroupVersionResource]string{}
	for gvr, kind := range map[[3]string]string{
		{"cilium.io", "v1alpha1", "tracingpolicies"}:                                "TracingPolicyList",
		{"cilium.io", "v1alpha1", "tracingpoliciesnamespaced"}:                      "TracingPolicyNamespacedList",
		{"cilium.io", "v2", "ciliumnetworkpolicies"}:                                "CiliumNetworkPolicyList",
		{"cilium.io", "v2", "ciliumclusterwidenetworkpolicies"}:                     "CiliumClusterwideNetworkPolicyList",
		{"networking.k8s.io", "v1", "networkpolicies"}:                              "NetworkPolicyList",
		{"admissionregistration.k8s.io", "v1", "validatingadmissionpolicies"}:       "ValidatingAdmissionPolicyList",
		{"admissionregistration.k8s.io", "v1", "validatingadmissionpolicybindings"}: "ValidatingAdmissionPolicyBindingList",
		{"policy.networking.k8s.io", "v1alpha1", "adminnetworkpolicies"}:            "AdminNetworkPolicyList",
		{"cilium.io", "v2", "ciliumendpoints"}:                                      "CiliumEndpointList",
		{"apiextensions.k8s.io", "v1", "customresourcedefinitions"}:                 "CustomResourceDefinitionList",
		{"sentinel.io", "v1", "imagesignaturepolicies"}:                             "ImageSignaturePolicyList",
		{"sentinel.io", "v1", "imagesignaturepolicybindings"}:                       "ImageSignaturePolicyBindingList",
	} {
		lists[schema.GroupVersionResource{Group: gvr[0], Version: gvr[1], Resource: gvr[2]}] = kind
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), lists)
	typed := k8sfake.NewSimpleClientset()
	cluster := k8s.NewStore(dyn, typed, nil, at("templates.json"))
	cluster.LoadInternalNetworks(at("internal-networks.json"))

	answers := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tags":["1"]}`))
	}))
	t.Cleanup(answers.Close)

	events, admissions := security.NewStore(at("security.json")), admission.NewStore(at("admission.json"))
	// A write of the admission store that is still landing would race with the
	// removal of the test's directory.
	t.Cleanup(admissions.WaitForFlush)
	alerts, syslogs, registries := alert.NewStore(at("alerts.json")), rsyslog.NewStore(at("rsyslog.json")), registry.NewStore(at("registries.json"))
	space := &audit.Space{Free: 10 << 30, Total: 20 << 30}
	s := &auditServer{
		t: t, dyn: dyn, typed: typed, dir: dir, space: space,
		users: users, registry: answers.URL, hook: answers.URL + "/services/T0/B0/",
		secret: []byte("0123456789abcdef0123456789abcdef"),
		images: &fakeSurvey{answers: map[string]imagesig.Result{}, looked: map[string]bool{}},
	}
	s.log = audit.NewStoreWith(at("audit.json"), audit.Options{
		Old: DescribeOldAuditEntry, Reserve: 64 << 10, Space: func(string) (audit.Space, error) { return *space, nil },
		Now: func() time.Time {
			if s.frozen != nil {
				return *s.frozen
			}
			return time.Now()
		},
	})
	unturned = func(route string) { t.Errorf("%s changed something without taking its thing's turn", route) }
	s.h = New(Config{
		Store: cluster, Users: users, Roles: auth.NewRoleStore(at("roles.json")), Secret: s.secret,
		Alerts: alerts, Dispatcher: alert.NewDispatcher(alerts, events, admissions),
		Rsyslog: syslogs, RsyslogDispatch: rsyslog.NewDispatcher(syslogs, events, admissions),
		Admission: admissions, Security: events, Audit: s.log,
		Registries: registries, RegistryScans: registry.NewScanner(registries, at("scans"), func(context.Context, registry.Config, string) ([]registry.Finding, error) {
			return nil, nil
		}),
		VulnGate: &vulngate.Gate{},
		// No test asks a registry of the Internet about an image.
		ImageSurvey: s.images,
		Directory:   &fakeDirectory{accounts: map[string]auth.DirectoryUser{"dana": {Username: "dana"}}}, DirectorySettings: auth.NewDirectoryStore(at("directory.json")),
	})
	return s
}

// as sends a request as the account and gives the answer and the entry the
// request left in the log, in full; nil when it left none.
func (s *auditServer) as(account, method, path string, body any) (*httptest.ResponseRecorder, *audit.Entry) {
	s.t.Helper()
	u, ok := s.users.Get(account)
	if !ok {
		s.t.Fatalf("no account %s", account)
	}
	token, err := auth.SignToken(s.secret, u, time.Hour)
	if err != nil {
		s.t.Fatal(err)
	}
	raw, _ := body.(string)
	if body != nil && raw == "" {
		data, _ := json.Marshal(body)
		raw = string(data)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(raw))
	req.RemoteAddr = "192.0.2.10:4711"
	req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: token})
	newest := func() string {
		if p := s.log.Page(context.Background(), audit.Query{Limit: 1}); len(p.Entries) == 1 {
			return p.Entries[0].ID
		}
		return ""
	}
	before := newest()
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	after := newest()
	if after == before {
		return w, nil
	}
	e, _ := s.log.Get(after)
	return w, &e
}

// do is as for the full admin, for a request that must succeed.
func (s *auditServer) do(method, path string, body any) *audit.Entry {
	s.t.Helper()
	w, e := s.as("root", method, path, body)
	if w.Code >= 400 {
		s.t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
	}
	if e == nil {
		s.t.Fatalf("%s %s left no entry", method, path)
	}
	return e
}

func changes(e *audit.Entry) []string {
	out := []string{}
	for _, c := range e.Changes {
		p := func(s *string) string {
			if s == nil {
				return "∅"
			}
			return *s
		}
		line := c.Path + ": " + p(c.Before) + " → " + p(c.After)
		if c.Secret != "" {
			line += " (" + c.Secret + ")"
		}
		out = append(out, line)
	}
	return out
}

func (s *auditServer) want(e *audit.Entry, kind, verb, namespace, name string, lines ...string) {
	s.t.Helper()
	if e.Kind != kind || e.Verb != verb || e.Namespace != namespace || e.Name != name {
		s.t.Errorf("entry is %s / %s / %q / %q, want %s / %s / %q / %q", e.Kind, e.Verb, e.Namespace, e.Name, kind, verb, namespace, name)
	}
	if e.User != "root" || e.IP != "192.0.2.10" || e.Time == "" || e.Status >= 400 {
		s.t.Errorf("entry does not say who, from where, when and how it ended: %+v", e)
	}
	got := changes(e)
	for _, line := range lines {
		found := false
		for _, g := range got {
			found = found || g == line
		}
		if !found {
			s.t.Errorf("%s %s %s: no change %q among:\n  %s", verb, kind, name, line, strings.Join(got, "\n  "))
		}
	}
}

const cnpYAML = `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: allow-web
  namespace: shop
spec:
  endpointSelector:
    matchLabels:
      app: web
  ingress:
    - fromEndpoints:
        - matchLabels:
            app: client
      toPorts:
        - ports:
            - port: "80"
              protocol: TCP
`

// The owner's example, through the route the page uses: one parameter of a
// network policy is changed, and the entry names it with its value before and
// after, and keeps the policy whole on both sides.
func TestAuditOfANetworkPolicyParameter(t *testing.T) {
	s := newAuditServer(t)
	e := s.do(http.MethodPost, "/api/cnp", map[string]string{"rawYaml": cnpYAML})
	s.want(e, kindNetwork, verbCreate, "shop", "allow-web",
		"spec.ingress[0].toPorts[0].ports[0].port: ∅ → 80", "spec.endpointSelector.matchLabels.app: ∅ → web")
	if e.Before != "" || !strings.Contains(e.After, `port: "80"`) {
		t.Errorf("a create keeps what was created:\nbefore: %s\nafter: %s", e.Before, e.After)
	}

	e = s.do(http.MethodPut, "/api/cnp/allow-web?namespace=shop&scope=namespace", map[string]string{"rawYaml": strings.Replace(cnpYAML, `"80"`, `"8080"`, 1)})
	s.want(e, kindNetwork, verbChange, "shop", "allow-web")
	if got := changes(e); len(got) != 1 || got[0] != "spec.ingress[0].toPorts[0].ports[0].port: 80 → 8080" {
		t.Errorf("changes: %v, want the port and nothing else", got)
	}
	if !strings.Contains(e.Before, `port: "80"`) || !strings.Contains(e.After, `port: "8080"`) {
		t.Errorf("the policy before and after:\n%s\n%s", e.Before, e.After)
	}
	// The list leaves what changed, and the whole policies, to be asked for.
	if listed := s.log.List()[0]; listed.After != "" || listed.Before != "" || len(listed.Changes) != 0 {
		t.Errorf("listed entry: %+v", listed)
	}

	e = s.do(http.MethodDelete, "/api/cnp/allow-web?namespace=shop&scope=namespace", nil)
	s.want(e, kindNetwork, verbDelete, "shop", "allow-web", "spec.ingress[0].toPorts[0].ports[0].port: 8080 → ∅")
	if !strings.Contains(e.Before, `port: "8080"`) || e.After != "" {
		t.Errorf("a delete keeps what was removed:\nbefore: %s\nafter: %s", e.Before, e.After)
	}
}

const tracingYAML = `apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: watch-shells
  namespace: shop
spec:
  kprobes:
    - call: sys_execve
      syscall: true
      selectors:
        - matchBinaries:
            - operator: In
              values: ["/bin/sh"]
          matchActions:
            - action: Post
`

func vapYAML(failure string) string {
	return `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: verify-no-latest
spec:
  failurePolicy: ` + failure + `
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: [CREATE]
        resources: ["pods"]
  validations:
    - expression: "true"
`
}

func bindingYAML2(action string) string {
	return `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: verify-no-latest-binding
spec:
  policyName: verify-no-latest
  validationActions: [` + action + `]
`
}

// Every feature that changes something leaves an entry that says what kind of
// thing, which one, what was done, and each field with its value before and
// after.
func TestAuditOfEveryFeature(t *testing.T) {
	s := newAuditServer(t)
	yaml := func(raw string) map[string]string { return map[string]string{"rawYaml": raw} }

	t.Run("tracing policy", func(t *testing.T) {
		s.want(s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML}),
			kindTracing, verbCreate, "shop", "watch-shells", "spec.kprobes[0].call: ∅ → sys_execve")
		s.want(s.do(http.MethodPut, "/api/policies/watch-shells?namespace=shop", map[string]string{"source": "yaml", "rawYaml": strings.Replace(tracingYAML, "/bin/sh", "/bin/bash", 1)}),
			kindTracing, verbChange, "shop", "watch-shells", "spec.kprobes[0].selectors[0].matchBinaries[0].values: /bin/sh → /bin/bash")
		s.want(s.do(http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Protect"}),
			kindTracing, verbChange, "shop", "watch-shells", "mode: Monitoring → Protect")
		s.want(s.do(http.MethodPut, "/api/mode", map[string]string{"mode": "Monitoring"}),
			kindTracing, verbChange, "", "", "shop/watch-shells: Protect → Monitoring")
		s.want(s.do(http.MethodDelete, "/api/policies/watch-shells?namespace=shop", nil),
			kindTracing, verbDelete, "shop", "watch-shells", "spec.kprobes[0].call: sys_execve → ∅")
		s.want(s.do(http.MethodDelete, "/api/discovery/profiles", nil), kindDiscovery, verbClear, "", "")
	})

	t.Run("admission policy and binding", func(t *testing.T) {
		s.want(s.do(http.MethodPost, "/api/vap", yaml(vapYAML("Fail"))), kindAdmission, verbCreate, "", "verify-no-latest", "spec.failurePolicy: ∅ → Fail")
		s.want(s.do(http.MethodPut, "/api/vap/verify-no-latest", yaml(vapYAML("Ignore"))), kindAdmission, verbChange, "", "verify-no-latest", "spec.failurePolicy: Fail → Ignore")
		s.want(s.do(http.MethodPost, "/api/vap-bindings", yaml(bindingYAML2("Deny"))), kindBinding, verbCreate, "", "verify-no-latest-binding", "spec.validationActions: ∅ → Deny")
		s.want(s.do(http.MethodPut, "/api/vap-bindings/verify-no-latest-binding", yaml(bindingYAML2("Warn"))), kindBinding, verbChange, "", "verify-no-latest-binding", "spec.validationActions: Deny → Warn")
		s.want(s.do(http.MethodDelete, "/api/vap-bindings/verify-no-latest-binding", nil), kindBinding, verbDelete, "", "verify-no-latest-binding", "spec.policyName: verify-no-latest → ∅")
		s.want(s.do(http.MethodDelete, "/api/vap/verify-no-latest", nil), kindAdmission, verbDelete, "", "verify-no-latest", "spec.failurePolicy: Ignore → ∅")
	})

	t.Run("policy template", func(t *testing.T) {
		tmpl := map[string]any{"id": "t1", "name": "Web ingress", "description": "port 80", "yaml": cnpYAML}
		s.want(s.do(http.MethodPost, "/api/templates", tmpl), kindTemplate, verbCreate, "", "Web ingress", "category: ∅ → network", "yaml.metadata.name: ∅ → allow-web")
		tmpl["yaml"], tmpl["description"] = strings.Replace(cnpYAML, `"80"`, `"443"`, 1), "port 443"
		s.want(s.do(http.MethodPut, "/api/templates/t1", tmpl), kindTemplate, verbChange, "", "Web ingress",
			"description: port 80 → port 443", "yaml.spec.ingress[0].toPorts[0].ports[0].port: 80 → 443")
		s.want(s.do(http.MethodDelete, "/api/templates/t1", nil), kindTemplate, verbDelete, "", "Web ingress", "name: Web ingress → ∅")
	})

	t.Run("alert rule", func(t *testing.T) {
		rule := map[string]any{"name": "Critical to chat", "webhookURL": s.hook + "first", "eventTypes": []string{"security"}, "severities": []string{"critical"}, "cooldownMin": 5, "enabled": true}
		w, e := s.as("root", http.MethodPost, "/api/alerts", rule)
		s.want(e, kindAlert, verbCreate, "", "Critical to chat", "cooldownMin: ∅ → 5", "severities: ∅ → critical")
		var made struct{ ID string }
		_ = json.Unmarshal(w.Body.Bytes(), &made)
		rule["cooldownMin"], rule["severities"] = 15, []string{"critical", "warning"}
		s.want(s.do(http.MethodPut, "/api/alerts/"+made.ID, rule), kindAlert, verbChange, "", "Critical to chat", "cooldownMin: 5 → 15", "severities: critical → critical, warning")
		rule["enabled"] = false
		e = s.do(http.MethodPut, "/api/alerts/"+made.ID, rule)
		s.want(e, kindAlert, verbDisable, "", "Critical to chat", "enabled: true → false")
		if e.Action != "Disable alert rule" {
			t.Errorf("action is %q", e.Action)
		}
		rule["enabled"] = true
		s.want(s.do(http.MethodPut, "/api/alerts/"+made.ID, rule), kindAlert, verbEnable, "", "Critical to chat", "enabled: false → true")
		s.want(s.do(http.MethodPost, "/api/alerts/test", map[string]string{"webhookURL": s.hook + "first"}), kindAlert, verbTest, "", "")
		s.want(s.do(http.MethodDelete, "/api/alerts/"+made.ID, nil), kindAlert, verbDelete, "", "Critical to chat", "cooldownMin: 15 → ∅")
	})

	t.Run("syslog", func(t *testing.T) {
		cfg := map[string]any{"name": "SIEM", "host": "192.0.2.50", "port": 514, "protocol": "udp", "facility": 16, "eventTypes": []string{"security"}, "severities": []string{"critical"}, "enabled": true}
		w, e := s.as("root", http.MethodPost, "/api/rsyslog", cfg)
		s.want(e, kindSyslog, verbCreate, "", "SIEM", "host: ∅ → 192.0.2.50", "port: ∅ → 514")
		var made struct{ ID string }
		_ = json.Unmarshal(w.Body.Bytes(), &made)
		cfg["port"], cfg["protocol"] = 6514, "tcp"
		s.want(s.do(http.MethodPut, "/api/rsyslog/"+made.ID, cfg), kindSyslog, verbChange, "", "SIEM", "port: 514 → 6514", "protocol: udp → tcp")
		cfg["protocol"] = "udp"
		s.want(s.do(http.MethodPost, "/api/rsyslog/test", cfg), kindSyslog, verbTest, "", "SIEM", "host: ∅ → 192.0.2.50")
		s.want(s.do(http.MethodDelete, "/api/rsyslog/"+made.ID, nil), kindSyslog, verbDelete, "", "SIEM", "host: 192.0.2.50 → ∅")
	})

	t.Run("registry", func(t *testing.T) {
		reg := map[string]any{"name": "internal", "type": "docker", "url": s.registry, "filters": []string{"team/app:*"}, "intervalDays": 7}
		w, e := s.as("root", http.MethodPost, "/api/registries", reg)
		s.want(e, kindRegistry, verbCreate, "", "internal", "intervalDays: ∅ → 7", "filters: ∅ → team/app:*")
		var made struct{ ID string }
		_ = json.Unmarshal(w.Body.Bytes(), &made)
		reg["intervalDays"], reg["skipTLSVerify"] = 1, true
		s.want(s.do(http.MethodPut, "/api/registries/"+made.ID, reg), kindRegistry, verbChange, "", "internal", "intervalDays: 7 → 1", "skipTLSVerify: false → true")
		s.want(s.do(http.MethodPost, "/api/registries/test", reg), kindRegistry, verbTest, "", "internal")
		if _, e := s.as("root", http.MethodPost, "/api/registries/"+made.ID+"/scan", nil); e == nil || e.Kind != kindRegistry || e.Verb != verbScan || e.Name != "internal" {
			t.Errorf("scan entry: %+v", e)
		}
		s.want(s.do(http.MethodDelete, "/api/registries/"+made.ID, nil), kindRegistry, verbDelete, "", "internal", "type: docker → ∅")
	})

	t.Run("users and access", func(t *testing.T) {
		s.want(s.do(http.MethodPost, "/api/users", map[string]any{"username": "erin", "password": "Erin-Password-1", "role": "viewer", "namespaces": []string{"shop"}}),
			kindUser, verbCreate, "", "erin", "role: ∅ → viewer", "namespaces: ∅ → shop", "password: ∅ → ∅ (set)")
		s.want(s.do(http.MethodPut, "/api/users/erin/role", map[string]string{"role": "admin"}), kindUser, verbChange, "", "erin", "role: viewer → admin")
		s.want(s.do(http.MethodPut, "/api/users/erin/namespaces", map[string]any{"namespaces": []string{"shop", "pay"}}), kindUser, verbChange, "", "erin", "namespaces: shop → pay, shop")
		s.want(s.do(http.MethodPut, "/api/users/erin/password", map[string]string{"password": "Erin-Password-2"}), kindUser, verbChange, "", "erin", "password: ∅ → ∅ (changed)")
		s.want(s.do(http.MethodDelete, "/api/users/erin", nil), kindUser, verbDelete, "", "erin", "role: admin → ∅", "namespaces: pay, shop → ∅")
	})

	t.Run("roles", func(t *testing.T) {
		perms := map[string]string{"network": "view", "events": "view"}
		s.want(s.do(http.MethodPost, "/api/roles", map[string]any{"name": "netops", "permissions": perms}), kindRole, verbCreate, "", "netops", "permissions.network: ∅ → view")
		perms["network"] = "manage"
		s.want(s.do(http.MethodPut, "/api/roles/netops", map[string]any{"permissions": perms}), kindRole, verbChange, "", "netops", "permissions.network: view → manage")
		s.want(s.do(http.MethodDelete, "/api/roles/netops", nil), kindRole, verbDelete, "", "netops", "permissions.network: manage → ∅")
	})

	t.Run("settings", func(t *testing.T) {
		s.want(s.do(http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 1800}), kindSessionTTL, verbChange, "", "", "sessionTTL: 3600 → 1800")
		s.want(s.do(http.MethodPut, "/api/security-events/retention", map[string]int{"maxWarnings": 800, "maxCriticals": 300, "ttlDays": 14}),
			kindRetention, verbChange, "", "Security events", "maxWarnings: 500 → 800", "ttlDays: 7 → 14")
		s.want(s.do(http.MethodPut, "/api/admission-events/retention", map[string]int{"maxEvents": 500, "ttlDays": 60}),
			kindRetention, verbChange, "", "Admission events", "ttlDays: 30 → 60")
		s.want(s.do(http.MethodPut, "/api/settings/internal-networks", map[string]any{"networks": []map[string]string{{"name": "office", "cidr": "10.1.0.0/16"}}}),
			kindNetworks, verbChange, "", "", "networks[0].cidr: ∅ → 10.1.0.0/16", "networks[0].name: ∅ → office")
		s.want(s.do(http.MethodPut, "/api/settings/internal-networks", map[string]any{"networks": []map[string]string{{"name": "office", "cidr": "10.2.0.0/16"}}}),
			kindNetworks, verbChange, "", "", "networks[0].cidr: 10.1.0.0/16 → 10.2.0.0/16")
	})

	t.Run("Active Directory", func(t *testing.T) {
		cfg := map[string]any{"enabled": true, "url": "ldaps://dc.example.com", "bindDN": "CN=svc,DC=example,DC=com", "bindPassword": "Bind-Password-1", "baseDN": "DC=example,DC=com",
			"mappings": []map[string]any{{"group": "k8s-admins", "role": "admin", "wholeCluster": true}}}
		s.want(s.do(http.MethodPut, "/api/settings/directory", cfg), kindDirectory, verbChange, "", "",
			"enabled: false → true", "url: ∅ → ldaps://dc.example.com", "bindPassword: ∅ → ∅ (set)", "mappings[0].group: ∅ → k8s-admins", "mappings[0].role: ∅ → admin")
		cfg["bindPassword"] = ""
		cfg["mappings"] = []map[string]any{{"group": "k8s-admins", "role": "viewer", "namespaces": []string{"shop"}}}
		e := s.do(http.MethodPut, "/api/settings/directory", cfg)
		s.want(e, kindDirectory, verbChange, "", "", "mappings[0].role: admin → viewer", "mappings[0].namespaces: ∅ → shop")
		if len(e.Changes) != 2 {
			t.Errorf("an edit that leaves the password alone says nothing of it: %v", changes(e))
		}
		s.want(s.do(http.MethodPost, "/api/settings/directory/test", map[string]any{"config": cfg, "username": "dana"}), kindDirectory, verbTest, "", "dana", "username: ∅ → dana")
		// An account from the directory given a role by name.
		s.want(s.do(http.MethodPost, "/api/users", map[string]any{"username": "dana", "source": "ad", "role": "viewer"}),
			kindUser, verbCreate, "", "dana", "source: ∅ → ad", "assigned: ∅ → true", "role: ∅ → viewer")
	})
}

// Pods have no fake behind them here, so quarantine is refused; what matters
// is that the entry names the pod either way.
func TestAuditNamesThePodOfAQuarantine(t *testing.T) {
	s := newAuditServer(t)
	for _, c := range []struct {
		method, path string
		body         any
		verb         string
	}{
		{http.MethodPost, "/api/quarantine", map[string]string{"namespace": "shop", "pod": "web-1"}, verbQuarantine},
		{http.MethodDelete, "/api/quarantine/shop/web-1", nil, verbRelease},
	} {
		_, e := s.as("root", c.method, c.path, c.body)
		if e == nil || e.Kind != kindPod || e.Verb != c.verb || e.Namespace != "shop" || e.Name != "web-1" || e.Target != "shop/web-1" {
			t.Errorf("%s: %+v", c.verb, e)
		}
	}
}

// An attempt that was refused or failed is in the log with the reason the
// account was given, whoever refused it: the role, the namespace limit, the
// handler, or the thing not being there.
func TestAuditOfRefusedAttempts(t *testing.T) {
	s := newAuditServer(t)
	if err := s.users.Create("limited", "longenough", auth.RoleAdmin, []string{"shop"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, account, method, path string
		body                        any
		status                      int
		kind, target, reason        string
	}{
		{"by the role", "viewer", http.MethodDelete, "/api/cnp/allow-web?namespace=shop", nil, 403, kindNetwork, "shop/allow-web", roleRefusal},
		{"by the role, on a create", "viewer", http.MethodPost, "/api/users", map[string]string{"username": "mallory", "password": "Mallory-Password-1", "role": "admin"}, 403, kindUser, "mallory", roleRefusal},
		{"by the namespace limit", "limited", http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 60}, 403, kindSessionTTL, "", "this account is limited to its namespaces"},
		{"by the namespace limit, on one policy", "limited", http.MethodPost, "/api/cnp", map[string]string{"rawYaml": strings.Replace(cnpYAML, "namespace: shop", "namespace: pay", 1)}, 403, kindNetwork, "pay/allow-web", `this account has no access to namespace "pay"`},
		{"by the handler", "root", http.MethodDelete, "/api/users/root", nil, 400, kindUser, "root", "cannot delete yourself"},
		{"by what was sent", "root", http.MethodPut, "/api/security-events/retention", map[string]int{"maxWarnings": 0}, 400, kindRetention, "", "maxWarnings must be 1–5000"},
		{"by there being no such thing", "root", http.MethodDelete, "/api/alerts/alert-0", nil, 404, kindAlert, "alert-0", "not found"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, e := s.as(c.account, c.method, c.path, c.body)
			if w.Code != c.status {
				t.Fatalf("answered %d %s, want %d", w.Code, w.Body.String(), c.status)
			}
			if e == nil {
				t.Fatal("left no entry")
			}
			if e.User != c.account || e.Status != c.status || e.Kind != c.kind || e.Target != c.target || e.Reason != c.reason || e.IP != "192.0.2.10" {
				t.Errorf("entry: %+v", e)
			}
			if len(e.Changes) != 0 || e.Before != "" || e.After != "" {
				t.Errorf("an attempt that changed nothing lists changes: %+v", e)
			}
		})
	}
	// The password a refused request carried is not in the log either.
	if leak := s.grep("Mallory-Password-1"); leak != "" {
		t.Errorf("the log holds the password of a refused request: %s", leak)
	}
}

// get is what the full admin is answered when it reads.
func (s *auditServer) get(path string) string {
	s.t.Helper()
	u, _ := s.users.Get("root")
	token, _ := auth.SignToken(s.secret, u, time.Hour)
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: token})
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		s.t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
	}
	return w.Body.String()
}

// grep looks for a text everywhere the log can be read: every file under the
// data directory that the log wrote, the list, every entry in full, and the
// export. It gives where it found it, "" when nowhere.
func (s *auditServer) grep(text string) string {
	s.log.Flush()
	found := ""
	_ = filepath.WalkDir(filepath.Join(s.dir, "audit"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "reserve" {
			return nil
		}
		data, _ := os.ReadFile(path)
		for _, line := range strings.Split(string(data), "\n") {
			if found == "" && strings.Contains(line, text) {
				found = d.Name() + ": " + line
			}
		}
		return nil
	})
	if found != "" {
		return found
	}
	if list := s.get("/api/audit?limit=500"); strings.Contains(list, text) {
		return "the list: " + list
	}
	for _, e := range s.log.List() {
		if detail := s.get("/api/audit?id=" + url.QueryEscape(e.ID)); strings.Contains(detail, text) {
			return "the detail: " + detail
		}
	}
	if export := s.get("/api/audit/export"); strings.Contains(export, text) {
		return "the export: " + export
	}
	return ""
}

// One case for each field that holds a secret, by every route that takes it.
// The secret goes in; the log file is then searched for it. What the entry
// says instead is that it was set, changed or removed.
func TestAuditNeverHoldsASecret(t *testing.T) {
	s := newAuditServer(t)
	alertRule := func(hook string) map[string]any {
		return map[string]any{"name": "chat", "webhookURL": hook, "eventTypes": []string{"security"}, "severities": []string{"critical"}}
	}
	reg := func(password string) map[string]any {
		return map[string]any{"name": "internal", "type": "docker", "url": s.registry, "filters": []string{"team/app:*"}, "intervalDays": 7, "username": "robot", "password": password}
	}
	dir := func(password string) map[string]any {
		return map[string]any{"url": "ldaps://dc.example.com", "bindDN": "CN=svc,DC=example,DC=com", "bindPassword": password, "baseDN": "DC=example,DC=com"}
	}
	id := func(w *httptest.ResponseRecorder) string {
		var made struct{ ID string }
		_ = json.Unmarshal(w.Body.Bytes(), &made)
		return made.ID
	}
	check := func(name string, e *audit.Entry, secretValue, line string) {
		t.Helper()
		if e == nil {
			t.Errorf("%s: no entry", name)
			return
		}
		if leak := s.grep(secretValue); leak != "" {
			t.Errorf("%s: the log holds the secret: %s", name, leak)
		}
		if listed, _ := json.Marshal(s.log.List()); strings.Contains(string(listed), secretValue) {
			t.Errorf("%s: the list holds the secret", name)
		}
		for _, got := range changes(e) {
			if got == line {
				return
			}
		}
		t.Errorf("%s: no change %q among %v", name, line, changes(e))
	}

	w, e := s.as("root", http.MethodPost, "/api/users", map[string]string{"username": "erin", "password": "S3cret-user-create", "role": "viewer"})
	check("user password, on create", e, "S3cret-user-create", "password: ∅ → ∅ (set)")
	_, e = s.as("root", http.MethodPut, "/api/users/erin/password", map[string]string{"password": "S3cret-user-reset"})
	check("user password, reset by an admin", e, "S3cret-user-reset", "password: ∅ → ∅ (changed)")
	_, e = s.as("erin", http.MethodPut, "/api/users/erin/password", map[string]string{"currentPassword": "S3cret-user-reset", "password": "S3cret-user-own"})
	check("user password, changed by its owner", e, "S3cret-user-own", "password: ∅ → ∅ (changed)")
	check("user password, the one it replaced", e, "S3cret-user-reset", "password: ∅ → ∅ (changed)")
	_, e = s.as("erin", http.MethodPut, "/api/users/erin/password", map[string]string{"currentPassword": "S3cret-wrong-guess", "password": "S3cret-not-taken"})
	if e == nil || e.Status != 403 || s.grep("S3cret-wrong-guess") != "" || s.grep("S3cret-not-taken") != "" {
		t.Errorf("a refused password change: %+v", e)
	}
	if hash, _ := s.users.Get("erin"); s.grep(hash.PassHash) != "" {
		t.Error("the log holds a password hash")
	}

	w, e = s.as("root", http.MethodPost, "/api/alerts", alertRule(s.hook+"S3cret-hook-create"))
	check("webhook URL, on create", e, "S3cret-hook-create", "webhookURL: ∅ → "+s.registry+"/… (set)")
	_, e = s.as("root", http.MethodPut, "/api/alerts/"+id(w), alertRule(s.hook+"S3cret-hook-update"))
	check("webhook URL, on update", e, "S3cret-hook-update", "webhookURL: "+s.registry+"/… → "+s.registry+"/… (changed)")
	_, e = s.as("root", http.MethodPost, "/api/alerts/test", map[string]string{"webhookURL": s.hook + "S3cret-hook-test"})
	check("webhook URL, on a test", e, "S3cret-hook-test", "webhookURL: ∅ → "+s.registry+"/… (set)")
	// A webhook that cannot be reached: the error quotes the URL it posted to.
	dead := "http://127.0.0.1:1/services/T0/B0/"
	_, e = s.as("root", http.MethodPost, "/api/alerts/test", map[string]string{"webhookURL": dead + "S3cret-hook-unreachable"})
	check("webhook URL, in the reason a test failed", e, "S3cret-hook-unreachable", "webhookURL: ∅ → http://127.0.0.1:1/… (set)")
	if e.Status != http.StatusBadGateway || !strings.Contains(e.Reason, "http://127.0.0.1:1/…") {
		t.Errorf("failed test: %d %q", e.Status, e.Reason)
	}
	_, e = s.as("root", http.MethodDelete, "/api/alerts/"+id(w), nil)
	check("webhook URL, on delete", e, "S3cret-hook-update", "webhookURL: "+s.registry+"/… → ∅ (removed)")

	w, e = s.as("root", http.MethodPost, "/api/registries", reg("S3cret-registry-create"))
	check("registry password, on create", e, "S3cret-registry-create", "password: ∅ → ∅ (set)")
	_, e = s.as("root", http.MethodPut, "/api/registries/"+id(w), reg("S3cret-registry-update"))
	check("registry password, on update", e, "S3cret-registry-update", "password: ∅ → ∅ (changed)")
	_, e = s.as("root", http.MethodPost, "/api/registries/test", reg("S3cret-registry-test"))
	check("registry password, on a test", e, "S3cret-registry-test", "password: ∅ → ∅ (set)")
	_, e = s.as("root", http.MethodDelete, "/api/registries/"+id(w), nil)
	check("registry password, on delete", e, "S3cret-registry-update", "password: ∅ → ∅ (removed)")

	_, e = s.as("root", http.MethodPut, "/api/settings/directory", dir("S3cret-bind-set"))
	check("bind password, set", e, "S3cret-bind-set", "bindPassword: ∅ → ∅ (set)")
	_, e = s.as("root", http.MethodPut, "/api/settings/directory", dir("S3cret-bind-changed"))
	check("bind password, changed", e, "S3cret-bind-changed", "bindPassword: ∅ → ∅ (changed)")
	_, e = s.as("root", http.MethodPost, "/api/settings/directory/test", map[string]any{"config": dir("S3cret-bind-test"), "username": "dana"})
	check("bind password, on a test", e, "S3cret-bind-test", "bindPassword: ∅ → ∅ (set)")
	_, e = s.as("root", http.MethodPut, "/api/settings/directory", map[string]any{"url": "ldaps://dc.example.com", "baseDN": "DC=example,DC=com"})
	check("bind password, removed with the bind account", e, "S3cret-bind-changed", "bindPassword: ∅ → ∅ (removed)")

	// A sign-in: the password tried is in no entry, right or wrong.
	for _, password := range []string{"S3cret-user-own", "S3cret-sign-in-wrong"} {
		body, _ := json.Marshal(map[string]string{"username": "erin", "password": password})
		s.h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(string(body))))
		if leak := s.grep(password); leak != "" {
			t.Errorf("the log holds a password that was signed in with: %s", leak)
		}
	}
}

// A field added to one of the things the log writes out field by field has to
// be classified before it is recorded with its value: this fails until it is
// in auditKinds, and until then the log says only that it changed. A field
// whose name reads like a credential's cannot be classified as plain at all.
func TestEveryAuditedFieldIsClassified(t *testing.T) {
	for _, c := range []struct {
		kind   string
		prefix string
		v      any
	}{
		{kindUser, "", auth.User{}},
		{kindPod, "", k8s.Quarantined{}},
		{kindSession, "", auth.User{}},
		{kindRole, "", auth.RoleDef{}},
		{kindDirectory, "", auth.DirectoryConfig{}},
		{kindLDAP, "", auth.DirectoryConfig{}},
		{kindAlert, "", alert.AlertRule{}},
		{kindSyslog, "", rsyslog.Config{}},
		{kindRegistry, "", registry.Config{}},
		{kindRetention, "", security.RetentionConfig{}},
		{kindRetention, "", admission.RetentionConfig{}},
		{kindRetention, "", k8s.TopoHistoryConfig{}},
		{kindNetworks, "networks", k8s.InternalNetwork{}},
		{kindTemplate, "", k8s.CustomTemplate{}},
	} {
		schema, ok := auditKinds[c.kind]
		if !ok || schema == nil {
			t.Errorf("%s has no schema", c.kind)
			continue
		}
		for _, path := range jsonPaths(reflect.TypeOf(c.v), c.prefix) {
			f, listed := schema[path]
			if !listed {
				if i := strings.IndexByte(path, '.'); i >= 0 {
					f, listed = schema[path[:i]+".*"]
				}
			}
			if !listed || f.Class == audit.Unclassified {
				t.Errorf("%s: field %q of %T is not classified in auditKinds; until it is, the log says only that it changed", c.kind, path, c.v)
				continue
			}
			name := path[strings.LastIndexByte(path, '.')+1:]
			if f.Class == audit.Plain && audit.SecretKey(name) && !notACredential[name] {
				t.Errorf("%s: field %q reads like a credential and is classified as plain", c.kind, path)
			}
		}
	}
}

// Fields that are about a credential and hold none.
var notACredential = map[string]bool{
	"mustChangePassword": true, // a yes or no
}

// jsonPaths lists the fields of a type by the names they are saved under.
func jsonPaths(t reflect.Type, prefix string) []string {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	join := func(name string) string {
		if prefix == "" {
			return name
		}
		return prefix + "." + name
	}
	switch t.Kind() {
	case reflect.Struct:
		var out []string
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if f.Anonymous && name == "" {
				out = append(out, jsonPaths(f.Type, prefix)...)
				continue
			}
			if name == "" {
				name = f.Name
			}
			out = append(out, jsonPaths(f.Type, join(name))...)
		}
		return out
	case reflect.Map:
		return []string{join("anything")}
	}
	return []string{prefix}
}

// Every route that is not a GET is either one whose entries say what kind of
// thing it changes and what it does to it, or one that is known to change
// nothing. A route that is added and is in neither fails here.
func TestEveryWriteRouteIsAudited(t *testing.T) {
	seen := map[string]bool{}
	err := chi.Walk(New(Config{}).(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		key := method + " " + route
		if method == http.MethodGet || !strings.HasPrefix(route, "/api/") || strings.HasPrefix(route, webhookPath) {
			return nil
		}
		seen[key] = true
		spec, audited := auditRoutes[key]
		_, reads := unauditedWrites[key]
		switch {
		case selfAuditedRoutes[key]:
		case audited == reads:
			t.Errorf("%s must be in exactly one of auditRoutes and unauditedWrites", key)
		case audited && (spec.kind == "" || spec.verb == "" || spec.action == ""):
			t.Errorf("%s: its entries do not say what kind of thing, or what was done", key)
		case audited:
			if _, classified := auditKinds[spec.kind]; !classified {
				t.Errorf("%s: kind %q is not in auditKinds, so nothing of it would be written out", key, spec.kind)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key := range auditRoutes {
		if !seen[key] {
			t.Errorf("%s is in auditRoutes and is not routed", key)
		}
	}
	for key := range unauditedWrites {
		if !seen[key] {
			t.Errorf("%s is in unauditedWrites and is not routed", key)
		}
	}
}

// Signing in and out are entries too, with where from.
func TestAuditOfSessions(t *testing.T) {
	s := newAuditServer(t)
	signIn := func(password string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"username": "root", "password": password})
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(string(body)))
		req.RemoteAddr = "192.0.2.10:4711"
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, req)
		return w
	}
	signIn("not the password")
	if e := s.log.List()[0]; e.Kind != kindSession || e.Verb != verbSignIn || e.Status != 401 || e.Reason != "invalid credentials" || e.IP != "192.0.2.10" || e.User != "root" {
		t.Errorf("failed sign-in: %+v", e)
	}
	w := signIn("longenough")
	if e := s.log.List()[0]; e.Verb != verbSignIn || e.Status != 200 || e.IP != "192.0.2.10" {
		t.Errorf("sign-in: %+v", e)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.RemoteAddr = "192.0.2.10:4711"
	req.AddCookie(sessionCookie(w))
	s.h.ServeHTTP(httptest.NewRecorder(), req)
	if e := s.log.List()[0]; e.Kind != kindSession || e.Verb != verbSignOut || e.User != "root" || e.IP != "192.0.2.10" {
		t.Errorf("sign-out: %+v", e)
	}
	// Signing out twice, or with no session, ended nothing.
	n := len(s.log.List())
	s.h.ServeHTTP(httptest.NewRecorder(), req)
	s.h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil))
	if len(s.log.List()) != n {
		t.Errorf("a sign-out that ended no session was recorded")
	}
}

// One entry is read in full through the one route the log is read by.
func TestAuditEntryInFull(t *testing.T) {
	s := newAuditServer(t)
	e := s.do(http.MethodPost, "/api/cnp", map[string]string{"rawYaml": cnpYAML})
	w, none := s.as("root", http.MethodGet, "/api/audit?id="+e.ID, nil)
	var got audit.Entry
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || none != nil || !strings.Contains(got.After, "allow-web") {
		t.Errorf("entry in full: %d %s", w.Code, w.Body.String())
	}
	if w, _ := s.as("root", http.MethodGet, "/api/audit?id=nope", nil); w.Code != http.StatusNotFound {
		t.Errorf("an entry that is not there: %d", w.Code)
	}
}

// A sign-in through Active Directory can change the account: its groups give
// it a role, another role, or none. The sign-in's entry says which.
func TestAuditOfWhatADirectorySignInGives(t *testing.T) {
	s := newDirectoryServer(t)
	last := func() audit.Entry {
		e, _ := s.audit.Get(s.audit.List()[0].ID)
		return e
	}

	s.signIn("nina", adPassword)
	got := changes(ptr(last()))
	if e := last(); e.Status != 200 || e.Source != auth.SourceDirectory || !has(got, "role: ∅ → viewer") || !has(got, "namespaces: ∅ → team-a") {
		t.Errorf("first sign-in: %+v %v", e, got)
	}
	s.signIn("nina", adPassword)
	if e := last(); len(e.Changes) != 0 {
		t.Errorf("a sign-in that changed nothing lists changes: %v", changes(&e))
	}
	s.ad.accounts["nina"] = auth.DirectoryUser{Username: "nina", Mapped: true, Role: auth.RoleAdmin}
	s.signIn("nina", adPassword)
	if got := changes(ptr(last())); !has(got, "role: viewer → admin") || !has(got, "namespaces: team-a → ∅") {
		t.Errorf("sign-in after its group changed: %v", got)
	}
	s.ad.accounts["nina"] = auth.DirectoryUser{Username: "nina"}
	s.signIn("nina", adPassword)
	if e := last(); e.Status != 403 || e.Reason != "this Active Directory account has not been given access to K8s Sentinel" {
		t.Errorf("sign-in once in no mapped group: %+v", e)
	}
}

func ptr(e audit.Entry) *audit.Entry { return &e }

func has(lines []string, line string) bool {
	for _, l := range lines {
		if l == line {
			return true
		}
	}
	return false
}

// What a refusal says is written for whoever sent the request. Before it goes
// in the log, what it quotes of the request comes out of it, and what reads
// like a credential.
func TestAuditReasonCarriesNoSecret(t *testing.T) {
	for _, c := range []struct{ reason, body, want string }{
		{`Post "https://hooks.example.com/services/T0/B0/tok3n?x=1": dial tcp: no such host`, `{}`,
			`Post "https://hooks.example.com/…": dial tcp: no such host`},
		{`Get "https://robot:hunter2@registry.example.com/v2/": unauthorized`, `{}`,
			`Get "https://registry.example.com/…": unauthorized`},
		{`password "hunter2-typed" is too common`, `{"username":"erin","password":"hunter2-typed"}`,
			`password "(withheld)" is too common`},
		// What was acted on is in the entry anyway.
		{`A network policy named "allow-web" already exists.`, `{"rawYaml":"metadata:\n  name: allow-web\n"}`, `A network policy named "allow-web" already exists.`},
		// Should-fix 9 of the review: the words of a message are not taken out
		// because the request happens to carry them, so the reason neither
		// gives away a password that is a word of it nor can be emptied by
		// whoever was refused.
		{`current password is incorrect`, `{"currentPassword":"nope","password":"incorrect"}`, `current password is incorrect`},
		{`current password is incorrect`, `{"currentPassword":"nope","password":"password"}`, `current password is incorrect`},
		{`your role does not allow this`, `{"x_token":"role","y_secret":"allow"}`, `your role does not allow this`},
		// A message of Sentinel's own that names a scheme is left as it is.
		{`the URL must start with ldaps:// (only ldaps is accepted)`, `{}`, `the URL must start with ldaps:// (only ldaps is accepted)`},
		{`cannot reach ldaps://dc.example.com:636 (only ldaps is accepted)`, `{}`, `cannot reach ldaps://dc.example.com:636 (only ldaps is accepted)`},
		{`bad header Authorization: Bearer abcdef0123456789`, `{}`, `bad header Authorization: Bearer (withheld)`},
	} {
		if got := audit.Scrub(reasonWritten([]byte(c.reason), nil, []byte(c.body), "", "allow-web", "root"), true); got != c.want {
			t.Errorf("reason %q\n  became %q\n  want   %q", c.reason, got, c.want)
		}
	}
}
