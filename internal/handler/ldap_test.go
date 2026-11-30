package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// A kept password goes only to the account and the server it was given for:
// with either changed and no password sent, there is none.
func TestAKeptBindPasswordStaysWithItsServer(t *testing.T) {
	kept := auth.LDAPConfig{URL: "ldaps://dc.corp.example", BindDN: "cn=svc,dc=corp", BindPassword: "secret"}
	typed := "typed"
	for name, c := range map[string]struct {
		in   ldapSettings
		want string
	}{
		"same server and account":  {ldapSettings{LDAPConfig: auth.LDAPConfig{URL: kept.URL, BindDN: kept.BindDN}}, "secret"},
		"another server":           {ldapSettings{LDAPConfig: auth.LDAPConfig{URL: "ldap://elsewhere.example", BindDN: kept.BindDN}}, ""},
		"another account":          {ldapSettings{LDAPConfig: auth.LDAPConfig{URL: kept.URL, BindDN: "cn=other,dc=corp"}}, ""},
		"a password sent":          {ldapSettings{LDAPConfig: auth.LDAPConfig{URL: "ldap://elsewhere.example", BindDN: kept.BindDN}, BindPassword: &typed}, "typed"},
		"no account, so anonymous": {ldapSettings{LDAPConfig: auth.LDAPConfig{URL: kept.URL}, BindPassword: &typed}, ""},
	} {
		if got := withPassword(c.in, kept).BindPassword; got != c.want {
			t.Errorf("%s: password = %q, want %q", name, got, c.want)
		}
	}
}

// Reading the settings never gives the password back.
func TestTheBindPasswordIsNotReadBack(t *testing.T) {
	dir := auth.NewDirectory("")
	if err := dir.SetConfig(auth.LDAPConfig{URL: "ldap://dc", BindDN: "cn=svc", BindPassword: "secret"}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	getLDAPHandler(dir)(w, httptest.NewRequest(http.MethodGet, "/api/settings/ldap", nil))
	body := w.Body.String()
	if strings.Contains(body, "secret") || !strings.Contains(body, `"hasBindPassword":true`) {
		t.Errorf("body = %s", body)
	}
}

// Before anyone signs in, the page is told whether there is a directory, and
// that is all it is told.
func TestTheSignInPageLearnsOnlyThatADirectoryIsThere(t *testing.T) {
	dir := auth.NewDirectory("")
	get := func() string {
		w := httptest.NewRecorder()
		authMethodsHandler(dir)(w, httptest.NewRequest(http.MethodGet, "/api/auth/methods", nil))
		return strings.TrimSpace(w.Body.String())
	}
	if got := get(); got != `{"ldap":false}` {
		t.Errorf("with none set up: %s", got)
	}
	_ = dir.SetConfig(auth.LDAPConfig{
		Enabled: true, URL: "ldap://dc", UserBaseDN: "dc=x", UserFilter: "(uid=%s)",
		Mappings: []auth.LDAPMapping{{Group: "g", Role: auth.RoleViewer}},
	})
	if got := get(); got != `{"ldap":true}` {
		t.Errorf("with one set up: %s", got)
	}
}
