package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// What the second review of LDAP sign-in found. Each test failed before its
// fix, but the one of the Audit Log, which shows what was there.

const opsDN = "cn=ops,ou=groups,dc=example,dc=test"

// opsByDN is what the directory makes of the mapping in validLDAP.
func opsByDN(c auth.DirectoryConfig) (auth.DirectoryConfig, error) {
	c.Mappings = append([]auth.DirectoryMapping{}, c.Mappings...)
	for i := range c.Mappings {
		if c.Mappings[i].Group == "ops" {
			c.Mappings[i].Group = opsDN
		}
	}
	return c, nil
}

// A mapping typed as a name is saved as the DN the directory has for it, and
// shown so; what the directory will not make one group of is not saved.
func TestAnLDAPMappingIsSavedAsWhatTheDirectoryMakesOfIt(t *testing.T) {
	s := newTwoDirectories(t)
	root := s.cookie("root")
	settled := 0
	s.ldap.settle = func(c auth.DirectoryConfig) (auth.DirectoryConfig, error) {
		settled++
		if c.BindPassword != "reader-password" || c.UserAttribute != "uid" {
			t.Errorf("settled without the saved password or the defaults: %+v", c)
		}
		return opsByDN(c)
	}
	form := strings.Replace(validLDAP, `"bindPassword":"reader-password",`, "", 1)
	if w := do(s.h, root, http.MethodPut, "/api/settings/ldap", form); w.Code != http.StatusNoContent {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if got := do(s.h, root, http.MethodGet, "/api/settings/ldap", "").Body.String(); !strings.Contains(got, `"group":"`+opsDN+`"`) {
		t.Errorf("saved %s; want the group's DN", got)
	}
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"two groups of the name": {fmt.Errorf(`%w: the mapping "ops": there are 2 groups of that name`, errors.New("the settings do not fit the directory")), http.StatusBadRequest},
		"the directory is down":  {fmt.Errorf("%w: connection refused", auth.ErrLDAPUnavailable), http.StatusBadGateway},
	} {
		s.ldap.settle = func(c auth.DirectoryConfig) (auth.DirectoryConfig, error) { return c, tc.err }
		w := do(s.h, root, http.MethodPut, "/api/settings/ldap", strings.Replace(validLDAP, `"viewer"`, `"admin"`, 1))
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.err.Error()[strings.LastIndex(tc.err.Error(), ": ")+2:]) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
		if c := s.ldapSettings.Get(); c.Mappings[0].Role != auth.RoleViewer || c.Mappings[0].Group != opsDN {
			t.Errorf("%s: saved all the same: %+v", name, c.Mappings)
		}
	}
	// Switched off, a name stays a name and the directory is not asked.
	settled = 0
	s.ldap.settle = func(c auth.DirectoryConfig) (auth.DirectoryConfig, error) { settled++; return opsByDN(c) }
	if w := do(s.h, root, http.MethodPut, "/api/settings/ldap", strings.Replace(validLDAP, `"enabled":true`, `"enabled":false`, 1)); w.Code != http.StatusNoContent {
		t.Fatalf("save, switched off: %d %s", w.Code, w.Body.String())
	}
	if c := s.ldapSettings.Get(); settled != 0 || c.Mappings[0].Group != "ops" {
		t.Errorf("switched off: asked %d times, saved %+v", settled, c.Mappings)
	}
}

// A test tries what a save would keep.
func TestATestOfLDAPSettingsTriesWhatASaveWouldKeep(t *testing.T) {
	s := newTwoDirectories(t)
	root := s.cookie("root")
	s.ldap.settle = opsByDN
	body := `{"config":` + validLDAP + `,"username":"lena"}`
	if w := do(s.h, root, http.MethodPost, "/api/settings/ldap/test", body); w.Code != http.StatusOK || len(s.ldap.tested) != 1 || s.ldap.tested[0].Mappings[0].Group != opsDN {
		t.Errorf("test: %d %s, looked up under %+v", w.Code, w.Body.String(), s.ldap.tested)
	}
	s.ldap.tested = nil
	s.ldap.settle = func(c auth.DirectoryConfig) (auth.DirectoryConfig, error) {
		return c, errors.New(`the mapping "ops": there is no group of that name`)
	}
	if w := do(s.h, root, http.MethodPost, "/api/settings/ldap/test", body); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "no group of that name") || len(s.ldap.tested) != 0 {
		t.Errorf("test of a name that is no group: %d %s", w.Code, w.Body.String())
	}
}

// EXAMPLE\name is Active Directory's and nobody's in LDAP, so it does not
// wait for LDAP. A name LDAP could have still does.
func TestANameOnlyActiveDirectoryCanHaveDoesNotWaitForLDAP(t *testing.T) {
	s := newTwoDirectories(t)
	carl := auth.DirectoryUser{Username: "carl", Mapped: true, Role: auth.RoleViewer}
	s.ad.accounts[`EXAMPLE\carl`], s.ad.accounts["carl@example.test"] = carl, carl
	s.ldap.err = fmt.Errorf("%w: connection refused", auth.ErrLDAPUnavailable)
	if w := s.signIn("carl@example.test", adPassword); w.Code != http.StatusServiceUnavailable {
		t.Errorf("carl@example.test, which an LDAP account can be named: %d %s", w.Code, w.Body.String())
	}
	if w := s.signIn(`EXAMPLE\carl`, "wrong"); w.Code != http.StatusUnauthorized {
		t.Errorf(`EXAMPLE\carl with a wrong password: %d %s`, w.Code, w.Body.String())
	}
	if w := s.signIn(`EXAMPLE\carl`, adPassword); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"username":"carl"`) || !strings.Contains(w.Body.String(), `"source":"ad"`) {
		t.Errorf(`EXAMPLE\carl: %d %s`, w.Code, w.Body.String())
	}
	for _, asked := range s.ldap.found {
		if strings.Contains(asked, `\`) {
			t.Errorf("LDAP was asked for %q", asked)
		}
	}
	// With LDAP answering, a name that is somebody's there too is still two
	// people's, and neither's.
	s = newTwoDirectories(t)
	if w := s.signIn(`EXAMPLE\lena`, adPassword); w.Code != http.StatusUnauthorized {
		t.Errorf(`EXAMPLE\lena, a name in both: %d %s`, w.Code, w.Body.String())
	}
	// And an account LDAP's already is not Active Directory's to sign in to,
	// with LDAP down or not.
	if w := s.signIn("lena", adPassword); w.Code != http.StatusOK {
		t.Fatalf("lena: %d", w.Code)
	}
	s.ldap.err = fmt.Errorf("%w: connection refused", auth.ErrLDAPUnavailable)
	if w := s.signIn(`EXAMPLE\lena`, adPassword); w.Code != http.StatusUnauthorized {
		t.Errorf(`EXAMPLE\lena, with lena LDAP's and LDAP down: %d %s`, w.Code, w.Body.String())
	}
	if u, _ := s.users.Get("lena"); u.Source != "ldap" || u.Role != auth.RoleViewer {
		t.Errorf("lena = %+v", u)
	}
}

// A save of one directory's settings does not undo a sign-in through the
// other; a save of its own still does.
func TestASaveOfTheOtherDirectoryDoesNotUndoASignIn(t *testing.T) {
	s := newTwoDirectories(t)
	root := s.cookie("root")
	save := func(path, body string) func() {
		return func() {
			s.ldap.checking = nil
			if w := do(s.h, root, http.MethodPut, path, body); w.Code != http.StatusNoContent {
				t.Errorf("save %s: %d %s", path, w.Code, w.Body.String())
			}
		}
	}
	s.ldap.checking = save("/api/settings/directory", validDirectory)
	if w := s.signIn("lena", adPassword); w.Code != http.StatusOK {
		t.Errorf("lena, while the Active Directory settings were saved: %d %s", w.Code, w.Body.String())
	}
	s.ldap.checking = save("/api/settings/ldap", validLDAP)
	if w := s.signIn("lena", adPassword); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "settings were changed") {
		t.Errorf("lena, while the LDAP settings were saved: %d %s", w.Code, w.Body.String())
	}
}

// Every setting of a directory that changes is in the Audit Log with what it
// was and what it is, the mappings and the group base among them, and the
// bind password as no more than that it was set.
func TestEveryDirectorySettingThatChangesIsInTheAuditLog(t *testing.T) {
	s := newTwoDirectories(t)
	root := s.cookie("root")
	for path, tc := range map[string]struct {
		body string
		want []string
	}{
		"/api/settings/ldap": {
			`{"enabled":true,"url":"ldaps://ldap2.example.test","bindDN":"cn=reader,dc=example,dc=test","bindPassword":"another-password","baseDN":"dc=example,dc=test",
			  "userAttribute":"cn","userFilter":"(objectClass=inetOrgPerson)","groups":"memberOf","groupBaseDN":"ou=groups,dc=example,dc=test","tlsServerName":"ldap.example.test",
			  "mappings":[{"group":"cn=admins,ou=groups,dc=example,dc=test","role":"admin","namespaces":[],"wholeCluster":true},{"group":"cn=ops,ou=groups,dc=example,dc=test","role":"viewer","namespaces":["team-b"]}]}`,
			[]string{
				"bindPassword: (changed)",
				"groupBaseDN: ∅ → ou=groups,dc=example,dc=test",
				"groups: member → memberOf",
				"mappings[0].group: ops → cn=admins,ou=groups,dc=example,dc=test",
				"mappings[0].namespaces: team-a → ∅",
				"mappings[0].role: viewer → admin",
				"mappings[1].group: ∅ → cn=ops,ou=groups,dc=example,dc=test",
				"mappings[1].namespaces: ∅ → team-b",
				"mappings[1].role: ∅ → viewer",
				"tlsServerName: ∅ → ldap.example.test",
				"url: ldap://ldap.example.test → ldaps://ldap2.example.test",
				"userAttribute: uid → cn",
				"userFilter: (objectClass=person) → (objectClass=inetOrgPerson)",
			},
		},
		"/api/settings/directory": {
			`{"enabled":true,"url":"ldaps://dc2.example.test","bindDN":"svc@example.test","bindPassword":"another-password","baseDN":"OU=Staff,DC=example,DC=test",
			  "mappings":[{"group":"CN=Admins,OU=Staff,DC=example,DC=test","role":"viewer","namespaces":["team-a"]}]}`,
			[]string{
				"baseDN: DC=example,DC=test → OU=Staff,DC=example,DC=test",
				"bindPassword: (changed)",
				"mappings[0].group: Admins → CN=Admins,OU=Staff,DC=example,DC=test",
				"mappings[0].namespaces:  team-a , team-a → team-a",
				"mappings[0].role: admin → viewer",
				"url: ldaps://dc.example.test → ldaps://dc2.example.test",
			},
		},
	} {
		if w := do(s.h, root, http.MethodPut, path, tc.body); w.Code != http.StatusNoContent {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		e, ok := s.audit.Get(s.audit.List()[0].ID)
		if !ok || e.Path != path {
			t.Fatalf("%s: the last entry is %+v", path, e)
		}
		var got []string
		for _, c := range e.Changes {
			p := func(s *string) string {
				if s == nil {
					return "∅"
				}
				return *s
			}
			if c.Secret != "" {
				got = append(got, c.Path+": ("+c.Secret+")")
				continue
			}
			got = append(got, c.Path+": "+p(c.Before)+" → "+p(c.After))
		}
		sort.Strings(got)
		if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
			t.Errorf("%s recorded\n%s\nwant\n%s", path, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
		}
		if raw, _ := json.Marshal(e); strings.Contains(string(raw), "another-password") || strings.Contains(string(raw), "reader-password") || strings.Contains(string(raw), "svc-password") {
			t.Errorf("%s: a bind password is in the entry: %s", path, raw)
		}
	}
}
