package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// twoDirectories is a handler tree with a local full admin "root" and both
// directories switched on. Active Directory knows alice (an admin by her
// group) and sam; LDAP knows lena (a viewer of team-a by her group), leo (in
// no mapped group), and a sam of its own, who is somebody else and an admin
// there. Every password is adPassword.
type twoDirectories struct {
	directoryServer
	ldap         *fakeDirectory
	ldapSettings *auth.DirectoryStore
}

const validLDAP = `{"enabled":true,"url":"ldap://ldap.example.test","bindDN":"cn=reader,dc=example,dc=test","bindPassword":"reader-password","baseDN":"dc=example,dc=test","mappings":[{"group":"ops","role":"viewer","namespaces":["team-a"]}]}`

func newTwoDirectories(t *testing.T) twoDirectories {
	t.Helper()
	users := auth.NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	secret := []byte("0123456789abcdef0123456789abcdef")
	users.Delete("admin")
	if err := users.Create("root", "longenough", auth.RoleAdmin, nil); err != nil {
		t.Fatal(err)
	}
	s := twoDirectories{
		directoryServer: directoryServer{
			users:    users,
			settings: auth.NewDirectoryStore(""),
			audit:    audit.NewStore(filepath.Join(t.TempDir(), "audit.json")),
			ad: &fakeDirectory{accounts: map[string]auth.DirectoryUser{
				"alice":         {Username: "alice", Mapped: true, Role: auth.RoleAdmin},
				"sam":           {Username: "sam"},
				`EXAMPLE\lena`:  {Username: "lena", Mapped: true, Role: auth.RoleAdmin},
				`EXAMPLE\alice`: {Username: "alice", Mapped: true, Role: auth.RoleAdmin},
			}},
		},
		ldap: &fakeDirectory{accounts: map[string]auth.DirectoryUser{
			"lena": {Username: "lena", Mapped: true, Role: auth.RoleViewer, Namespaces: []string{"team-a"}},
			"leo":  {Username: "leo"},
			"sam":  {Username: "sam", Mapped: true, Role: auth.RoleAdmin},
		}},
		ldapSettings: auth.NewLDAPStore(""),
	}
	for store, saved := range map[*auth.DirectoryStore]string{s.settings: validDirectory, s.ldapSettings: validLDAP} {
		var c auth.DirectoryConfig
		if err := json.Unmarshal([]byte(saved), &c); err != nil {
			t.Fatal(err)
		}
		if err := store.Save(c); err != nil {
			t.Fatal(err)
		}
	}
	s.cookie = func(name string) *http.Cookie {
		u, ok := users.Get(name)
		if !ok {
			t.Fatalf("no account %s", name)
		}
		token, err := auth.SignToken(secret, u, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: "sentinel_token", Value: token}
	}
	s.h = New(Config{Users: users, Secret: secret, Audit: s.audit,
		Directory: s.ad, DirectorySettings: s.settings, LDAP: s.ldap, LDAPSettings: s.ldapSettings})
	return s
}

func (s twoDirectories) lastSignIn(t *testing.T) audit.Entry {
	t.Helper()
	for _, e := range s.audit.List() {
		if strings.HasPrefix(e.Action, "Sign in") {
			return e
		}
	}
	t.Fatal("no sign-in was recorded")
	return audit.Entry{}
}

func TestAnLDAPAccountSignsInAsOneFromLDAP(t *testing.T) {
	s := newTwoDirectories(t)
	w := s.signIn("lena", adPassword)
	if w.Code != http.StatusOK {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body.String())
	}
	me := do(s.h, sessionCookie(w), http.MethodGet, "/api/auth/me", "")
	var got struct {
		Username, Role, Source string
		Namespaces             []string
	}
	if err := json.Unmarshal(me.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Username != "lena" || got.Role != "viewer" || got.Source != "ldap" || !reflect.DeepEqual(got.Namespaces, []string{"team-a"}) {
		t.Errorf("me = %s", me.Body.String())
	}
	if e := s.lastSignIn(t); e.Action != "Sign in (LDAP)" || e.Source != "ldap" || e.Status != 200 {
		t.Errorf("recorded %q from %q with %d", e.Action, e.Source, e.Status)
	}
	// Her password was sent to LDAP and to nobody else.
	if len(s.ad.asked) != 0 || !reflect.DeepEqual(s.ldap.asked, []string{"lena"}) {
		t.Errorf("asked Active Directory %v and LDAP %v", s.ad.asked, s.ldap.asked)
	}
	// It is the directory's password: not one to change here.
	if w := do(s.h, s.cookie("root"), http.MethodPut, "/api/users/lena/password", `{"password":"longenough"}`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "through LDAP") {
		t.Errorf("setting her password: %d %s", w.Code, w.Body.String())
	}
}

func TestLDAPTellsNoAccessFromAWrongPassword(t *testing.T) {
	s := newTwoDirectories(t)
	if w := s.signIn("leo", adPassword); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "this LDAP account has not been given access") {
		t.Errorf("in no mapped group: %d %s", w.Code, w.Body.String())
	}
	if w := s.signIn("lena", "wrong"); w.Code != http.StatusUnauthorized || strings.TrimSpace(w.Body.String()) != "invalid credentials" {
		t.Errorf("wrong password: %d %s", w.Code, w.Body.String())
	}
	if w := s.signIn("nobody", adPassword); w.Code != http.StatusUnauthorized {
		t.Errorf("nobody's name: %d", w.Code)
	}
	s.ldap.err = fmt.Errorf("%w: connection refused", auth.ErrLDAPUnavailable)
	if w := s.signIn("lena", adPassword); w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != "LDAP could not be reached" {
		t.Errorf("unreachable: %d %s", w.Code, w.Body.String())
	}
}

// sam is one person in Active Directory and another in LDAP. Neither is let
// in on the other's standing, and neither's password is sent anywhere, until
// an administrator says which of them the name is.
func TestANameInBothDirectoriesIsNobodyUntilItIsGivenToOne(t *testing.T) {
	s := newTwoDirectories(t)
	w := s.signIn("sam", adPassword)
	if w.Code != http.StatusUnauthorized || strings.TrimSpace(w.Body.String()) != "invalid credentials" {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body.String())
	}
	if len(s.ad.asked)+len(s.ldap.asked) != 0 {
		t.Errorf("the password was sent: Active Directory %v, LDAP %v", s.ad.asked, s.ldap.asked)
	}
	if _, ok := s.users.Get("sam"); ok {
		t.Error("an account was made")
	}
	if e := s.lastSignIn(t); e.Status != 401 || e.Reason != nameInTwoDirectories {
		t.Errorf("recorded %d %q", e.Status, e.Reason)
	}

	// Given to the one in Active Directory, by name.
	root := s.cookie("root")
	if w := do(s.h, root, http.MethodPost, "/api/users", `{"username":"sam","source":"ad","role":"viewer"}`); w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	w = s.signIn("sam", adPassword)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"source":"ad"`) || !strings.Contains(w.Body.String(), `"role":"viewer"`) {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body.String())
	}
	// LDAP, where sam is an admin, was not asked about the name at all.
	if len(s.ldap.asked) != 0 {
		t.Errorf("LDAP was sent the password: %v", s.ldap.asked)
	}
	// The same name cannot also be given to the other.
	if w := do(s.h, root, http.MethodPost, "/api/users", `{"username":"sam","source":"ldap","role":"admin"}`); w.Code != http.StatusConflict {
		t.Errorf("adding LDAP's sam too: %d %s", w.Code, w.Body.String())
	}
}

// A directory that cannot be reached could have the name, so a name Sentinel
// has no account for waits; one it has an account for is that directory's
// and needs no other.
func TestADirectoryThatIsDownDoesNotLetItsNamesFallToTheOther(t *testing.T) {
	s := newTwoDirectories(t)
	if w := s.signIn("lena", adPassword); w.Code != http.StatusOK {
		t.Fatalf("lena, before: %d", w.Code)
	}
	s.ad.err = fmt.Errorf("%w: connection refused", auth.ErrDirectoryUnavailable)
	s.ldap.asked = nil

	w := s.signIn("sam", adPassword)
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != "Active Directory could not be reached" {
		t.Errorf("sam: %d %s", w.Code, w.Body.String())
	}
	if w := s.signIn("leo", adPassword); w.Code != http.StatusServiceUnavailable {
		t.Errorf("leo, whom only LDAP has: %d, want 503 while Active Directory cannot say so", w.Code)
	}
	if len(s.ldap.asked) != 0 {
		t.Errorf("LDAP was sent a password: %v", s.ldap.asked)
	}
	// Whose name leo is was not settled: the attempt is nobody's account's.
	if e := s.lastSignIn(t); e.Action != "Sign in" || e.Source != "" || e.Status != 503 || e.Reason != "Active Directory could not be reached" {
		t.Errorf("recorded %q from %q with %d %q", e.Action, e.Source, e.Status, e.Reason)
	}
	if w := s.signIn("lena", adPassword); w.Code != http.StatusOK {
		t.Errorf("lena, who has an account from LDAP: %d %s", w.Code, w.Body.String())
	}
	if w := s.signIn("root", "longenough"); w.Code != http.StatusOK {
		t.Errorf("the local admin: %d", w.Code)
	}
}

// lena is LDAP's. Active Directory has a lena too, reached by another form of
// the name: she is not let in as LDAP's lena, nor does she take the name.
func TestAnAccountIsNotReachedThroughTheOtherDirectoryByAnotherFormOfItsName(t *testing.T) {
	s := newTwoDirectories(t)
	if w := s.signIn("lena", adPassword); w.Code != http.StatusOK {
		t.Fatalf("lena: %d", w.Code)
	}
	if w := s.signIn(`EXAMPLE\lena`, adPassword); w.Code != http.StatusUnauthorized {
		t.Errorf(`EXAMPLE\lena: %d %s`, w.Code, w.Body.String())
	}
	if u, _ := s.users.Get("lena"); u.Source != "ldap" || u.Role != auth.RoleViewer {
		t.Errorf("lena = %+v", u)
	}
	// Before either has signed in, the two are a name in both directories.
	s = newTwoDirectories(t)
	if w := s.signIn(`EXAMPLE\lena`, adPassword); w.Code != http.StatusUnauthorized || len(s.ad.asked) != 0 {
		t.Errorf(`EXAMPLE\lena, first: %d, asked %v`, w.Code, s.ad.asked)
	}
	// A form of a name that is in one directory alone is that account.
	if w := s.signIn(`EXAMPLE\alice`, adPassword); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"username":"alice"`) {
		t.Errorf(`EXAMPLE\alice: %d %s`, w.Code, w.Body.String())
	}
}

// A session is the account's it was made for. The name passing to somebody
// from the other directory does not pass the session on.
func TestASessionDoesNotPassToAnAccountOfTheSameNameFromElsewhere(t *testing.T) {
	s := newTwoDirectories(t)
	root := s.cookie("root")
	if w := do(s.h, root, http.MethodPost, "/api/users", `{"username":"sam","source":"ad","role":"viewer"}`); w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	adSam := sessionCookie(s.signIn("sam", adPassword))
	if w := do(s.h, adSam, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusOK {
		t.Fatalf("me: %d", w.Code)
	}
	if w := do(s.h, root, http.MethodDelete, "/api/users/sam", ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", w.Code)
	}
	if w := do(s.h, root, http.MethodPost, "/api/users", `{"username":"sam","source":"ldap","role":"admin"}`); w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	if w := do(s.h, adSam, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("the session of Active Directory's sam, now that sam is LDAP's admin: %d %s", w.Code, w.Body.String())
	}
}

func TestSavingOneDirectorysSettingsEndsItsSessionsAlone(t *testing.T) {
	s := newTwoDirectories(t)
	alice := sessionCookie(s.signIn("alice", adPassword))
	lena := sessionCookie(s.signIn("lena", adPassword))
	root := s.cookie("root")
	if w := do(s.h, root, http.MethodPut, "/api/settings/ldap", validLDAP); w.Code != http.StatusNoContent {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if w := do(s.h, lena, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("lena's session after the LDAP settings changed: %d", w.Code)
	}
	if w := do(s.h, alice, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusOK {
		t.Errorf("alice's session after the LDAP settings changed: %d", w.Code)
	}
}

func TestLDAPSettingsAreSavedTestedAndRecordedWithoutThePassword(t *testing.T) {
	s := newTwoDirectories(t)
	root := s.cookie("root")
	w := do(s.h, root, http.MethodGet, "/api/settings/ldap", "")
	if !strings.Contains(w.Body.String(), `"userAttribute":"uid"`) || !strings.Contains(w.Body.String(), `"groups":"member"`) {
		t.Errorf("unset settings do not say what will be used: %s", w.Body.String())
	}
	if w := do(s.h, root, http.MethodPut, "/api/settings/ldap", validLDAP); w.Code != http.StatusNoContent {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	w = do(s.h, root, http.MethodGet, "/api/settings/ldap", "")
	if strings.Contains(w.Body.String(), "reader-password") || !strings.Contains(w.Body.String(), `"bindPasswordSet":true`) {
		t.Errorf("settings: %s", w.Body.String())
	}
	// Active Directory's are another thing, untouched.
	if s.settings.Get().URL != "ldaps://dc.example.test" || s.ldapSettings.Get().URL != "ldap://ldap.example.test" {
		t.Errorf("Active Directory %+v, LDAP %+v", s.settings.Get(), s.ldapSettings.Get())
	}
	form := strings.Replace(validLDAP, `"bindPassword":"reader-password",`, "", 1)
	w = do(s.h, root, http.MethodPost, "/api/settings/ldap/test", `{"config":`+form+`,"username":"lena"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"found":true`) {
		t.Fatalf("test: %d %s", w.Code, w.Body.String())
	}
	// The test used the saved password, and the defaults the form left out.
	if got := s.ldap.tested[len(s.ldap.tested)-1]; got.BindPassword != "reader-password" || got.UserFilter != "(objectClass=person)" {
		t.Errorf("tested with %+v", got)
	}
	for _, e := range s.audit.List() {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), "reader-password") {
			t.Errorf("%s records the bind password", e.Action)
		}
	}
	entries := s.audit.List()
	if len(entries) < 2 || entries[0].Action != "Test LDAP settings" || entries[0].Kind != "LDAP" || entries[1].Action != "Set LDAP settings" {
		t.Errorf("recorded %q then %q", entries[1].Action, entries[0].Action)
	}
	for _, bad := range []string{
		strings.Replace(validLDAP, "ldap://", "http://", 1),
		strings.Replace(validLDAP, `"enabled":true,`, `"enabled":true,"userFilter":"(uid=*",`, 1),
	} {
		if w := do(s.h, root, http.MethodPut, "/api/settings/ldap", bad); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	if w := do(s.h, root, http.MethodPost, "/api/users", `{"username":"x","source":"kerberos","role":"viewer"}`); w.Code != http.StatusBadRequest {
		t.Errorf("an account from nowhere: %d", w.Code)
	}
}

// With one directory switched on nothing is asked but what was asked before
// there were two.
func TestWithOneDirectoryASignInAsksItOnce(t *testing.T) {
	s := newTwoDirectories(t)
	s.ldap.off = true
	if w := s.signIn("alice", adPassword); w.Code != http.StatusOK {
		t.Fatalf("alice: %d", w.Code)
	}
	if len(s.ad.looked) != 0 || len(s.ldap.looked)+len(s.ldap.asked) != 0 || !reflect.DeepEqual(s.ad.asked, []string{"alice"}) {
		t.Errorf("Active Directory looked up %v, asked %v; LDAP looked up %v, asked %v", s.ad.looked, s.ad.asked, s.ldap.looked, s.ldap.asked)
	}
	// An account from the directory that is switched off is nobody.
	s.users.AddDirectoryUser(auth.SourceLDAP, "leo", auth.RoleAdmin, nil)
	if w := s.signIn("leo", adPassword); w.Code != http.StatusUnauthorized || len(s.ad.asked) != 1 {
		t.Errorf("leo: %d, Active Directory asked %v", w.Code, s.ad.asked)
	}
}
