package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// fakeDirectory stands in for Active Directory: who it would let in, and what
// it was asked.
type fakeDirectory struct {
	accounts map[string]auth.DirectoryUser // by what is typed
	err      error                         // answered to everything when set
	asked    []string
	tested   []auth.DirectoryConfig
	off      bool
	looked   []string
	found    []string
	// Run while a password is being checked.
	checking func()
	// It takes a connection and never answers. Tests of settings come from
	// several requests at once, so this and what they were asked are guarded.
	hang atomic.Bool
	mu   sync.Mutex
	// What it makes of settings that are saved or tested, when not the same.
	settle func(auth.DirectoryConfig) (auth.DirectoryConfig, error)
	// What its server presents, or why that could not be fetched, and the
	// URLs it was fetched from.
	certificate    auth.ServerCertificate
	certificateErr error
	fetched        []string
}

func (f *fakeDirectory) Certificate(_ context.Context, url string) (auth.ServerCertificate, error) {
	f.fetched = append(f.fetched, url)
	return f.certificate, f.certificateErr
}

func (f *fakeDirectory) Settle(_ context.Context, c auth.DirectoryConfig) (auth.DirectoryConfig, error) {
	if f.settle != nil {
		return f.settle(c)
	}
	return c, nil
}

const adPassword = "ad-password"

func (f *fakeDirectory) Enabled() bool { return !f.off }

// Find is an account as a sign-in asks for it; found counts them.
func (f *fakeDirectory) Find(ctx context.Context, username string) (auth.DirectoryUser, bool, error) {
	f.found = append(f.found, username)
	if f.off {
		return auth.DirectoryUser{}, false, nil
	}
	return f.lookup(ctx, username)
}

// Check is the one place a password is sent to: asked is whose.
func (f *fakeDirectory) Check(ctx context.Context, u auth.DirectoryUser, password string) error {
	f.asked = append(f.asked, u.Username)
	if f.checking != nil {
		f.checking()
	}
	if f.err != nil {
		return f.err
	}
	if password != adPassword {
		return auth.ErrDirectoryCredentials
	}
	return nil
}

func (f *fakeDirectory) Lookup(ctx context.Context, c auth.DirectoryConfig, username string) (auth.DirectoryUser, bool, error) {
	f.mu.Lock()
	f.tested = append(f.tested, c)
	f.looked = append(f.looked, username)
	f.mu.Unlock()
	return f.lookup(ctx, username)
}

func (f *fakeDirectory) lookup(ctx context.Context, username string) (auth.DirectoryUser, bool, error) {
	if f.hang.Load() {
		<-ctx.Done()
		return auth.DirectoryUser{}, false, fmt.Errorf("%w: %v", auth.ErrDirectoryUnavailable, ctx.Err())
	}
	if f.err != nil {
		return auth.DirectoryUser{}, false, f.err
	}
	u, ok := f.accounts[username]
	if !ok {
		u, ok = f.accounts[strings.ToLower(strings.TrimSpace(username))]
	}
	return u, ok, nil
}

type directoryServer struct {
	h        http.Handler
	users    *auth.UserStore
	settings *auth.DirectoryStore
	audit    *audit.Store
	ad       *fakeDirectory
	cookie   func(string) *http.Cookie
}

// newDirectoryServer is a handler tree with a local full admin "root" and a
// directory that knows alice (an admin), nina (team-a only), nora (in no
// mapped group) and an account that answers to the local admin's name.
func newDirectoryServer(t *testing.T) directoryServer {
	t.Helper()
	users := auth.NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	secret := []byte("0123456789abcdef0123456789abcdef")
	users.Delete("admin")
	if err := users.Create("root", "longenough", auth.RoleAdmin, nil); err != nil {
		t.Fatal(err)
	}
	ad := &fakeDirectory{accounts: map[string]auth.DirectoryUser{
		"alice":        {Username: "alice", Mapped: true, Role: auth.RoleAdmin},
		"nina":         {Username: "nina", Mapped: true, Role: auth.RoleViewer, Namespaces: []string{"team-a"}},
		"nora":         {Username: "nora"},
		"root":         {Username: "root", Mapped: true, Role: auth.RoleAdmin},
		`EXAMPLE\root`: {Username: "root", Mapped: true, Role: auth.RoleAdmin},
	}}
	s := directoryServer{
		users:    users,
		settings: auth.NewDirectoryStore(""),
		audit:    audit.NewStore(filepath.Join(t.TempDir(), "audit.json")),
		ad:       ad,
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
	s.h = New(Config{Users: users, Secret: secret, Audit: s.audit, Directory: ad, DirectorySettings: s.settings})
	return s
}

func (s directoryServer) signIn(username, password string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(string(body))))
	return w
}

func sessionCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == "sentinel_token" {
			return c
		}
	}
	return nil
}

func TestAnADAccountSignsInAndGetsASession(t *testing.T) {
	s := newDirectoryServer(t)
	w := s.signIn("nina", adPassword)
	if w.Code != http.StatusOK {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body.String())
	}
	c := sessionCookie(w)
	if c == nil {
		t.Fatal("no session cookie")
	}
	me := do(s.h, c, http.MethodGet, "/api/auth/me", "")
	var got struct {
		Username, Role, Source string
		Namespaces             []string
	}
	if err := json.Unmarshal(me.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Username != "nina" || got.Role != "viewer" || got.Source != "ad" || len(got.Namespaces) != 1 || got.Namespaces[0] != "team-a" {
		t.Errorf("me = %s", me.Body.String())
	}
	// The scope is the existing one: what is the cluster's is refused.
	if w := do(s.h, c, http.MethodGet, "/api/users", ""); w.Code != http.StatusForbidden {
		t.Errorf("a namespace-limited AD account listed the users: %d", w.Code)
	}
}

func TestSignInsThroughADAreInTheAuditLog(t *testing.T) {
	s := newDirectoryServer(t)
	s.signIn("alice", adPassword)
	s.signIn("alice", "wrong")
	s.signIn("nora", adPassword)
	do(s.h, sessionCookie(s.signIn("alice", adPassword+"")), http.MethodPost, "/api/auth/logout", "")
	var got []string
	for _, e := range s.audit.List() {
		got = append(got, fmt.Sprintf("%s %s %d", e.Action, e.User, e.Status))
		if e.Source != "ad" {
			t.Errorf("%s by %s is not said to be an Active Directory account's", e.Action, e.User)
		}
	}
	want := []string{
		"Sign out alice 204",
		"Sign in (Active Directory) alice 200",
		"Sign in (Active Directory) alice 401",
		"Sign in (Active Directory) nora 403",
	}
	for _, w := range want {
		if !strings.Contains(strings.Join(got, "\n"), w) {
			t.Errorf("audit log has no %q:\n%s", w, strings.Join(got, "\n"))
		}
	}
}

// The local account's name wins. With the wrong local password the request
// must not go on to AD, where an account of the same name could answer.
func TestAnADAccountCannotSignInAsALocalOne(t *testing.T) {
	s := newDirectoryServer(t)
	for _, typed := range []string{"root", `EXAMPLE\root`} {
		if w := s.signIn(typed, adPassword); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", typed, w.Code)
		}
	}
	if len(s.ad.found) != 1 || s.ad.found[0] != `EXAMPLE\root` {
		t.Errorf("AD was asked about %v; the local account's own name must not reach it", s.ad.asked)
	}
	if u, _ := s.users.Get("root"); u.Source != "" {
		t.Errorf("root is now %+v", u)
	}
	if w := s.signIn("root", "longenough"); w.Code != http.StatusOK {
		t.Errorf("the local account no longer signs in: %d", w.Code)
	}
}

func TestWhyAnADSignInFailedIsToldApart(t *testing.T) {
	s := newDirectoryServer(t)
	if w := s.signIn("nora", adPassword); w.Code != http.StatusForbidden {
		t.Errorf("in no mapped group: %d, want 403", w.Code)
	}
	if w := s.signIn("alice", "wrong"); w.Code != http.StatusUnauthorized {
		t.Errorf("wrong password: %d, want 401", w.Code)
	}
	s.ad.err = fmt.Errorf("%w: dial tcp: i/o timeout", auth.ErrDirectoryUnavailable)
	w := s.signIn("alice", adPassword)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("AD down: %d, want 503", w.Code)
	}
	if strings.Contains(w.Body.String(), "dial tcp") {
		t.Errorf("the reason AD could not be reached was sent to the browser: %s", w.Body.String())
	}
	// And the local admin still gets in.
	if w := s.signIn("root", "longenough"); w.Code != http.StatusOK {
		t.Errorf("local sign-in with AD down: %d", w.Code)
	}
}

func TestAnADAccountsPasswordIsNotSetHere(t *testing.T) {
	s := newDirectoryServer(t)
	alice := sessionCookie(s.signIn("alice", adPassword))
	for name, w := range map[string]*httptest.ResponseRecorder{
		"by an admin": do(s.h, s.cookie("root"), http.MethodPut, "/api/users/alice/password", `{"password":"longenough"}`),
		"its own":     do(s.h, alice, http.MethodPut, "/api/users/alice/password", `{"password":"longenough","currentPassword":"ad-password"}`),
	} {
		if w.Code != http.StatusConflict {
			t.Errorf("%s: %d %s, want 409", name, w.Code, w.Body.String())
		}
	}
	if u, _ := s.users.Get("alice"); u.PassHash != "" {
		t.Errorf("alice has a password here now: %+v", u)
	}
}

// With AD down an AD admin is nobody, so the last local one has to stay.
func TestAnADAdminDoesNotCountAsTheLastAdmin(t *testing.T) {
	s := newDirectoryServer(t)
	alice := sessionCookie(s.signIn("alice", adPassword))
	if w := do(s.h, alice, http.MethodDelete, "/api/users/root", ""); w.Code != http.StatusConflict {
		t.Errorf("deleting the last local admin: %d, want 409", w.Code)
	}
	if w := do(s.h, alice, http.MethodPut, "/api/users/root/role", `{"role":"viewer"}`); w.Code != http.StatusConflict {
		t.Errorf("demoting the last local admin: %d, want 409", w.Code)
	}
}

const validDirectory = `{"enabled":true,"url":"ldaps://dc.example.test","bindDN":"svc@example.test","bindPassword":"svc-password","baseDN":"DC=example,DC=test","mappings":[{"group":"Admins","role":"admin","namespaces":[" team-a ","team-a"]}]}`

func TestDirectorySettingsAreSavedAndThePasswordIsNeverReturned(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory); w.Code != http.StatusNoContent {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	w := do(s.h, root, http.MethodGet, "/api/settings/directory", "")
	if strings.Contains(w.Body.String(), "svc-password") {
		t.Errorf("the bind password was returned: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"bindPasswordSet":true`) || !strings.Contains(w.Body.String(), `"namespaces":["team-a"]`) {
		t.Errorf("settings = %s", w.Body.String())
	}
	// An edit that leaves the password empty keeps it.
	edit := strings.Replace(validDirectory, `"bindPassword":"svc-password",`, "", 1)
	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", edit); w.Code != http.StatusNoContent {
		t.Fatalf("edit: %d %s", w.Code, w.Body.String())
	}
	if got := s.settings.Get().BindPassword; got != "svc-password" {
		t.Errorf("saved password = %q", got)
	}
}

func TestClearingTheBindAccountRemovesItsPassword(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory); w.Code != http.StatusNoContent {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", `{"enabled":false,"bindDN":" ","mappings":[]}`); w.Code != http.StatusNoContent {
		t.Fatalf("clear: %d %s", w.Code, w.Body.String())
	}
	if got := s.settings.Get().BindPassword; got != "" {
		t.Errorf("saved password = %q", got)
	}
	if w := do(s.h, root, http.MethodGet, "/api/settings/directory", ""); !strings.Contains(w.Body.String(), `"bindPasswordSet":false`) {
		t.Errorf("settings = %s", w.Body.String())
	}
	// Switched on again, it has to be given again.
	again := strings.Replace(validDirectory, `"bindPassword":"svc-password",`, "", 1)
	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", again); w.Code != http.StatusBadRequest {
		t.Errorf("switched on without a password: %d %s", w.Code, w.Body.String())
	}
}

func TestDirectorySettingsThatCannotWorkAreRefused(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	for name, body := range map[string]string{
		"plain ldap":      strings.Replace(validDirectory, "ldaps://", "ldap://", 1),
		"no such role":    strings.Replace(validDirectory, `"role":"admin"`, `"role":"nobody"`, 1),
		"not a namespace": strings.Replace(validDirectory, `" team-a "`, `"Team A"`, 1),
	} {
		if w := do(s.h, root, http.MethodPut, "/api/settings/directory", body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, w.Code)
		}
	}
	if s.settings.Get().Enabled {
		t.Error("something was saved")
	}
}

// A mapping that changed, or a directory switched off, applies at once: the
// AD accounts are removed, so those people sign in again.
func TestSavingDirectorySettingsEndsADSessions(t *testing.T) {
	s := newDirectoryServer(t)
	alice := sessionCookie(s.signIn("alice", adPassword))
	if w := do(s.h, s.cookie("root"), http.MethodPut, "/api/settings/directory", validDirectory); w.Code != http.StatusNoContent {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if w := do(s.h, alice, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("alice's session after the settings changed: %d, want 401", w.Code)
	}
	if _, ok := s.users.Get("root"); !ok {
		t.Error("the local admin was removed")
	}
}

func TestSavingDirectorySettingsKeepsRolesGivenByName(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory)
	do(s.h, root, http.MethodPost, "/api/users", `{"username":"nora","source":"ad","role":"viewer"}`)
	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory); w.Code != http.StatusNoContent {
		t.Fatalf("save: %d", w.Code)
	}
	if u, ok := s.users.Get("nora"); !ok || u.Role != auth.RoleViewer {
		t.Errorf("nora = %+v, %v; want kept as viewer", u, ok)
	}
}

func TestDirectorySettingsAreTestedAsTheyAreOnTheForm(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory)
	form := strings.Replace(validDirectory, `"bindPassword":"svc-password",`, "", 1)
	form = strings.Replace(form, "DC=example,DC=test", "OU=People,DC=example,DC=test", 1)
	w := do(s.h, root, http.MethodPost, "/api/settings/directory/test", `{"config":`+form+`,"username":"nina"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"found":true`) || !strings.Contains(w.Body.String(), `"username":"nina"`) {
		t.Fatalf("test: %d %s", w.Code, w.Body.String())
	}
	// What was tried is the form, with the saved password where it gave none.
	if got := s.ad.tested[0]; got.BaseDN != "OU=People,DC=example,DC=test" || got.BindPassword != "svc-password" {
		t.Errorf("tested %+v", got)
	}
	if got := s.settings.Get().BaseDN; got != "DC=example,DC=test" {
		t.Errorf("a test saved the settings: base DN is now %q", got)
	}
	// A failure says why: it is the administrator asking.
	s.ad.err = fmt.Errorf("%w: x509: certificate signed by unknown authority", auth.ErrDirectoryUnavailable)
	w = do(s.h, root, http.MethodPost, "/api/settings/directory/test", `{"config":`+form+`}`)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "unknown authority") {
		t.Errorf("failed test: %d %s", w.Code, w.Body.String())
	}
}

func TestDirectorySettingsAreForWhoManagesTheSystem(t *testing.T) {
	s := newDirectoryServer(t)
	if err := s.users.Create("vera", "longenough", auth.RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	vera := s.cookie("vera")
	if w := do(s.h, vera, http.MethodGet, "/api/settings/directory", ""); w.Code != http.StatusForbidden {
		t.Errorf("a viewer read the settings: %d", w.Code)
	}
	if w := do(s.h, vera, http.MethodPut, "/api/settings/directory", validDirectory); w.Code != http.StatusForbidden {
		t.Errorf("a viewer saved the settings: %d", w.Code)
	}
}

// The owner's case: an AD account is given a role here, by name, whatever
// groups it is in. It is looked up in AD first, and no password is kept.
func TestAnADAccountIsGivenARoleByName(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory)
	if w := s.signIn("nora", adPassword); w.Code != http.StatusForbidden {
		t.Fatalf("before: %d, want 403", w.Code)
	}
	w := do(s.h, root, http.MethodPost, "/api/users", `{"username":"NORA","source":"ad","role":"viewer","namespaces":["team-a"]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	u, ok := s.users.Get("nora")
	if !ok || u.Source != auth.SourceDirectory || !u.Assigned || u.PassHash != "" || u.Role != auth.RoleViewer {
		t.Fatalf("stored %+v", u)
	}
	list := do(s.h, root, http.MethodGet, "/api/users", "").Body.String()
	if !strings.Contains(list, `"username":"nora"`) || !strings.Contains(list, `"source":"ad"`) || !strings.Contains(list, `"assigned":true`) {
		t.Errorf("list = %s", list)
	}
	w = s.signIn("nora", adPassword)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"role":"viewer"`) {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body.String())
	}
	nora := sessionCookie(w)

	// Changed here, it applies to the session that is already open.
	if w := do(s.h, root, http.MethodPut, "/api/users/nora/role", `{"role":"admin"}`); w.Code != http.StatusNoContent {
		t.Fatalf("set role: %d %s", w.Code, w.Body.String())
	}
	if w := do(s.h, root, http.MethodPut, "/api/users/nora/namespaces", `{"namespaces":[]}`); w.Code != http.StatusNoContent {
		t.Fatalf("set namespaces: %d %s", w.Code, w.Body.String())
	}
	if me := do(s.h, nora, http.MethodGet, "/api/auth/me", "").Body.String(); !strings.Contains(me, `"role":"admin"`) || !strings.Contains(me, `"namespaces":[]`) {
		t.Errorf("me after the change = %s", me)
	}
	// Removed here, the open session ends and the account is refused again.
	if w := do(s.h, root, http.MethodDelete, "/api/users/nora", ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", w.Code)
	}
	if w := do(s.h, nora, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("session after removal: %d, want 401", w.Code)
	}
	if w := s.signIn("nora", adPassword); w.Code != http.StatusForbidden {
		t.Errorf("sign-in after removal: %d, want 403", w.Code)
	}
}

func TestARoleGivenByNameWinsOverTheGroups(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory)
	// alice's group makes her an admin of the whole cluster.
	if w := do(s.h, root, http.MethodPost, "/api/users", `{"username":"alice","source":"ad","role":"viewer","namespaces":["team-a"]}`); w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	w := s.signIn("alice", adPassword)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"role":"viewer"`) || !strings.Contains(w.Body.String(), `"namespaces":["team-a"]`) {
		t.Errorf("sign-in: %d %s", w.Code, w.Body.String())
	}
}

func TestOnlyAnAccountADKnowsCanBeAdded(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	add := func(name string) int {
		return do(s.h, root, http.MethodPost, "/api/users", `{"username":"`+name+`","source":"ad","role":"viewer"}`).Code
	}
	if code := add("alice"); code != http.StatusBadRequest {
		t.Errorf("with Active Directory not set up: %d, want 400", code)
	}
	do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory)
	if code := add("nobody"); code != http.StatusNotFound {
		t.Errorf("an account AD does not have: %d, want 404", code)
	}
	if code := add("root"); code != http.StatusConflict {
		t.Errorf("a name that is a local account's: %d, want 409", code)
	}
	s.ad.err = fmt.Errorf("%w: dial tcp: i/o timeout", auth.ErrDirectoryUnavailable)
	if code := add("alice"); code != http.StatusBadGateway {
		t.Errorf("with AD down: %d, want 502", code)
	}
}

// An account that came in by its group and is in none now is refused, and its
// record goes with it.
func TestAnAccountThatLeftItsGroupIsRefusedAndRemoved(t *testing.T) {
	s := newDirectoryServer(t)
	old := sessionCookie(s.signIn("alice", adPassword))
	s.ad.accounts["alice"] = auth.DirectoryUser{Username: "alice"}
	if w := s.signIn("alice", adPassword); w.Code != http.StatusForbidden {
		t.Errorf("sign-in: %d, want 403", w.Code)
	}
	if w := do(s.h, old, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("the earlier session: %d, want 401", w.Code)
	}
}

func TestWhatAnADAccountDoesIsMarkedInTheAuditLog(t *testing.T) {
	s := newDirectoryServer(t)
	alice := sessionCookie(s.signIn("alice", adPassword))
	do(s.h, alice, http.MethodPut, "/api/settings/session-ttl", `{"sessionTTL":7200}`)
	do(s.h, s.cookie("root"), http.MethodPut, "/api/settings/session-ttl", `{"sessionTTL":3600}`)
	sources := map[string]string{}
	for _, e := range s.audit.List() {
		if e.Action == "Set session timeout" || strings.HasPrefix(e.Action, "Sign in") {
			sources[e.Action+" by "+e.User] = e.Source
		}
	}
	want := map[string]string{
		"Sign in (Active Directory) by alice": "ad",
		"Set session timeout by alice":        "ad",
		"Set session timeout by root":         "",
	}
	for k, v := range want {
		if got, ok := sources[k]; !ok || got != v {
			t.Errorf("%s: source = %q (recorded %v), want %q", k, got, ok, v)
		}
	}
}
