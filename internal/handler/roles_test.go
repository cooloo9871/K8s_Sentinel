package handler

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// rolesServer is a handler tree with a full admin "root" and the stores behind it.
func rolesServer(t *testing.T) (http.Handler, *auth.UserStore, *auth.RoleStore, func(string) *http.Cookie) {
	t.Helper()
	users := auth.NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	roles := auth.NewRoleStore(filepath.Join(t.TempDir(), "roles.json"))
	secret := []byte("0123456789abcdef0123456789abcdef")
	users.Delete("admin")
	if err := users.Create("root", "longenough", auth.RoleAdmin, nil); err != nil {
		t.Fatal(err)
	}
	cookie := func(name string) *http.Cookie {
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
	return New(Config{Users: users, Roles: roles, Secret: secret}), users, roles, cookie
}

func TestRolesAreMadeChangedAndDeleted(t *testing.T) {
	h, users, _, cookie := rolesServer(t)
	root := cookie("root")

	if w := do(h, root, http.MethodPost, "/api/roles", `{"name":"netops","permissions":{"network":"manage","events":"view"}}`); w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, root, http.MethodPost, "/api/roles", `{"name":"NetOps","permissions":{}}`); w.Code != http.StatusConflict {
		t.Errorf("a taken name: %d", w.Code)
	}
	if w := do(h, root, http.MethodPost, "/api/roles", `{"name":"x","permissions":{"network":"owner"}}`); w.Code != http.StatusBadRequest {
		t.Errorf("an unknown level: %d", w.Code)
	}
	for _, builtIn := range []string{"admin", "viewer"} {
		if w := do(h, root, http.MethodPut, "/api/roles/"+builtIn, `{"permissions":{}}`); w.Code != http.StatusConflict {
			t.Errorf("edit %s: %d", builtIn, w.Code)
		}
		if w := do(h, root, http.MethodDelete, "/api/roles/"+builtIn, ""); w.Code != http.StatusConflict {
			t.Errorf("delete %s: %d", builtIn, w.Code)
		}
	}

	// An account is made with it, and only with a role that exists.
	if w := do(h, root, http.MethodPost, "/api/users", `{"username":"nina","password":"longenough","role":"netops"}`); w.Code != http.StatusCreated {
		t.Fatalf("create account: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, root, http.MethodPost, "/api/users", `{"username":"zed","password":"longenough","role":"nobody"}`); w.Code != http.StatusBadRequest {
		t.Errorf("an account with a role that is not there: %d", w.Code)
	}
	if w := do(h, root, http.MethodGet, "/api/roles", ""); !strings.Contains(w.Body.String(), `"name":"netops"`) || !strings.Contains(w.Body.String(), `"users":1`) {
		t.Errorf("list = %s", w.Body.String())
	}

	// The role grants what it says and no more.
	nina := cookie("nina")
	if w := do(h, nina, http.MethodGet, "/api/auth/me", ""); !strings.Contains(w.Body.String(), `"network":"manage"`) || !strings.Contains(w.Body.String(), `"system":"none"`) {
		t.Errorf("me = %s", w.Body.String())
	}
	if w := do(h, nina, http.MethodGet, "/api/users", ""); w.Code != http.StatusForbidden {
		t.Errorf("accounts: %d", w.Code)
	}
	if w := do(h, nina, http.MethodPost, "/api/roles", `{"name":"mine","permissions":{"system":"manage"}}`); w.Code != http.StatusForbidden {
		t.Errorf("making a role: %d", w.Code)
	}

	// A change applies to a session already open.
	if w := do(h, root, http.MethodPut, "/api/roles/netops", `{"permissions":{"system":"view"}}`); w.Code != http.StatusNoContent {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, nina, http.MethodGet, "/api/users", ""); w.Code != http.StatusOK {
		t.Errorf("accounts after the role was given them: %d", w.Code)
	}

	// A role an account has stays, and the refusal says how many have it.
	if w := do(h, root, http.MethodDelete, "/api/roles/netops", ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "1 account has this role") {
		t.Errorf("delete in use: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, root, http.MethodPut, "/api/users/nina/role", `{"role":"viewer"}`); w.Code != http.StatusNoContent {
		t.Fatalf("set role: %d %s", w.Code, w.Body.String())
	}
	if u, _ := users.Get("nina"); u.Role != auth.RoleViewer {
		t.Errorf("role = %q", u.Role)
	}
	if w := do(h, root, http.MethodDelete, "/api/roles/netops", ""); w.Code != http.StatusNoContent {
		t.Errorf("delete: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, root, http.MethodPut, "/api/users/nina/role", `{"role":"netops"}`); w.Code != http.StatusBadRequest {
		t.Errorf("a role that is gone: %d", w.Code)
	}
}

// An account whose role is gone can do nothing but be itself.
func TestAnAccountOnARoleThatIsGoneHasNoPermissions(t *testing.T) {
	h, users, _, cookie := rolesServer(t)
	if err := users.Create("orphan", "longenough", "vanished", nil); err != nil {
		t.Fatal(err)
	}
	c := cookie("orphan")
	if w := do(h, c, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"events":"none"`) {
		t.Errorf("me: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, c, http.MethodGet, "/api/security-events", ""); w.Code != http.StatusForbidden {
		t.Errorf("events: %d", w.Code)
	}
	if w := do(h, c, http.MethodPut, "/api/users/orphan/password", `{"password":"another-one","currentPassword":"longenough"}`); w.Code != http.StatusNoContent {
		t.Errorf("own password: %d %s", w.Code, w.Body.String())
	}
}

// There is always an account with the admin role and the whole cluster, also
// when the one asking holds a role of its own making.
func TestTheLastFullAdminStays(t *testing.T) {
	h, users, roles, cookie := rolesServer(t)
	if err := roles.Create(auth.RoleDef{Name: "sysadmin", Permissions: auth.Permissions{auth.AreaSystem: auth.LevelManage}}); err != nil {
		t.Fatal(err)
	}
	if err := users.Create("sam", "longenough", "sysadmin", nil); err != nil {
		t.Fatal(err)
	}
	sam := cookie("sam")
	if w := do(h, sam, http.MethodDelete, "/api/users/root", ""); w.Code != http.StatusConflict {
		t.Errorf("delete: %d", w.Code)
	}
	if w := do(h, sam, http.MethodPut, "/api/users/root/role", `{"role":"viewer"}`); w.Code != http.StatusConflict {
		t.Errorf("another role: %d", w.Code)
	}
	if w := do(h, sam, http.MethodPut, "/api/users/root/namespaces", `{"namespaces":["team-a"]}`); w.Code != http.StatusConflict {
		t.Errorf("a limit: %d", w.Code)
	}
	if u, ok := users.Get("root"); !ok || u.Role != auth.RoleAdmin || len(u.Namespaces) != 0 {
		t.Errorf("root = %+v, %v", u, ok)
	}
	// Nobody changes their own role.
	if w := do(h, sam, http.MethodPut, "/api/users/sam/role", `{"role":"admin"}`); w.Code != http.StatusBadRequest {
		t.Errorf("own role: %d", w.Code)
	}
	// With a second full admin, the first is an account like any other.
	if w := do(h, sam, http.MethodPost, "/api/users", `{"username":"root2","password":"longenough","role":"admin"}`); w.Code != http.StatusCreated {
		t.Fatalf("second admin: %d", w.Code)
	}
	if w := do(h, sam, http.MethodPut, "/api/users/root/role", `{"role":"viewer"}`); w.Code != http.StatusNoContent {
		t.Errorf("another role with a second admin there: %d", w.Code)
	}
}

// An account limited to namespaces manages no roles and no accounts, whatever
// its role says.
func TestALimitedAccountManagesNoRoles(t *testing.T) {
	h, _, c := scopedSession(t, auth.RoleAdmin)
	if w := do(h, c, http.MethodGet, "/api/roles", ""); w.Code != http.StatusForbidden {
		t.Errorf("list: %d", w.Code)
	}
	if w := do(h, c, http.MethodPost, "/api/roles", `{"name":"mine","permissions":{}}`); w.Code != http.StatusForbidden {
		t.Errorf("create: %d", w.Code)
	}
	if w := do(h, c, http.MethodPut, "/api/users/admin/role", `{"role":"viewer"}`); w.Code != http.StatusForbidden {
		t.Errorf("set role: %d", w.Code)
	}
}

// A role an Active Directory group is mapped to stays, as one an account has
// does: whoever signed in through that group would be left with nothing.
func TestARoleAGroupIsMappedToIsNotDeleted(t *testing.T) {
	users := auth.NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	roles := auth.NewRoleStore(filepath.Join(t.TempDir(), "roles.json"))
	settings := auth.NewDirectoryStore(filepath.Join(t.TempDir(), "directory.json"))
	secret := []byte("0123456789abcdef0123456789abcdef")
	users.Delete("admin")
	if err := users.Create("root", "longenough", auth.RoleAdmin, nil); err != nil {
		t.Fatal(err)
	}
	u, _ := users.Get("root")
	token, err := auth.SignToken(secret, u, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	root := &http.Cookie{Name: "sentinel_token", Value: token}
	h := New(Config{Users: users, Roles: roles, Secret: secret, DirectorySettings: settings})

	for _, name := range []string{"netops", "auditor"} {
		if w := do(h, root, http.MethodPost, "/api/roles", `{"name":"`+name+`","permissions":{"events":"view"}}`); w.Code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", name, w.Code, w.Body.String())
		}
	}
	// Switched off: the mappings are kept all the same, and so are their roles.
	save := func(mappings string) {
		t.Helper()
		if w := do(h, root, http.MethodPut, "/api/settings/directory", `{"enabled":false,"mappings":[`+mappings+`]}`); w.Code != http.StatusNoContent {
			t.Fatalf("save mappings: %d %s", w.Code, w.Body.String())
		}
	}
	save(`{"group":"Net Ops","role":"netops","wholeCluster":true},{"group":"Net Ops EU","role":"netops","wholeCluster":true},{"group":"Audit","role":"auditor","wholeCluster":true}`)

	if w := do(h, root, http.MethodDelete, "/api/roles/netops", ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "2 Active Directory groups have this role. Give them another role first.") {
		t.Errorf("delete a role two groups have: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, root, http.MethodDelete, "/api/roles/auditor", ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "1 Active Directory group has this role. Give it another role first.") {
		t.Errorf("delete a role one group has: %d %s", w.Code, w.Body.String())
	}
	for _, name := range []auth.Role{"netops", "auditor"} {
		if _, ok := roles.Get(name); !ok {
			t.Errorf("%s is gone", name)
		}
	}

	// With the groups given another role, it goes.
	save(`{"group":"Net Ops","role":"viewer","wholeCluster":true},{"group":"Audit","role":"auditor","wholeCluster":true}`)
	if w := do(h, root, http.MethodDelete, "/api/roles/netops", ""); w.Code != http.StatusNoContent {
		t.Errorf("delete a role no group has: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, root, http.MethodDelete, "/api/roles/auditor", ""); w.Code != http.StatusConflict {
		t.Errorf("delete the role still mapped: %d", w.Code)
	}
}

// rolesAndGroups is a handler tree over its own stores with an admin signed
// in, and a helper that saves the group mappings.
func rolesAndGroups(t *testing.T) (http.Handler, *http.Cookie, *auth.RoleStore, *auth.DirectoryStore) {
	t.Helper()
	users := auth.NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	roles := auth.NewRoleStore(filepath.Join(t.TempDir(), "roles.json"))
	settings := auth.NewDirectoryStore(filepath.Join(t.TempDir(), "directory.json"))
	secret := []byte("0123456789abcdef0123456789abcdef")
	users.Delete("admin")
	if err := users.Create("root", "longenough", auth.RoleAdmin, nil); err != nil {
		t.Fatal(err)
	}
	u, _ := users.Get("root")
	token, err := auth.SignToken(secret, u, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Users: users, Roles: roles, Secret: secret, DirectorySettings: settings})
	return h, &http.Cookie{Name: "sentinel_token", Value: token}, roles, settings
}

// What is wrong with deleting a built-in role is that it is built in; told to
// move the groups first, an administrator would do so and be refused again.
func TestABuiltInRoleIsRefusedAsBuiltInWhoeverHasIt(t *testing.T) {
	h, root, _, _ := rolesAndGroups(t)
	if w := do(h, root, http.MethodPut, "/api/settings/directory", `{"enabled":false,"mappings":[{"group":"Readers","role":"viewer","wholeCluster":true}]}`); w.Code != http.StatusNoContent {
		t.Fatalf("save mappings: %d %s", w.Code, w.Body.String())
	}
	for _, name := range []string{"viewer", "admin"} {
		if w := do(h, root, http.MethodDelete, "/api/roles/"+name, ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "A built-in role cannot be changed.") {
			t.Errorf("delete %s: %d %s", name, w.Code, w.Body.String())
		}
	}
}

// The refusal counts groups. One group may have several rows, each for other
// namespaces.
func TestAGroupMappedTwiceIsCountedOnce(t *testing.T) {
	h, root, _, _ := rolesAndGroups(t)
	if w := do(h, root, http.MethodPost, "/api/roles", `{"name":"netops","permissions":{"events":"view"}}`); w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, root, http.MethodPut, "/api/settings/directory", `{"enabled":false,"mappings":[{"group":"Net Ops","role":"netops","namespaces":["shop"]},{"group":"Net Ops","role":"netops","namespaces":["payments"]}]}`); w.Code != http.StatusNoContent {
		t.Fatalf("save mappings: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, root, http.MethodDelete, "/api/roles/netops", ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "1 Active Directory group has this role. Give it another role first.") {
		t.Errorf("delete: %d %s", w.Code, w.Body.String())
	}
}

// A group mapped to a role at the very moment the role is deleted: one of the
// two is refused. Both going through would leave a group on a role that is
// gone, which is what the refusal is there to prevent.
func TestAMappingSavedWhileItsRoleIsDeletedLeavesNoGroupOnAMissingRole(t *testing.T) {
	h, root, roles, settings := rolesAndGroups(t)
	for i := 0; i < 500; i++ {
		if w := do(h, root, http.MethodPut, "/api/settings/directory", `{"enabled":false,"mappings":[]}`); w.Code != http.StatusNoContent {
			t.Fatalf("clear mappings: %d %s", w.Code, w.Body.String())
		}
		if w := do(h, root, http.MethodPost, "/api/roles", `{"name":"racer","permissions":{"events":"view"}}`); w.Code != http.StatusCreated && w.Code != http.StatusConflict {
			t.Fatalf("create: %d %s", w.Code, w.Body.String())
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		var mapped, deleted int
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			mapped = do(h, root, http.MethodPut, "/api/settings/directory", `{"enabled":false,"mappings":[{"group":"G","role":"racer","wholeCluster":true}]}`).Code
		}()
		go func() {
			defer wg.Done()
			<-start
			deleted = do(h, root, http.MethodDelete, "/api/roles/racer", "").Code
		}()
		close(start)
		wg.Wait()

		_, exists := roles.Get("racer")
		onRacer := len(settings.Get().Mappings) == 1
		if onRacer && !exists {
			t.Fatalf("round %d: the mapping was saved (%d) and the role deleted (%d): a group is left on a role that is gone", i, mapped, deleted)
		}
		if mapped != http.StatusNoContent && deleted != http.StatusNoContent {
			t.Fatalf("round %d: both were refused (%d, %d); one of them should go through", i, mapped, deleted)
		}
	}
}

// An account given a role at the very moment the role is deleted: one of the
// two is refused. Both going through would leave an account on a role that is
// gone, which can do nothing at all.
func TestAnAccountGivenARoleWhileItIsDeletedIsNotLeftOnAMissingRole(t *testing.T) {
	users := auth.NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	roles := auth.NewRoleStore(filepath.Join(t.TempDir(), "roles.json"))
	settings := auth.NewDirectoryStore(filepath.Join(t.TempDir(), "directory.json"))
	if err := settings.Save(auth.DirectoryConfig{Enabled: true, URL: "ldaps://dc.example.test", BindDN: "cn=reader,dc=example,dc=test", BindPassword: "x", BaseDN: "dc=example,dc=test"}); err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	users.Delete("admin")
	for _, name := range []string{"root", "mover"} {
		if err := users.Create(name, "longenough", auth.RoleAdmin, nil); err != nil {
			t.Fatal(err)
		}
	}
	u, _ := users.Get("root")
	token, err := auth.SignToken(secret, u, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	root := &http.Cookie{Name: "sentinel_token", Value: token}
	h := New(Config{Users: users, Roles: roles, Secret: secret, DirectorySettings: settings, Directory: everyoneIsThere{}})

	give := map[string]func() int{
		"a new account": func() int {
			return do(h, root, http.MethodPost, "/api/users", `{"username":"new","password":"longenough","role":"racer"}`).Code
		},
		"another role": func() int {
			return do(h, root, http.MethodPut, "/api/users/mover/role", `{"role":"racer"}`).Code
		},
		"an Active Directory account": func() int {
			return do(h, root, http.MethodPost, "/api/users", `{"username":"new","source":"ad","role":"racer"}`).Code
		},
	}
	for name, giving := range give {
		for i := 0; i < 300; i++ {
			users.Delete("new")
			users.SetRole("mover", auth.RoleAdmin)
			if w := do(h, root, http.MethodPost, "/api/roles", `{"name":"racer","permissions":{"events":"view"}}`); w.Code != http.StatusCreated && w.Code != http.StatusConflict {
				t.Fatalf("create: %d %s", w.Code, w.Body.String())
			}
			start := make(chan struct{})
			var wg sync.WaitGroup
			var given, deleted int
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				given = giving()
			}()
			go func() {
				defer wg.Done()
				<-start
				deleted = do(h, root, http.MethodDelete, "/api/roles/racer", "").Code
			}()
			close(start)
			wg.Wait()

			_, exists := roles.Get("racer")
			for _, u := range users.List() {
				if u.Role == "racer" && !exists {
					t.Fatalf("%s, round %d: %s was given the role (%d) and the role deleted (%d)", name, i, u.Username, given, deleted)
				}
			}
			if given >= 300 && deleted != http.StatusNoContent {
				t.Fatalf("%s, round %d: both were refused (%d, %d); one of them should go through", name, i, given, deleted)
			}
		}
	}
}

type everyoneIsThere struct{}

func (everyoneIsThere) Enabled() bool { return true }
func (everyoneIsThere) Find(_ context.Context, username string) (auth.DirectoryUser, bool, error) {
	return auth.DirectoryUser{Username: username}, true, nil
}

func (everyoneIsThere) Check(context.Context, auth.DirectoryUser, string) error {
	return auth.ErrDirectoryCredentials
}

func (everyoneIsThere) Lookup(_ context.Context, _ auth.DirectoryConfig, username string) (auth.DirectoryUser, bool, error) {
	return auth.DirectoryUser{Username: username}, true, nil
}

func (everyoneIsThere) Settle(_ context.Context, c auth.DirectoryConfig) (auth.DirectoryConfig, error) {
	return c, nil
}

func (everyoneIsThere) Certificate(context.Context, string) (auth.ServerCertificate, error) {
	return auth.ServerCertificate{}, nil
}
