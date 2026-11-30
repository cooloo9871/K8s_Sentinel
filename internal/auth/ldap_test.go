package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// fakeDirectory answers as a directory would: people by the filter that names
// them, their passwords, and the groups a search finds them in.
type fakeDirectory struct {
	passwords map[string]string   // DN to password, the bind account among them
	people    map[string][]string // user filter to DNs
	memberOf  map[string][]string // DN to memberOf values
	groups    map[string][]string // group filter to group DNs
	binds     []string
	filters   []string
	dials     int
}

func (f *fakeDirectory) Bind(dn, password string) error {
	f.binds = append(f.binds, dn)
	if password == "" || f.passwords[dn] != password {
		return ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
	}
	return nil
}

func (f *fakeDirectory) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	f.filters = append(f.filters, req.Filter)
	res := &ldap.SearchResult{}
	for _, dn := range f.people[req.Filter] {
		res.Entries = append(res.Entries, ldap.NewEntry(dn, map[string][]string{"memberOf": f.memberOf[dn]}))
	}
	for _, dn := range f.groups[req.Filter] {
		res.Entries = append(res.Entries, ldap.NewEntry(dn, nil))
	}
	return res, nil
}

func (f *fakeDirectory) Close() error { return nil }

const (
	svcDN   = "cn=svc,dc=corp,dc=example"
	aliceDN = "CN=Alice,OU=People,DC=corp,DC=example"
	adminsG = "CN=Sentinel-Admins,OU=Groups,DC=corp,DC=example"
	devsG   = "CN=Devs,OU=Groups,DC=corp,DC=example"
)

func directoryWith(t *testing.T, f *fakeDirectory, edit func(*LDAPConfig)) *Directory {
	t.Helper()
	prev := ldapDial
	ldapDial = func(LDAPConfig) (ldapConn, error) { f.dials++; return f, nil }
	t.Cleanup(func() { ldapDial = prev })
	c := LDAPConfig{
		Enabled: true, URL: "ldaps://dc.corp.example", BindDN: svcDN, BindPassword: "svc-pw",
		UserBaseDN: "dc=corp,dc=example", UserFilter: "(sAMAccountName=%s)",
		Mappings: []LDAPMapping{
			{Group: adminsG, Role: RoleAdmin},
			{Group: "devs", Role: RoleViewer, Namespaces: []string{"shop"}},
		},
	}
	if edit != nil {
		edit(&c)
	}
	d := NewDirectory("")
	if err := d.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	return d
}

func corp() *fakeDirectory {
	return &fakeDirectory{
		passwords: map[string]string{svcDN: "svc-pw", aliceDN: "alice-pw"},
		// A directory takes a name in any case.
		people:   map[string][]string{"(sAMAccountName=alice)": {aliceDN}, "(sAMAccountName=Alice)": {aliceDN}},
		memberOf: map[string][]string{aliceDN: {devsG}},
	}
}

// The person is found by the bind account, their password is the directory's
// to check, and what they may do is what their group is given.
func TestADirectoryAccountSignsInAsItsGroupSays(t *testing.T) {
	f := corp()
	d := directoryWith(t, f, nil)
	u, err := d.Authenticate("Alice", "alice-pw", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "alice" || u.Role != RoleViewer || len(u.Namespaces) != 1 || u.Namespaces[0] != "shop" || u.Source != SourceLDAP {
		t.Errorf("user = %+v, want alice, viewer of shop, from the directory", u)
	}
	if strings.Join(f.binds, " | ") != svcDN+" | "+aliceDN {
		t.Errorf("binds = %v, want the bind account and then the person", f.binds)
	}
	if got, ok := d.Session("alice"); !ok || got.Role != RoleViewer {
		t.Errorf("session = %+v, %v", got, ok)
	}

	// In both groups, the mapping written first is the one that applies.
	f.memberOf[aliceDN] = []string{devsG, strings.ToLower(adminsG)}
	if u, err = d.Authenticate("alice", "alice-pw", time.Hour); err != nil || u.Role != RoleAdmin || len(u.Namespaces) != 0 {
		t.Errorf("user = %+v, err = %v, want admin of the whole cluster", u, err)
	}
}

func TestWhoTheDirectoryRefuses(t *testing.T) {
	f := corp()
	f.people["(sAMAccountName=twin)"] = []string{aliceDN, "CN=Other,DC=corp,DC=example"}
	f.people["(sAMAccountName=bob)"] = []string{"CN=Bob,DC=corp,DC=example"}
	f.passwords["CN=Bob,DC=corp,DC=example"] = "bob-pw"
	d := directoryWith(t, f, nil)
	for name, c := range map[string]struct {
		user, pass string
		want       error
	}{
		"wrong password":     {"alice", "nope", ErrLDAPCredentials},
		"nobody of the name": {"carol", "x", ErrLDAPCredentials},
		"two of the name":    {"twin", "alice-pw", ErrLDAPCredentials},
		"in no group":        {"bob", "bob-pw", ErrLDAPNoAccess},
	} {
		if _, err := d.Authenticate(c.user, c.pass, time.Hour); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
		if _, ok := d.Session(c.user); ok {
			t.Errorf("%s: a session was made", name)
		}
	}
}

// To a directory an empty password is a bind that asks for nothing, and
// succeeds. It is refused before the directory is asked anything.
func TestAnEmptyPasswordNeverReachesTheDirectory(t *testing.T) {
	f := corp()
	f.passwords[aliceDN] = ""
	d := directoryWith(t, f, nil)
	if _, err := d.Authenticate("alice", "", time.Hour); !errors.Is(err, ErrLDAPCredentials) {
		t.Errorf("err = %v", err)
	}
	if f.dials != 0 {
		t.Error("the directory was asked")
	}
}

// What is typed as a name goes into a filter. It is a name and nothing more.
func TestANameCannotWriteTheFilter(t *testing.T) {
	f := corp()
	d := directoryWith(t, f, nil)
	_, _ = d.Authenticate("*)(objectClass=*", "x", time.Hour)
	if len(f.filters) != 1 || f.filters[0] != `(sAMAccountName=\2a\29\28objectClass=\2a)` {
		t.Errorf("filter = %v", f.filters)
	}
}

// A directory that does not keep memberOf is asked which groups hold the person.
func TestGroupsFoundBySearch(t *testing.T) {
	f := corp()
	f.people = map[string][]string{"(uid=alice)": {aliceDN}}
	f.memberOf = nil
	f.groups = map[string][]string{"(|(member=" + aliceDN + ")(memberUid=alice))": {adminsG}}
	d := directoryWith(t, f, func(c *LDAPConfig) {
		c.UserFilter = "(uid=%s)"
		c.GroupBaseDN = "ou=Groups,dc=corp,dc=example"
		c.GroupFilter = "(|(member=%s)(memberUid=%u))"
	})
	u, err := d.Authenticate("alice", "alice-pw", time.Hour)
	if err != nil || u.Role != RoleAdmin {
		t.Errorf("user = %+v, err = %v", u, err)
	}
}

// A session is what the directory said when it was made. New settings may say
// otherwise, so they end it; and it ends by itself with its time.
func TestSessionsEndWithTheSettingsAndWithTime(t *testing.T) {
	d := directoryWith(t, corp(), nil)
	if _, err := d.Authenticate("alice", "alice-pw", time.Hour); err != nil {
		t.Fatal(err)
	}
	c := d.Config()
	c.Mappings = c.Mappings[:1]
	if err := d.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Session("alice"); ok {
		t.Error("the session outlived a change of settings")
	}
	if _, err := d.Authenticate("alice", "alice-pw", -time.Second); !errors.Is(err, ErrLDAPNoAccess) {
		t.Errorf("err = %v: the group that gave access is no longer mapped", err)
	}

	c.Mappings = append(c.Mappings, LDAPMapping{Group: devsG, Role: RoleViewer})
	_ = d.SetConfig(c)
	if _, err := d.Authenticate("alice", "alice-pw", -time.Second); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Session("alice"); ok {
		t.Error("a session past its time was honoured")
	}

	c.Enabled = false
	_ = d.SetConfig(c)
	if _, err := d.Authenticate("alice", "alice-pw", time.Hour); !errors.Is(err, ErrLDAPDisabled) {
		t.Errorf("err = %v with the directory switched off", err)
	}
}

func TestSettingsThatCannotWorkAreRefused(t *testing.T) {
	ok := LDAPConfig{URL: "ldap://dc", UserBaseDN: "dc=x", UserFilter: "(uid=%s)", Mappings: []LDAPMapping{{Group: "g", Role: RoleViewer}}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("a working configuration: %v", err)
	}
	for name, edit := range map[string]func(*LDAPConfig){
		"not an LDAP URL":         func(c *LDAPConfig) { c.URL = "https://dc" },
		"StartTLS over ldaps":     func(c *LDAPConfig) { c.URL = "ldaps://dc"; c.StartTLS = true },
		"a CA that is not PEM":    func(c *LDAPConfig) { c.CACert = "not a certificate" },
		"no base DN":              func(c *LDAPConfig) { c.UserBaseDN = " " },
		"a filter with no name":   func(c *LDAPConfig) { c.UserFilter = "(uid=alice)" },
		"a filter that is broken": func(c *LDAPConfig) { c.UserFilter = "(uid=%s" },
		"a group filter of none":  func(c *LDAPConfig) { c.GroupBaseDN = "dc=x"; c.GroupFilter = "(cn=admins)" },
		"no mapping":              func(c *LDAPConfig) { c.Mappings = nil },
		"a mapping with no role":  func(c *LDAPConfig) { c.Mappings = []LDAPMapping{{Group: "g"}} },
	} {
		c := ok
		edit(&c)
		var invalid LDAPInvalid
		if err := c.Validate(); !errors.As(err, &invalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// Switched off, it may be half written.
	if err := NewDirectory("").SetConfig(LDAPConfig{URL: "ldap://dc"}); err != nil {
		t.Errorf("a configuration that is off: %v", err)
	}
}
