package auth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// fakeAD answers the three things sign-in asks a domain controller: a bind, a
// search for a person, and a search for the groups a DN is in.
type fakeAD struct {
	people map[string]fakePerson // by sAMAccountName, lower case
	binds  []string              // every name a bind was tried with
	down   bool                  // the server cannot be reached
}

type fakePerson struct {
	sam, dn, upn, password string
	disabled               bool
	groups                 []DirectoryGroup
}

const (
	svcDN       = "svc@example.test"
	svcPassword = "svc-password"
	adminsDN    = "CN=Admins,OU=Groups,DC=example,DC=test"
	teamDN      = "CN=Team A,OU=Groups,DC=example,DC=test"
)

func newFakeAD() *fakeAD {
	admins := DirectoryGroup{DN: adminsDN, Name: "Admins"}
	team := DirectoryGroup{DN: teamDN, Name: "TeamA"}
	people := []fakePerson{
		{sam: "Alice", dn: "CN=Alice,DC=example,DC=test", upn: "alice@example.test", password: "alice-pw", groups: []DirectoryGroup{admins}},
		{sam: "both", dn: "CN=Both,DC=example,DC=test", upn: "both@example.test", password: "both-pw", groups: []DirectoryGroup{team, admins}},
		{sam: "nina", dn: "CN=Nina,DC=example,DC=test", upn: "nina@example.test", password: "nina-pw", groups: []DirectoryGroup{team}},
		{sam: "nora", dn: "CN=Nora,DC=example,DC=test", upn: "nora@example.test", password: "nora-pw"},
		{sam: "dan", dn: "CN=Dan,DC=example,DC=test", upn: "dan@example.test", password: "dan-pw", disabled: true, groups: []DirectoryGroup{admins}},
	}
	f := &fakeAD{people: map[string]fakePerson{}}
	for _, p := range people {
		f.people[strings.ToLower(p.sam)] = p
	}
	return f
}

func (f *fakeAD) dial(context.Context, DirectoryConfig) (ldapConn, error) {
	if f.down {
		return nil, errors.New("dial tcp: connection refused")
	}
	return &fakeConn{ad: f}, nil
}

type fakeConn struct {
	ad    *fakeAD
	bound bool
}

// Authenticate is a sign-in as the handlers do it: the account is found, and
// then its password is checked.
func (d *Directory) Authenticate(username, password string) (DirectoryUser, error) {
	u, found, err := d.Find(context.Background(), username)
	if err == nil && !found {
		err = fmt.Errorf("%w: no such account", ErrDirectoryCredentials)
	}
	if err == nil {
		err = d.Check(context.Background(), u, password)
	}
	if err != nil {
		return DirectoryUser{}, err
	}
	return u, nil
}

func refused(data string) error {
	return ldap.NewError(ldap.LDAPResultInvalidCredentials,
		errors.New("80090308: LdapErr: DSID-0C090439, comment: AcceptSecurityContext error, data "+data+", v4563\x00"))
}

func (c *fakeConn) Bind(name, password string) error {
	c.ad.binds = append(c.ad.binds, name)
	if name == svcDN {
		if password != svcPassword {
			return refused("52e")
		}
		c.bound = true
		return nil
	}
	for _, p := range c.ad.people {
		if p.dn != name {
			continue
		}
		// As AD does: an empty password is an anonymous bind, and succeeds.
		if password == "" {
			return nil
		}
		if p.password != password {
			return refused("52e")
		}
		if p.disabled {
			return refused("533")
		}
		return nil
	}
	return refused("525")
}

var (
	samFilter    = regexp.MustCompile(`\(sAMAccountName=([^)]*)\)`)
	escapedByte  = regexp.MustCompile(`\\[0-9a-f]{2}`)
	memberFilter = regexp.MustCompile(`\(member:1\.2\.840\.113556\.1\.4\.1941:=([^)]*)\)`)
)

func (c *fakeConn) SearchWithPaging(req *ldap.SearchRequest, _ uint32) (*ldap.SearchResult, error) {
	if !c.bound {
		return nil, ldap.NewError(ldap.LDAPResultOperationsError, errors.New("a successful bind must be completed"))
	}
	// What AD answers for a base DN that belongs to another domain.
	if strings.HasSuffix(req.BaseDN, "DC=elsewhere,DC=test") {
		return nil, ldap.NewError(ldap.LDAPResultReferral, errors.New("0000202B: RefErr: DSID-0310084A, data 0, 1 access points\n\tref 1: 'elsewhere.test'\n\x00"))
	}
	res := &ldap.SearchResult{}
	if m := memberFilter.FindStringSubmatch(req.Filter); m != nil {
		for _, p := range c.ad.people {
			if p.dn == m[1] {
				for _, g := range p.groups {
					res.Entries = append(res.Entries, ldap.NewEntry(g.DN, map[string][]string{"sAMAccountName": {g.Name}}))
				}
			}
		}
		return res, nil
	}
	m := samFilter.FindStringSubmatch(req.Filter)
	if m == nil {
		return res, nil
	}
	// What is not ASCII is escaped in a filter, a byte at a time.
	typed := escapedByte.ReplaceAllStringFunc(m[1], func(e string) string {
		b, _ := strconv.ParseUint(e[1:], 16, 8)
		return string([]byte{byte(b)})
	})
	for _, p := range c.ad.people {
		if serverFold(p.sam) == serverFold(typed) || serverFold(p.upn) == serverFold(typed) {
			uac := "66048"
			if p.disabled {
				uac = "66050"
			}
			res.Entries = append(res.Entries, ldap.NewEntry(p.dn, map[string][]string{
				"sAMAccountName": {p.sam}, "userAccountControl": {uac},
			}))
		}
	}
	return res, nil
}

// AD answers a search that is not paged with at most 1000 entries, and says
// so with an error.
func (c *fakeConn) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	res, err := c.SearchWithPaging(req, 0)
	if err == nil && len(res.Entries) > 1000 {
		return nil, ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New(""))
	}
	return res, err
}

func (c *fakeConn) Close() error { return nil }

func testConfig() DirectoryConfig {
	return DirectoryConfig{
		Enabled:      true,
		URL:          "ldaps://dc.example.test",
		BindDN:       svcDN,
		BindPassword: svcPassword,
		BaseDN:       "DC=example,DC=test",
		Mappings: []DirectoryMapping{
			{Group: "TeamA", Role: RoleAdmin, Namespaces: []string{"team-a"}},
			{Group: "admins", Role: RoleAdmin},
		},
	}
}

func newTestDirectory(t *testing.T, cfg DirectoryConfig) (*Directory, *fakeAD) {
	t.Helper()
	store := NewDirectoryStore("")
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	ad := newFakeAD()
	d := NewDirectory(store)
	d.dial = ad.dial
	return d, ad
}

func TestAnADAccountSignsInWithTheRoleItsGroupMapsTo(t *testing.T) {
	d, _ := newTestDirectory(t, testConfig())
	u, err := d.Authenticate("alice", "alice-pw")
	if err != nil {
		t.Fatal(err)
	}
	// The account is named by its sAMAccountName in lower case, however AD
	// spells it and however it was typed.
	if u.Username != "alice" || u.Role != RoleAdmin || len(u.Namespaces) != 0 {
		t.Errorf("got %+v, want alice as admin of the whole cluster", u)
	}
}

func TestTheNameMayBeTypedAsUPNOrWithTheDomain(t *testing.T) {
	d, _ := newTestDirectory(t, testConfig())
	for _, typed := range []string{"alice@example.test", `EXAMPLE\alice`, " ALICE "} {
		u, err := d.Authenticate(typed, "alice-pw")
		if err != nil || u.Username != "alice" {
			t.Errorf("%q: got %+v, %v; want alice", typed, u, err)
		}
	}
}

func TestTheFirstMappingThatMatchesDecides(t *testing.T) {
	d, _ := newTestDirectory(t, testConfig())
	u, err := d.Authenticate("both", "both-pw")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(u.Namespaces, []string{"team-a"}) {
		t.Errorf("namespaces = %v, want the first mapping's [team-a]", u.Namespaces)
	}
}

func TestAMappingMayNameItsGroupByDN(t *testing.T) {
	cfg := testConfig()
	cfg.Mappings = []DirectoryMapping{{Group: strings.ToLower(adminsDN), Role: RoleViewer}}
	d, _ := newTestDirectory(t, cfg)
	u, err := d.Authenticate("alice", "alice-pw")
	if err != nil || u.Role != RoleViewer {
		t.Errorf("got %+v, %v; want viewer", u, err)
	}
}

// The name people see in AD's own tools is the group's CN, which need not be
// its sAMAccountName: a comma is allowed in the first and not in the second.
func TestAMappingMayNameItsGroupByCN(t *testing.T) {
	cfg := testConfig()
	cfg.Mappings = []DirectoryMapping{{Group: "Ops, Night", Role: RoleViewer}}
	d, ad := newTestDirectory(t, cfg)
	p := ad.people["nora"]
	p.groups = []DirectoryGroup{{DN: `CN=Ops\, Night,OU=Groups,DC=example,DC=test`, Name: "Ops Night"}}
	ad.people["nora"] = p
	u, err := d.Authenticate("nora", "nora-pw")
	if err != nil || !u.Mapped || u.Role != RoleViewer {
		t.Errorf("got %+v, %v; want viewer", u, err)
	}
}

// AD hands out at most 1000 entries at a time.
func TestAnAccountInMoreGroupsThanADReturnsAtOnceSignsIn(t *testing.T) {
	cfg := testConfig()
	cfg.Mappings = []DirectoryMapping{{Group: "g1199", Role: RoleViewer}}
	d, ad := newTestDirectory(t, cfg)
	p := ad.people["nora"]
	for i := 0; i < 1200; i++ {
		name := fmt.Sprintf("g%04d", i)
		p.groups = append(p.groups, DirectoryGroup{DN: "CN=" + name + ",DC=example,DC=test", Name: name})
	}
	ad.people["nora"] = p
	u, err := d.Authenticate("nora", "nora-pw")
	if err != nil || len(u.Groups) != 1200 || u.Role != RoleViewer {
		t.Errorf("got %d groups, role %q, %v; want 1200 groups and viewer", len(u.Groups), u.Role, err)
	}
}

// Whether it gets in is not AD's to say alone: it may have been given a role
// by name. So the password is checked and the account comes back unmapped.
func TestAnAccountInNoMappedGroupIsAuthenticatedButNotMapped(t *testing.T) {
	d, _ := newTestDirectory(t, testConfig())
	u, err := d.Authenticate("nora", "nora-pw")
	if err != nil || u.Username != "nora" || u.Mapped {
		t.Errorf("got %+v, %v; want nora, not mapped", u, err)
	}
	if _, err := d.Authenticate("nora", "wrong"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("wrong password: err = %v", err)
	}
}

func TestWhatADRefusesIsInvalidCredentials(t *testing.T) {
	d, _ := newTestDirectory(t, testConfig())
	for name, try := range map[string][2]string{
		"wrong password": {"alice", "not-it"},
		"unknown name":   {"nobody", "whatever"},
		"disabled":       {"dan", "dan-pw"},
		"a filter":       {"*", "alice-pw"},
	} {
		if _, err := d.Authenticate(try[0], try[1]); !errors.Is(err, ErrDirectoryCredentials) {
			t.Errorf("%s: err = %v, want ErrDirectoryCredentials", name, err)
		}
	}
}

// What AD says is for whoever reads the log: in words, and without the NUL AD
// ends its message with, which makes a log file binary to grep.
func TestWhyADRefusedIsReadableInTheLog(t *testing.T) {
	d, _ := newTestDirectory(t, testConfig())
	for typed, want := range map[string]string{"dan": "the account is disabled", "alice": "wrong password"} {
		_, err := d.Authenticate(typed, "dan-pw")
		if err == nil || !strings.Contains(err.Error(), want) || strings.ContainsRune(err.Error(), 0) {
			t.Errorf("%s: err = %q, want it to say %q and carry no NUL", typed, err, want)
		}
	}
}

// AD signs nobody in who is in more groups than a logon can carry, about a
// thousand, whatever the password.
func TestTooManyGroupsForADIsReadableInTheLog(t *testing.T) {
	if got := bindRefusal(refused("568")); !strings.Contains(got, "too many groups") {
		t.Errorf("err = %q, want it to say the account is in too many groups", got)
	}
}

// What AD says ends with a NUL, which turns a log into a binary file and has
// no place in what the settings page shows.
func TestNothingADSaysCarriesANUL(t *testing.T) {
	d, _ := newTestDirectory(t, testConfig())
	elsewhere := testConfig()
	elsewhere.BaseDN = "DC=elsewhere,DC=test"
	_, _, err := d.Lookup(context.Background(), elsewhere, "alice")
	if err == nil || !strings.Contains(err.Error(), "Referral") || strings.ContainsRune(err.Error(), 0) {
		t.Errorf("another domain's base DN: err = %q, want the referral and no NUL", err)
	}
	wrong := testConfig()
	wrong.BindPassword = "not-it"
	_, _, err = d.Lookup(context.Background(), wrong, "")
	if err == nil || !strings.Contains(err.Error(), "wrong password") || strings.ContainsRune(err.Error(), 0) {
		t.Errorf("a wrong bind password: err = %q, want it to say so and carry no NUL", err)
	}
}

// AD takes a bind with a name and no password as anonymous and answers
// success, which would sign anyone in as anyone.
func TestAnEmptyPasswordNeverReachesAD(t *testing.T) {
	d, ad := newTestDirectory(t, testConfig())
	alice, found, err := d.Find(context.Background(), "alice")
	if err != nil || !found {
		t.Fatalf("alice: %v, %v", found, err)
	}
	ad.binds = nil
	if err := d.Check(context.Background(), alice, ""); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("err = %v, want ErrDirectoryCredentials", err)
	}
	if len(ad.binds) != 0 {
		t.Errorf("binds = %v, want none", ad.binds)
	}
}

func TestADThatCannotBeReachedIsUnavailable(t *testing.T) {
	d, ad := newTestDirectory(t, testConfig())
	ad.down = true
	if _, err := d.Authenticate("alice", "alice-pw"); !errors.Is(err, ErrDirectoryUnavailable) {
		t.Errorf("err = %v, want ErrDirectoryUnavailable", err)
	}
}

// A bind account AD refuses is the settings' fault, not the person's: calling
// it a wrong password would send them off to reset one that was right.
func TestARefusedBindAccountIsUnavailable(t *testing.T) {
	cfg := testConfig()
	cfg.BindPassword = "stale"
	d, _ := newTestDirectory(t, cfg)
	if _, err := d.Authenticate("alice", "alice-pw"); !errors.Is(err, ErrDirectoryUnavailable) {
		t.Errorf("err = %v, want ErrDirectoryUnavailable", err)
	}
}

func TestADisabledDirectorySignsNobodyIn(t *testing.T) {
	cfg := testConfig()
	cfg.Enabled = false
	d, ad := newTestDirectory(t, cfg)
	if d.Enabled() {
		t.Error("Enabled() = true")
	}
	if _, err := d.Authenticate("alice", "alice-pw"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("err = %v, want ErrDirectoryCredentials", err)
	}
	if len(ad.binds) != 0 {
		t.Errorf("binds = %v, want none", ad.binds)
	}
}

func TestLookupSaysWhatAPersonWouldGetWithoutTheirPassword(t *testing.T) {
	d, _ := newTestDirectory(t, testConfig())
	u, found, err := d.Lookup(context.Background(), testConfig(), "nina")
	if err != nil || !found {
		t.Fatalf("found = %v, err = %v", found, err)
	}
	if !u.Mapped || u.Role != RoleAdmin || !reflect.DeepEqual(u.Namespaces, []string{"team-a"}) ||
		!reflect.DeepEqual(u.Groups, []DirectoryGroup{{DN: teamDN, Name: "TeamA"}}) {
		t.Errorf("got %+v", u)
	}
	if u, _, _ := d.Lookup(context.Background(), testConfig(), "dan"); !u.Disabled {
		t.Error("dan is not reported as disabled")
	}
	if u, found, err := d.Lookup(context.Background(), testConfig(), "nora"); err != nil || !found || u.Mapped {
		t.Errorf("nora: %+v, %v, %v; want found and not mapped", u, found, err)
	}
	if _, found, err := d.Lookup(context.Background(), testConfig(), "nobody"); err != nil || found {
		t.Errorf("nobody: found = %v, err = %v", found, err)
	}
	// With no name it is only the connection and the bind account that are tried.
	if _, found, err := d.Lookup(context.Background(), testConfig(), ""); err != nil || found {
		t.Errorf("no name: found = %v, err = %v", found, err)
	}
}

func TestSettingsThatCannotWorkAreRefused(t *testing.T) {
	for name, change := range map[string]func(*DirectoryConfig){
		"plain ldap":        func(c *DirectoryConfig) { c.URL = "ldap://dc.example.test" },
		"no host":           func(c *DirectoryConfig) { c.URL = "ldaps://" },
		"two servers":       func(c *DirectoryConfig) { c.URL = "ldaps://dc1.example.test,ldaps://dc2.example.test" },
		"no bind account":   func(c *DirectoryConfig) { c.BindDN = "" },
		"no bind password":  func(c *DirectoryConfig) { c.BindPassword = "" },
		"no base":           func(c *DirectoryConfig) { c.BaseDN = "" },
		"mapping, no group": func(c *DirectoryConfig) { c.Mappings[0].Group = " " },
		"not a certificate": func(c *DirectoryConfig) { c.CACert = "not pem" },
	} {
		cfg := testConfig()
		change(&cfg)
		if err := NewDirectoryStore("").Save(cfg); err == nil {
			t.Errorf("%s: saved", name)
		}
	}
	// Switched off, it may be saved half filled in.
	if err := NewDirectoryStore("").Save(DirectoryConfig{URL: "ldaps://dc.example.test"}); err != nil {
		t.Errorf("disabled and incomplete: %v", err)
	}
}

func TestSettingsAreKeptAndAnEmptyPasswordKeepsTheSavedOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "directory.json")
	s := NewDirectoryStore(path)
	if err := s.Save(testConfig()); err != nil {
		t.Fatal(err)
	}
	edit := testConfig()
	edit.BindPassword = ""
	edit.BaseDN = "OU=People,DC=example,DC=test"
	if err := s.Save(edit); err != nil {
		t.Fatal(err)
	}
	got := NewDirectoryStore(path).Get()
	if got.BindPassword != svcPassword || got.BaseDN != edit.BaseDN {
		t.Errorf("reloaded %+v", got)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("mode = %v, err = %v; want 0600", info.Mode().Perm(), err)
	}
}

func TestClearingTheBindAccountForgetsItsPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "directory.json")
	s := NewDirectoryStore(path)
	if err := s.Save(testConfig()); err != nil {
		t.Fatal(err)
	}
	// In use, the bind account cannot be cleared, and nothing is forgotten.
	inUse := testConfig()
	inUse.BindDN, inUse.BindPassword = "", ""
	if err := s.Save(inUse); err == nil {
		t.Fatal("saved without a bind account while Active Directory is on")
	}
	if got := s.Get().BindPassword; got != svcPassword {
		t.Fatalf("a refused save changed the password to %q", got)
	}
	// Switched off, with the account still named, the password stays.
	off := testConfig()
	off.Enabled, off.BindPassword = false, ""
	if err := s.Save(off); err != nil {
		t.Fatal(err)
	}
	if got := s.Get().BindPassword; got != svcPassword {
		t.Fatalf("switching off changed the password to %q", got)
	}
	// Switched off and the account cleared: its password goes with it, also
	// one sent along.
	off.BindDN, off.BindPassword = "", "left in the field"
	if err := s.Save(off); err != nil {
		t.Fatal(err)
	}
	if got := s.Get().BindPassword; got != "" {
		t.Errorf("in memory the password is still %q", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), svcPassword) || strings.Contains(string(raw), "bindPassword") {
		t.Errorf("directory.json still has a password: %s", raw)
	}
	// Switching on again needs the password typed again.
	on := testConfig()
	on.BindPassword = ""
	if err := s.Save(on); err == nil {
		t.Error("switched on again without a password")
	}
}

func TestADirectoryAccountIsStoredWithoutAPassword(t *testing.T) {
	users := NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	if !users.PutDirectoryUser(SourceDirectory, 0, "alice", RoleViewer, []string{"team-a"}) {
		t.Fatal("not stored")
	}
	u, ok := users.Get("alice")
	if !ok || u.Source != SourceDirectory || u.Assigned || u.Role != RoleViewer || u.PassHash != "" {
		t.Errorf("got %+v", u)
	}
	for _, pw := range []string{"", "alice-pw"} {
		if _, ok := users.Authenticate("alice", pw); ok {
			t.Errorf("a directory account signed in locally with %q", pw)
		}
	}
	// The next sign-in brings what its groups give it now.
	users.PutDirectoryUser(SourceDirectory, 0, "alice", RoleAdmin, nil)
	if u, _ := users.Get("alice"); u.Role != RoleAdmin || len(u.Namespaces) != 0 {
		t.Errorf("after the second sign-in: %+v", u)
	}
}

func TestADirectoryAccountNeverReplacesALocalOne(t *testing.T) {
	users := NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	if users.PutDirectoryUser(SourceDirectory, 0, "admin", RoleAdmin, nil) {
		t.Error("the local admin was replaced by a sign-in")
	}
	if err := users.AddDirectoryUser(SourceDirectory, "admin", RoleAdmin, nil); err == nil {
		t.Error("the local admin was replaced by an assignment")
	}
	if u, _ := users.Get("admin"); u.Source != "" || u.PassHash == "" {
		t.Errorf("admin is now %+v", u)
	}
}

// A role given to an AD account by name is that account's until it is
// changed here: what its groups would give it does not replace it.
func TestARoleGivenByNameOutlastsWhatTheGroupsSay(t *testing.T) {
	users := NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	if err := users.AddDirectoryUser(SourceDirectory, "nora", RoleViewer, []string{"team-a"}); err != nil {
		t.Fatal(err)
	}
	if !users.PutDirectoryUser(SourceDirectory, 0, "nora", RoleAdmin, nil) {
		t.Fatal("the sign-in was refused")
	}
	u, _ := users.Get("nora")
	if !u.Assigned || u.Source != SourceDirectory || u.Role != RoleViewer || !reflect.DeepEqual(u.Namespaces, []string{"team-a"}) {
		t.Errorf("got %+v, want the role and namespaces it was given by name", u)
	}
}

// Changing the access of an account that came in by a group makes the change
// the account's own, or the next sign-in would undo it.
func TestChangingAnADAccountsAccessMakesItItsOwn(t *testing.T) {
	users := NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	users.PutDirectoryUser(SourceDirectory, 0, "alice", RoleAdmin, nil)
	users.SetRole("alice", RoleViewer)
	users.PutDirectoryUser(SourceDirectory, 0, "alice", RoleAdmin, nil)
	if u, _ := users.Get("alice"); !u.Assigned || u.Role != RoleViewer {
		t.Errorf("got %+v, want the viewer role it was given here", u)
	}
	users.PutDirectoryUser(SourceDirectory, 0, "nina", RoleAdmin, nil)
	users.SetNamespaces("nina", []string{"team-a"})
	if u, _ := users.Get("nina"); !u.Assigned {
		t.Errorf("got %+v, want assigned", u)
	}
	// A local account has nothing to mark.
	users.SetRole("admin", RoleAdmin)
	if u, _ := users.Get("admin"); u.Assigned {
		t.Error("a local account was marked as assigned")
	}
}

// Ending the directory's sessions keeps what was given by name: the accounts
// that came in by a group go, the others have to sign in again.
func TestEndingDirectorySessionsKeepsAssignments(t *testing.T) {
	users := NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	users.PutDirectoryUser(SourceDirectory, 0, "alice", RoleAdmin, nil)
	if err := users.AddDirectoryUser(SourceDirectory, "nora", RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	before, _ := users.Get("nora")
	epoch := users.DirectoryEpoch(SourceDirectory)
	users.EndDirectorySessions(SourceDirectory)
	if _, ok := users.Get("alice"); ok {
		t.Error("the account that came in by a group is still there")
	}
	nora, ok := users.Get("nora")
	if !ok || nora.Role != RoleViewer || nora.Session == "" || nora.Session == before.Session {
		t.Errorf("nora = %+v, %v; want kept, with its sessions ended", nora, ok)
	}
	if admin, _ := users.Get("admin"); admin.PasswordChangedAt != 0 || admin.Session != "" {
		t.Error("a local account's sessions were ended")
	}
	// What a sign-in decided before that is not written after it.
	if users.PutDirectoryUser(SourceDirectory, epoch, "alice", RoleAdmin, nil) {
		t.Error("a sign-in from before the sessions were ended was written")
	}
	if _, ok := users.Get("alice"); ok {
		t.Error("alice is an account again")
	}
	if !users.PutDirectoryUser(SourceDirectory, users.DirectoryEpoch(SourceDirectory), "alice", RoleAdmin, nil) {
		t.Error("a sign-in from after it was not written")
	}
}
