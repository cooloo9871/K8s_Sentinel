package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// fakeLDAP is a directory of entries that answers searches by their filter,
// as a server does: what a filter was built from decides what it finds.
type fakeLDAP struct {
	entries   map[string]map[string][]string // by DN
	passwords map[string]string              // by DN
	refuse    map[string]uint16              // by DN: the result code a bind gets
	down      bool
	sizeLimit int // the server's own, on a search that asks for everything
	dials     int
	searches  []string
}

const (
	ldapBase   = "dc=example,dc=test"
	ldapSvc    = "cn=reader," + ldapBase
	ldapSvcPw  = "reader-pw"
	ldapPeople = "ou=people," + ldapBase
	ldapGroups = "ou=groups," + ldapBase
)

func person(uid string) string { return "uid=" + uid + "," + ldapPeople }
func group(cn string) string   { return "cn=" + cn + "," + ldapGroups }

// newFakeLDAP has amy (in ops, which is in admins, which is in ops again),
// ben (in no group), and cho (in team-a by name, as a posixGroup lists it).
func newFakeLDAP() *fakeLDAP {
	f := &fakeLDAP{
		entries:   map[string]map[string][]string{},
		passwords: map[string]string{ldapSvc: ldapSvcPw},
		refuse:    map[string]uint16{},
	}
	for _, uid := range []string{"amy", "ben", "cho"} {
		f.entries[person(uid)] = map[string][]string{"objectClass": {"person", "inetOrgPerson"}, "uid": {uid}}
		f.passwords[person(uid)] = uid + "-pw"
	}
	f.entries[group("ops")] = map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"ops"}, "member": {person("amy"), group("admins")}}
	f.entries[group("admins")] = map[string][]string{"objectClass": {"groupOfUniqueNames"}, "cn": {"admins"}, "uniqueMember": {group("ops")}}
	f.entries[group("team-a")] = map[string][]string{"objectClass": {"posixGroup"}, "cn": {"team-a"}, "memberUid": {"cho"}}
	return f
}

func (f *fakeLDAP) dial(context.Context, DirectoryConfig) (ldapConn, error) {
	f.dials++
	if f.down {
		return nil, errors.New("dial tcp: connection refused")
	}
	return &fakeLDAPConn{f: f}, nil
}

type fakeLDAPConn struct {
	f     *fakeLDAP
	bound bool
}

func (c *fakeLDAPConn) Bind(dn, password string) error {
	if code, ok := c.f.refuse[dn]; ok {
		return ldap.NewError(code, errors.New("refused"))
	}
	// As a real server does: a name and no password is an anonymous bind.
	if password == "" {
		return nil
	}
	if pw, ok := c.f.passwords[dn]; !ok || pw != password {
		return ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
	}
	c.bound = true
	return nil
}

func (c *fakeLDAPConn) SearchWithPaging(req *ldap.SearchRequest, _ uint32) (*ldap.SearchResult, error) {
	return c.Search(req)
}

func (c *fakeLDAPConn) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if !c.bound {
		return nil, ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("not bound"))
	}
	c.f.searches = append(c.f.searches, req.Filter)
	filter, err := ldap.CompileFilter(req.Filter)
	if err != nil {
		return nil, ldap.NewError(ldap.LDAPResultFilterError, err)
	}
	res := &ldap.SearchResult{}
	var dns []string
	for dn := range c.f.entries {
		dns = append(dns, dn)
	}
	sort.Strings(dns)
	base, there := strings.ReplaceAll(serverFold(req.BaseDN), " ", ""), false
	for _, dn := range dns {
		under := strings.HasSuffix(serverFold(dn), base)
		if req.Scope == ldap.ScopeBaseObject {
			under = serverFold(dn) == base
		}
		there = there || under
		if under && matches(filter, c.f.entries[dn]) {
			res.Entries = append(res.Entries, ldap.NewEntry(dn, c.f.entries[dn]))
		}
	}
	if !there {
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))
	}
	if limit := c.f.sizeLimit; req.SizeLimit == 0 && limit > 0 && len(res.Entries) > limit {
		res.Entries = res.Entries[:limit]
		return res, ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New("size limit exceeded"))
	}
	if req.SizeLimit > 0 && len(res.Entries) > req.SizeLimit {
		return nil, ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New("size limit exceeded"))
	}
	return res, nil
}

func (c *fakeLDAPConn) Close() error { return nil }

// matches evaluates the filters sign-in builds: and, or, equality, presence.
func matches(f *ber.Packet, attrs map[string][]string) bool {
	switch f.Tag {
	case ldap.FilterAnd:
		for _, c := range f.Children {
			if !matches(c, attrs) {
				return false
			}
		}
		return true
	case ldap.FilterOr:
		for _, c := range f.Children {
			if matches(c, attrs) {
				return true
			}
		}
		return false
	case ldap.FilterEqualityMatch:
		want := f.Children[1].Data.String()
		for name, values := range attrs {
			if strings.EqualFold(name, f.Children[0].Data.String()) {
				for _, v := range values {
					if serverFold(v) == serverFold(want) {
						return true
					}
				}
			}
		}
		return false
	case ldap.FilterPresent:
		for name := range attrs {
			if strings.EqualFold(name, f.Data.String()) {
				return true
			}
		}
		return false
	}
	// A wildcard, for one: nothing sign-in builds, so it finds everything, and
	// a test that lets one through fails.
	return true
}

// serverFold is what a directory server takes for the same name: case is
// not part of it, and the letters that only look like another are their own
// (389 Directory Server and Samba keep K and the Kelvin sign apart).
func serverFold(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\u212a', '\u017f', '\u0130':
			return r
		}
		return unicode.ToLower(r)
	}, s)
}

func ldapConfig() DirectoryConfig {
	return DirectoryConfig{
		Enabled:      true,
		URL:          "ldaps://ldap.example.test",
		BindDN:       ldapSvc,
		BindPassword: ldapSvcPw,
		BaseDN:       ldapBase,
		Mappings: []DirectoryMapping{
			{Group: group("team-a"), Role: RoleViewer, Namespaces: []string{"team-a"}},
			{Group: group("admins"), Role: RoleAdmin},
		},
	}
}

func newTestLDAP(t *testing.T, cfg DirectoryConfig) (*Directory, *fakeLDAP) {
	t.Helper()
	store := NewLDAPStore("")
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	f := newFakeLDAP()
	d := NewDirectory(store)
	d.dial = f.dial
	return d, f
}

func names(groups []DirectoryGroup) []string {
	out := []string{}
	for _, g := range groups {
		out = append(out, g.Name)
	}
	sort.Strings(out)
	return out
}

func TestAnLDAPAccountSignsInWithTheRoleOfAGroupItIsInThroughAnother(t *testing.T) {
	d, _ := newTestLDAP(t, ldapConfig())
	u, err := d.Authenticate(" AMY ", "amy-pw")
	if err != nil {
		t.Fatal(err)
	}
	// amy is in ops, ops is in admins, and admins is in ops: the chain is
	// followed, and the groups that hold each other end it.
	if u.Username != "amy" || !u.Mapped || u.Role != RoleAdmin || !reflect.DeepEqual(names(u.Groups), []string{"admins", "ops"}) {
		t.Errorf("got %+v, want amy as admin, in ops and admins", u)
	}
}

func TestAnLDAPAccountInNoMappedGroupIsFoundAndNotMapped(t *testing.T) {
	d, _ := newTestLDAP(t, ldapConfig())
	u, err := d.Authenticate("ben", "ben-pw")
	if err != nil || u.Mapped || len(u.Groups) != 0 {
		t.Errorf("got %+v, %v; want ben, in no group", u, err)
	}
}

func TestGroupsThatListNamesAreFoundByMemberUid(t *testing.T) {
	cfg := ldapConfig()
	cfg.Groups = GroupsByMemberUID
	d, _ := newTestLDAP(t, cfg)
	u, err := d.Authenticate("cho", "cho-pw")
	if err != nil || !u.Mapped || u.Role != RoleViewer || !reflect.DeepEqual(u.Namespaces, []string{"team-a"}) {
		t.Errorf("got %+v, %v; want cho as viewer of team-a", u, err)
	}
}

func TestGroupsTheAccountListsAreReadAndFollowed(t *testing.T) {
	cfg := ldapConfig()
	cfg.Groups = GroupsByMemberOf
	d, f := newTestLDAP(t, cfg)
	// As OpenLDAP's memberof overlay keeps it: the direct group only. What
	// the bind account cannot read as a group is not counted as one.
	f.entries[person("ben")]["memberOf"] = []string{group("ops"), "cn=hidden,ou=elsewhere,dc=other,dc=test"}
	f.entries[group("ops")]["memberOf"] = []string{group("admins")}
	f.entries[group("admins")]["memberOf"] = []string{group("ops")}
	u, err := d.Authenticate("ben", "ben-pw")
	if err != nil || u.Role != RoleAdmin || !reflect.DeepEqual(names(u.Groups), []string{"admins", "ops"}) {
		t.Errorf("got %+v, %v; want ben as admin, in ops and admins", u, err)
	}
}

func TestAnAccountInMoreGroupsThanAreReadIsNotLetInOnPartOfThem(t *testing.T) {
	d, f := newTestLDAP(t, ldapConfig())
	for i := 0; i <= maxLDAPGroups; i++ {
		cn := fmt.Sprintf("g%04d", i)
		f.entries[group(cn)] = map[string][]string{"objectClass": {"groupOfNames"}, "cn": {cn}, "member": {person("ben")}}
	}
	// It is the directory's answer, not an outage.
	if _, err := d.Authenticate("ben", "ben-pw"); !errors.Is(err, ErrDirectoryGroups) || Unavailable(err) || !strings.Contains(err.Error(), "1000") {
		t.Errorf("err = %v, want a refusal that says the account is in more groups than are read", err)
	}
	// Nor is the server's own limit one.
	d, f = newTestLDAP(t, ldapConfig())
	f.sizeLimit = 2
	for _, cn := range []string{"a", "b", "c"} {
		f.entries[group(cn)] = map[string][]string{"objectClass": {"groupOfNames"}, "cn": {cn}, "member": {person("ben")}}
	}
	if _, err := d.Authenticate("ben", "ben-pw"); !errors.Is(err, ErrDirectoryGroups) || Unavailable(err) {
		t.Errorf("past the server's size limit: err = %v", err)
	}
}

func TestAnEmptyPasswordNeverReachesTheLDAPServer(t *testing.T) {
	d, f := newTestLDAP(t, ldapConfig())
	amy, found, err := d.Find(context.Background(), "amy")
	if err != nil || !found {
		t.Fatalf("amy: %v, %v", found, err)
	}
	f.dials = 0
	if err := d.Check(context.Background(), amy, ""); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("err = %v, want invalid credentials", err)
	}
	if f.dials != 0 {
		t.Errorf("the server was dialled %d times for an empty password; it answers such a bind with success", f.dials)
	}
}

func TestWhatIsTypedIsAValueAndNeverPartOfTheFilter(t *testing.T) {
	d, f := newTestLDAP(t, ldapConfig())
	for _, typed := range []string{"*", "a*", "amy)(uid=*", "*)(objectClass=*", `amy\2a`, "amy)(|(uid=*"} {
		if _, err := d.Authenticate(typed, "amy-pw"); !errors.Is(err, ErrDirectoryCredentials) {
			t.Errorf("%q: err = %v, want no such account", typed, err)
		}
	}
	for _, filter := range f.searches {
		if _, err := ldap.CompileFilter(filter); err != nil {
			t.Errorf("filter %q does not parse: %v", filter, err)
		}
	}
	// A name and a DN with the characters a filter is made of are found as
	// they are, and so are the groups that list that DN.
	odd := "o'neil (ops)*, jr"
	dn := `cn=O\27Neil \28ops\29\2A\2C jr,` + ldapPeople
	f.entries[dn] = map[string][]string{"objectClass": {"person"}, "uid": {odd}}
	f.passwords[dn] = "odd-pw"
	f.entries[group("admins")]["uniqueMember"] = []string{dn}
	u, err := d.Authenticate(odd, "odd-pw")
	if err != nil || u.Username != odd || u.Role != RoleAdmin {
		t.Errorf("got %+v, %v; want %q as admin", u, err, odd)
	}
}

func TestANameThatIsTwoEntriesIsNobody(t *testing.T) {
	d, f := newTestLDAP(t, ldapConfig())
	f.entries["uid=amy,ou=contractors,"+ldapBase] = map[string][]string{"objectClass": {"person"}, "uid": {"amy"}}
	f.passwords["uid=amy,ou=contractors,"+ldapBase] = "amy-pw"
	if _, err := d.Authenticate("amy", "amy-pw"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("two entries: err = %v, want no such account", err)
	}
	f.entries["uid=amy,ou=interns,"+ldapBase] = map[string][]string{"objectClass": {"person"}, "uid": {"amy"}}
	if _, err := d.Authenticate("amy", "amy-pw"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("three entries: err = %v, want no such account", err)
	}
	// Nor is an entry that answers to two names.
	f.entries[person("ben")]["uid"] = []string{"ben", "benjamin"}
	if _, err := d.Authenticate("benjamin", "ben-pw"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("an entry with two names: err = %v, want no such account", err)
	}
}

// Sentinel addresses an account by its name, in which a slash would be read
// as the end of it: such an account could not be changed or removed.
func TestANameWithASlashIsNoAccount(t *testing.T) {
	d, f := newTestLDAP(t, ldapConfig())
	dn := "cn=slash," + ldapPeople
	f.entries[dn] = map[string][]string{"objectClass": {"person"}, "uid": {"team/amy"}}
	f.passwords[dn] = "slash-pw"
	f.entries[group("admins")]["uniqueMember"] = []string{dn}
	if _, err := d.Authenticate("team/amy", "slash-pw"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("err = %v, want no such account", err)
	}
	if _, found, err := d.Lookup(context.Background(), d.store.Get(), "team/amy"); found || err != nil {
		t.Errorf("found = %v, %v; want not found", found, err)
	}
}

func TestWhatDoesNotMatchTheUserFilterIsNoAccount(t *testing.T) {
	cfg := ldapConfig()
	cfg.UserFilter = "(&(objectClass=inetOrgPerson)(employeeType=staff))"
	d, f := newTestLDAP(t, cfg)
	if _, err := d.Authenticate("amy", "amy-pw"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("err = %v, want no such account: amy is not staff", err)
	}
	f.entries[person("amy")]["employeeType"] = []string{"staff"}
	if _, err := d.Authenticate("amy", "amy-pw"); err != nil {
		t.Errorf("err = %v, want amy let in", err)
	}
}

func TestLDAPTellsAWrongPasswordFromAServerThatIsNotThere(t *testing.T) {
	d, f := newTestLDAP(t, ldapConfig())
	if _, err := d.Authenticate("amy", "wrong"); !errors.Is(err, ErrDirectoryCredentials) || Unavailable(err) {
		t.Errorf("wrong password: err = %v, want invalid credentials", err)
	}
	// 389 Directory Server and FreeIPA: switched off, and locked out.
	for _, code := range []uint16{ldap.LDAPResultUnwillingToPerform, ldap.LDAPResultConstraintViolation} {
		f.refuse[person("amy")] = code
		if _, err := d.Authenticate("amy", "amy-pw"); !errors.Is(err, ErrDirectoryCredentials) {
			t.Errorf("code %d: err = %v, want invalid credentials", code, err)
		}
	}
	// Anything else is not an answer about the account.
	f.refuse[person("amy")] = ldap.LDAPResultBusy
	if _, err := d.Authenticate("amy", "amy-pw"); !errors.Is(err, ErrLDAPUnavailable) {
		t.Errorf("busy: err = %v, want unavailable", err)
	}
	delete(f.refuse, person("amy"))
	f.passwords[ldapSvc] = "changed"
	if _, err := d.Authenticate("amy", "amy-pw"); !errors.Is(err, ErrLDAPUnavailable) || !strings.Contains(err.Error(), "the bind account was refused") {
		t.Errorf("bind account refused: err = %v", err)
	}
	f.down = true
	_, err := d.Authenticate("amy", "amy-pw")
	if !errors.Is(err, ErrLDAPUnavailable) || !strings.HasPrefix(err.Error(), "LDAP could not be reached") || errors.Is(err, ErrDirectoryUnavailable) {
		t.Errorf("down: err = %v, want LDAP could not be reached", err)
	}
}

func TestAnAccountSwitchedOffIsShownSo(t *testing.T) {
	d, f := newTestLDAP(t, ldapConfig())
	f.entries[person("ben")]["nsAccountLock"] = []string{"TRUE"}
	u, found, err := d.Lookup(context.Background(), d.store.Get(), "ben")
	if err != nil || !found || !u.Disabled {
		t.Errorf("got %+v, %v, %v; want ben found and disabled", u, found, err)
	}
}

func TestLDAPSettingsAreCheckedAndCompleted(t *testing.T) {
	s := NewLDAPStore("")
	got := s.Get()
	if got.UserAttribute != "uid" || got.UserFilter != "(objectClass=person)" || got.Groups != GroupsByMember {
		t.Errorf("defaults = %+v", got)
	}
	ok := ldapConfig()
	ok.URL = "ldap://ldap.example.test:389"
	if err := s.Save(ok); err != nil {
		t.Errorf("StartTLS URL refused: %v", err)
	}
	for what, change := range map[string]func(*DirectoryConfig){
		"a URL that is neither":    func(c *DirectoryConfig) { c.URL = "http://ldap.example.test" },
		"a socket":                 func(c *DirectoryConfig) { c.URL = "ldapi:///var/run/slapd" },
		"two servers":              func(c *DirectoryConfig) { c.URL = "ldaps://a.example.test,ldaps://b.example.test" },
		"an attribute with a hole": func(c *DirectoryConfig) { c.UserAttribute = "uid)(objectClass=*" },
		"a filter left open":       func(c *DirectoryConfig) { c.UserFilter = "(objectClass=person" },
		"a filter without bracket": func(c *DirectoryConfig) { c.UserFilter = "objectClass=person" },
		"an unknown way to groups": func(c *DirectoryConfig) { c.Groups = "guess" },
		"no bind password":         func(c *DirectoryConfig) { c.BindPassword = "" },
		"no base DN":               func(c *DirectoryConfig) { c.BaseDN = "" },
	} {
		c := ldapConfig()
		change(&c)
		if err := NewLDAPStore("").Save(c); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	// Active Directory is still reached by ldaps alone.
	if err := NewDirectoryStore("").Save(DirectoryConfig{URL: "ldap://dc.example.test"}); err == nil {
		t.Error("an ldap:// URL was accepted for Active Directory")
	}
}

// The file Active Directory's settings are kept in is read and written as
// before: what LDAP adds is not in it.
func TestActiveDirectorySettingsAreKeptAsTheyWere(t *testing.T) {
	path := filepath.Join(t.TempDir(), "directory.json")
	before := `{
  "enabled": true,
  "url": "ldaps://dc.example.test",
  "tlsServerName": "",
  "caCert": "",
  "bindDN": "svc@example.test",
  "bindPassword": "svc-pw",
  "baseDN": "DC=example,DC=test",
  "mappings": [
    {
      "group": "admins",
      "role": "admin",
      "namespaces": null
    }
  ]
}`
	if err := os.WriteFile(path, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	s := NewDirectoryStore(path)
	c := s.Get()
	if !c.Enabled || c.BindPassword != "svc-pw" || len(c.Mappings) != 1 || c.UserAttribute != "" {
		t.Fatalf("read %+v", c)
	}
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != before {
		t.Errorf("the file changed:\n%s", after)
	}
}

// A server that will not start TLS is told nothing: no bind follows, with
// the bind account's password or anyone's.
func TestStartTLSThatFailsIsNotFollowedByABind(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var asked []string
		for {
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			packet, err := ber.ReadPacket(conn)
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded) {
					asked = append(asked, "unreadable: "+err.Error())
				}
				break
			}
			op := packet.Children[1]
			if op.Tag != ldap.ApplicationExtendedRequest {
				asked = append(asked, fmt.Sprintf("operation %d", op.Tag))
				continue
			}
			asked = append(asked, "extended "+string(op.Children[0].Data.Bytes()))
			// The answer of a server that has no TLS to offer.
			resp := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
			resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, packet.Children[0].Value.(int64), "MessageID"))
			ext := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationExtendedResponse, nil, "Extended Response")
			ext.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(ldap.LDAPResultProtocolError), "resultCode"))
			ext.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
			ext.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "no TLS here", "diagnosticMessage"))
			resp.AppendChild(ext)
			conn.Write(resp.Bytes())
		}
		got <- asked
	}()

	cfg := ldapConfig()
	cfg.URL = "ldap://" + ln.Addr().String()
	store := NewLDAPStore("")
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	_, err = NewDirectory(store).Authenticate("amy", "amy-pw")
	if !errors.Is(err, ErrLDAPUnavailable) || !strings.Contains(err.Error(), "StartTLS") {
		t.Errorf("err = %v, want LDAP unavailable for StartTLS", err)
	}
	asked := <-got
	if !reflect.DeepEqual(asked, []string{"extended 1.3.6.1.4.1.1466.20037"}) {
		t.Errorf("the server was sent %q; want the StartTLS request and nothing after it", asked)
	}
}
