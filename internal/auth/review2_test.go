package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What the second review of LDAP sign-in found. Each test failed before its fix.

// Somebody who may write under one branch of the tree makes a group there
// with the name of the one that is mapped. A name decides nothing at a
// sign-in: the mapping is a DN, or it is nobody's.
func TestAnLDAPGroupOfTheMappedNameIsNotTheMappedGroup(t *testing.T) {
	for _, how := range []string{GroupsByMember, GroupsByMemberUID, GroupsByMemberOf} {
		cfg := ldapConfig()
		cfg.Groups = how
		cfg.Mappings = []DirectoryMapping{{Group: "admins", Role: RoleAdmin}}
		d, f := newTestLDAP(t, cfg)
		rogue := "cn=admins," + ldapTeam
		f.entries[rogue] = map[string][]string{"objectClass": {"groupOfNames", "posixGroup"}, "cn": {"admins"}, "member": {person("ben")}, "memberUid": {"ben"}}
		f.entries[person("ben")]["memberOf"] = []string{rogue}
		if u, err := d.Authenticate("ben", "ben-pw"); err != nil || u.Mapped {
			t.Errorf("%s: ben = %+v, %v; want signed in and not mapped", how, u, err)
		}
	}
}

// Letters that only look like another are another: K and the Kelvin sign, s
// and the long s. A directory keeps such entries apart, and so does Sentinel.
func TestLookAlikeLettersAreNotTheSameEntry(t *testing.T) {
	if sameDN("cn=erik,dc=example,dc=test", "cn=eri\u212a,dc=example,dc=test") || sameDN("cn=admins,dc=example,dc=test", "cn=admin\u017f,dc=example,dc=test") {
		t.Error("two DNs that differ by a look-alike letter are one")
	}
	if !sameDN("CN=Admins, OU=Groups,DC=example,DC=test", "cn=admins,ou=groups,dc=example,dc=test") || !sameDN("cn=a+uid=b,dc=example,dc=test", "UID=b+CN=a,dc=example,dc=test") {
		t.Error("a DN in another case, spacing or order of its parts is another")
	}

	// An LDAP group beside the mapped one.
	d, f := newTestLDAP(t, ldapConfig())
	f.entries[group("admin\u017f")] = map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"admin\u017f"}, "member": {person("ben")}}
	if u, err := d.Authenticate("ben", "ben-pw"); err != nil || u.Mapped || len(u.Groups) != 1 {
		t.Errorf("ben, in the look-alike group = %+v, %v; want in one group and not mapped", u, err)
	}

	// An AD account beside another, each with its own password.
	ad, fake := newTestDirectory(t, testConfig())
	fake.people["erik"] = fakePerson{sam: "erik", dn: "CN=erik,DC=example,DC=test", upn: "erik@example.test", password: "erik-pw", groups: fake.people["alice"].groups}
	fake.people["eri\u212a"] = fakePerson{sam: "eri\u212a", dn: "CN=eri\u212a,DC=example,DC=test", upn: "other@example.test", password: "other-pw"}
	if u, err := ad.Authenticate("eri\u212a", "other-pw"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("the look-alike account signed in as %q (%v)", u.Username, err)
	}
	if u, err := ad.Authenticate("ERIK", "erik-pw"); err != nil || u.Username != "erik" || u.Role != RoleAdmin {
		t.Errorf("erik = %+v, %v", u, err)
	}

	// An AD group beside the mapped one, by name and by DN.
	for _, mapping := range []string{"Admins", adminsDN} {
		cfg := testConfig()
		cfg.Mappings = []DirectoryMapping{{Group: mapping, Role: RoleAdmin}}
		ad, fake := newTestDirectory(t, cfg)
		p := fake.people["nora"]
		p.groups = []DirectoryGroup{{DN: "CN=Admin\u017f,OU=Groups,DC=example,DC=test", Name: "Admin\u017f"}}
		fake.people["nora"] = p
		if u, err := ad.Authenticate("nora", "nora-pw"); err != nil || u.Mapped {
			t.Errorf("mapping %q: nora, in the look-alike group = %+v, %v; want not mapped", mapping, u, err)
		}
	}
}

// Capitals and letters outside ASCII in a name are no obstacle.
func TestNamesWithCapitalsAndOtherLettersStillSignIn(t *testing.T) {
	ad, fake := newTestDirectory(t, testConfig())
	fake.people["élodie"] = fakePerson{sam: "Élodie", dn: "CN=Élodie Durand,DC=example,DC=test", upn: "elodie@example.test", password: "elodie-pw"}
	fake.people["bigboss"] = fakePerson{sam: "BigBoss", dn: "CN=BigBoss,DC=example,DC=test", upn: "BigBoss@example.test", password: "boss-pw"}
	for typed, want := range map[string]string{"Élodie": "élodie", "élodie": "élodie", "BIGBOSS": "bigboss"} {
		pw := map[string]string{"élodie": "elodie-pw", "bigboss": "boss-pw"}[want]
		if u, err := ad.Authenticate(typed, pw); err != nil || u.Username != want {
			t.Errorf("%s = %+v, %v; want %s", typed, u, err, want)
		}
	}
	d, f := newTestLDAP(t, ldapConfig())
	f.entries[person("zoë")] = map[string][]string{"objectClass": {"person"}, "uid": {"Zoë"}}
	f.passwords[person("zoë")] = "zoe-pw"
	if u, err := d.Authenticate("ZOË", "zoe-pw"); err != nil || u.Username != "zoë" {
		t.Errorf("Zoë = %+v, %v; want zoë", u, err)
	}
}

// EXAMPLE\name is how an Active Directory account is typed. LDAP has no
// account of such a name, so Active Directory can be asked alone for it.
func TestAnLDAPAccountIsNeverNamedWithABackslash(t *testing.T) {
	d, f := newTestLDAP(t, ldapConfig())
	dn := `uid=EXAMPLE\5camy,` + ldapPeople
	f.entries[dn] = map[string][]string{"objectClass": {"person"}, "uid": {`EXAMPLE\amy`}}
	f.passwords[dn] = "other-pw"
	if u, err := d.Authenticate(`EXAMPLE\amy`, "other-pw"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("signed in as %q (%v)", u.Username, err)
	}
	if len(f.searches) != 0 {
		t.Errorf("the directory was asked: %v", f.searches)
	}
}

// A group base the directory does not have is not an outage.
func TestAGroupBaseThatIsNotThereIsSaidToBe(t *testing.T) {
	for _, how := range []string{GroupsByMember, GroupsByMemberUID} {
		cfg := ldapConfig()
		cfg.Groups, cfg.GroupBaseDN = how, "ou=nope,"+ldapBase
		cfg.Mappings = nil
		d, _ := newTestLDAP(t, cfg)
		_, err := d.Authenticate("amy", "amy-pw")
		if err == nil || Unavailable(err) || !strings.Contains(err.Error(), "group base DN ou=nope,"+ldapBase+" was not found") {
			t.Errorf("%s: %v; want the group base said to be missing", how, err)
		}
	}
}

// A mapping no group could match is refused when it is saved.
func TestAMappingThatCouldNeverMatchIsNotSaved(t *testing.T) {
	for name, tc := range map[string]struct {
		store   *DirectoryStore
		cfg     DirectoryConfig
		mapping string
		ok      bool
	}{
		"LDAP, a DN outside the base":          {NewLDAPStore(""), ldapConfig(), "cn=admins,ou=groups,dc=elsewhere,dc=test", false},
		"LDAP, a relative DN":                  {NewLDAPStore(""), ldapConfig(), "cn=admins", false},
		"LDAP, a DN under the base":            {NewLDAPStore(""), ldapConfig(), "CN=Admins, OU=Groups, " + ldapBase, true},
		"AD, a DN outside the base":            {NewDirectoryStore(""), testConfig(), "CN=Admins,OU=Groups,DC=elsewhere,DC=test", false},
		"AD, a relative DN":                    {NewDirectoryStore(""), testConfig(), "CN=Admins", false},
		"AD, a DN with a comma at the end":     {NewDirectoryStore(""), testConfig(), adminsDN + ",", false},
		"AD, a DN in another case and spacing": {NewDirectoryStore(""), testConfig(), "cn=admins, ou=groups, dc=example, dc=test", true},
		"AD, a name":                           {NewDirectoryStore(""), testConfig(), "Team A (ops)", true},
	} {
		tc.cfg.Mappings = []DirectoryMapping{{Group: tc.mapping, Role: RoleAdmin}}
		err := tc.store.Save(tc.cfg)
		if tc.ok != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.mapping) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The group base is where LDAP's groups are, when there is one.
	cfg := ldapConfig()
	cfg.GroupBaseDN = ldapGroups
	cfg.Mappings = []DirectoryMapping{{Group: "cn=admins," + ldapTeam, Role: RoleAdmin}}
	if err := NewLDAPStore("").Save(cfg); err == nil {
		t.Error("a DN outside the group base was saved")
	}
}

// The saved bind password is for the server the saved certificate settings
// vouch for: with another CA, or another name asked of the certificate,
// whatever answers at the address could be somebody else's.
func TestTheSavedPasswordIsNotSentUnderAnotherCertificate(t *testing.T) {
	for _, source := range []*DirectoryStore{NewLDAPStore(""), NewDirectoryStore("")} {
		saved := ldapConfig()
		saved.URL, saved.TLSServerName, saved.CACert = "ldaps://ldap.example.test", "ldap.example.test", testCA(t)
		if err := source.Save(saved); err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func(*DirectoryConfig){
			"another CA":               func(c *DirectoryConfig) { c.CACert = testCA(t) },
			"no CA":                    func(c *DirectoryConfig) { c.CACert = "" },
			"another certificate name": func(c *DirectoryConfig) { c.TLSServerName = "other.example.test" },
		} {
			c := saved
			c.BindPassword = ""
			change(&c)
			if got, err := source.WithSavedPassword(c); err == nil || got.BindPassword != "" {
				t.Errorf("%s, %s: the saved password was filled in (%v)", source.Source(), name, err)
			}
			if err := source.Save(c); err == nil {
				t.Errorf("%s, %s: saved without the password", source.Source(), name)
			}
			c.BindPassword = "typed"
			if got, err := source.WithSavedPassword(c); err != nil || got.BindPassword != "typed" {
				t.Errorf("%s, %s, with the password typed: %v", source.Source(), name, err)
			}
		}
		same := saved
		same.BindPassword, same.CACert = "", "\n"+saved.CACert+"\n"
		if got, err := source.WithSavedPassword(same); err != nil || got.BindPassword != ldapSvcPw {
			t.Errorf("%s, the same settings: %v", source.Source(), err)
		}
	}
}

// A version from before the session identifier goes by when the password
// was last changed. Ending a directory's sessions moves that too, so that
// after a roll back the sessions stay ended.
func TestEndingDirectorySessionsHoldsForAnOlderVersionToo(t *testing.T) {
	users := NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	if err := users.AddDirectoryUser(SourceLDAP, "amy", RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	if err := users.AddDirectoryUser(SourceDirectory, "alice", RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	issued := func() int64 {
		u, _ := users.Get("amy")
		token, err := SignToken(secret, u, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		claims, err := ParseToken(secret, token)
		if err != nil {
			t.Fatal(err)
		}
		return claims.IssuedAt.Unix()
	}
	// In the same second too: a time in whole seconds is all that version has.
	before := issued()
	users.EndDirectorySessions(SourceLDAP)
	after := issued()
	if u, _ := users.Get("amy"); before >= u.PasswordChangedAt {
		t.Errorf("a session from before (issued at %d) is good to a version that goes by passwordChangedAt (%d)", before, u.PasswordChangedAt)
	} else if after < u.PasswordChangedAt {
		t.Errorf("a session made after (issued at %d) is not good to it (%d)", after, u.PasswordChangedAt)
	}
	if u, _ := users.Get("alice"); u.PasswordChangedAt != 0 {
		t.Error("an account of the other directory was signed out")
	}
}

// testCA is a CA certificate of its own, as PEM.
func testCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
