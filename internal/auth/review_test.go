package auth

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// What a review of the first LDAP sign-in found. Each of these failed before
// its fix.

const ldapTeam = "ou=team-x," + ldapBase

// Somebody who may write under one branch of the tree makes entries there
// that call themselves what a mapping names. None of them is that group.
func TestAGroupIsNotWhatAnEntryElsewhereCallsItself(t *testing.T) {
	for name, tc := range map[string]struct {
		mapping string
		dn      string
		attrs   map[string][]string
	}{
		"a DN, and an entry with that DN as a name": {
			group("admins"), "cn=harmless," + ldapTeam,
			map[string][]string{"objectClass": {"groupOfNames"}, "cn": {group("admins"), "harmless"}, "member": {person("ben")}},
		},
		"a name, and an entry with that name as a second one": {
			"admins", "cn=harmless," + ldapTeam,
			map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"admins", "harmless"}, "member": {person("ben")}},
		},
		"a name, and an entry of that name that is no group": {
			"admins", "cn=admins," + ldapTeam,
			map[string][]string{"objectClass": {"organizationalRole"}, "cn": {"admins"}, "member": {person("ben")}},
		},
	} {
		cfg := ldapConfig()
		cfg.Mappings = []DirectoryMapping{{Group: tc.mapping, Role: RoleAdmin}}
		d, f := newTestLDAP(t, cfg)
		f.entries[tc.dn] = tc.attrs
		u, err := d.Authenticate("ben", "ben-pw")
		if err != nil || u.Mapped {
			t.Errorf("%s: ben = %+v, %v; want signed in and in no mapped group", name, u, err)
		}
	}
}

// A DN is compared as a DN: however it is spelled, it is the same group.
func TestAMappingByDNIsComparedAsADN(t *testing.T) {
	cfg := ldapConfig()
	cfg.Mappings = []DirectoryMapping{{Group: "CN=Admins, OU=Groups,DC=example, DC=test", Role: RoleAdmin}}
	d, _ := newTestLDAP(t, cfg)
	if u, err := d.Authenticate("amy", "amy-pw"); err != nil || u.Role != RoleAdmin {
		t.Errorf("amy = %+v, %v; want admin by the group's DN", u, err)
	}
}

// A group the account lists that is outside the base DN is not one of the
// directory's groups.
func TestAGroupTheAccountListsOutsideTheBaseIsNotCounted(t *testing.T) {
	cfg := ldapConfig()
	cfg.Groups = GroupsByMemberOf
	d, f := newTestLDAP(t, cfg)
	f.entries[person("ben")]["memberOf"] = []string{"cn=admins,ou=groups,dc=elsewhere,dc=test"}
	if u, err := d.Authenticate("ben", "ben-pw"); err != nil || u.Mapped || len(u.Groups) != 0 {
		t.Errorf("ben = %+v, %v; want in no group", u, err)
	}
}

// In Active Directory too a DN is compared with DNs alone: a group somewhere
// else whose name spells the DN is not the group.
func TestAnADMappingByDNIsNotMetByAGroupNamedLikeTheDN(t *testing.T) {
	cfg := testConfig()
	cfg.Mappings = []DirectoryMapping{{Group: adminsDN, Role: RoleAdmin}}
	d, ad := newTestDirectory(t, cfg)
	p := ad.people["nora"]
	p.groups = []DirectoryGroup{{DN: `CN=CN\=Admins\,OU\=Groups\,DC\=example\,DC\=test,OU=Team X,DC=example,DC=test`, Name: "harmless"}}
	ad.people["nora"] = p
	if u, err := d.Authenticate("nora", "nora-pw"); err != nil || u.Mapped {
		t.Errorf("nora = %+v, %v; want in no mapped group", u, err)
	}
	// Written with other spacing and case, it is still the group.
	cfg.Mappings[0].Group = "cn=admins, ou=groups, dc=example, dc=test"
	d, _ = newTestDirectory(t, cfg)
	if u, err := d.Authenticate("alice", "alice-pw"); err != nil || u.Role != RoleAdmin {
		t.Errorf("alice = %+v, %v; want admin", u, err)
	}
}

// An entry whose name only becomes another's when Sentinel lowers it is not
// that other account.
func TestAnLDAPEntryDoesNotBecomeAnotherByLowerCasing(t *testing.T) {
	cfg := ldapConfig()
	cfg.UserAttribute = "cn"
	d, f := newTestLDAP(t, cfg)
	for cn, pw := range map[string]string{"selin": "selin-pw", "sel\u0130n": "other-pw"} {
		dn := "cn=" + cn + "," + ldapPeople
		f.entries[dn] = map[string][]string{"objectClass": {"person"}, "cn": {cn}}
		f.passwords[dn] = pw
	}
	if u, err := d.Authenticate("sel\u0130n", "other-pw"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("the other entry signed in as %q (%v)", u.Username, err)
	}
	if u, err := d.Authenticate("selin", "selin-pw"); err != nil || u.Username != "selin" {
		t.Errorf("selin = %+v, %v", u, err)
	}
	// A name the directory itself folds stays what it was.
	if u, err := d.Authenticate("AMY", "amy-pw"); err == nil || u.Username != "" {
		// amy has no cn here; by uid she is found below.
		t.Errorf("amy by cn = %+v, %v", u, err)
	}
	d, f = newTestLDAP(t, ldapConfig())
	f.entries[person("amy")]["uid"] = []string{"Amy"}
	if u, err := d.Authenticate("AMY", "amy-pw"); err != nil || u.Username != "amy" {
		t.Errorf("Amy = %+v, %v; want amy", u, err)
	}
}

func TestAnADEntryDoesNotBecomeAnotherByLowerCasing(t *testing.T) {
	d, ad := newTestDirectory(t, testConfig())
	ad.people["nora2"] = fakePerson{sam: "ned\u0130", dn: "CN=Other,DC=example,DC=test", upn: "other@example.test", password: "other-pw"}
	ad.people["nedi"] = fakePerson{sam: "nedi", dn: "CN=Nedi,DC=example,DC=test", upn: "nedi@example.test", password: "nedi-pw"}
	if u, err := d.Authenticate("ned\u0130", "other-pw"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("the other entry signed in as %q (%v)", u.Username, err)
	}
	if u, err := d.Authenticate("Alice", "alice-pw"); err != nil || u.Username != "alice" {
		t.Errorf("Alice = %+v, %v; want alice", u, err)
	}
}

// A posixGroup lists uid values, whatever attribute people sign in by.
func TestGroupsThatListNamesListUids(t *testing.T) {
	cfg := ldapConfig()
	cfg.UserAttribute, cfg.Groups = "cn", GroupsByMemberUID
	d, f := newTestLDAP(t, cfg)
	dn := "cn=cho," + ldapPeople
	f.entries[dn] = map[string][]string{"objectClass": {"person"}, "cn": {"cho"}, "uid": {"notcho"}}
	f.passwords[dn] = "other-pw"
	u, err := d.Authenticate("cho", "other-pw")
	if err != nil || u.Mapped || len(u.Groups) != 0 {
		t.Errorf("the entry named cho whose uid is notcho = %+v, %v; want in no group", u, err)
	}
	f.entries[group("team-a")]["memberUid"] = []string{"notcho"}
	if u, err := d.Authenticate("cho", "other-pw"); err != nil || !u.Mapped {
		t.Errorf("listed by its uid = %+v, %v; want mapped", u, err)
	}
}

// startTLSServer answers the StartTLS request with success, then does what
// after says with the connection.
func startTLSServer(t *testing.T, after func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				packet, err := ber.ReadPacket(conn)
				if err != nil {
					return
				}
				resp := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
				resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, packet.Children[0].Value.(int64), "MessageID"))
				ext := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationExtendedResponse, nil, "Extended Response")
				ext.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(ldap.LDAPResultSuccess), "resultCode"))
				ext.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
				ext.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
				resp.AppendChild(ext)
				conn.Write(resp.Bytes())
				after(conn)
			}()
		}
	}()
	return "ldap://" + ln.Addr().String()
}

// A server that agrees to StartTLS and then says nothing does not hold a
// sign-in for longer than a connection is given.
func TestAServerThatGoesSilentAfterStartTLSIsGivenUp(t *testing.T) {
	defer func(d time.Duration) { connectTimeout = d }(connectTimeout)
	connectTimeout = 500 * time.Millisecond
	gone := make(chan struct{})
	cfg := ldapConfig()
	cfg.URL = startTLSServer(t, func(conn net.Conn) {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				close(gone)
				return
			}
		}
	})
	store := NewLDAPStore("")
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := NewDirectory(store).Authenticate("amy", "amy-pw")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrLDAPUnavailable) {
			t.Errorf("err = %v, want LDAP unavailable", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the sign-in is still waiting for the server after 5 s")
	}
	select {
	case <-gone:
	case <-time.After(2 * time.Second):
		t.Error("the connection was left open")
	}
}

// Whoever asked and went away takes the connection with them.
func TestAnAbandonedLookupClosesItsConnection(t *testing.T) {
	gone := make(chan struct{})
	cfg := ldapConfig()
	cfg.URL = startTLSServer(t, func(conn net.Conn) {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				close(gone)
				return
			}
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := NewDirectory(NewLDAPStore("")).Lookup(ctx, cfg, "amy")
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrLDAPUnavailable) {
			t.Errorf("err = %v, want LDAP unavailable", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the lookup went on after whoever asked had gone")
	}
	select {
	case <-gone:
	case <-time.After(2 * time.Second):
		t.Error("the connection was left open")
	}
}

// A whole sign-in has so long and no longer, however slowly the server
// answers each thing it is asked.
func TestEverythingAskedOfADirectoryHasOneTimeLimit(t *testing.T) {
	defer func(d time.Duration) { DirectoryTimeout = d }(DirectoryTimeout)
	DirectoryTimeout = 500 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// It takes the connection and never answers on it.
			defer conn.Close()
		}
	}()
	cfg := ldapConfig()
	cfg.URL = "ldaps://" + ln.Addr().String()
	began := time.Now()
	_, _, err = NewDirectory(NewLDAPStore("")).Lookup(context.Background(), cfg, "amy")
	if !errors.Is(err, ErrLDAPUnavailable) || time.Since(began) > 3*time.Second {
		t.Errorf("err = %v after %s; want LDAP unavailable within the limit", err, time.Since(began))
	}
}

// What a server may send in one piece is bounded, before TLS above all: it
// cannot have Sentinel set aside the two gigabytes it claims to be sending.
func TestAServerCannotSendMoreThanAPieceMayHold(t *testing.T) {
	sent := make(chan int, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := ber.ReadPacket(conn); err != nil {
			return
		}
		// A sequence of 0x7fffffff bytes, and then as many zeros as are taken.
		conn.Write([]byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff})
		n, zeros := 0, make([]byte, 64<<10)
		conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		for n < 64<<20 {
			m, err := conn.Write(zeros)
			n += m
			if err != nil {
				break
			}
		}
		sent <- n
	}()
	cfg := ldapConfig()
	cfg.URL = "ldap://" + ln.Addr().String()
	_, _, err = NewDirectory(NewLDAPStore("")).Lookup(context.Background(), cfg, "amy")
	if !errors.Is(err, ErrLDAPUnavailable) {
		t.Errorf("err = %v, want LDAP unavailable", err)
	}
	if n := <-sent; n > 16<<20 {
		t.Errorf("%d MiB were taken from the server before it was given up", n>>20)
	}
	if ber.MaxPacketLengthBytes > 16<<20 {
		t.Errorf("a piece may hold %d bytes", ber.MaxPacketLengthBytes)
	}
}

// The password of an account is checked without the account being looked up
// again: the directory was asked once who it is.
func TestCheckingAPasswordAsksTheDirectoryNothingElse(t *testing.T) {
	d, f := newTestLDAP(t, ldapConfig())
	amy, found, err := d.Find(context.Background(), "amy")
	if err != nil || !found {
		t.Fatalf("amy: %v, %v", found, err)
	}
	f.searches = nil
	if err := d.Check(context.Background(), amy, "amy-pw"); err != nil {
		t.Fatal(err)
	}
	if len(f.searches) != 0 {
		t.Errorf("checking the password searched again: %v", f.searches)
	}
	if err := d.Check(context.Background(), amy, "wrong"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("a wrong password: %v", err)
	}
	// One that Find did not return has no password that is right.
	if err := d.Check(context.Background(), DirectoryUser{Username: "amy", DN: person("amy")}, "amy-pw"); !errors.Is(err, ErrDirectoryCredentials) {
		t.Errorf("an account that was not found: %v", err)
	}
}

// Groups are read from the group base DN when one is set: an entry anywhere
// else is no group, whatever it is and whatever it is called.
func TestGroupsAreReadFromTheGroupBaseAlone(t *testing.T) {
	for _, how := range []string{GroupsByMember, GroupsByMemberUID, GroupsByMemberOf} {
		cfg := ldapConfig()
		cfg.Groups, cfg.GroupBaseDN = how, "OU=Groups, "+ldapBase
		cfg.Mappings = []DirectoryMapping{{Group: group("admins"), Role: RoleAdmin}}
		d, f := newTestLDAP(t, cfg)
		rogue := "cn=admins," + ldapTeam
		f.entries[rogue] = map[string][]string{"objectClass": {"groupOfNames", "posixGroup"}, "cn": {"admins"}, "member": {person("ben")}, "memberUid": {"ben"}}
		f.entries[person("ben")]["memberOf"] = []string{rogue}
		if u, err := d.Authenticate("ben", "ben-pw"); err != nil || u.Mapped || len(u.Groups) != 0 {
			t.Errorf("%s: ben = %+v, %v; want in no group", how, u, err)
		}
		// Without one, groups are read from the base DN: it is a group
		// there, and still not the one the mapping is.
		cfg.GroupBaseDN = ""
		d, f = newTestLDAP(t, cfg)
		f.entries[rogue] = map[string][]string{"objectClass": {"groupOfNames", "posixGroup"}, "cn": {"admins"}, "member": {person("ben")}, "memberUid": {"ben"}}
		f.entries[person("ben")]["memberOf"] = []string{rogue}
		if u, err := d.Authenticate("ben", "ben-pw"); err != nil || u.Mapped || len(u.Groups) != 1 {
			t.Errorf("%s, no group base: ben = %+v, %v; want in one group and not mapped", how, u, err)
		}
	}
	cfg := ldapConfig()
	cfg.GroupBaseDN = "not a DN"
	if err := NewLDAPStore("").Save(cfg); err == nil || !strings.Contains(err.Error(), "group base DN") {
		t.Errorf("a group base that is no DN: %v", err)
	}
}

// The saved bind password is for the saved server.
func TestTheSavedPasswordIsTheSavedServers(t *testing.T) {
	s := NewLDAPStore("")
	if err := s.Save(ldapConfig()); err != nil {
		t.Fatal(err)
	}
	for url, same := range map[string]bool{
		"ldaps://ldap.example.test":      true,
		"ldaps://LDAP.example.test:636":  true,
		"ldaps://ldap.example.test:1636": false,
		"ldap://ldap.example.test":       false,
		"ldaps://other.example.test":     false,
	} {
		c := ldapConfig()
		c.URL, c.BindPassword = url, ""
		got, err := s.WithSavedPassword(c)
		if same != (err == nil) || same != (got.BindPassword == ldapSvcPw) {
			t.Errorf("%s: password %q, %v", url, got.BindPassword, err)
		}
		if err := s.Save(c); same != (err == nil) {
			t.Errorf("saving %s without the password: %v", url, err)
		}
		c.BindPassword = "typed"
		if got, err := s.WithSavedPassword(c); err != nil || got.BindPassword != "typed" {
			t.Errorf("%s with the password typed: %q, %v", url, got.BindPassword, err)
		}
	}
}
