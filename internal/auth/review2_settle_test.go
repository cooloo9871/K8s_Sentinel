package auth

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Settle and the count of saves per directory are new with the second
// review: these tests have nothing to be compiled against before it.

func settle(t *testing.T, d *Directory, c DirectoryConfig) (DirectoryConfig, error) {
	t.Helper()
	return d.Settle(context.Background(), d.store.Complete(c))
}

func groupsOf(c DirectoryConfig) []string {
	var out []string
	for _, m := range c.Mappings {
		out = append(out, m.Group)
	}
	return out
}

// A mapping typed as a name is saved as the DN of the one group of that name.
func TestAMappingTypedAsANameBecomesTheGroupsDN(t *testing.T) {
	cfg := ldapConfig()
	cfg.Mappings = []DirectoryMapping{{Group: "ADMINS", Role: RoleAdmin}, {Group: "CN=Ops, " + ldapGroups, Role: RoleViewer}}
	d, f := newTestLDAP(t, cfg)
	// An entry elsewhere that gives itself the name as a second one, and one
	// of that name that is no group, are not groups of that name.
	f.entries["cn=harmless,"+ldapTeam] = map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"harmless", "admins"}, "member": {person("ben")}}
	f.entries["cn=admins,"+ldapTeam] = map[string][]string{"objectClass": {"organizationalRole"}, "cn": {"admins"}}
	got, err := settle(t, d, cfg)
	if err != nil || !reflect.DeepEqual(groupsOf(got), []string{group("admins"), "CN=Ops, " + ldapGroups}) {
		t.Fatalf("settled: %v, %v; want the name as the group's DN and the DN as typed", groupsOf(got), err)
	}
	if got.Mappings[0].Role != RoleAdmin || cfg.Mappings[0].Group != "ADMINS" {
		t.Errorf("the mapping kept %+v; what was given is now %+v", got.Mappings[0], cfg.Mappings[0])
	}
	// What is saved is what a sign-in is decided under.
	if err := d.store.Save(got); err != nil {
		t.Fatal(err)
	}
	if u, err := d.Authenticate("amy", "amy-pw"); err != nil || u.Role != RoleAdmin {
		t.Errorf("amy = %+v, %v; want admin", u, err)
	}
	if u, err := d.Authenticate("ben", "ben-pw"); err != nil || u.Mapped {
		t.Errorf("ben = %+v, %v; want not mapped", u, err)
	}
}

// A name that is two groups', or nobody's, is refused, and the message says
// which mapping and what was found.
func TestANameThatIsNotOneGroupIsRefused(t *testing.T) {
	cfg := ldapConfig()
	cfg.Mappings = []DirectoryMapping{{Group: "admins", Role: RoleAdmin}}
	d, f := newTestLDAP(t, cfg)
	rogue := "cn=admins," + ldapTeam
	f.entries[rogue] = map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"admins"}, "member": {person("ben")}}
	_, err := settle(t, d, cfg)
	if !errors.Is(err, ErrDirectorySettings) || Unavailable(err) {
		t.Fatalf("two groups of the name: %v", err)
	}
	for _, want := range []string{`"admins"`, "2 groups", group("admins"), rogue} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not say %s", err, want)
		}
	}
	// With the group base set to where the real one is, there is one.
	cfg.GroupBaseDN = ldapGroups
	if got, err := settle(t, d, cfg); err != nil || got.Mappings[0].Group != group("admins") {
		t.Errorf("under the group base: %v, %v", groupsOf(got), err)
	}
	cfg.Mappings[0].Group = "nobody"
	if _, err := settle(t, d, cfg); !errors.Is(err, ErrDirectorySettings) || !strings.Contains(err.Error(), `"nobody"`) || !strings.Contains(err.Error(), "no group of that name") {
		t.Errorf("no group of the name: %v", err)
	}
	// A posixGroup is a group where groups list names, and only there.
	cfg.Mappings[0].Group = "team-a"
	if _, err := settle(t, d, cfg); err == nil {
		t.Error("a posixGroup was taken for a group that lists DNs")
	}
	cfg.Groups = GroupsByMemberUID
	if got, err := settle(t, d, cfg); err != nil || got.Mappings[0].Group != group("team-a") {
		t.Errorf("a posixGroup by name: %v, %v", groupsOf(got), err)
	}
	// A look-alike of the name is not of the name.
	cfg.Groups, cfg.Mappings[0].Group = GroupsByMember, "admin\u017f"
	if _, err := settle(t, d, cfg); err == nil {
		t.Error("a look-alike name found the group")
	}
}

// DNs are kept as typed, and nothing is asked of the directory for them; nor
// for settings that are switched off, where a name may stay a name.
func TestTheDirectoryIsAskedOnlyForWhatNeedsIt(t *testing.T) {
	cfg := ldapConfig()
	d, f := newTestLDAP(t, cfg)
	f.down = true
	if got, err := settle(t, d, cfg); err != nil || f.dials != 0 || !reflect.DeepEqual(got.Mappings, cfg.Mappings) {
		t.Errorf("DNs alone: %v, %d connections", err, f.dials)
	}
	cfg.Mappings = []DirectoryMapping{{Group: "admins", Role: RoleAdmin}}
	if _, err := settle(t, d, cfg); !Unavailable(err) {
		t.Errorf("a name, with the directory down: %v", err)
	}
	cfg.Enabled = false
	if got, err := settle(t, d, cfg); err != nil || got.Mappings[0].Group != "admins" {
		t.Errorf("switched off: %v, %v", groupsOf(got), err)
	}
	if err := d.store.Save(cfg); err != nil {
		t.Errorf("a name is not saved while LDAP is switched off: %v", err)
	}
	// Active Directory's mappings are names as they always were.
	ad, fake := newTestDirectory(t, testConfig())
	fake.down = true
	if got, err := ad.Settle(context.Background(), testConfig()); err != nil || got.Mappings[0].Group != testConfig().Mappings[0].Group {
		t.Errorf("Active Directory: %v, %v", groupsOf(got), err)
	}
}

// A group base the directory does not have is refused before it is saved.
func TestAGroupBaseThatIsNotThereIsNotSettled(t *testing.T) {
	cfg := ldapConfig()
	cfg.GroupBaseDN = "ou=nope," + ldapBase
	cfg.Mappings = nil
	d, _ := newTestLDAP(t, ldapConfig())
	if _, err := settle(t, d, cfg); !errors.Is(err, ErrDirectorySettings) || !strings.Contains(err.Error(), "group base DN") {
		t.Errorf("a group base that is not there: %v", err)
	}
	cfg.GroupBaseDN = "OU=Groups, " + ldapBase
	if _, err := settle(t, d, cfg); err != nil {
		t.Errorf("a group base that is there: %v", err)
	}
}

// Saving one directory's settings does not undo a sign-in through the other.
func TestSavesAreCountedPerDirectory(t *testing.T) {
	users := NewUserStore(filepath.Join(t.TempDir(), "users.json"))
	ldapEpoch, adEpoch := users.DirectoryEpoch(SourceLDAP), users.DirectoryEpoch(SourceDirectory)
	users.EndDirectorySessions(SourceDirectory)
	if !users.PutDirectoryUser(SourceLDAP, ldapEpoch, "amy", RoleViewer, nil) {
		t.Error("an LDAP sign-in was undone by a save of the Active Directory settings")
	}
	if users.PutDirectoryUser(SourceDirectory, adEpoch, "alice", RoleViewer, nil) {
		t.Error("an Active Directory sign-in outlived a save of its settings")
	}
}
