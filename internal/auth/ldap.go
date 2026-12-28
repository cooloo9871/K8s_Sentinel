package auth

import (
	"errors"
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// maxLDAPGroups is how many groups an account may be in, nested ones
// included, and still be let in. Past it the list would be cut short, and a
// list cut short could miss the mapping that was meant to decide.
const maxLDAPGroups = 1000

var errTooManyGroups = errors.New("the account is in more groups than are read (1000)")

// What an entry must be to be a group that lists its members by DN. An entry
// of another kind that lists members is not one, whatever it is named.
const groupsOfMembers = "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames))"

// findLDAP looks an account up by the user name attribute and reads the
// groups it is in. A name that is two entries' is nobody's, and so is an
// entry with several names, or with a name Sentinel cannot use.
func findLDAP(conn ldapConn, c DirectoryConfig, username string) (DirectoryUser, bool, error) {
	name := strings.TrimSpace(username)
	// EXAMPLE\name is how an Active Directory account is typed, and never an
	// account here: see origins.choose.
	if name == "" || strings.Contains(name, `\`) {
		return DirectoryUser{}, false, nil
	}
	byName := func(name string) string {
		return fmt.Sprintf("(&%s(%s=%s))", c.UserFilter, c.UserAttribute, ldap.EscapeFilter(name))
	}
	res, err := conn.Search(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false,
		byName(name),
		[]string{c.UserAttribute, "uid", "nsAccountLock", "memberOf"}, nil))
	// More than the two asked for is more than one.
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return DirectoryUser{}, false, nil
	}
	if err != nil {
		return DirectoryUser{}, false, fmt.Errorf("%w: searching for the account: %s", ErrLDAPUnavailable, said(err))
	}
	if len(res.Entries) != 1 {
		return DirectoryUser{}, false, nil
	}
	e := res.Entries[0]
	names := e.GetAttributeValues(c.UserAttribute)
	// Nor is a name with a slash in it: the account could be let in and then
	// neither changed nor removed, its name being part of an address.
	if len(names) != 1 || names[0] == "" || strings.ContainsAny(names[0], `/\`) {
		return DirectoryUser{}, false, nil
	}
	lowName, ok, err := lowered(conn, c.BaseDN, byName, names[0], e.DN)
	if err != nil {
		return DirectoryUser{}, false, fmt.Errorf("%w: searching for the account: %s", ErrLDAPUnavailable, said(err))
	}
	if !ok {
		return DirectoryUser{}, false, nil
	}
	u := DirectoryUser{
		Username: lowName,
		DN:       e.DN,
		// How 389 Directory Server and FreeIPA mark an account switched off.
		Disabled: sameText(e.GetAttributeValue("nsAccountLock"), "true"),
		Groups:   []DirectoryGroup{},
	}
	switch c.Groups {
	case GroupsByMemberUID:
		// Groups that list names list uids, whatever attribute people sign
		// in by, and have no way to list a group.
		if uids := e.GetAttributeValues("uid"); len(uids) > 0 {
			u.Groups, err = groupsNaming(conn, c, "(&(objectClass=posixGroup)"+anyOf("memberUid", uids)+")")
		}
	case GroupsByMemberOf:
		u.Groups, err = groupsListed(conn, c, e.GetAttributeValues("memberOf"))
	default:
		u.Groups, err = groupsHolding(conn, c, e.DN)
	}
	if errors.Is(err, errTooManyGroups) || ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) || ldap.IsErrorWithCode(err, ldap.LDAPResultAdminLimitExceeded) {
		return DirectoryUser{}, false, fmt.Errorf("%w: %s", ErrDirectoryGroups, said(err))
	}
	if errors.Is(err, ErrDirectorySettings) {
		return DirectoryUser{}, false, err
	}
	if err != nil {
		return DirectoryUser{}, false, fmt.Errorf("%w: reading the account's groups: %s", ErrLDAPUnavailable, said(err))
	}
	if m, ok := c.resolve(u.Groups, false); ok {
		u.Mapped, u.Role, u.Namespaces = true, m.Role, m.Namespaces
	}
	return u, true, nil
}

// anyOf is the filter for an attribute that has one of the values.
func anyOf(attribute string, values []string) string {
	var of strings.Builder
	for _, v := range values {
		of.WriteString("(" + attribute + "=" + ldap.EscapeFilter(v) + ")")
	}
	return "(|" + of.String() + ")"
}

// groupsNaming is the groups, where groups are read from, that match a
// filter. A group is known by the cn its DN starts with: see
// DirectoryGroup.cn.
func groupsNaming(conn ldapConn, c DirectoryConfig, filter string) ([]DirectoryGroup, error) {
	res, err := conn.SearchWithPaging(ldap.NewSearchRequest(c.groupBase(), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 10, false,
		filter, []string{"1.1"}, nil), 500)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return nil, noGroupBase(c)
	}
	if err != nil {
		return nil, err
	}
	groups := []DirectoryGroup{}
	for _, e := range res.Entries {
		g := DirectoryGroup{DN: e.DN}
		g.Name = g.cn()
		groups = append(groups, g)
	}
	return groups, nil
}

func noGroupBase(c DirectoryConfig) error {
	return fmt.Errorf("%w: the group base DN %s was not found in the directory", ErrDirectorySettings, c.groupBase())
}

// groupsNamed is the DNs of the groups of one name where groups are read
// from, of the kind the settings find groups by; with no name it only asks
// whether groups can be read there at all. An entry is of the name its DN
// starts with, not of every cn it gives itself. More than a few is as good
// as two.
func groupsNamed(conn ldapConn, c DirectoryConfig, name string) ([]string, error) {
	kind, limit, named := groupsOfMembers, 20, ""
	if c.Groups == GroupsByMemberUID {
		kind = "(objectClass=posixGroup)"
	}
	if name == "" {
		limit = 1
	} else {
		named = "(cn=" + ldap.EscapeFilter(name) + ")"
	}
	res, err := conn.Search(ldap.NewSearchRequest(c.groupBase(), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, limit, 10, false,
		"(&"+kind+named+")", []string{"1.1"}, nil))
	switch {
	case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		return nil, noGroupBase(c)
	case ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded):
		if name == "" {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: the mapping %q: there are more than %d groups of that name under %s; give the DN of the one that is meant", ErrDirectorySettings, name, limit, c.groupBase())
	case err != nil:
		return nil, fmt.Errorf("%w: reading the groups: %s", ErrLDAPUnavailable, said(err))
	}
	var dns []string
	for _, e := range res.Entries {
		if g := (DirectoryGroup{DN: e.DN}); name != "" && sameText(g.cn(), name) {
			dns = append(dns, e.DN)
		}
	}
	return dns, nil
}

// groupsHolding is every group that has the entry as a member, and every
// group that has one of those, as far as it goes: the server has no rule that
// follows the chain, so it is followed here, a level at a time. A group is
// read once, so groups that hold each other end it.
func groupsHolding(conn ldapConn, c DirectoryConfig, dn string) ([]DirectoryGroup, error) {
	groups := []DirectoryGroup{}
	seen := map[string]bool{}
	level := []string{dn}
	for len(level) > 0 {
		var next []string
		// A filter of every DN of a wide level would be refused for its size.
		for len(level) > 0 {
			n := min(len(level), 50)
			found, err := groupsNaming(conn, c, "(|(&(objectClass=groupOfNames)"+anyOf("member", level[:n])+
				")(&(objectClass=groupOfUniqueNames)"+anyOf("uniqueMember", level[:n])+"))")
			if err != nil {
				return nil, err
			}
			level = level[n:]
			for _, g := range found {
				key := lowerASCII(g.DN)
				if seen[key] {
					continue
				}
				if len(groups) == maxLDAPGroups {
					return nil, errTooManyGroups
				}
				seen[key] = true
				groups = append(groups, g)
				next = append(next, g.DN)
			}
		}
		level = next
	}
	return groups, nil
}

// groupsListed is the groups an entry lists itself as a member of, and those
// that these list, read one at a time. FreeIPA and 389 Directory Server list
// the nested ones on the account already; OpenLDAP lists the direct ones.
// What is listed is a group when it is where groups are read from and the
// bind account can read it as one: anything else is passed over.
func groupsListed(conn ldapConn, c DirectoryConfig, listed []string) ([]DirectoryGroup, error) {
	groups := []DirectoryGroup{}
	base, err := ldap.ParseDN(c.groupBase())
	if err != nil {
		return groups, nil
	}
	seen := map[string]bool{}
	for len(listed) > 0 {
		dn := listed[0]
		listed = listed[1:]
		key := lowerASCII(dn)
		if seen[key] {
			continue
		}
		if len(seen) == maxLDAPGroups {
			return nil, errTooManyGroups
		}
		seen[key] = true
		if parsed, err := ldap.ParseDN(dn); err != nil || !dnUnder(base, parsed) {
			continue
		}
		res, err := conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false,
			groupsOfMembers, []string{"memberOf"}, nil))
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) || ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(res.Entries) != 1 {
			continue
		}
		g := DirectoryGroup{DN: res.Entries[0].DN}
		g.Name = g.cn()
		groups = append(groups, g)
		listed = append(listed, res.Entries[0].GetAttributeValues("memberOf")...)
	}
	return groups, nil
}
