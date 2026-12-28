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

// findLDAP looks an account up by the user name attribute and reads the
// groups it is in. A name that is two entries' is nobody's, and so is an
// entry with several names, or with a name Sentinel cannot use.
func findLDAP(conn ldapConn, c DirectoryConfig, username string) (DirectoryUser, bool, error) {
	name := strings.TrimSpace(username)
	if name == "" {
		return DirectoryUser{}, false, nil
	}
	res, err := conn.Search(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false,
		fmt.Sprintf("(&%s(%s=%s))", c.UserFilter, c.UserAttribute, ldap.EscapeFilter(name)),
		[]string{c.UserAttribute, "nsAccountLock", "memberOf"}, nil))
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
	if len(names) != 1 || names[0] == "" || strings.Contains(names[0], "/") {
		return DirectoryUser{}, false, nil
	}
	u := DirectoryUser{
		Username: strings.ToLower(names[0]),
		DN:       e.DN,
		// How 389 Directory Server and FreeIPA mark an account switched off.
		Disabled: strings.EqualFold(e.GetAttributeValue("nsAccountLock"), "true"),
		Groups:   []DirectoryGroup{},
	}
	switch c.Groups {
	case GroupsByMemberUID:
		// Groups that list names have no way to list a group.
		u.Groups, err = groupsNaming(conn, c, fmt.Sprintf("(memberUid=%s)", ldap.EscapeFilter(names[0])))
	case GroupsByMemberOf:
		u.Groups, err = groupsListed(conn, e.GetAttributeValues("memberOf"))
	default:
		u.Groups, err = groupsHolding(conn, c, e.DN)
	}
	if err != nil {
		return DirectoryUser{}, false, fmt.Errorf("%w: reading the account's groups: %s", ErrLDAPUnavailable, said(err))
	}
	if m, ok := c.resolve(u.Groups); ok {
		u.Mapped, u.Role, u.Namespaces = true, m.Role, m.Namespaces
	}
	return u, true, nil
}

// groupsNaming is the groups under the base DN that match a filter.
func groupsNaming(conn ldapConn, c DirectoryConfig, filter string) ([]DirectoryGroup, error) {
	res, err := conn.SearchWithPaging(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 10, false,
		filter, []string{"cn"}, nil), 500)
	if err != nil {
		return nil, err
	}
	groups := []DirectoryGroup{}
	for _, g := range res.Entries {
		groups = append(groups, DirectoryGroup{DN: g.DN, Name: g.GetAttributeValue("cn")})
	}
	return groups, nil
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
			var of strings.Builder
			for _, member := range level[:n] {
				esc := ldap.EscapeFilter(member)
				of.WriteString("(member=" + esc + ")(uniqueMember=" + esc + ")")
			}
			level = level[n:]
			found, err := groupsNaming(conn, c, "(|"+of.String()+")")
			if err != nil {
				return nil, err
			}
			for _, g := range found {
				key := strings.ToLower(g.DN)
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
func groupsListed(conn ldapConn, listed []string) ([]DirectoryGroup, error) {
	groups := []DirectoryGroup{}
	seen := map[string]bool{}
	for len(listed) > 0 {
		dn := listed[0]
		listed = listed[1:]
		key := strings.ToLower(dn)
		if seen[key] {
			continue
		}
		if len(groups) == maxLDAPGroups {
			return nil, errTooManyGroups
		}
		seen[key] = true
		g := DirectoryGroup{DN: dn}
		res, err := conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false,
			"(objectClass=*)", []string{"cn", "memberOf"}, nil))
		switch {
		// A group the bind account may not read is still a group the account is in.
		case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) || ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights):
		case err != nil:
			return nil, err
		case len(res.Entries) == 1:
			g.Name = res.Entries[0].GetAttributeValue("cn")
			listed = append(listed, res.Entries[0].GetAttributeValues("memberOf")...)
		}
		if g.Name == "" {
			g.Name = g.cn()
		}
		groups = append(groups, g)
	}
	return groups, nil
}
