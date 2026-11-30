package auth

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// SourceLDAP marks an account that signed in through the directory. A local
// account has no source.
const SourceLDAP = "ldap"

// LDAPMapping gives the members of one directory group a role here, and
// optionally the namespaces they are limited to.
type LDAPMapping struct {
	// The group's DN, or its name alone (the value of its first RDN).
	Group      string   `json:"group"`
	Role       Role     `json:"role"`
	Namespaces []string `json:"namespaces,omitempty"`
}

// LDAPConfig is how accounts of a directory (Active Directory, OpenLDAP) sign
// in. Nobody is created here: a person is looked up, their password is checked
// by the directory, and what they may do comes from the groups they are in.
type LDAPConfig struct {
	Enabled bool `json:"enabled"`
	// ldap://host[:389] or ldaps://host[:636].
	URL string `json:"url"`
	// Upgrade an ldap:// connection with StartTLS before anything is sent.
	StartTLS bool `json:"startTLS"`
	// Do not check the server's certificate.
	SkipVerify bool `json:"skipVerify"`
	// PEM certificates to trust beside the system's, for a private CA.
	CACert string `json:"caCert"`
	// The account the lookups are made with. Empty is an anonymous bind.
	BindDN       string `json:"bindDN"`
	BindPassword string `json:"bindPassword"`
	UserBaseDN   string `json:"userBaseDN"`
	// %s is the name typed at sign-in.
	UserFilter string `json:"userFilter"`
	// Where to search for the groups a person is in. Empty reads the memberOf
	// attribute of their entry, which is what Active Directory keeps.
	GroupBaseDN string `json:"groupBaseDN"`
	// %s is the person's DN, %u the name typed at sign-in.
	GroupFilter string        `json:"groupFilter"`
	Mappings    []LDAPMapping `json:"mappings"`
}

var (
	// ErrLDAPCredentials is a name the directory does not have, or has more
	// than once, or a password it refuses. One error for all of them.
	ErrLDAPCredentials = errors.New("invalid credentials")
	// ErrLDAPNoAccess is a person the directory vouches for who is in none of
	// the groups that are given a role.
	ErrLDAPNoAccess = errors.New("this account is in no group that has access")
	// ErrLDAPDisabled is a sign-in through a directory that is not set up.
	ErrLDAPDisabled = errors.New("directory sign-in is not enabled")
)

// LDAPInvalid is a setting that cannot work, in words for whoever typed it.
type LDAPInvalid string

func (e LDAPInvalid) Error() string { return string(e) }

// Validate reports what is wrong with a configuration that is to be used. One
// that is switched off may be incomplete.
func (c LDAPConfig) Validate() error {
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Hostname() == "" {
		return LDAPInvalid("server URL must be ldap://host or ldaps://host")
	}
	if c.StartTLS && u.Scheme == "ldaps" {
		return LDAPInvalid("StartTLS is for ldap://; ldaps:// is already encrypted")
	}
	if c.CACert != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CACert)) {
		return LDAPInvalid("CA certificate is not a PEM certificate")
	}
	if strings.TrimSpace(c.UserBaseDN) == "" {
		return LDAPInvalid("user base DN is required")
	}
	if strings.Count(c.UserFilter, "%s") != 1 {
		return LDAPInvalid("user filter must have %s once, where the name goes")
	}
	if _, err := ldap.CompileFilter(strings.ReplaceAll(c.UserFilter, "%s", "x")); err != nil {
		return LDAPInvalid("user filter is not an LDAP filter")
	}
	if c.GroupBaseDN != "" {
		if !strings.Contains(c.GroupFilter, "%s") && !strings.Contains(c.GroupFilter, "%u") {
			return LDAPInvalid("group filter must have %s (the person's DN) or %u (their name)")
		}
		probe := strings.NewReplacer("%s", "x", "%u", "x").Replace(c.GroupFilter)
		if _, err := ldap.CompileFilter(probe); err != nil {
			return LDAPInvalid("group filter is not an LDAP filter")
		}
	}
	if len(c.Mappings) == 0 {
		return LDAPInvalid("at least one group has to be given a role, or nobody can sign in")
	}
	for _, m := range c.Mappings {
		if strings.TrimSpace(m.Group) == "" || m.Role == "" {
			return LDAPInvalid("every mapping needs a group and a role")
		}
	}
	return nil
}

// LDAPIdentity is what the directory said of one person.
type LDAPIdentity struct {
	DN     string   `json:"dn"`
	Groups []string `json:"groups"`
	// The mapping that applies, when one does.
	Role       Role     `json:"role,omitempty"`
	Namespaces []string `json:"namespaces,omitempty"`
}

// ldapConn is the part of a directory connection that is used, so that a test
// can stand in for one.
type ldapConn interface {
	Bind(username, password string) error
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	Close() error
}

// ldapDial opens a connection to the directory. A variable so that a test can
// answer in its place.
var ldapDial = func(c LDAPConfig) (ldapConn, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: c.SkipVerify, MinVersion: tls.VersionTLS12}
	if c.CACert != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM([]byte(c.CACert))
		tlsCfg.RootCAs = pool
	}
	conn, err := ldap.DialURL(c.URL,
		ldap.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}),
		ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(10 * time.Second)
	if c.StartTLS {
		if err := conn.StartTLS(tlsCfg); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

// lookup finds one person and the groups they are in, bound as the account
// the configuration names. The connection is returned still open and still
// bound as that account.
func (c LDAPConfig) lookup(username string) (ldapConn, LDAPIdentity, error) {
	conn, err := ldapDial(c)
	if err != nil {
		return nil, LDAPIdentity{}, fmt.Errorf("connect: %w", err)
	}
	fail := func(err error) (ldapConn, LDAPIdentity, error) {
		conn.Close()
		return nil, LDAPIdentity{}, err
	}
	if c.BindDN != "" {
		if err := conn.Bind(c.BindDN, c.BindPassword); err != nil {
			return fail(fmt.Errorf("bind as %s: %w", c.BindDN, err))
		}
	}
	// Two are asked for: one more than the one there has to be.
	res, err := conn.Search(ldap.NewSearchRequest(
		c.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false,
		strings.ReplaceAll(c.UserFilter, "%s", ldap.EscapeFilter(username)),
		[]string{"memberOf"}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return fail(fmt.Errorf("search for the user: %w", err))
	}
	if res == nil || len(res.Entries) != 1 {
		return fail(ErrLDAPCredentials)
	}
	id := LDAPIdentity{DN: res.Entries[0].DN, Groups: res.Entries[0].GetAttributeValues("memberOf")}
	if c.GroupBaseDN != "" {
		filter := strings.NewReplacer("%s", ldap.EscapeFilter(id.DN), "%u", ldap.EscapeFilter(username)).Replace(c.GroupFilter)
		groups, err := conn.Search(ldap.NewSearchRequest(
			c.GroupBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 10, false,
			filter, []string{"cn"}, nil))
		if err != nil {
			return fail(fmt.Errorf("search for the groups: %w", err))
		}
		id.Groups = nil
		for _, g := range groups.Entries {
			id.Groups = append(id.Groups, g.DN)
		}
	}
	if id.Groups == nil {
		id.Groups = []string{}
	}
	for _, m := range c.Mappings {
		if inGroup(m.Group, id.Groups) {
			id.Role, id.Namespaces = m.Role, m.Namespaces
			break
		}
	}
	return conn, id, nil
}

// inGroup reports whether a mapping's group is one of the groups a person is
// in. It is written as a DN, or as the group's name alone.
func inGroup(want string, groups []string) bool {
	want = strings.TrimSpace(want)
	wantDN, err := ldap.ParseDN(want)
	byName := err != nil || !strings.Contains(want, "=")
	for _, g := range groups {
		dn, err := ldap.ParseDN(g)
		if err != nil {
			if strings.EqualFold(g, want) {
				return true
			}
			continue
		}
		if byName {
			if len(dn.RDNs) > 0 && len(dn.RDNs[0].Attributes) > 0 && strings.EqualFold(dn.RDNs[0].Attributes[0].Value, want) {
				return true
			}
		} else if dn.EqualFold(wantDN) {
			return true
		}
	}
	return false
}

// Check looks a person up without signing them in, for whoever is setting the
// directory up to see what it answers. With a password it is checked too.
func (c LDAPConfig) Check(username, password string) (LDAPIdentity, error) {
	if err := c.Validate(); err != nil {
		return LDAPIdentity{}, err
	}
	if strings.TrimSpace(username) == "" {
		conn, err := ldapDial(c)
		if err != nil {
			return LDAPIdentity{}, fmt.Errorf("connect: %w", err)
		}
		defer conn.Close()
		if c.BindDN != "" {
			if err := conn.Bind(c.BindDN, c.BindPassword); err != nil {
				return LDAPIdentity{}, fmt.Errorf("bind as %s: %w", c.BindDN, err)
			}
		}
		return LDAPIdentity{}, nil
	}
	conn, id, err := c.lookup(username)
	if err != nil {
		return LDAPIdentity{}, err
	}
	defer conn.Close()
	if password != "" {
		if err := conn.Bind(id.DN, password); err != nil {
			return id, ErrLDAPCredentials
		}
	}
	return id, nil
}

// Directory keeps the LDAP configuration and who is signed in through it.
// Those accounts are in no file: what one may do was read from the directory
// when it signed in, and lasts as long as its session.
type Directory struct {
	mu       sync.RWMutex
	path     string
	cfg      LDAPConfig
	sessions map[string]ldapSession
}

type ldapSession struct {
	user    User
	expires time.Time
}

// NewDirectory reads the configuration kept at path. An empty path keeps it in
// memory only.
func NewDirectory(path string) *Directory {
	d := &Directory{path: path, sessions: map[string]ldapSession{}}
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(data, &d.cfg)
		}
	}
	return d
}

// Config is the configuration as it is kept, password and all.
func (d *Directory) Config() LDAPConfig {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.cfg
}

// Enabled reports whether accounts of the directory can sign in.
func (d *Directory) Enabled() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.cfg.Enabled
}

// SetConfig keeps a new configuration and ends every session made under the
// old one: who may sign in, and as what, is no longer what it was.
func (d *Directory) SetConfig(c LDAPConfig) error {
	if c.Enabled {
		if err := c.Validate(); err != nil {
			return err
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cfg = c
	d.sessions = map[string]ldapSession{}
	if d.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, d.path)
}

// Authenticate signs a person of the directory in for ttl. The name is kept in
// lower case: a directory takes it in any, and the audit log should have one.
func (d *Directory) Authenticate(username, password string, ttl time.Duration) (User, error) {
	c := d.Config()
	if !c.Enabled {
		return User{}, ErrLDAPDisabled
	}
	username = strings.TrimSpace(username)
	// An empty password is, to a directory, a bind that asks for nothing and
	// succeeds: it must never get that far.
	if username == "" || len(username) > 256 || password == "" {
		return User{}, ErrLDAPCredentials
	}
	conn, id, err := c.lookup(username)
	if err != nil {
		return User{}, err
	}
	defer conn.Close()
	if err := conn.Bind(id.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return User{}, ErrLDAPCredentials
		}
		return User{}, fmt.Errorf("bind as the user: %w", err)
	}
	if id.Role == "" {
		return User{}, ErrLDAPNoAccess
	}
	u := User{
		Username:   strings.ToLower(username),
		Role:       id.Role,
		Namespaces: id.Namespaces,
		Source:     SourceLDAP,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	for name, s := range d.sessions {
		if now.After(s.expires) {
			delete(d.sessions, name)
		}
	}
	d.sessions[u.Username] = ldapSession{user: u, expires: now.Add(ttl)}
	return u, nil
}

// Session is the account a directory sign-in made, while it lasts.
func (d *Directory) Session(username string) (User, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	s, ok := d.sessions[username]
	if !ok || time.Now().After(s.expires) {
		return User{}, false
	}
	return s.user, true
}

// UsesRole reports whether a mapping gives the role to a group.
func (d *Directory) UsesRole(role Role) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, m := range d.cfg.Mappings {
		if roleKey(m.Role) == roleKey(role) {
			return true
		}
	}
	return false
}
