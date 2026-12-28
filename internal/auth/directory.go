package auth

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Where an account that is not a local one signs in: Active Directory, or a
// general LDAP directory. An account is from one of them and stays so.
const (
	SourceDirectory = "ad"
	SourceLDAP      = "ldap"
)

// How an LDAP directory says which groups an account is in.
const (
	// Groups list their members by DN: groupOfNames, groupOfUniqueNames.
	GroupsByMember = "member"
	// Groups list their members by name: posixGroup.
	GroupsByMemberUID = "memberUid"
	// The account lists its groups.
	GroupsByMemberOf = "memberOf"
)

// DirectoryMapping gives the members of an AD group a role, over the whole
// cluster or over some namespaces.
type DirectoryMapping struct {
	// The group's name (sAMAccountName) or its DN.
	Group      string   `json:"group"`
	Role       Role     `json:"role"`
	Namespaces []string `json:"namespaces"`
}

// DirectoryConfig is how Active Directory is reached and who it lets in.
type DirectoryConfig struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"` // ldaps://host[:port]
	// The name the server's certificate is checked against, for a URL that
	// carries an address or a name the certificate does not.
	TLSServerName string `json:"tlsServerName"`
	// PEM. Empty is the system's roots.
	CACert       string `json:"caCert"`
	BindDN       string `json:"bindDN"`
	BindPassword string `json:"bindPassword,omitempty"`
	BaseDN       string `json:"baseDN"`
	// The first one whose group the person is in decides.
	Mappings []DirectoryMapping `json:"mappings"`

	// What follows is for LDAP alone: Active Directory has one answer to each.
	// The attribute an account's name is in.
	UserAttribute string `json:"userAttribute,omitempty"`
	// What an entry must match to be an account.
	UserFilter string `json:"userFilter,omitempty"`
	// One of the GroupsBy values.
	Groups string `json:"groups,omitempty"`
}

// withLDAPDefaults fills in what suits OpenLDAP, 389 Directory Server and
// FreeIPA as they come.
func (c DirectoryConfig) withLDAPDefaults() DirectoryConfig {
	if c.UserAttribute == "" {
		c.UserAttribute = "uid"
	}
	if c.UserFilter == "" {
		c.UserFilter = "(objectClass=person)"
	}
	if c.Groups == "" {
		c.Groups = GroupsByMember
	}
	return c
}

// Validate refuses settings that could not work. Switched off, they may be
// incomplete.
func (c DirectoryConfig) Validate() error {
	if c.URL != "" {
		u, err := url.Parse(c.URL)
		if err != nil || u.Scheme != "ldaps" || u.Hostname() == "" {
			return errors.New("the server URL must look like ldaps://dc.example.com (only ldaps is accepted)")
		}
	}
	return c.validate()
}

var attributeName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)

// validateLDAP is Validate for an LDAP directory, which is also reached with
// StartTLS: that is what an ldap:// URL means, and nothing is sent in the clear.
func (c DirectoryConfig) validateLDAP() error {
	if c.URL != "" {
		u, err := url.Parse(c.URL)
		if err != nil || (u.Scheme != "ldaps" && u.Scheme != "ldap") || u.Hostname() == "" {
			return errors.New("the server URL must look like ldaps://ldap.example.com, or ldap://ldap.example.com for StartTLS")
		}
	}
	if !attributeName.MatchString(c.UserAttribute) {
		return errors.New("the user name attribute must be an attribute's name, such as uid")
	}
	if _, err := ldap.CompileFilter(c.UserFilter); err != nil || !strings.HasPrefix(c.UserFilter, "(") {
		return errors.New("the user filter must be an LDAP filter in brackets, such as (objectClass=person)")
	}
	if c.Groups != GroupsByMember && c.Groups != GroupsByMemberUID && c.Groups != GroupsByMemberOf {
		return errors.New("groups are found by member, memberUid or memberOf")
	}
	return c.validate()
}

// validate is what holds for either kind of directory.
func (c DirectoryConfig) validate() error {
	if strings.Contains(c.URL, ",") {
		return errors.New("the server URL names one server; several are not tried in turn")
	}
	if c.CACert != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CACert)) {
		return errors.New("the CA certificate is not a PEM certificate")
	}
	for _, m := range c.Mappings {
		if strings.TrimSpace(m.Group) == "" {
			return errors.New("every mapping needs a group")
		}
	}
	if !c.Enabled {
		return nil
	}
	switch {
	case c.URL == "":
		return errors.New("the server URL is required")
	case c.BindDN == "" || c.BindPassword == "":
		return errors.New("the bind account and its password are required")
	case c.BaseDN == "":
		return errors.New("the base DN is required")
	}
	return nil
}

// resolve returns the first mapping whose group is among the given ones.
func (c DirectoryConfig) resolve(groups []DirectoryGroup) (DirectoryMapping, bool) {
	for _, m := range c.Mappings {
		want := strings.TrimSpace(m.Group)
		for _, g := range groups {
			if strings.EqualFold(want, g.Name) || strings.EqualFold(want, g.DN) || strings.EqualFold(want, g.cn()) {
				return m, true
			}
		}
	}
	return DirectoryMapping{}, false
}

// DirectoryStore keeps the settings of one directory.
type DirectoryStore struct {
	mu     sync.RWMutex
	path   string // empty: kept in memory only
	source string
	cfg    DirectoryConfig
}

// NewDirectoryStore reads the Active Directory settings kept at path. With no
// path nothing is written.
func NewDirectoryStore(path string) *DirectoryStore {
	return newDirectoryStore(path, SourceDirectory)
}

// NewLDAPStore is NewDirectoryStore for the settings of an LDAP directory.
func NewLDAPStore(path string) *DirectoryStore {
	return newDirectoryStore(path, SourceLDAP)
}

func newDirectoryStore(path, source string) *DirectoryStore {
	s := &DirectoryStore{path: path, source: source}
	if path == "" {
		return s
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s
	}
	if err != nil {
		log.Fatalf("auth: cannot read %s: %v", path, err)
	}
	if err := json.Unmarshal(data, &s.cfg); err != nil {
		log.Printf("auth: %s is not valid JSON (%v); kept as %s.corrupt", path, err, path)
		_ = os.Rename(path, path+".corrupt")
		s.cfg = DirectoryConfig{}
	}
	return s
}

// Source is where the accounts of this directory are from.
func (s *DirectoryStore) Source() string { return s.source }

func (s *DirectoryStore) Get() DirectoryConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Complete(s.cfg)
}

// Complete fills in what the settings leave to this kind of directory.
func (s *DirectoryStore) Complete(c DirectoryConfig) DirectoryConfig {
	if s.source == SourceLDAP {
		return c.withLDAPDefaults()
	}
	return c
}

// Validate refuses settings that could not work with this kind of directory.
func (s *DirectoryStore) Validate(c DirectoryConfig) error {
	if s.source == SourceLDAP {
		return c.validateLDAP()
	}
	return c.Validate()
}

// WithSavedPassword fills in the saved bind password where none was given, as
// a form does that never shows it.
func (s *DirectoryStore) WithSavedPassword(c DirectoryConfig) DirectoryConfig {
	if c.BindPassword == "" {
		c.BindPassword = s.Get().BindPassword
	}
	return s.Complete(c)
}

// Save replaces the settings. An empty bind password keeps the saved one, and
// no bind account means no password: clearing the account is how the password
// is removed, which the settings allow only while they are switched off.
func (s *DirectoryStore) Save(c DirectoryConfig) error {
	if c.BindDN == "" {
		c.BindPassword = ""
	} else {
		c = s.WithSavedPassword(c)
	}
	c = s.Complete(c)
	if err := s.Validate(c); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path != "" {
		data, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			return err
		}
		tmp := s.path + ".tmp"
		if err := os.WriteFile(tmp, data, 0600); err != nil {
			return err
		}
		if err := os.Rename(tmp, s.path); err != nil {
			return err
		}
	}
	s.cfg = c
	return nil
}

var (
	// The name, the password or the state of the account: what AD will not
	// tell apart for the person signing in, and neither does Sentinel.
	ErrDirectoryCredentials = errors.New("invalid credentials")
	// The server could not be reached, or refused the bind account.
	ErrDirectoryUnavailable = errors.New("Active Directory could not be reached")
	// The same of an LDAP directory.
	ErrLDAPUnavailable = errors.New("LDAP could not be reached")
)

// Unavailable says whether a directory could not be asked, which is not an
// answer about the account.
func Unavailable(err error) bool {
	return errors.Is(err, ErrDirectoryUnavailable) || errors.Is(err, ErrLDAPUnavailable)
}

// DirectoryGroup is a group an account is in, directly or through another.
type DirectoryGroup struct {
	DN   string `json:"dn"`
	Name string `json:"name"`
}

// cn is the name AD's own tools show for the group, which is the start of its
// DN and not always its sAMAccountName.
func (g DirectoryGroup) cn() string {
	dn, err := ldap.ParseDN(g.DN)
	if err != nil || len(dn.RDNs) == 0 || len(dn.RDNs[0].Attributes) == 0 {
		return ""
	}
	return dn.RDNs[0].Attributes[0].Value
}

// DirectoryUser is an AD account and what the mappings give it.
type DirectoryUser struct {
	// The sAMAccountName in lower case: the account's name in Sentinel.
	Username   string           `json:"username"`
	DN         string           `json:"dn"`
	Disabled   bool             `json:"disabled"`
	Groups     []DirectoryGroup `json:"groups"`
	Mapped     bool             `json:"mapped"`
	Role       Role             `json:"role,omitempty"`
	Namespaces []string         `json:"namespaces"`
}

// ldapConn is the part of an LDAP connection sign-in uses.
type ldapConn interface {
	Bind(username, password string) error
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	SearchWithPaging(*ldap.SearchRequest, uint32) (*ldap.SearchResult, error)
	Close() error
}

// Directory signs people in against Active Directory, or against an LDAP
// directory: which, is its store's to say.
type Directory struct {
	store *DirectoryStore
	dial  func(DirectoryConfig) (ldapConn, error)
}

func NewDirectory(store *DirectoryStore) *Directory {
	return &Directory{store: store, dial: dialLDAPS}
}

// dialLDAPS opens a connection whose certificate has been checked: TLS from
// the first byte on an ldaps:// URL, StartTLS on an ldap:// one. Nothing is
// asked of the server before that, and a server that will not start TLS is
// not spoken to.
func dialLDAPS(c DirectoryConfig) (ldapConn, error) {
	tc := &tls.Config{ServerName: c.TLSServerName, MinVersion: tls.VersionTLS12}
	if c.CACert != "" {
		tc.RootCAs = x509.NewCertPool()
		tc.RootCAs.AppendCertsFromPEM([]byte(c.CACert))
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	if tc.ServerName == "" {
		tc.ServerName = u.Hostname()
	}
	conn, err := ldap.DialURL(c.URL, ldap.DialWithTLSConfig(tc),
		ldap.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(10 * time.Second)
	if u.Scheme != "ldaps" {
		if err := conn.StartTLS(tc); err != nil {
			conn.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	return conn, nil
}

// unavailable is the error for a directory of this kind that cannot be asked.
func (d *Directory) unavailable() error {
	if d.store.source == SourceLDAP {
		return ErrLDAPUnavailable
	}
	return ErrDirectoryUnavailable
}

// find looks an account up the way this kind of directory keeps it.
func (d *Directory) find(conn ldapConn, c DirectoryConfig, username string) (DirectoryUser, bool, error) {
	if d.store.source == SourceLDAP {
		return findLDAP(conn, c, username)
	}
	return find(conn, c, username)
}

func (d *Directory) Enabled() bool { return d.store.Get().Enabled }

// connect opens a connection bound as the bind account.
func (d *Directory) connect(c DirectoryConfig) (ldapConn, error) {
	conn, err := d.dial(c)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", d.unavailable(), err)
	}
	if err := conn.Bind(c.BindDN, c.BindPassword); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: the bind account was refused: %s", d.unavailable(), bindRefusal(err))
	}
	return conn, nil
}

// accountDisabled is the bit of userAccountControl a disabled account has.
const accountDisabled = 0x2

// find looks an account up by sAMAccountName or userPrincipalName and reads
// the groups it is in, nested ones included.
func find(conn ldapConn, c DirectoryConfig, username string) (DirectoryUser, bool, error) {
	name := strings.TrimSpace(username)
	// DOMAIN\name is how Windows shows it; the name is the part AD searches by.
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	if name == "" {
		return DirectoryUser{}, false, nil
	}
	esc := ldap.EscapeFilter(name)
	res, err := conn.Search(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false,
		fmt.Sprintf("(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=%s)(userPrincipalName=%s)))", esc, esc),
		[]string{"sAMAccountName", "userAccountControl"}, nil))
	if err != nil {
		return DirectoryUser{}, false, fmt.Errorf("%w: searching for the account: %s", ErrDirectoryUnavailable, said(err))
	}
	// Two accounts answering to one name is nobody in particular.
	if len(res.Entries) != 1 {
		return DirectoryUser{}, false, nil
	}
	e := res.Entries[0]
	uac, _ := strconv.Atoi(e.GetAttributeValue("userAccountControl"))
	u := DirectoryUser{
		Username: strings.ToLower(e.GetAttributeValue("sAMAccountName")),
		DN:       e.DN,
		Disabled: uac&accountDisabled != 0,
		Groups:   []DirectoryGroup{},
	}
	if u.Username == "" {
		return DirectoryUser{}, false, nil
	}
	// LDAP_MATCHING_RULE_IN_CHAIN: every group the account is in, through
	// however many groups. Paged: AD returns at most 1000 entries at a time,
	// and refuses a search that would need more.
	groups, err := conn.SearchWithPaging(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 10, false,
		fmt.Sprintf("(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=%s))", ldap.EscapeFilter(e.DN)),
		[]string{"sAMAccountName"}, nil), 500)
	if err != nil {
		return DirectoryUser{}, false, fmt.Errorf("%w: reading the account's groups: %s", ErrDirectoryUnavailable, said(err))
	}
	for _, g := range groups.Entries {
		u.Groups = append(u.Groups, DirectoryGroup{DN: g.DN, Name: g.GetAttributeValue("sAMAccountName")})
	}
	if m, ok := c.resolve(u.Groups); ok {
		u.Mapped, u.Role, u.Namespaces = true, m.Role, m.Namespaces
	}
	return u, true, nil
}

// bindRefusals is what the code in AD's answer to a refused bind stands for.
var bindRefusals = map[string]string{
	"data 52e": "wrong password",
	"data 530": "not allowed to sign in at this time",
	"data 531": "not allowed to sign in from this machine",
	"data 532": "the password has expired",
	"data 533": "the account is disabled",
	"data 568": "the account is in too many groups for Active Directory to sign it in",
	"data 701": "the account has expired",
	"data 773": "the password must be changed first",
	"data 775": "the account is locked out",
}

// bindRefusal words AD's answer to a refused bind for the log: the reason in
// words where the code is a known one, then what AD said, without the NUL its
// message ends with.
func bindRefusal(err error) string {
	text := said(err)
	for code, meaning := range bindRefusals {
		if strings.Contains(text, code+",") {
			return meaning + " (" + text + ")"
		}
	}
	return text
}

// said is AD's answer without the NUL it ends with, which turns a log into a
// binary file.
func said(err error) string {
	return strings.TrimSpace(strings.ReplaceAll(err.Error(), "\x00", ""))
}

// refusesAccount says whether a refused bind is the server's answer about the
// account: its password, or its being locked or switched off. Active
// Directory has one code for all of it. 389 Directory Server and FreeIPA
// answer for an account that is switched off that they are unwilling, and for
// one locked after too many wrong passwords that a constraint was violated.
func (d *Directory) refusesAccount(err error) bool {
	if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		return true
	}
	return d.store.source == SourceLDAP &&
		(ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) || ldap.IsErrorWithCode(err, ldap.LDAPResultConstraintViolation))
}

// Lookup tries the settings given, and with a username reports what that
// account would get. It asks for nobody's password but the bind account's.
func (d *Directory) Lookup(c DirectoryConfig, username string) (DirectoryUser, bool, error) {
	conn, err := d.connect(c)
	if err != nil {
		return DirectoryUser{}, false, err
	}
	defer conn.Close()
	return d.find(conn, c, username)
}

// Authenticate checks a name and password against AD and resolves what the
// account's groups give it; an account in no mapped group comes back with
// Mapped unset. The error is ErrDirectoryCredentials or
// ErrDirectoryUnavailable; what AD said is wrapped in it for the log.
func (d *Directory) Authenticate(username, password string) (DirectoryUser, error) {
	c := d.store.Get()
	// A directory answers a bind with a name and an empty password as an
	// anonymous bind, with success. It must never get that far.
	if !c.Enabled || password == "" {
		return DirectoryUser{}, ErrDirectoryCredentials
	}
	conn, err := d.connect(c)
	if err != nil {
		return DirectoryUser{}, err
	}
	defer conn.Close()
	u, found, err := d.find(conn, c, username)
	if err != nil {
		return DirectoryUser{}, err
	}
	if !found {
		return DirectoryUser{}, fmt.Errorf("%w: no such account", ErrDirectoryCredentials)
	}
	// The password is checked on a connection of its own, so the searches
	// above were never made as the person signing in.
	check, err := d.dial(c)
	if err != nil {
		return DirectoryUser{}, fmt.Errorf("%w: %v", d.unavailable(), err)
	}
	defer check.Close()
	if err := check.Bind(u.DN, password); err != nil {
		if d.refusesAccount(err) {
			return DirectoryUser{}, fmt.Errorf("%w: %s", ErrDirectoryCredentials, bindRefusal(err))
		}
		return DirectoryUser{}, fmt.Errorf("%w: %v", d.unavailable(), err)
	}
	return u, nil
}
