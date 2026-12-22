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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// SourceDirectory marks an account that signs in through Active Directory.
const SourceDirectory = "ad"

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
}

// Validate refuses settings that could not work. Switched off, they may be
// incomplete.
func (c DirectoryConfig) Validate() error {
	if c.URL != "" {
		u, err := url.Parse(c.URL)
		if err != nil || u.Scheme != "ldaps" || u.Hostname() == "" {
			return errors.New("the server URL must look like ldaps://dc.example.com (only ldaps is accepted)")
		}
		if strings.Contains(c.URL, ",") {
			return errors.New("the server URL names one server; several are not tried in turn")
		}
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

// DirectoryStore keeps the directory settings.
type DirectoryStore struct {
	mu   sync.RWMutex
	path string // empty: kept in memory only
	cfg  DirectoryConfig
}

// NewDirectoryStore reads the settings kept at path. With no path nothing is
// written.
func NewDirectoryStore(path string) *DirectoryStore {
	s := &DirectoryStore{path: path}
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

func (s *DirectoryStore) Get() DirectoryConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// WithSavedPassword fills in the saved bind password where none was given, as
// a form does that never shows it.
func (s *DirectoryStore) WithSavedPassword(c DirectoryConfig) DirectoryConfig {
	if c.BindPassword == "" {
		c.BindPassword = s.Get().BindPassword
	}
	return c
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
	if err := c.Validate(); err != nil {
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
)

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

// Directory signs people in against Active Directory.
type Directory struct {
	store *DirectoryStore
	dial  func(DirectoryConfig) (ldapConn, error)
}

func NewDirectory(store *DirectoryStore) *Directory {
	return &Directory{store: store, dial: dialLDAPS}
}

func dialLDAPS(c DirectoryConfig) (ldapConn, error) {
	tc := &tls.Config{ServerName: c.TLSServerName, MinVersion: tls.VersionTLS12}
	if c.CACert != "" {
		tc.RootCAs = x509.NewCertPool()
		tc.RootCAs.AppendCertsFromPEM([]byte(c.CACert))
	}
	conn, err := ldap.DialURL(c.URL, ldap.DialWithTLSConfig(tc),
		ldap.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(10 * time.Second)
	return conn, nil
}

func (d *Directory) Enabled() bool { return d.store.Get().Enabled }

// connect opens a connection bound as the bind account.
func (d *Directory) connect(c DirectoryConfig) (ldapConn, error) {
	conn, err := d.dial(c)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDirectoryUnavailable, err)
	}
	if err := conn.Bind(c.BindDN, c.BindPassword); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: the bind account was refused: %s", ErrDirectoryUnavailable, bindRefusal(err))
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

// Lookup tries the settings given, and with a username reports what that
// account would get. It asks for nobody's password but the bind account's.
func (d *Directory) Lookup(c DirectoryConfig, username string) (DirectoryUser, bool, error) {
	conn, err := d.connect(c)
	if err != nil {
		return DirectoryUser{}, false, err
	}
	defer conn.Close()
	return find(conn, c, username)
}

// Authenticate checks a name and password against AD and resolves what the
// account's groups give it; an account in no mapped group comes back with
// Mapped unset. The error is ErrDirectoryCredentials or
// ErrDirectoryUnavailable; what AD said is wrapped in it for the log.
func (d *Directory) Authenticate(username, password string) (DirectoryUser, error) {
	c := d.store.Get()
	// AD answers a bind with a name and an empty password as an anonymous
	// bind, with success. It must never get that far.
	if !c.Enabled || password == "" {
		return DirectoryUser{}, ErrDirectoryCredentials
	}
	conn, err := d.connect(c)
	if err != nil {
		return DirectoryUser{}, err
	}
	defer conn.Close()
	u, found, err := find(conn, c, username)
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
		return DirectoryUser{}, fmt.Errorf("%w: %v", ErrDirectoryUnavailable, err)
	}
	defer check.Close()
	if err := check.Bind(u.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return DirectoryUser{}, fmt.Errorf("%w: %s", ErrDirectoryCredentials, bindRefusal(err))
		}
		return DirectoryUser{}, fmt.Errorf("%w: %v", ErrDirectoryUnavailable, err)
	}
	return u, nil
}
