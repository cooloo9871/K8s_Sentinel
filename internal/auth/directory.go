package auth

import (
	"context"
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

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// What a directory server may send in one piece. The library would take two
// gigabytes on a server's word, and the first piece is read before the
// server has shown a certificate.
func init() { ber.MaxPacketLengthBytes = 4 << 20 }

var (
	// How long a connection is given to be made, TLS and all.
	connectTimeout = 10 * time.Second
	// How long everything asked of the directories for one sign-in, or for
	// one test, is given.
	DirectoryTimeout = 20 * time.Second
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
	// Where groups are read from. Empty is the base DN.
	GroupBaseDN string `json:"groupBaseDN,omitempty"`
}

// groupBase is where the directory's groups are: no entry outside it is one.
func (c DirectoryConfig) groupBase() string {
	if c.GroupBaseDN != "" {
		return c.GroupBaseDN
	}
	return c.BaseDN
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
	// A name with both in it is a DN that was mistyped: no account name has
	// them, and a group whose cn does is mapped by its DN.
	for _, m := range c.Mappings {
		if _, err := ldap.ParseDN(strings.TrimSpace(m.Group)); err != nil && strings.Contains(m.Group, "=") && strings.Contains(m.Group, ",") {
			return fmt.Errorf("the mapping %q is neither a group's name nor a DN, so no group could match it", strings.TrimSpace(m.Group))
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
	if _, err := ldap.ParseDN(c.GroupBaseDN); err != nil {
		return errors.New("the group base DN must be a DN, such as ou=groups,dc=example,dc=com")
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
	base, baseErr := ldap.ParseDN(c.groupBase())
	for _, m := range c.Mappings {
		group := strings.TrimSpace(m.Group)
		if group == "" {
			return errors.New("every mapping needs a group")
		}
		// A group is read from under the base, so a DN that is not there is
		// no group's.
		if dn, err := ldap.ParseDN(group); err == nil && c.groupBase() != "" && baseErr == nil && !dnUnder(base, dn) {
			return fmt.Errorf("the mapping %q reads as a DN that is not under %s, so no group could match it", group, c.groupBase())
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

// lowerASCII lowers A to Z and nothing else. Two names a directory keeps
// apart can be one to Unicode's rules (K and the Kelvin sign, s and the long
// s), so whether two entries are the same is never decided by those.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func sameText(a, b string) bool { return lowerASCII(a) == lowerASCII(b) }

// sameRDN compares one step of a DN; the parts of a step with several have
// no order.
func sameRDN(a, b *ldap.RelativeDN) bool {
	if len(a.Attributes) != len(b.Attributes) {
		return false
	}
	for _, x := range a.Attributes {
		found := false
		for _, y := range b.Attributes {
			found = found || sameText(x.Type, y.Type) && sameText(x.Value, y.Value)
		}
		if !found {
			return false
		}
	}
	return true
}

// dnUnder says whether dn is base or below it.
func dnUnder(base, dn *ldap.DN) bool {
	skip := len(dn.RDNs) - len(base.RDNs)
	if skip < 0 {
		return false
	}
	for i, rdn := range base.RDNs {
		if !sameRDN(rdn, dn.RDNs[skip+i]) {
			return false
		}
	}
	return true
}

// resolve returns the first mapping whose group is among the given ones. A
// mapping written as a DN is that one group and is compared with DNs alone.
// One written as a name is compared with names alone, and is every group of
// that name under the base: that is Active Directory's, where a name is
// asked for, and byName says so. An LDAP directory's groups are known by
// their DN and nothing else.
func (c DirectoryConfig) resolve(groups []DirectoryGroup, byName bool) (DirectoryMapping, bool) {
	for _, m := range c.Mappings {
		want := strings.TrimSpace(m.Group)
		wantDN, err := ldap.ParseDN(want)
		byDN := err == nil
		for _, g := range groups {
			if byDN {
				if dn, err := ldap.ParseDN(g.DN); err == nil && sameDNs(wantDN, dn) {
					return m, true
				}
				continue
			}
			if byName && (sameText(want, g.Name) || sameText(want, g.cn())) {
				return m, true
			}
		}
	}
	return DirectoryMapping{}, false
}

// sameDNs compares two DNs as DNs: spacing and the case of A to Z are not
// part of one.
func sameDNs(a, b *ldap.DN) bool {
	return len(a.RDNs) == len(b.RDNs) && dnUnder(a, b)
}

func sameDN(a, b string) bool {
	x, errA := ldap.ParseDN(a)
	y, errB := ldap.ParseDN(b)
	return errA == nil && errB == nil && sameDNs(x, y)
}

// sameServer says whether two sets of settings reach one server one way, and
// would take the same server for it: the same host, port and kind of TLS,
// and the same certificate asked of it.
func sameServer(a, b DirectoryConfig) bool {
	x, errA := url.Parse(a.URL)
	y, errB := url.Parse(b.URL)
	if errA != nil || errB != nil {
		return false
	}
	return x.Scheme == y.Scheme && sameText(x.Hostname(), y.Hostname()) && portOf(x) == portOf(y) &&
		a.TLSServerName == b.TLSServerName && strings.TrimSpace(a.CACert) == strings.TrimSpace(b.CACert)
}

func portOf(u *url.URL) string {
	switch {
	case u.Port() != "":
		return u.Port()
	case u.Scheme == "ldaps":
		return "636"
	}
	return "389"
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
// a form does that never shows it. The saved password is the saved server's:
// for another server it is typed, or whoever may change the settings could
// have it sent wherever they like.
func (s *DirectoryStore) WithSavedPassword(c DirectoryConfig) (DirectoryConfig, error) {
	if saved := s.Get(); c.BindPassword == "" && saved.BindPassword != "" {
		if !sameServer(saved, c) {
			return c, errors.New("the bind password must be typed again for another server, CA certificate or certificate name")
		}
		c.BindPassword = saved.BindPassword
	}
	return s.Complete(c), nil
}

// Save replaces the settings. An empty bind password keeps the saved one, and
// no bind account means no password: clearing the account is how the password
// is removed, which the settings allow only while they are switched off.
func (s *DirectoryStore) Save(c DirectoryConfig) error {
	if c.BindDN == "" {
		c.BindPassword = ""
	} else {
		var err error
		if c, err = s.WithSavedPassword(c); err != nil {
			return err
		}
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
	// The account is there, and the groups it is in could not all be read. A
	// list cut short could miss the mapping that was meant to decide, so the
	// account is not let in on it. The directory answered: it is not down.
	ErrDirectoryGroups = errors.New("the account is in more groups than can be read")
	// The directory answered, and is not what the settings say it is: nobody
	// can be let in until they are corrected.
	ErrDirectorySettings = errors.New("the settings do not fit the directory")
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

// cn is the name the group's entry is known by: the cn its DN starts with.
// It is what AD's own tools show, which is not always the sAMAccountName. An
// entry can give itself further cn values; they are not its name.
func (g DirectoryGroup) cn() string {
	dn, err := ldap.ParseDN(g.DN)
	if err != nil || len(dn.RDNs) == 0 || len(dn.RDNs[0].Attributes) != 1 || !sameText(dn.RDNs[0].Attributes[0].Type, "cn") {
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
	// The settings it was found under: its password is checked under the same.
	under *DirectoryConfig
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
	dial  func(context.Context, DirectoryConfig) (ldapConn, error)
}

func NewDirectory(store *DirectoryStore) *Directory {
	return &Directory{store: store, dial: dialLDAPS}
}

// dialLDAPS opens a connection whose certificate has been checked: TLS from
// the first byte on an ldaps:// URL, StartTLS on an ldap:// one. Nothing is
// asked of the server before that, and a server that will not start TLS is
// not spoken to.
//
// Connecting, StartTLS and the handshake have connectTimeout between them,
// whatever the server does or leaves undone. After that the connection lasts
// as long as ctx does: when whoever asked has gone, or has waited as long as
// they may, it is closed under whatever is still waiting on it.
func dialLDAPS(ctx context.Context, c DirectoryConfig) (ldapConn, error) {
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
	until := time.Now().Add(connectTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(until) {
		until = d
	}
	connecting, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(connecting, "tcp", net.JoinHostPort(u.Hostname(), portOf(u)))
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	raw.SetDeadline(until)
	var conn *ldap.Conn
	if u.Scheme == "ldaps" {
		secured := tls.Client(raw, tc)
		if err := secured.HandshakeContext(connecting); err != nil {
			stop()
			raw.Close()
			return nil, err
		}
		conn = ldap.NewConn(secured, true)
		conn.Start()
	} else {
		conn = ldap.NewConn(raw, false)
		conn.Start()
		if err := conn.StartTLS(tc); err != nil {
			stop()
			conn.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	raw.SetDeadline(time.Time{})
	conn.SetTimeout(10 * time.Second)
	return heldConn{conn, stop}, nil
}

// heldConn is a connection that is closed when its context ends: see dialLDAPS.
type heldConn struct {
	*ldap.Conn
	stop func() bool
}

func (c heldConn) Close() error {
	c.stop()
	return c.Conn.Close()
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
func (d *Directory) connect(ctx context.Context, c DirectoryConfig) (ldapConn, error) {
	conn, err := d.dial(ctx, c)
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
	username, ok, err := lowered(conn, c.BaseDN, func(name string) string {
		return fmt.Sprintf("(&(objectCategory=person)(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(name))
	}, e.GetAttributeValue("sAMAccountName"), e.DN)
	if err != nil {
		return DirectoryUser{}, false, fmt.Errorf("%w: searching for the account: %s", ErrDirectoryUnavailable, said(err))
	}
	if !ok {
		return DirectoryUser{}, false, nil
	}
	u := DirectoryUser{
		Username: username,
		DN:       e.DN,
		Disabled: uac&accountDisabled != 0,
		Groups:   []DirectoryGroup{},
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
	if m, ok := c.resolve(u.Groups, true); ok {
		u.Mapped, u.Role, u.Namespaces = true, m.Role, m.Namespaces
	}
	return u, true, nil
}

// lowered is the name an account has in Sentinel: the directory's own, in
// lower case. Lower case can make one name of two that the directory keeps
// apart, so the directory is asked whose the lowered name is. Only when it is
// this same entry's is the entry an account; otherwise it would be let in as
// somebody else. byName is the filter that finds an account by its name.
func lowered(conn ldapConn, base string, byName func(string) string, name, dn string) (string, bool, error) {
	low := strings.ToLower(name)
	if low == "" || low == name {
		return low, low != "", nil
	}
	res, err := conn.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false,
		byName(low), []string{"1.1"}, nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return low, len(res.Entries) == 1 && sameDN(res.Entries[0].DN, dn), nil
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
func (d *Directory) Lookup(ctx context.Context, c DirectoryConfig, username string) (DirectoryUser, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, DirectoryTimeout)
	defer cancel()
	conn, err := d.connect(ctx, c)
	if err != nil {
		return DirectoryUser{}, false, err
	}
	defer conn.Close()
	u, found, err := d.find(conn, c, username)
	u.under = &c
	return u, found, err
}

// Settle makes of LDAP settings that are switched on the ones a sign-in is
// decided under, and refuses those nobody could be let in under. A mapping
// typed as a name becomes the DN of the one group of that name where groups
// are read from: no group of that name, or more than one, is refused, and so
// is a group base the directory does not have. The directory is asked only
// when there is such a name or a group base to look up. Active Directory's
// settings, and settings switched off, come back as they are.
func (d *Directory) Settle(ctx context.Context, c DirectoryConfig) (DirectoryConfig, error) {
	if d.store.source != SourceLDAP || !c.Enabled {
		return c, nil
	}
	ask := c.GroupBaseDN != ""
	for _, m := range c.Mappings {
		if _, err := ldap.ParseDN(m.Group); err != nil {
			ask = true
		}
	}
	if !ask {
		return c, nil
	}
	ctx, cancel := context.WithTimeout(ctx, DirectoryTimeout)
	defer cancel()
	conn, err := d.connect(ctx, c)
	if err != nil {
		return c, err
	}
	defer conn.Close()
	mappings := append([]DirectoryMapping{}, c.Mappings...)
	// What a sign-in asks first of all, so that it is refused here and not there.
	if _, err := groupsNamed(conn, c, ""); err != nil {
		return c, err
	}
	for i, m := range mappings {
		if _, err := ldap.ParseDN(m.Group); err == nil {
			continue
		}
		found, err := groupsNamed(conn, c, m.Group)
		switch {
		case err != nil:
			return c, err
		case len(found) == 0:
			return c, fmt.Errorf("%w: the mapping %q: there is no group of that name under %s", ErrDirectorySettings, m.Group, c.groupBase())
		case len(found) > 1:
			return c, fmt.Errorf("%w: the mapping %q: there are %d groups of that name under %s (%s); give the DN of the one that is meant", ErrDirectorySettings, m.Group, len(found), c.groupBase(), strings.Join(found, "; "))
		}
		mappings[i].Group = found[0]
	}
	c.Mappings = mappings
	return c, nil
}

// Find is Lookup under the saved settings: the account a name is, for a
// sign-in. A directory that is switched off has no accounts.
func (d *Directory) Find(ctx context.Context, username string) (DirectoryUser, bool, error) {
	c := d.store.Get()
	if !c.Enabled {
		return DirectoryUser{}, false, nil
	}
	return d.Lookup(ctx, c, username)
}

// Check checks the password of an account Find returned, under the settings
// it was found under. The error is ErrDirectoryCredentials or that the
// directory is unavailable; what the server said is wrapped in it for the log.
func (d *Directory) Check(ctx context.Context, u DirectoryUser, password string) error {
	// A directory answers a bind with a name and an empty password as an
	// anonymous bind, with success. It must never get that far.
	if password == "" || u.under == nil || u.DN == "" {
		return ErrDirectoryCredentials
	}
	ctx, cancel := context.WithTimeout(ctx, DirectoryTimeout)
	defer cancel()
	// The password is checked on a connection of its own, so no search was
	// ever made as the person signing in.
	check, err := d.dial(ctx, *u.under)
	if err != nil {
		return fmt.Errorf("%w: %v", d.unavailable(), err)
	}
	defer check.Close()
	err = check.Bind(u.DN, password)
	switch {
	case err == nil:
		return nil
	case ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials):
		return fmt.Errorf("%w: %s", ErrDirectoryCredentials, bindRefusal(err))
	case d.refusesAccount(err):
		return fmt.Errorf("%w: the server would not sign the account in, and did not say the password is wrong: %s", ErrDirectoryCredentials, said(err))
	}
	return fmt.Errorf("%w: %v", d.unavailable(), err)
}
