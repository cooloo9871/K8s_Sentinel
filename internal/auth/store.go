package auth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type Role string

const (
	RoleAdmin  Role = "admin"
	RoleViewer Role = "viewer"
)

type User struct {
	Username string `json:"username"`
	PassHash string `json:"passHash"`
	Role     Role   `json:"role"`
	// The namespaces the account is limited to. Empty is the whole cluster,
	// which is also what every account from before this field has.
	Namespaces []string `json:"namespaces,omitempty"`
	// Set on the bootstrapped admin so admin/admin cannot be used for anything
	// but changing itself; cleared on the first successful password change.
	MustChangePassword bool   `json:"mustChangePassword,omitempty"`
	CreatedAt          string `json:"createdAt"`
	// Unix seconds of the last password change. A session signed before it is
	// no longer accepted, so resetting a password ends whoever was using it.
	PasswordChangedAt int64 `json:"passwordChangedAt,omitempty"`
	// SourceDirectory for an account that signs in through Active Directory,
	// SourceLDAP for one from the LDAP directory. It has no password here.
	// Empty is a local account.
	Source string `json:"source,omitempty"`
	// For an account from a directory: its role and namespaces were given to
	// it here, by name, and stay until they are changed here. Unset, they are
	// what its groups there gave it at its last sign-in.
	Assigned bool `json:"assigned,omitempty"`
	// Which sessions are the account's: those made while it had this value.
	// An account made again under a name that was deleted has another, and so
	// has a directory's account once its directory's settings are saved, so
	// what ended a session has ended it for good. Empty on an account from
	// before this field, whose sessions carry none either.
	Session string `json:"session,omitempty"`
}

func newSession() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("auth: no random bytes: %v", err)
	}
	return hex.EncodeToString(b)
}

// MinPasswordLength is the shortest password accepted. Short enough not to
// annoy, long enough that a length floor is meaningful.
const MinPasswordLength = 8

// ErrPasswordTooShort is returned when a new password is below the minimum.
var ErrPasswordTooShort = fmt.Errorf("password must be at least %d characters", MinPasswordLength)

const DefaultSessionTTL = 3600 // seconds

type userFile struct {
	SessionTTL int    `json:"sessionTTL,omitempty"`
	Users      []User `json:"users"`
}

type UserStore struct {
	mu         sync.RWMutex
	users      map[string]User
	sessionTTL int
	path       string
	// In-memory token blocklist: JTI → expiry time.
	// Entries are pruned lazily on RevokeToken calls.
	revokedTokens map[string]time.Time
	// How many times each directory's settings have been saved: see
	// DirectoryEpoch.
	epochs map[string]uint64
}

func NewUserStore(path string) *UserStore {
	s := &UserStore{
		path:          path,
		users:         make(map[string]User),
		sessionTTL:    DefaultSessionTTL,
		revokedTokens: make(map[string]time.Time),
	}
	s.load()
	if len(s.users) == 0 {
		s.bootstrap()
	}
	return s
}

// RevokeToken adds a JTI to the blocklist until expiry.
func (s *UserStore) RevokeToken(jti string, expiry time.Time) {
	if jti == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokedTokens[jti] = expiry
	// Prune expired entries opportunistically
	now := time.Now()
	for id, exp := range s.revokedTokens {
		if now.After(exp) {
			delete(s.revokedTokens, id)
		}
	}
}

// IsTokenRevoked returns true if the JTI has been explicitly revoked.
func (s *UserStore) IsTokenRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	exp, ok := s.revokedTokens[jti]
	return ok && time.Now().Before(exp)
}

func (s *UserStore) load() {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return
	}
	// Any other failure must not fall through to bootstrap, which would replace
	// every account with admin/admin: a file that could not be read this once
	// is not a file with no users in it.
	if err != nil {
		log.Fatalf("auth: cannot read %s: %v", s.path, err)
	}
	var f userFile
	if err := json.Unmarshal(data, &f); err != nil {
		// Unreadable for good. Keep it beside the new one rather than overwrite it.
		log.Printf("auth: %s is not valid JSON (%v); kept as %s.corrupt", s.path, err, s.path)
		_ = os.Rename(s.path, s.path+".corrupt")
		return
	}
	if f.SessionTTL > 0 {
		s.sessionTTL = f.SessionTTL
	}
	for _, u := range f.Users {
		s.users[u.Username] = u
	}
}

func (s *UserStore) GetSessionTTL() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessionTTL
}

func (s *UserStore) SetSessionTTL(seconds int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionTTL = seconds
	s.flush()
}

func (s *UserStore) flush() {
	users := make([]User, 0, len(s.users))
	for _, u := range s.users {
		users = append(users, u)
	}
	data, err := json.Marshal(userFile{SessionTTL: s.sessionTTL, Users: users})
	if err != nil {
		log.Printf("auth: flush marshal error: %v", err)
		return
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		log.Printf("auth: flush write error: %v", err)
		return
	}
	if err := os.Rename(tmp, s.path); err != nil {
		log.Printf("auth: flush rename error: %v", err)
	}
}

func (s *UserStore) bootstrap() {
	hash, _ := bcrypt.GenerateFromPassword([]byte("admin"), bcrypt.DefaultCost)
	u := User{
		Username:           "admin",
		PassHash:           string(hash),
		Role:               RoleAdmin,
		MustChangePassword: true,
		CreatedAt:          time.Now().UTC().Format(time.RFC3339),
	}
	s.users["admin"] = u
	s.flush()
	log.Println("WARNING: no users found — created default admin/admin. Change the password immediately.")
}

// dummyHash is used to perform a constant-time bcrypt comparison for unknown
// usernames, preventing timing-based username enumeration.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy"), bcrypt.DefaultCost)

func (s *UserStore) Authenticate(username, password string) (User, bool) {
	s.mu.RLock()
	u, ok := s.users[username]
	s.mu.RUnlock()
	// A directory account has no password here to check.
	if !ok || u.Source != "" {
		// Always run bcrypt to prevent timing-based username enumeration.
		bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return User{}, false
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PassHash), []byte(password)) != nil {
		return User{}, false
	}
	return u, true
}

func (s *UserStore) List() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	users := make([]User, 0, len(s.users))
	for _, u := range s.users {
		users = append(users, u)
	}
	// Map order would reshuffle the page on every load.
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	return users
}

func (s *UserStore) Create(username, password string, role Role, namespaces []string) error {
	if len(password) < MinPasswordLength {
		return ErrPasswordTooShort
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.users[username]; exists {
		return fmt.Errorf("user %q already exists", username)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	s.users[username] = User{
		Username:   username,
		PassHash:   string(hash),
		Role:       role,
		Namespaces: namespaces,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		Session:    newSession(),
	}
	s.flush()
	return nil
}

// DirectoryEpoch changes whenever that directory's settings are saved. A
// sign-in reads it before it reads the settings and gives it back with what it
// decided: decided under settings that have been replaced since, it is not
// written.
func (s *UserStore) DirectoryEpoch(source string) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.epochs[source]
}

// PutDirectoryUser records a directory's account that signed in by one of its
// groups: made on the first sign-in, and given what the groups say on every
// one. An account that was given its role by name keeps it. A local account
// of that name, or another directory's, is left alone, and false is returned;
// and so it is when the directory's settings were saved since epoch was read.
func (s *UserStore) PutDirectoryUser(source string, epoch uint64, username string, role Role, namespaces []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, exists := s.users[username]
	if epoch != s.epochs[source] || exists && u.Source != source {
		return false
	}
	if exists && u.Assigned {
		return true
	}
	if !exists {
		u = User{Username: username, Source: source, CreatedAt: time.Now().UTC().Format(time.RFC3339), Session: newSession()}
	}
	u.Role, u.Namespaces = role, namespaces
	s.users[username] = u
	s.flush()
	return true
}

// AddDirectoryUser gives a directory's account a role and namespaces by name,
// before it has ever signed in. The caller has found it in the directory.
func (s *UserStore) AddDirectoryUser(source, username string, role Role, namespaces []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.users[username]; exists {
		return fmt.Errorf("user %q already exists", username)
	}
	s.users[username] = User{
		Username:   username,
		Role:       role,
		Namespaces: namespaces,
		Source:     source,
		Assigned:   true,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		Session:    newSession(),
	}
	s.flush()
	return nil
}

// EndDirectorySessions makes every account of one directory sign in again.
// Those that came in by a group are dropped, to be decided afresh; those
// given a role by name keep it. No session made before this is good again,
// and no sign-in that was under way is written: see DirectoryEpoch.
func (s *UserStore) EndDirectorySessions(source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.epochs == nil {
		s.epochs = map[string]uint64{}
	}
	s.epochs[source]++
	for name, u := range s.users {
		if u.Source != source {
			continue
		}
		if !u.Assigned {
			delete(s.users, name)
			continue
		}
		u.Session = newSession()
		// What a version before the session identifier goes by: rolled back
		// to, it too takes no session made before this. It compares whole
		// seconds, and a session made earlier in this one is from before:
		// see SignToken for the sessions made later in it.
		u.PasswordChangedAt = time.Now().Unix() + 1
		s.users[name] = u
	}
	s.flush()
}

// SetNamespaces limits an account to the given namespaces; none is the whole
// cluster. It takes effect on the account's next request.
func (s *UserStore) SetNamespaces(username string, namespaces []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[username]
	if !ok {
		return false
	}
	u.Namespaces = namespaces
	// Set here, it is no longer what the account's groups say.
	u.Assigned = u.Source != ""
	s.users[username] = u
	s.flush()
	return true
}

// SetRole gives an account another role.
func (s *UserStore) SetRole(username string, role Role) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[username]
	if !ok {
		return false
	}
	u.Role = role
	u.Assigned = u.Source != ""
	s.users[username] = u
	s.flush()
	return true
}

func (s *UserStore) Delete(username string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[username]; !ok {
		return false
	}
	delete(s.users, username)
	s.flush()
	return true
}

func (s *UserStore) ChangePassword(username, newPassword string) error {
	if len(newPassword) < MinPasswordLength {
		return ErrPasswordTooShort
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[username]
	if !ok {
		return fmt.Errorf("user not found")
	}
	u.PassHash = string(hash)
	// Changing the password is what clears the forced-change gate.
	u.MustChangePassword = false
	u.PasswordChangedAt = time.Now().Unix()
	s.users[username] = u
	s.flush()
	return nil
}

// Get returns the account as it is now.
func (s *UserStore) Get(username string) (User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[username]
	return u, ok
}

// RequiresPasswordChange reports whether the user must change their password
// before doing anything else. Used to gate the authenticated API.
func (s *UserStore) RequiresPasswordChange(username string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.users[username].MustChangePassword
}
