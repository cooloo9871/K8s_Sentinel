package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

type contextKey string

const claimsKey contextKey = "claims"

func claimsFromCtx(r *http.Request) *auth.Claims {
	c, _ := r.Context().Value(claimsKey).(*auth.Claims)
	return c
}

// usernameFromCtx is claimsFromCtx for callers that may run without the auth
// middleware — a handler unit test, or any future public route. Empty means
// nobody is recorded, which every store treats as "leave authorship alone".
func usernameFromCtx(r *http.Request) string {
	if c := claimsFromCtx(r); c != nil {
		return c.Username
	}
	return ""
}

func authMiddleware(secret []byte, users *auth.UserStore, roles *auth.RoleStore, dir *auth.Directory) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookie, err := r.Cookie("sentinel_token")
			if err != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			claims, err := auth.ParseToken(secret, cookie.Value)
			if err != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if users.IsTokenRevoked(claims.ID) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			// The token says who signed in; what they may do now is the store's
			// to say. A deleted account, or a session from before a password
			// change, is refused, and the role is the current one.
			//
			// An account of the directory is in no file. What it may do was read
			// from its groups when it signed in, and is kept for as long as that
			// session: gone with a restart, or with a change to the directory's
			// settings, after which it signs in again.
			var u auth.User
			var ok bool
			if claims.Source == auth.SourceLDAP {
				if dir != nil {
					u, ok = dir.Session(claims.Username)
				}
			} else {
				u, ok = users.Get(claims.Username)
				ok = ok && (claims.IssuedAt == nil || claims.IssuedAt.Unix() >= u.PasswordChangedAt)
			}
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			claims.Role = u.Role
			claims.Namespaces = u.Namespaces
			// A role that is no longer there grants nothing: the account can
			// sign in and change its password, and that is all.
			if def, ok := roles.Get(u.Role); ok {
				claims.Perms = def.Permissions
			}
			ctx := context.WithValue(r.Context(), claimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func loginHandler(users *auth.UserStore, secret []byte, limiter *auth.LoginLimiter, auditStore *audit.Store, dir *auth.Directory) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		// The rate-limit check comes first, and a blocked attempt is NOT audited:
		// the earlier failures from this IP already recorded the attack, so writing
		// an audit entry per blocked request would only let an attacker flood the
		// (shared, capped) audit log and evict real admin-action evidence.
		if !limiter.Attempt(ip) {
			http.Error(w, "too many attempts, try again shortly", http.StatusTooManyRequests)
			return
		}
		// A login body is tiny; cap it so a blocked-or-not client cannot make us
		// read a huge payload into memory.
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
			// "ldap" for an account of the directory. Anything else is local.
			Source string `json:"source"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ttl := time.Duration(users.GetSessionTTL()) * time.Second
		var u auth.User
		if body.Source == auth.SourceLDAP {
			var err error
			if u, err = directorySignIn(dir, users, body.Username, body.Password, ttl); err != nil {
				status, msg := http.StatusUnauthorized, "invalid credentials"
				switch {
				case errors.Is(err, auth.ErrLDAPCredentials), errors.Is(err, auth.ErrLDAPDisabled):
				case errors.Is(err, auth.ErrLDAPNoAccess), errors.Is(err, errLocalNameTaken):
					// Said only to someone the directory has just vouched for.
					status, msg = http.StatusForbidden, err.Error()
				default:
					// The directory could not be asked. Why is for the log, not
					// for whoever is at the sign-in page.
					log.Printf("ldap: sign-in of %q: %v", body.Username, err)
					status, msg = http.StatusBadGateway, "the directory could not be reached"
				}
				recordLogin(auditStore, body.Username, ip, status, auth.SourceLDAP)
				http.Error(w, msg, status)
				return
			}
		} else {
			var ok bool
			if u, ok = users.Authenticate(body.Username, body.Password); !ok {
				recordLogin(auditStore, body.Username, ip, http.StatusUnauthorized, "")
				http.Error(w, "invalid credentials", http.StatusUnauthorized)
				return
			}
		}
		limiter.Reset(ip)
		token, err := auth.SignToken(secret, u, ttl)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "sentinel_token",
			Value:    token,
			Path:     "/",
			HttpOnly: true,
			Secure:   isSecureRequest(r),
			SameSite: http.SameSiteStrictMode,
			MaxAge:   users.GetSessionTTL(),
		})
		recordLogin(auditStore, u.Username, ip, http.StatusOK, u.Source)
		writeJSON(w, http.StatusOK, map[string]any{
			"username":           u.Username,
			"role":               u.Role,
			"namespaces":         nonNil(u.Namespaces),
			"mustChangePassword": u.MustChangePassword,
			"source":             sourceOf(u.Source),
		})
	}
}

// sourceOf names where an account is from, for the interface.
func sourceOf(source string) string {
	if source == auth.SourceLDAP {
		return auth.SourceLDAP
	}
	return "local"
}

// errLocalNameTaken refuses a directory account whose name a local account
// has. The audit log names who did a thing by that name alone, and two people
// under one name is what it must never have.
var errLocalNameTaken = errors.New("a local account has this name; ask an administrator")

func directorySignIn(dir *auth.Directory, users *auth.UserStore, username, password string, ttl time.Duration) (auth.User, error) {
	if dir == nil {
		return auth.User{}, auth.ErrLDAPDisabled
	}
	u, err := dir.Authenticate(username, password, ttl)
	if err != nil {
		return auth.User{}, err
	}
	for _, local := range users.List() {
		if strings.EqualFold(local.Username, u.Username) {
			return auth.User{}, errLocalNameTaken
		}
	}
	return u, nil
}

// authMethodsHandler tells the sign-in page, before anyone has signed in,
// whether there is a directory to sign in through. Nothing else of it is said.
func authMethodsHandler(dir *auth.Directory) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ldap": dir != nil && dir.Enabled()})
	}
}

// recordLogin logs a sign-in attempt: the account it was for, the source IP as
// the target, and the outcome as the status (200 ok, 401 wrong credentials, 429
// rate-limited). Failed attempts are the point — the log answers "who tried to
// sign in as whom, from where". The password is never recorded.
func recordLogin(store *audit.Store, username, ip string, status int, source string) {
	if store == nil {
		return
	}
	action := "Sign in"
	if source == auth.SourceLDAP {
		action = "Sign in (LDAP)"
	}
	store.Record(audit.Entry{
		User:   username,
		Action: action,
		Target: ip,
		Method: http.MethodPost,
		Path:   "/api/auth/login",
		Status: status,
	})
}

// clientIP is the source the login limiter keys on. By default it is the
// connection's remote address, which a client cannot forge. X-Forwarded-For is
// honoured only when TRUST_PROXY_HEADERS is set, because a client talking
// directly to Sentinel controls that header completely — trusting it
// unconditionally would let an attacker send a fresh fake IP per request and
// never hit the rate limit at all. Enable it only behind a proxy that
// overwrites the header.
func clientIP(r *http.Request) string {
	if trustProxyHeaders() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if i := strings.IndexByte(xff, ','); i >= 0 {
				return strings.TrimSpace(xff[:i])
			}
			return strings.TrimSpace(xff)
		}
	}
	host := r.RemoteAddr
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return host
}

func trustProxyHeaders() bool {
	return os.Getenv("TRUST_PROXY_HEADERS") == "true"
}

func getSessionTTLHandler(users *auth.UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"sessionTTL": users.GetSessionTTL()})
	}
}

func setSessionTTLHandler(users *auth.UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			SessionTTL int `json:"sessionTTL"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.SessionTTL <= 0 {
			http.Error(w, "sessionTTL must be a positive integer (seconds)", http.StatusBadRequest)
			return
		}
		users.SetSessionTTL(body.SessionTTL)
		w.WriteHeader(http.StatusNoContent)
	}
}

func logoutHandler(users *auth.UserStore, secret []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The cookie is parsed here rather than read from the request context,
		// because this route is deliberately public — so that logging out works
		// with an expired token — which means the auth middleware never ran and
		// there are no claims to read. Taking them from the context silently found
		// nothing every time, so nothing was ever revoked and a token kept working
		// for the rest of its TTL after its owner logged out.
		if c, err := r.Cookie("sentinel_token"); err == nil {
			if claims, err := auth.ParseToken(secret, c.Value); err == nil &&
				claims.ID != "" && claims.ExpiresAt != nil {
				users.RevokeToken(claims.ID, claims.ExpiresAt.Time)
			}
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "sentinel_token",
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   isSecureRequest(r),
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})
		w.WriteHeader(http.StatusNoContent)
	}
}

func meHandler(users *auth.UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims := claimsFromCtx(r)
		writeJSON(w, http.StatusOK, map[string]any{
			"username":           claims.Username,
			"role":               claims.Role,
			"permissions":        permissionsOf(claims),
			"namespaces":         nonNil(claims.Namespaces),
			"mustChangePassword": claims.Source != auth.SourceLDAP && users.RequiresPasswordChange(claims.Username),
			"source":             sourceOf(claims.Source),
		})
	}
}

// mustChangeGate blocks a user who must change their password from doing
// anything but reading /me and changing their own password. It closes the
// window in which admin/admin could be used for real work before it is changed.
func mustChangeGate(users *auth.UserStore) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := claimsFromCtx(r)
			// A directory account has no password here to change.
			if claims == nil || claims.Source == auth.SourceLDAP || !users.RequiresPasswordChange(claims.Username) {
				next.ServeHTTP(w, r)
				return
			}
			// Allowed while the change is pending: read who you are, and change
			// your own password. Path-matched rather than route-pattern-matched
			// so it does not depend on middleware ordering.
			if r.Method == http.MethodGet && r.URL.Path == "/api/auth/me" {
				next.ServeHTTP(w, r)
				return
			}
			if r.Method == http.MethodPut &&
				r.URL.Path == "/api/users/"+claims.Username+"/password" {
				next.ServeHTTP(w, r)
				return
			}
			http.Error(w, "password change required before continuing", http.StatusForbidden)
		})
	}
}

// permissionsOf spells out every area, so the interface never has to know
// what an absent one means.
func permissionsOf(c *auth.Claims) auth.Permissions {
	out := auth.Permissions{}
	for _, a := range auth.Areas {
		out[a] = auth.LevelNone
		for _, l := range []auth.Level{auth.LevelView, auth.LevelManage} {
			if c.Perms.Can(a, l) {
				out[a] = l
			}
		}
	}
	return out
}

// lastFullAdmin reports whether the account is the only one left with the admin
// role and the whole cluster. Whatever would take that from it is refused, so
// there is always an account that can manage the others.
func lastFullAdmin(users *auth.UserStore, username string) bool {
	full := func(u auth.User) bool { return u.Role == auth.RoleAdmin && len(u.Namespaces) == 0 }
	target, ok := users.Get(username)
	if !ok || !full(target) {
		return false
	}
	n := 0
	for _, u := range users.List() {
		if full(u) {
			n++
		}
	}
	return n == 1
}

const lastAdminRefusal = "this is the last account with the admin role and the whole cluster; give another account that first"

func listUsersHandler(users *auth.UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		all := users.List()
		type userResp struct {
			Username   string    `json:"username"`
			Role       auth.Role `json:"role"`
			Namespaces []string  `json:"namespaces"`
			CreatedAt  string    `json:"createdAt"`
		}
		resp := make([]userResp, 0, len(all))
		for _, u := range all {
			resp = append(resp, userResp{Username: u.Username, Role: u.Role, Namespaces: nonNil(u.Namespaces), CreatedAt: u.CreatedAt})
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func createUserHandler(users *auth.UserStore, roles *auth.RoleStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username   string    `json:"username"`
			Password   string    `json:"password"`
			Role       auth.Role `json:"role"`
			Namespaces []string  `json:"namespaces"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if body.Username == "" || body.Password == "" {
			http.Error(w, "username and password required", http.StatusBadRequest)
			return
		}
		if body.Role == "" {
			body.Role = auth.RoleViewer
		}
		if _, ok := roles.Get(body.Role); !ok {
			http.Error(w, fmt.Sprintf("there is no role named %q", body.Role), http.StatusBadRequest)
			return
		}
		namespaces, err := cleanNamespaces(body.Namespaces)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := users.Create(body.Username, body.Password, body.Role, namespaces); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}
}

// setUserNamespacesHandler limits an account to namespaces, or with none gives
// it the whole cluster back.
func setUserNamespacesHandler(users *auth.UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		username := chi.URLParam(r, "username")
		// Whoever is here has the whole cluster, and this keeps it so: there is
		// always an account left that can manage the others.
		if claimsFromCtx(r).Username == username {
			http.Error(w, "cannot limit your own account", http.StatusBadRequest)
			return
		}
		var body struct {
			Namespaces []string `json:"namespaces"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		namespaces, err := cleanNamespaces(body.Namespaces)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(namespaces) > 0 && lastFullAdmin(users, username) {
			http.Error(w, lastAdminRefusal, http.StatusConflict)
			return
		}
		if !users.SetNamespaces(username, namespaces) {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// setUserRoleHandler gives an account another role.
func setUserRoleHandler(users *auth.UserStore, roles *auth.RoleStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		username := chi.URLParam(r, "username")
		if claimsFromCtx(r).Username == username {
			http.Error(w, "cannot change your own role", http.StatusBadRequest)
			return
		}
		var body struct {
			Role auth.Role `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if _, ok := roles.Get(body.Role); !ok {
			http.Error(w, fmt.Sprintf("there is no role named %q", body.Role), http.StatusBadRequest)
			return
		}
		if body.Role != auth.RoleAdmin && lastFullAdmin(users, username) {
			http.Error(w, lastAdminRefusal, http.StatusConflict)
			return
		}
		if !users.SetRole(username, body.Role) {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func deleteUserHandler(users *auth.UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		username := chi.URLParam(r, "username")
		if claimsFromCtx(r).Username == username {
			http.Error(w, "cannot delete yourself", http.StatusBadRequest)
			return
		}
		if lastFullAdmin(users, username) {
			http.Error(w, lastAdminRefusal, http.StatusConflict)
			return
		}
		if !users.Delete(username) {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func changePasswordHandler(users *auth.UserStore, secret []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims := claimsFromCtx(r)
		username := chi.URLParam(r, "username")
		// A directory account's password is the directory's. Its name here is
		// not a local account's, and must not be taken for one of the same name.
		if claims.Source == auth.SourceLDAP && claims.Username == username {
			http.Error(w, "this account's password is kept by the directory", http.StatusBadRequest)
			return
		}
		// Another account's password is for whoever manages the accounts of the
		// whole cluster to set: anyone else could otherwise take over any account.
		if claims.Username != username && (!can(r, auth.AreaSystem, auth.LevelManage) || len(claims.Namespaces) > 0) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var body struct {
			CurrentPassword string `json:"currentPassword"`
			Password        string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Password == "" {
			http.Error(w, "password required", http.StatusBadRequest)
			return
		}
		// Changing your own password requires proving you know the current one,
		// so a hijacked session cannot silently lock the owner out. An admin
		// resetting someone else's password is a separate, audit-logged action
		// that does not need the old one. The forced first-login change skips
		// the proof too: that session was created seconds ago by typing the
		// bootstrap password, which is public knowledge anyway, so asking for
		// it again protects nothing.
		if claims.Username == username && !users.RequiresPasswordChange(username) {
			if _, ok := users.Authenticate(username, body.CurrentPassword); !ok {
				http.Error(w, "current password is incorrect", http.StatusForbidden)
				return
			}
		}
		if err := users.ChangePassword(username, body.Password); err != nil {
			status := http.StatusBadRequest
			if err.Error() == "user not found" {
				status = http.StatusNotFound
			}
			http.Error(w, err.Error(), status)
			return
		}
		// The change ends every session of that account, this one included when
		// it is the user's own, so they are given a new one.
		if claims.Username == username {
			if u, ok := users.Get(username); ok {
				ttl := users.GetSessionTTL()
				if token, err := auth.SignToken(secret, u, time.Duration(ttl)*time.Second); err == nil {
					http.SetCookie(w, &http.Cookie{
						Name: "sentinel_token", Value: token, Path: "/", HttpOnly: true,
						Secure: isSecureRequest(r), SameSite: http.SameSiteStrictMode, MaxAge: ttl,
					})
				}
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// isSecureRequest returns true when the request arrived over HTTPS —
// either directly (r.TLS != nil) or via a TLS-terminating proxy
// (X-Forwarded-Proto: https). Cookie Secure flag is only set for HTTPS
// so that HTTP access (e.g. kubectl port-forward) continues to work.
func isSecureRequest(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

// nonNil makes an empty list encode as [] and not null.
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
