package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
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

func authMiddleware(secret []byte, users *auth.UserStore, roles *auth.RoleStore) func(http.Handler) http.Handler {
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
			u, ok := users.Get(claims.Username)
			if !ok || (claims.IssuedAt != nil && claims.IssuedAt.Unix() < u.PasswordChangedAt) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			// The name is now an account from somewhere else, or one made
			// after the session's was deleted, or its sessions were ended:
			// another person's, as far as the session goes.
			if claims.From != u.Source || claims.Session != u.Session {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			claims.Role = u.Role
			claims.Namespaces = u.Namespaces
			claims.Source = u.Source
			// A role that is no longer there grants nothing: the account can
			// sign in and change its password, and that is all.
			if def, ok := roles.Get(u.Role); ok {
				claims.Perms = def.Permissions
			}
			// Whoever does not administer the cluster shares so many places
			// with the others who do not: see Conn. The refusal waits a
			// moment, or a client that asks again at once keeps the server
			// busy refusing it; meanwhile its connection is the first to be
			// closed to make room.
			c := ConnOf(r.Context())
			if c != nil && !(len(u.Namespaces) == 0 && claims.Perms.Can(auth.AreaSystem, auth.LevelManage)) && !c.Ordinary() {
				select {
				case <-time.After(time.Second):
				case <-r.Context().Done():
				}
				writeError(w, http.StatusServiceUnavailable, tooManyOrdinary)
				return
			}
			if c != nil && !c.Serve(claims.Username) {
				writeError(w, http.StatusTooManyRequests, tooManyUnderWay)
				return
			}
			ctx := context.WithValue(r.Context(), claimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func loginHandler(users *auth.UserStore, roles *auth.RoleStore, directories origins, secret []byte, limiter *auth.LoginLimiter, auditStore *audit.Store) http.HandlerFunc {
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
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		action, source := "Sign in", ""
		detail := &auditRec{}
		defer detail.left()
		// Few passwords are checked at once: see signIns. One that is not
		// checked is not recorded, as one the limiter refused is not.
		entered, checked := signIns.enter(r.Context(), ip)
		if entered != signInGo {
			// No password was checked: it is not one of the address's
			// attempts.
			limiter.Forgive(ip)
			if entered == signInOne {
				http.Error(w, "a sign-in from this address is under way, try again shortly", http.StatusTooManyRequests)
				return
			}
			w.Header().Set("Retry-After", "2")
			http.Error(w, "Sentinel is busy with sign-ins, try again shortly", http.StatusServiceUnavailable)
			return
		}
		u, ok := users.Authenticate(body.Username, body.Password)
		checked()
		// A name that is a local account's is that account's alone: it is not
		// tried against a directory, where another could answer to it.
		if local, exists := users.Get(body.Username); !ok && !(exists && local.Source == "") {
			status, why, refusal := http.StatusUnauthorized, "", "invalid credentials"
			// A directory answers a bind with a name and no password with
			// success: without a password none of them is asked anything.
			if body.Password != "" {
				// Read before any directory's settings are: see directorySignIn.
				epochs := map[string]uint64{}
				for _, d := range directories {
					epochs[d.source] = users.DirectoryEpoch(d.source)
				}
				// Everything the directories are asked for this sign-in has
				// this long, and ends when the browser has gone.
				ctx, cancel := context.WithTimeout(r.Context(), auth.DirectoryTimeout)
				var o *origin
				var account *auth.DirectoryUser
				o, account, status, why = directories.choose(ctx, users, body.Username)
				switch {
				case o == nil:
				case status == http.StatusOK:
					action, source = "Sign in ("+o.name+")", o.source
					u, status, refusal = directorySignIn(ctx, users, o, account, epochs[o.source], body.Username, body.Password, detail)
				default:
					// Whose name it is could not be settled, so the attempt
					// is not recorded as an account of that directory's.
					refusal = o.unreachable()
					if why != "" {
						refusal = why
					}
				}
				cancel()
			}
			if status != http.StatusOK {
				// A directory that could not be asked is no wrong guess: it
				// is not one of the address's attempts.
				if status == http.StatusServiceUnavailable {
					limiter.Forgive(ip)
				}
				if why == "" {
					why = refusal
				}
				recordLogin(auditStore, action, source, body.Username, ip, status, why, detail)
				http.Error(w, refusal, status)
				return
			}
			ok = true
		}
		if !ok {
			recordLogin(auditStore, action, source, body.Username, ip, http.StatusUnauthorized, "invalid credentials", detail)
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}
		limiter.Reset(ip)
		def, _ := roles.Get(u.Role)
		signIns.knows(u.Username, ip, len(u.Namespaces) == 0 && def.Permissions.Can(auth.AreaSystem, auth.LevelManage))
		ttl := time.Duration(users.GetSessionTTL()) * time.Second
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
		recordLogin(auditStore, action, source, u.Username, ip, http.StatusOK, "", detail)
		takenAway.set(takenAway.password, u.Username, false)
		writeJSON(w, http.StatusOK, map[string]any{
			"username":           u.Username,
			"role":               u.Role,
			"source":             u.Source,
			"namespaces":         nonNil(u.Namespaces),
			"mustChangePassword": u.MustChangePassword,
		})
	}
}

// recordLogin logs a sign-in attempt: the account it was for, the source IP as
// the target, and the outcome as the status (200 ok, 401 wrong credentials, and
// through a directory 403 in no mapped group, 503 not reachable). Failed attempts are the point — the log answers "who tried to
// sign in as whom, from where". The password is never recorded. A sign-in
// through Active Directory can change the account, by what its groups give it
// now: detail has it as it was and as it is.
func recordLogin(store *audit.Store, action, source, username, ip string, status int, reason string, detail *auditRec) {
	defer detail.left()
	if store == nil {
		return
	}
	e := audit.Entry{
		User:   username,
		Source: source,
		Action: action,
		Kind:   kindSession,
		Verb:   verbSignIn,
		Target: ip,
		IP:     ip,
		Method: http.MethodPost,
		Path:   "/api/auth/login",
		Status: status,
		Reason: reason,
	}
	describeChange(&e, detail, auditKinds[kindSession])
	e.Verb = verbSignIn
	store.Record(e)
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
		auditOf(r).turn()
		auditOf(r).was(map[string]int{"sessionTTL": users.GetSessionTTL()})
		users.SetSessionTTL(body.SessionTTL)
		auditOf(r).now(map[string]int{"sessionTTL": users.GetSessionTTL()})
		w.WriteHeader(http.StatusNoContent)
	}
}

func logoutHandler(users *auth.UserStore, secret []byte, auditStore *audit.Store) http.HandlerFunc {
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
				ended := !users.IsTokenRevoked(claims.ID)
				users.RevokeToken(claims.ID, claims.ExpiresAt.Time)
				inFlight.ended(claims.Username, claims.ID)
				// Only a session that was still good is one that was ended.
				if auditStore != nil && ended {
					ip := clientIP(r)
					// Which kind of account it is, is not in the token.
					source := claims.Source
					if u, ok := users.Get(claims.Username); ok {
						source = u.Source
					}
					auditStore.Record(audit.Entry{
						User: claims.Username, Source: source, Action: "Sign out", Kind: kindSession, Verb: verbSignOut,
						Target: ip, IP: ip, Method: http.MethodPost, Path: "/api/auth/logout", Status: http.StatusNoContent,
					})
				}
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
			"source":             claims.Source,
			"permissions":        permissionsOf(claims),
			"namespaces":         nonNil(claims.Namespaces),
			"mustChangePassword": users.RequiresPasswordChange(claims.Username),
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
			if claims == nil || !users.RequiresPasswordChange(claims.Username) {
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
	// A local one: an account from Active Directory is nobody while the
	// directory cannot be reached.
	full := func(u auth.User) bool {
		return u.Role == auth.RoleAdmin && len(u.Namespaces) == 0 && u.Source == ""
	}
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

// anAdminIsKept is held from looking whether an account is the last such one
// until what would take that from it is done. The accounts have a turn each,
// so two administrators removing each other at the same moment wait for
// nobody; without this each would find the other still there, and both would
// go.
var anAdminIsKept sync.Mutex

const lastAdminRefusal = "this is the last account with the admin role and the whole cluster; give another account that first"

func listUsersHandler(users *auth.UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		all := users.List()
		type userResp struct {
			Username   string    `json:"username"`
			Role       auth.Role `json:"role"`
			Namespaces []string  `json:"namespaces"`
			CreatedAt  string    `json:"createdAt"`
			// "ad" for an account from Active Directory, "ldap" for one from
			// LDAP. Assigned: its role was given to it by name; unset, by one
			// of its groups.
			Source   string `json:"source"`
			Assigned bool   `json:"assigned"`
		}
		resp := make([]userResp, 0, len(all))
		for _, u := range all {
			resp = append(resp, userResp{Username: u.Username, Role: u.Role, Namespaces: nonNil(u.Namespaces), CreatedAt: u.CreatedAt, Source: u.Source, Assigned: u.Assigned})
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

// auditUser says which account a request is about, and gives the account as
// it stands to one side of the entry: was, before the change, or now, after.
// takenAway is what has been taken from each account and cannot be taken
// again until it has been given back. An administrator's deleting an account,
// taking from it every role that manages something, and setting its password
// are how an account that is misused is stopped, and they are never refused
// for the log's sake: not at the ceiling of all accounts, and not when
// administrators together have written more than they may (see takesAway),
// which other administrators can bring about. What bounds them instead is
// that each can be done to an account only once before something that is
// limited is done to it: an account is created before it is deleted, is given
// a role that manages something before that is taken from it, and signs in
// before its password is set to any purpose (nobody is signed in to an
// account that has not signed in since it was made, or since its password
// was last set). Whatever else these three routes do (give a role, take one
// that managed nothing, set a password a second time) needs room in the log
// like any change of an administrator's.
//
// It is kept in memory: after a restart each can be done once more.
var takenAway = &takenOnce{role: map[string]bool{}, password: map[string]bool{}}

type takenOnce struct {
	mu             sync.Mutex
	role, password map[string]bool
}

func (t *takenOnce) is(what map[string]bool, account string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return what[strings.ToLower(account)]
}

func (t *takenOnce) set(what map[string]bool, account string, taken bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if taken {
		what[strings.ToLower(account)] = true
	} else {
		delete(what, strings.ToLower(account))
	}
}

// manages says whether a role lets an account change anything.
func manages(roles *auth.RoleStore, role auth.Role) bool {
	def, _ := roles.Get(role)
	for _, level := range def.Permissions {
		if level == auth.LevelManage {
			return true
		}
	}
	return false
}

// refusedRoom answers a request for whose entry there is no room.
func refusedRoom(w http.ResponseWriter, refusal *logRefusal) bool {
	if refusal != nil {
		writeError(w, refusal.status, refusal.message)
	}
	return refusal != nil
}

func auditUser(r *http.Request, users *auth.UserStore, username string, side func(*auditRec, any)) {
	a := auditOf(r)
	a.target("", username)
	if u, ok := users.Get(username); ok {
		side(a, u)
	}
}

func createUserHandler(users *auth.UserStore, roles *auth.RoleStore, directories origins) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username   string    `json:"username"`
			Password   string    `json:"password"`
			Role       auth.Role `json:"role"`
			Namespaces []string  `json:"namespaces"`
			// "ad" or "ldap": an account from that directory, which has no
			// password here.
			Source string `json:"source"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		from := directories.of(body.Source)
		if body.Source != "" && from == nil {
			http.Error(w, fmt.Sprintf("there is no directory called %q", body.Source), http.StatusBadRequest)
			return
		}
		fromDirectory := from != nil
		if body.Username == "" || (body.Password == "" && !fromDirectory) {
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
		if fromDirectory {
			addDirectoryUser(w, r, users, roles, from, body.Username, body.Role, namespaces)
			return
		}
		auditOf(r).target("", body.Username)
		if !onRole(roles, body.Role, func() { err = users.Create(body.Username, body.Password, body.Role, namespaces) }) {
			http.Error(w, fmt.Sprintf("there is no role named %q", body.Role), http.StatusBadRequest)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		// Nobody has signed in to it yet: see takenAway.
		takenAway.set(takenAway.password, body.Username, true)
		auditUser(r, users, body.Username, (*auditRec).now)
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
		auditUser(r, users, username, (*auditRec).was)
		anAdminIsKept.Lock()
		defer anAdminIsKept.Unlock()
		if len(namespaces) > 0 && lastFullAdmin(users, username) {
			http.Error(w, lastAdminRefusal, http.StatusConflict)
			return
		}
		if !users.SetNamespaces(username, namespaces) {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		// Its streams were opened with the namespaces it had.
		liveStreams.ended(username, "")
		auditUser(r, users, username, (*auditRec).now)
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
		auditUser(r, users, username, (*auditRec).was)
		before, _ := users.Get(username)
		demotes := manages(roles, before.Role) && !manages(roles, body.Role)
		if refusedRoom(w, auditOf(r).takes(demotes && !takenAway.is(takenAway.role, username))) {
			return
		}
		anAdminIsKept.Lock()
		defer anAdminIsKept.Unlock()
		if body.Role != auth.RoleAdmin && lastFullAdmin(users, username) {
			http.Error(w, lastAdminRefusal, http.StatusConflict)
			return
		}
		found := false
		if !onRole(roles, body.Role, func() { found = users.SetRole(username, body.Role) }) {
			http.Error(w, fmt.Sprintf("there is no role named %q", body.Role), http.StatusBadRequest)
			return
		}
		if !found {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		// Its streams were opened with the role it had.
		liveStreams.ended(username, "")
		if demotes {
			takenAway.set(takenAway.role, username, true)
		} else if manages(roles, body.Role) {
			takenAway.set(takenAway.role, username, false)
		}
		auditUser(r, users, username, (*auditRec).now)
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
		auditUser(r, users, username, (*auditRec).was)
		anAdminIsKept.Lock()
		defer anAdminIsKept.Unlock()
		if lastFullAdmin(users, username) {
			http.Error(w, lastAdminRefusal, http.StatusConflict)
			return
		}
		if !users.Delete(username) {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		takenAway.set(takenAway.role, username, false)
		takenAway.set(takenAway.password, username, false)
		// Its sessions are over, and so is whatever they were still sending.
		inFlight.ended(username, "")
		w.WriteHeader(http.StatusNoContent)
	}
}

// How many current passwords are checked at once: see changePasswordHandler.
var proving = make(chan struct{}, 2)

// ownOrAdministered lets through a change of the account's own password, and
// of another's by whoever manages the accounts of the whole cluster: anyone
// else could otherwise take over any account.
func ownOrAdministered(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if claimsFromCtx(r).Username != chi.URLParam(r, "username") && !administers(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func changePasswordHandler(users *auth.UserStore, secret []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims := claimsFromCtx(r)
		username := chi.URLParam(r, "username")
		if refuseDirectoryAccount(w, users, username) {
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
			// The check costs a hash, so few are made at once, and it is made
			// before the account's turn is taken: one that fails holds up
			// nobody's change.
			select {
			case proving <- struct{}{}:
			case <-r.Context().Done():
				http.Error(w, "the request was given up", http.StatusServiceUnavailable)
				return
			}
			_, ok := users.Authenticate(username, body.CurrentPassword)
			<-proving
			if !ok {
				http.Error(w, "current password is incorrect", http.StatusForbidden)
				return
			}
		}
		auditUser(r, users, username, (*auditRec).was)
		if refusedRoom(w, auditOf(r).takes(!takenAway.is(takenAway.password, username))) {
			return
		}
		if err := users.ChangePassword(username, body.Password); err != nil {
			status := http.StatusBadRequest
			if err.Error() == "user not found" {
				status = http.StatusNotFound
			}
			http.Error(w, err.Error(), status)
			return
		}
		if auditOf(r).room != nil {
			takenAway.set(takenAway.password, username, true)
		}
		auditUser(r, users, username, (*auditRec).now)
		// The change ends every session of that account, and with them the
		// requests they were still sending: see flights.ended.
		inFlight.ended(username, "")
		// This one is ended too when it is the user's own, so they are given a
		// new one.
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
