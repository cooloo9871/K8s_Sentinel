package handler

import (
	"context"
	"encoding/json"
	"log"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/alert"
	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/imagesig"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/registry"
	"github.com/cooloo9871/K8s_Sentinel/internal/rsyslog"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
	"github.com/cooloo9871/K8s_Sentinel/internal/vulngate"
)

// Config holds dependencies for all handlers.
type Config struct {
	Store           *k8s.Store
	Users           *auth.UserStore
	Roles           *auth.RoleStore
	Secret          []byte
	Alerts          *alert.Store
	Dispatcher      *alert.Dispatcher
	Rsyslog         *rsyslog.Store
	RsyslogDispatch *rsyslog.Dispatcher
	AuditForward    *rsyslog.AuditForwarder
	Admission       *admission.Store
	Security        *security.Store
	Audit           *audit.Store
	Registries      *registry.Store
	RegistryScans   *registry.Scanner
	VulnGate        *vulngate.Gate
	// What is known of which running images are signed. Left out, a tree
	// has one that asks the registries entered under Registries.
	ImageSurvey imageSurvey
	// Active Directory, and where its settings are kept. Left out, a tree has
	// one that is switched off.
	Directory         Directory
	DirectorySettings *auth.DirectoryStore
	// An LDAP directory, likewise.
	LDAP         Directory
	LDAPSettings *auth.DirectoryStore
	// The token the kube-apiserver's audit webhook must send: as it was set in
	// the environment, and the file it is read from when a post arrives. With
	// neither the endpoint takes nothing.
	AuditWebhookToken     string
	AuditWebhookTokenFile string
	// Where the audit webhook says what it received and refused. Left out, it
	// is the store's.
	Ingestion *k8s.IngestionHealth
}

// New builds the HTTP handler tree.
func New(cfg Config) http.Handler {
	r := chi.NewRouter()
	// A tree built without a role store has the two built-in roles.
	if cfg.Roles == nil {
		cfg.Roles = auth.NewRoleStore("")
	}
	if cfg.ImageSurvey == nil {
		cfg.ImageSurvey = imagesig.NewSurvey(imagesig.New(imagesig.Options{Registries: func() []imagesig.Registry {
			if cfg.Registries == nil {
				return nil
			}
			return cfg.Registries.ImageSignatureRegistries()
		}}))
	}
	signed := &signedImages{store: cfg.Store, survey: cfg.ImageSurvey}
	if cfg.Registries != nil {
		signed.entered = cfg.Registries.ImageSignatureRegistries
	}
	if cfg.DirectorySettings == nil {
		cfg.DirectorySettings = auth.NewDirectoryStore("")
	}
	if cfg.Directory == nil {
		cfg.Directory = auth.NewDirectory(cfg.DirectorySettings)
	}
	if cfg.LDAPSettings == nil {
		cfg.LDAPSettings = auth.NewLDAPStore("")
	}
	if cfg.LDAP == nil {
		cfg.LDAP = auth.NewDirectory(cfg.LDAPSettings)
	}
	directories := origins{
		{auth.SourceDirectory, "Active Directory", cfg.Directory, cfg.DirectorySettings},
		{auth.SourceLDAP, "LDAP", cfg.LDAP, cfg.LDAPSettings},
	}
	// Five failed logins per source IP a minute, then a brief block; slows brute
	// force without letting an attacker lock a real user out.
	loginLimiter := auth.NewLoginLimiter(5, time.Minute)
	// Before the access logger, so the token never reaches the log.
	r.Use(liftWebhookToken)
	webhookTokens := auditWebhookTokens(cfg.AuditWebhookToken, cfg.AuditWebhookTokenFile)
	r.Use(hideWebhookTokens(webhookTokens, r))
	r.Use(unreadBodies)
	r.Use(securityHeaders)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(sameOriginWrites)

	// Outside the session auth: the caller is the kube-apiserver, which has no
	// session. It has a token instead; see auditWebhook.
	if cfg.Ingestion == nil && cfg.Store != nil {
		cfg.Ingestion = cfg.Store.Ingestion()
	}
	r.Post(webhookPath, auditWebhook(cfg.Admission, webhookTokens, cfg.Ingestion))

	// Public auth
	r.Post("/api/auth/login", loginHandler(cfg.Users, cfg.Roles, directories, cfg.Secret, loginLimiter, cfg.Audit))
	r.Post("/api/auth/logout", logoutHandler(cfg.Users, cfg.Secret, cfg.Audit))

	// The routes with logGate among their checks; filled in once they are all
	// there. See auditMiddleware.
	gated := map[string]bool{}

	// Authenticated routes
	r.Group(func(r chi.Router) {
		r.Use(authMiddleware(cfg.Secret, cfg.Users, cfg.Roles))
		// Records every state-changing request behind the session (skips GET),
		// what a role or a namespace limit refuses included.
		r.Use(auditMiddleware(cfg.Audit, gated))
		// A user who must change their password can reach only /me and their own
		// password change until they do.
		r.Use(mustChangeGate(cfg.Users))
		// No request a signed-in user sends is anywhere near this size.
		r.Use(middleware.RequestSize(4 << 20))

		view, manage := auth.LevelView, auth.LevelManage

		// Open to every signed-in account: who it is, its own password, and what
		// the forms need to offer choices. Each of these answers with what is in
		// the account's namespaces; see scope.go.
		r.Get("/api/auth/me", meHandler(cfg.Users))
		r.With(ownOrAdministered, logGate).Put("/api/users/{username}/password", changePasswordHandler(cfg.Users, cfg.Secret))
		r.Get("/api/namespaces", listNamespaces(cfg.Store))
		r.Get("/api/pods/{namespace}/{pod}/labels", bounded(getPodLabels(cfg.Store)))
		r.Post("/api/selector-preview", bounded(selectorPreview(cfg.Store)))
		r.Get("/api/cluster/cidr", getClusterCIDR(cfg.Store))

		// Tracing Policy, with the templates and the discovery it is written from.
		r.Group(func(r chi.Router) {
			r.Use(need(auth.AreaTracing, view))
			r.Get("/api/policies", bounded(listPolicies(cfg.Store)))
			r.Post("/api/policies/preview", previewPolicy)
			r.Get("/api/policies/{name}", bounded(getPolicy(cfg.Store)))
			r.Get("/api/workloads", bounded(listWorkloads(cfg.Store)))
			r.Get("/api/discovery/profiles", bounded(getDiscoveryProfiles(cfg.Store)))
			r.With(clusterWide).Get("/api/mode", getMode(cfg.Store))
			r.Group(func(r chi.Router) {
				r.Use(need(auth.AreaTracing, manage))
				r.Group(func(r chi.Router) {
					r.Use(logGate)
					r.Post("/api/policies", createPolicy(cfg.Store))
					r.Post("/api/policies/image-lock", createImageLock(cfg.Store))
					r.Put("/api/policies/{name}", updatePolicy(cfg.Store))
					r.Put("/api/policies/{name}/mode", setPolicyMode(cfg.Store))
					r.Delete("/api/policies/{name}", deletePolicy(cfg.Store))
					r.Delete("/api/discovery/profiles", clearDiscoveryProfiles(cfg.Store))
				})
				r.Group(func(r chi.Router) {
					r.Use(clusterWide, logGate)
					r.Put("/api/mode", setMode(cfg.Store))
				})
			})
		})

		// Templates, of all three kinds of policy. An account that views or
		// manages any one kind gets this far; the handlers go by the kind of
		// each template.
		r.Group(func(r chi.Router) {
			r.Use(needAny(perm{auth.AreaTracing, view}, perm{auth.AreaNetwork, view}, perm{auth.AreaAdmission, view}))
			r.Get("/api/templates", bounded(listTemplates(cfg.Store)))
			r.Group(func(r chi.Router) {
				r.Use(needAny(perm{auth.AreaTracing, manage}, perm{auth.AreaNetwork, manage}, perm{auth.AreaAdmission, manage}), clusterWide, logGate)
				r.Post("/api/templates", createTemplate(cfg.Store))
				r.Put("/api/templates/{id}", updateTemplate(cfg.Store))
				r.Delete("/api/templates/{id}", deleteTemplate(cfg.Store))
			})
		})

		// Network Policy and the topology it is read against.
		r.Group(func(r chi.Router) {
			r.Use(need(auth.AreaNetwork, view))
			// The topology is the one view an account limited to namespaces sees
			// whole: a connection has two ends, and the far one is seldom its own.
			r.Get("/api/network-topology", bounded(getNetworkTopology(cfg.Store)))
			r.Get("/api/cilium/status", getCiliumStatus(cfg.Store))
			r.Get("/api/cilium/flows/stream", liveStream(cfg.Users, cfg.Roles, streamCiliumFlows(cfg.Store)))
			r.Get("/api/cnp", bounded(listCNP(cfg.Store)))
			r.Get("/api/cnp/{name}", bounded(getCNP(cfg.Store)))
			// A policy proposed from traffic is for an account that could
			// apply it: it reads the traffic and ends in a policy.
			r.Group(func(r chi.Router) {
				r.Use(need(auth.AreaNetwork, manage))
				// Not among the bounded lists: it has a limit of its own, and
				// one long proposal must not hold up everybody's lists.
				r.Get("/api/network-policy-proposal", proposeNetworkPolicy(cfg.Store))
				r.Get("/api/network-policy-proposal/workloads", bounded(proposalWorkloads(cfg.Store)))
			})
			r.Group(func(r chi.Router) {
				r.Use(need(auth.AreaNetwork, manage), logGate)
				r.Post("/api/cnp", applyCNP(cfg.Store))
				r.Put("/api/cnp/{name}", applyCNP(cfg.Store))
				r.Delete("/api/cnp/{name}", deleteCNP(cfg.Store))
			})
		})

		// Admission policies are the cluster's, but an account limited to
		// namespaces has those marked for them; see vap_scope.go.
		r.Group(func(r chi.Router) {
			r.Use(need(auth.AreaAdmission, view))
			r.Get("/api/vap", bounded(listVAP(cfg.Store)))
			r.Get("/api/vap/{name}", bounded(getVAP(cfg.Store)))
			r.Get("/api/vap-bindings", bounded(listVAPBindings(cfg.Store)))
			r.Get("/api/vap-bindings/{name}", bounded(getVAPBinding(cfg.Store)))
			r.Group(func(r chi.Router) {
				r.Use(need(auth.AreaAdmission, manage), logGate)
				r.Post("/api/vap", applyVAP(cfg.Store, cfg.VulnGate.Refresh))
				r.Put("/api/vap/{name}", applyVAP(cfg.Store, cfg.VulnGate.Refresh))
				r.Delete("/api/vap/{name}", deleteVAP(cfg.Store))
				r.Post("/api/vap-bindings", applyVAPBinding(cfg.Store))
				r.Put("/api/vap-bindings/{name}", applyVAPBinding(cfg.Store))
				r.Delete("/api/vap-bindings/{name}", deleteVAPBinding(cfg.Store))
			})
			// Signed Images: a rule type of the same page, kept in kinds of
			// Sentinel's own; see imagesig.go.
			r.Get("/api/signed-images/policies", bounded(listImagePolicies(cfg.Store, signed)))
			r.Get("/api/signed-images/policies/{name}", bounded(getImagePolicy(cfg.Store)))
			r.Get("/api/signed-images/policies/{name}/images", bounded(signed.list))
			r.Get("/api/signed-images/bindings", bounded(listImageBindings(cfg.Store)))
			r.Get("/api/signed-images/bindings/{name}", bounded(getImageBinding(cfg.Store)))
			r.Group(func(r chi.Router) {
				r.Use(need(auth.AreaAdmission, manage), logGate)
				r.Post("/api/signed-images/policies", applyImagePolicy(cfg.Store))
				r.Put("/api/signed-images/policies/{name}", applyImagePolicy(cfg.Store))
				r.Delete("/api/signed-images/policies/{name}", deleteImagePolicy(cfg.Store))
				r.Post("/api/signed-images/bindings", applyImageBinding(cfg.Store))
				r.Put("/api/signed-images/bindings/{name}", applyImageBinding(cfg.Store))
				r.Delete("/api/signed-images/bindings/{name}", deleteImageBinding(cfg.Store))
			})
		})

		// Quarantine.
		r.Group(func(r chi.Router) {
			r.Use(need(auth.AreaQuarantine, view))
			r.Get("/api/quarantine", bounded(listQuarantined(cfg.Store)))
			r.Get("/api/quarantine/{namespace}/{pod}", keepable(cfg.Store))
			r.Group(func(r chi.Router) {
				r.Use(need(auth.AreaQuarantine, manage), logGate)
				r.Post("/api/quarantine", quarantinePod(cfg.Store))
				r.Delete("/api/quarantine/{namespace}/{pod}", releasePod(cfg.Store))
			})
		})

		// Events, and whether they are arriving.
		r.Group(func(r chi.Router) {
			r.Use(need(auth.AreaEvents, view))
			r.Get("/api/events/stream", liveStream(cfg.Users, cfg.Roles, streamTetragonEvents(cfg.Store)))
			r.Get("/api/admission-events", bounded(listAdmissionEvents(cfg.Admission)))
			r.Get("/api/admission-events/stream", liveStream(cfg.Users, cfg.Roles, streamAdmissionEvents(cfg.Admission)))
			r.Get("/api/admission-events/lost", lostAdmissionEvents(cfg.Admission))
			r.Get("/api/security-events", bounded(listSecurityEvents(cfg.Security)))
			r.Get("/api/security-events/stream", liveStream(cfg.Users, cfg.Roles, streamSecurityEvents(cfg.Security)))
			r.Get("/api/security-events/lost", lostSecurityEvents(cfg.Store))
			r.Get("/api/security-events/unrecorded", listUnrecorded(cfg.Store))
			r.Group(func(r chi.Router) {
				r.Use(clusterWide)
				r.Get("/api/tetragon/agents", getTetragonAgents(cfg.Store))
				r.Get("/api/ingestion/health", getIngestionHealth(cfg.Store))
			})
		})
		// How many events are kept and for how long: the event pages say it and
		// the settings page changes it, so either permission reads it.
		r.Group(func(r chi.Router) {
			r.Use(needAny(perm{auth.AreaEvents, view}, perm{auth.AreaSystem, view}))
			r.Get("/api/security-events/retention", getSecurityRetention(cfg.Security))
			r.Get("/api/admission-events/retention", getAdmissionRetention(cfg.Admission))
			r.Get("/api/network-topology/retention", getTopologyHistoryConfig(cfg.Store))
		})

		// Vulnerabilities, of what runs and of what a registry holds.
		r.Group(func(r chi.Router) {
			r.Use(need(auth.AreaVulnerabilities, view))
			r.Get("/api/vulnerabilities", bounded(getVulnerabilities(cfg.Store)))
			r.Get("/api/vulnerabilities/match", bounded(matchVulnerabilities(cfg.Store)))
			r.Get("/api/vulnerabilities/{namespace}/{kind}/{name}", bounded(getWorkloadVulnerabilities(cfg.Store)))
			r.Group(func(r chi.Router) {
				r.Use(clusterWide)
				r.Get("/api/registries", listRegistries(cfg.Registries, cfg.RegistryScans))
				r.Get("/api/registries/{id}/images", bounded(registryImages(cfg.Registries, cfg.RegistryScans)))
				r.Get("/api/registries/{id}/findings", bounded(registryFindings(cfg.RegistryScans)))
				r.Group(func(r chi.Router) {
					r.Use(need(auth.AreaVulnerabilities, manage), logGate)
					r.Post("/api/registries", createRegistry(cfg.Registries, cfg.RegistryScans))
					r.Post("/api/registries/test", testRegistry(cfg.Registries))
					r.Put("/api/registries/{id}", updateRegistry(cfg.Registries, cfg.RegistryScans))
					r.Delete("/api/registries/{id}", deleteRegistry(cfg.Registries, cfg.RegistryScans))
					r.Post("/api/registries/{id}/scan", scanRegistry(cfg.Registries, cfg.RegistryScans))
				})
			})
		})

		// Where events are sent. The cluster's.
		r.Group(func(r chi.Router) {
			r.Use(clusterWide, need(auth.AreaNotifications, view))
			r.Get("/api/alerts", listAlerts(cfg.Alerts, cfg.Dispatcher))
			r.Get("/api/rsyslog", listRsyslog(cfg.Rsyslog, cfg.RsyslogDispatch, cfg.AuditForward))
			r.Group(func(r chi.Router) {
				r.Use(need(auth.AreaNotifications, manage), logGate)
				r.Post("/api/alerts/test", testAlert(cfg.Dispatcher))
				r.Post("/api/alerts", createAlert(cfg.Alerts))
				r.Put("/api/alerts/{id}", updateAlert(cfg.Alerts))
				r.Delete("/api/alerts/{id}", deleteAlert(cfg.Alerts))
				r.Post("/api/rsyslog/test", testRsyslog(cfg.RsyslogDispatch))
				r.Post("/api/rsyslog", createRsyslog(cfg.Rsyslog, cfg.AuditForward))
				r.Put("/api/rsyslog/{id}", updateRsyslog(cfg.Rsyslog, cfg.AuditForward))
				r.Delete("/api/rsyslog/{id}", deleteRsyslog(cfg.Rsyslog))
			})
		})

		// Accounts, roles, the audit log and the settings. The cluster's.
		r.Group(func(r chi.Router) {
			r.Use(clusterWide, need(auth.AreaSystem, view))
			r.Get("/api/audit", listAudit(cfg.Audit))
			r.Get("/api/audit/export", exportAudit(cfg.Audit))
			r.Get("/api/audit/retention", getAuditRetention(cfg.Audit))
			r.Get("/api/users", listUsersHandler(cfg.Users))
			r.Get("/api/roles", listRolesHandler(cfg.Roles, cfg.Users))
			r.Get("/api/settings/session-ttl", getSessionTTLHandler(cfg.Users))
			r.Get("/api/settings/internal-networks", getInternalNetworks(cfg.Store))
			r.Get("/api/settings/directory", getDirectorySettings(cfg.DirectorySettings))
			r.Get("/api/settings/ldap", getDirectorySettings(cfg.LDAPSettings))
			r.Group(func(r chi.Router) {
				r.Use(need(auth.AreaSystem, manage), logGate)
				r.Post("/api/users", createUserHandler(cfg.Users, cfg.Roles, directories))
				r.Put("/api/users/{username}/namespaces", setUserNamespacesHandler(cfg.Users))
				r.Put("/api/users/{username}/role", setUserRoleHandler(cfg.Users, cfg.Roles))
				r.Delete("/api/users/{username}", deleteUserHandler(cfg.Users))
				r.Post("/api/roles", createRoleHandler(cfg.Roles))
				r.Put("/api/roles/{name}", updateRoleHandler(cfg.Roles, cfg.Users))
				r.Delete("/api/roles/{name}", deleteRoleHandler(cfg.Roles, cfg.Users, directories))
				r.Put("/api/settings/session-ttl", setSessionTTLHandler(cfg.Users))
				r.Put("/api/security-events/retention", setSecurityRetention(cfg.Security))
				r.Put("/api/admission-events/retention", setAdmissionRetention(cfg.Admission))
				r.Put("/api/network-topology/retention", setTopologyHistoryConfig(cfg.Store))
				r.Put("/api/audit/retention", setAuditRetention(cfg.Audit))
				r.Put("/api/settings/internal-networks", setInternalNetworks(cfg.Store))
				r.Put("/api/settings/directory", setDirectorySettings(cfg.DirectorySettings, cfg.Directory, cfg.Roles, cfg.Users))
				r.Post("/api/settings/directory/test", testDirectorySettings(cfg.DirectorySettings, cfg.Directory))
				r.Post("/api/settings/directory/certificate", directoryCertificate(cfg.Directory))
				r.Put("/api/settings/ldap", setDirectorySettings(cfg.LDAPSettings, cfg.LDAP, cfg.Roles, cfg.Users))
				r.Post("/api/settings/ldap/test", testDirectorySettings(cfg.LDAPSettings, cfg.LDAP))
				r.Post("/api/settings/ldap/certificate", directoryCertificate(cfg.LDAP))
			})
		})
	})
	for route := range gatedRoutes(r) {
		gated[route] = true
	}

	return r
}

// securityHeaders sets the browser-side protections on every response. The CSP
// is written for what the SPA actually is: hashed same-origin bundles
// (script-src 'self'), self-hosted woff2 fonts, React inline style attributes
// (the one 'unsafe-inline'), data: URIs for embedded images, and same-origin
// fetch/SSE. Nothing external is ever loaded, so everything else is locked to
// 'self' or off.
// sameOriginWrites refuses a state-changing request that a browser says came
// from another origin. The session cookie is SameSite=Strict, but "site" is
// wider than "origin": another port on localhost during a port-forward, or a
// sibling subdomain, is the same site and its pages would send the cookie.
// A caller that is not a browser sends neither header and is let through; it
// has no cookie to borrow.
func sameOriginWrites(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
			if site != "same-origin" && site != "none" {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		} else if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || (u.Host != r.Host && u.Host != r.Header.Get("X-Forwarded-Host")) {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Conn is the connection a request arrived on, as the server that accepted it
// knows it. Serve tells it whose request is under way, and is false when that
// account has as many under way as it may: the server never closes those to
// make room for a new connection, so there are only so many.
//
// Stream tells it that the request is an event stream, which stays under way
// until the page that shows it is closed, and is false when there are as many
// of those as there may be.
//
// Ordinary tells it that the request is of an account that does not
// administer the cluster, and is false when those accounts together have as
// many under way as they may: the rest of the places are for the health
// probes, for signing in, and for an administrator.
type Conn interface {
	Serve(account string) bool
	Stream() bool
	Ordinary() bool
}

// apiServer is whose request it is when the cluster's API server sends its
// audit events with the token it was given: no account, and not nobody.
const apiServer = "\x00kube-apiserver"

type connKey struct{}

// WithConn is for the server's http.Server.ConnContext.
func WithConn(ctx context.Context, c Conn) context.Context {
	return context.WithValue(ctx, connKey{}, c)
}

func ConnOf(ctx context.Context) Conn {
	c, _ := ctx.Value(connKey{}).(Conn)
	return c
}

const tooManyStreams = "Too many pages are open on Sentinel, by all accounts together, for another to be kept up to date as things happen. Close the pages that are not in use."

// liveStreams is the event streams that are open, by account. A stream is a
// request that stays under way, so what ends an account's sessions has to end
// its streams as well: one that was open when the account was deleted would
// go on receiving events, and holding its connection, until its page closed.
// So would one opened with a role or with namespaces the account no longer
// has. A page whose stream ends opens it again, with the session it has now.
var liveStreams = &streams{of: map[string]map[*stream]struct{}{}}

type stream struct {
	session string
	end     func()
}

type streams struct {
	mu sync.Mutex
	of map[string]map[*stream]struct{}
}

// ended ends the streams of a session, and with "" of every session of the
// account.
func (s *streams) ended(user, session string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for st := range s.of[user] {
		if session == "" || st.session == session {
			st.end()
		}
	}
}

// liveStream goes in front of an event stream's handler.
func liveStream(users *auth.UserStore, roles *auth.RoleStore, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c := ConnOf(r.Context()); c != nil && !c.Stream() {
			writeError(w, http.StatusServiceUnavailable, tooManyStreams)
			return
		}
		// The connection goes with the stream, and its place with it.
		w.Header().Set("Connection", "close")
		ctx, end := context.WithCancel(r.Context())
		defer end()
		user, st := usernameFromCtx(r), &stream{end: end}
		if c := claimsFromCtx(r); c != nil {
			st.session = c.ID
		}
		liveStreams.mu.Lock()
		if liveStreams.of[user] == nil {
			liveStreams.of[user] = map[*stream]struct{}{}
		}
		liveStreams.of[user][st] = struct{}{}
		liveStreams.mu.Unlock()
		defer func() {
			liveStreams.mu.Lock()
			if delete(liveStreams.of[user], st); len(liveStreams.of[user]) == 0 {
				delete(liveStreams.of, user)
			}
			liveStreams.mu.Unlock()
		}()
		// The session was found good before the stream was listed here. If
		// it ended in between, nothing has ended the stream: so look again.
		// The same for what its role grants, which may have been changed.
		if c := claimsFromCtx(r); c != nil {
			if !stillAs(users, c) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if def, ok := roles.Get(c.Role); !ok || !maps.Equal(def.Permissions, c.Perms) {
				writeError(w, http.StatusForbidden, "this account's role was changed: ask again")
				return
			}
		}
		next(w, r.WithContext(ctx))
	}
}

// stillAs says whether a session is still good, for the same role and
// namespaces as when its request was let in.
func stillAs(users *auth.UserStore, c *auth.Claims) bool {
	u, ok := users.Get(c.Username)
	return ok && !users.IsTokenRevoked(c.ID) && !(c.IssuedAt != nil && c.IssuedAt.Unix() < u.PasswordChangedAt) &&
		u.Role == c.Role && slices.Equal(u.Namespaces, c.Namespaces)
}

const tooManyOrdinary = "Sentinel has as many requests under way as it serves at once. Try again shortly."

const tooManyUnderWay = "This account has too many requests under way at once. Close the pages that are not in use, or try again shortly."

// unreadBodies gives what is left of a request's body, once the request has
// been answered, two seconds to arrive. The server reads the rest of a short
// body before it sends the answer, to keep the connection for the next
// request, and without this it waits for a body that is never sent for as
// long as the connection stays open: the answer is not sent, and the
// connection is held, by anyone, signed in or not.
func unreadBodies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		if r.ContentLength != 0 && r.Method != http.MethodGet && r.Method != http.MethodHead {
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Second))
		}
	})
}

// SecurityHeaders is exported for the server, which also puts it in front of
// the SPA: a Content-Security-Policy protects the document it arrives with, so
// one sent only with API responses protected nothing.
func SecurityHeaders(next http.Handler) http.Handler { return securityHeaders(next) }

func securityHeaders(next http.Handler) http.Handler {
	csp := strings.Join([]string{
		"default-src 'self'",
		"script-src 'self'",
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self'",
		"object-src 'none'",
		"frame-ancestors 'none'",
		"base-uri 'self'",
		"form-action 'self'",
	}, "; ")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", csp)
		next.ServeHTTP(w, r)
	})
}

// webhookPath is the audit webhook route; a token may ride as one extra path
// segment.
const webhookPath = "/api/admission-events/webhook"

// liftWebhookToken moves a token sent as the webhook URL's last path segment
// into a header and rewrites the path to the plain route. In the URL because
// that is the one place a kubeconfig can reliably carry a secret to a plain-
// HTTP server — client-go silently refuses to send bearer tokens over http.
// Lifted before the access logger so the secret never reaches the log, and
// before routing so one route serves both spellings.
func liftWebhookToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Everything after the base path is the token, slashes included — a
		// base64 token carries them, and refusing those turned each delivery
		// into a 404 with the secret printed in the access log on every retry.
		// A URL that ends in the slash has an empty one, and is refused as
		// that rather than not found.
		if seg, ok := strings.CutPrefix(r.URL.Path, webhookPath+"/"); ok {
			if seg != "" {
				r.Header.Set("X-Audit-Webhook-Token", seg)
			}
			r.URL.Path = webhookPath
			r.URL.RawPath = ""
			// The access logger prints the raw RequestURI, not the parsed path —
			// left alone, it would print the token this rewrite exists to hide.
			r.RequestURI = webhookPath
			if r.URL.RawQuery != "" {
				r.RequestURI += "?" + r.URL.RawQuery
			}
		}
		next.ServeHTTP(w, r)
	})
}

// hideWebhookTokens keeps the audit webhook's token out of the access log
// where liftWebhookToken does not find it: in an address mistyped before the
// token, which is not this route and would be printed whole at every try of
// the API server, and in a query. The logger prints RequestURI; nothing is
// routed by it.
func hideWebhookTokens(tokens func() []string, routes chi.Routes) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			switch {
			case path == webhookPath:
				// Nothing is read from this route's query, and a token is the
				// likeliest thing to have been put there.
				r.RequestURI = webhookPath
			case (strings.HasPrefix(strings.ToLower(path), "/api/") || r.Method != http.MethodGet && r.Method != http.MethodHead) &&
				!routes.Match(chi.NewRouteContext(), r.Method, path):
				// No route of the API: what the sender got wrong shows in the
				// first parts of the path, and the rest may be a token that
				// is not the one known here, or most of it.
				r.RequestURI = unroutedPath(path)
				fallthrough
			default:
				for _, token := range tokens() {
					r.RequestURI = hideToken(r.RequestURI, token)
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// unroutedPath is as much of a path that is no route as the access log
// prints: its first three parts as long as they are plain words, as the parts
// of a route are and a token is not, and nothing of a query.
func unroutedPath(path string) string {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	kept := ""
	for i, part := range parts {
		if i == 3 || !plainWord(part) {
			return kept + "/…"
		}
		kept += "/" + part
	}
	return kept
}

func plainWord(s string) bool {
	if s == "" || len(s) > 24 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '-' {
			return false
		}
	}
	return true
}

func hideToken(uri, token string) string {
	const hidden = "<token>"
	for _, spelt := range []string{token, url.PathEscape(token), url.QueryEscape(token)} {
		uri = strings.ReplaceAll(uri, spelt, hidden)
	}
	// Escaped in some other way: printed unescaped then.
	if plain, err := url.PathUnescape(uri); err == nil && strings.Contains(plain, token) {
		uri = strings.ReplaceAll(plain, token, hidden)
	}
	return uri
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("writeJSON encode error: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
