package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// stillAllowed is what can be done while the audit log cannot take entries
// freely: what frees room on the volume, and what cannot wait. Everything
// else that changes something is refused then. See whenTheLogCannotBeWritten.
var stillAllowed = map[string]string{
	"PUT /api/security-events/retention":       "lowering it frees room",
	"PUT /api/admission-events/retention":      "lowering it frees room",
	"PUT /api/network-topology/retention":      "lowering it frees room",
	"PUT /api/audit/retention":                 "it removes old days of the log itself",
	"DELETE /api/registries/{id}":              "removes the scan results kept for it",
	"DELETE /api/discovery/profiles":           "removes what was learned",
	"POST /api/quarantine":                     "containing a pod cannot wait for a disk",
	"DELETE /api/quarantine/{namespace}/{pod}": "nor can undoing it",
}

// cannotWait are the ones among them that an account may still do when it has
// written more to the log than one account may, or all accounts together have
// (see audit.Store.Reserve). The
// others are allowed on a full volume because they free room on it, which is
// no reason to let an account past its budget.
var cannotWait = map[string]bool{
	"POST /api/quarantine":                     true,
	"DELETE /api/quarantine/{namespace}/{pod}": true,
}

// whenTheLogCannotBeWritten is the one place that decides what a request that
// changes something meets when the audit log cannot take its entry: the
// volume is full or read-only, or the last write failed.
//
// The owner's decision (2026-12-22): it is refused, with the reason, until
// there is room again, so that nothing is done that is not written down.
// Signing in and out, reading, and the Audit Log page go on working; they do
// not come through here. The other choice was to carry on and record the gap:
// to make it, return false.
//
// What is stillAllowed is not refused. Its entry is written from the room the
// log keeps for that (see audit.Store.Ready); if even that cannot be written
// it is printed to Sentinel's own log and counted in the gap the Audit Log
// shows once it can be written again.
func whenTheLogCannotBeWritten(route string) (refuse bool) {
	_, allowed := stillAllowed[route]
	return !allowed
}

// auditMiddleware records every state-changing request a signed-in account
// sends. It sits in front of everything behind the session, the permission
// checks included, so an attempt a role or a namespace limit refuses is
// written down with the reason, and a new write route is covered without a
// per-handler call to remember. Reads (GET) are skipped: the log is of what
// changed, not what was looked at.
//
// What it knows by itself is who, from where, which route and how it ended.
// What was changed, field by field, is the handler's to say: see auditOf.
//
// What was done is on file before the account is told it was done: the answer
// is held until the entry is written (see statusRecorder).
//
// gated are the routes that have logGate in front of them, after their
// permission checks: on those the request is admitted there, so that an
// account that may not do the thing anyway is told that and waits for nobody.
// On any other route it is admitted here.
//
// Nothing of a request's body is read until the request is admitted. Whether
// it is, is decided from its headers alone: who sent it, whether the account
// may, how long it says its body is, how many requests the account has under
// way, and whether the log has room for its entry. A request that is refused
// costs what its headers cost, however long the body that comes after them:
// reading the start of it would open the connection's window for the rest,
// which then waits in the kernel, at the Pod's expense, until the connection
// is closed. The one exception costs nothing of that kind: a refused request
// whose whole body is declared no longer than namedFrom has it read, once it
// has been refused, so that its entry can say what it was about (which user a
// role kept an account from creating). A body that short has arrived with its
// headers; read to its end it leaves nothing behind, and it is given two
// seconds and no more.
func auditMiddleware(store *audit.Store, gated map[string]bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if store == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
				next.ServeHTTP(w, r)
				return
			}
			route := r.Method + " " + routePattern(r)
			user, session := usernameFromCtx(r), ""
			if c := claimsFromCtx(r); c != nil {
				session = c.ID
			}
			if _, reads := unauditedWrites[route]; reads {
				// Nothing to record, but it has a body, and is held to what a
				// change is: so many at once, so long, and read only when its
				// handler asks for it, which is after the account's role has
				// been looked at.
				fl := inFlight.enter(user, session)
				if fl == nil {
					writeError(w, http.StatusTooManyRequests, tooManyAtOnce)
					return
				}
				defer inFlight.leave(user, fl)
				if r.ContentLength > maxBody {
					writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("The request is larger than this takes (%d KB).", maxBody>>10))
					return
				}
				sent, length, ctx := r.Body, r.ContentLength, r.Context()
				r.Body = &lateBody{read: func() ([]byte, error) {
					body, refusal := readBody(w, ctx, sent, length, maxBody, fl)
					if refusal != nil {
						return nil, errors.New(refusal.message)
					}
					return body, nil
				}}
				next.ServeHTTP(w, r)
				return
			}

			detail := &auditRec{}
			r = r.WithContext(context.WithValue(r.Context(), auditKey{}, detail))
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			var body []byte
			var fl *flight
			sent, length, tried := r.Body, r.ContentLength, false
			// A handler that panics has failed, and that is recorded too.
			defer func() {
				p := recover()
				if _, busy := p.(turnRefused); busy {
					writeError(rec, http.StatusServiceUnavailable, stillChanging)
					p = nil
				}
				if p != nil {
					rec.status = http.StatusInternalServerError
				}
				if detail.turnOf != "" && !detail.taken && rec.status < 400 {
					unturned(route)
				}
				if body == nil && !tried && fl != nil && rec.status >= 400 && length > 0 && length <= namedFrom {
					body = shortBody(w, sent, fl)
				}
				e := auditEntry(r, routePattern(r), body, rec, detail)
				e.Reserved, e.Apart = detail.reserved, detail.apart
				store.Record(e)
				detail.left()
				if fl != nil {
					inFlight.leave(user, fl)
				}
				if p != nil {
					panic(p)
				}
				rec.release()
			}()
			// An account has a handful of changes under way at most.
			if fl = inFlight.enter(user, session); fl == nil {
				writeError(rec, http.StatusTooManyRequests, tooManyAtOnce)
				return
			}
			limit := bodyLimit(route)
			if r.ContentLength > limit {
				writeError(rec, http.StatusRequestEntityTooLarge, fmt.Sprintf("The request is larger than this takes (%d KB).", limit>>10))
				return
			}
			detail.admit = func(r *http.Request) *logRefusal {
				if err := store.Ready(); err != nil && whenTheLogCannotBeWritten(route) {
					return &logRefusal{http.StatusInsufficientStorage, "The audit log cannot be written (" + err.Error() + "), so nothing that would be recorded in it can be done. Free space on Sentinel's data volume."}
				}
				administrator := administers(r)
				detail.apart = takesAway[route] && administrator
				// Room for its entry is set aside now, so that however many
				// requests are under way at once they cannot together write
				// more than there is room for.
				room := func() *logRefusal {
					switch err := store.Reserve(user, detail.apart); {
					case errors.Is(err, audit.ErrCeiling):
						return &logRefusal{http.StatusTooManyRequests, "More changes have been made, by all accounts together, than the audit log takes in so short a time. Try again in a few minutes."}
					case errors.Is(err, audit.ErrApart):
						return &logRefusal{http.StatusTooManyRequests, "More users have been given a role or a password, on top of every other change, than the audit log takes in so short a time. Try again in a few minutes. Deleting a user, and taking from one every role that manages something, are not refused for this."}
					case err != nil:
						return &logRefusal{http.StatusTooManyRequests, "This account has made more changes than the audit log takes from one account in so short a time. Try again in a few minutes."}
					}
					detail.reserved = true
					return nil
				}
				switch {
				case detail.apart:
					// Whether it needs room is the handler's to say, once it
					// has the account's turn and knows what it takes from the
					// account: see auditRec.takes.
					detail.room = room
				case !cannotWait[route]:
					if refusal := room(); refusal != nil {
						return refusal
					}
				}
				// It is admitted, and only now is its body read: all of it, so
				// that none is left in the connection whatever becomes of the
				// request, and within a time.
				if limit > maxBody && (r.ContentLength < 0 || r.ContentLength > maxBody) && !administrator {
					leave, refusal := largeBody(r.Context())
					if refusal != nil {
						return refusal
					}
					detail.leave = append(detail.leave, leave)
				}
				read, refusal := readBody(w, r.Context(), r.Body, r.ContentLength, limit, fl)
				if refusal != nil {
					tried = true
					return refusal
				}
				body = read
				r.Body = io.NopCloser(bytes.NewReader(read))
				rank := waitsLikeAny
				if administrator {
					rank = waitsAhead
				} else if cannotWait[route] {
					rank = waitsAlways
				}
				if !detail.enter(r.Context(), route, rank) {
					return &logRefusal{http.StatusServiceUnavailable, stillChanging}
				}
				return nil
			}
			if !gated[route] {
				if refusal := detail.admit(r); refusal != nil {
					writeError(rec, refusal.status, refusal.message)
					return
				}
			}
			next.ServeHTTP(rec, r)
		})
	}
}

// How long the body of an admitted request may take to arrive. A manifest of
// the size the route takes, on a link of a few hundred kilobits a second, is
// there well within it; a request that never sends its body to the end holds
// its place for this long and no longer.
var (
	bodyWait         = 30 * time.Second
	manifestBodyWait = 2 * time.Minute
)

// How many bodies longer than maxBody are held in memory at once, by every
// account that does not manage the whole cluster: read, or being read, for a
// request that is not yet answered. A manifest that long is rare, and what it
// takes to read, compare and record one is many times its length; the next
// waits for one of these to be done, as long as a change waits for its turn.
var large = make(chan struct{}, 2)

const tooManyLarge = "Too many large requests are being carried out at once. Try again shortly."

func largeBody(ctx context.Context) (leave func(), refusal *logRefusal) {
	t := time.NewTimer(changeWait)
	defer t.Stop()
	select {
	case large <- struct{}{}:
		return func() { <-large }, nil
	case <-ctx.Done():
	case <-t.C:
	}
	return nil, &logRefusal{http.StatusServiceUnavailable, tooManyLarge}
}

// readBody reads the body of a request that has been admitted, whole, within
// the time a body may take. While it reads, the request can be given up from
// outside: see flights.ended.
func readBody(w http.ResponseWriter, ctx context.Context, sent io.ReadCloser, length, limit int64, fl *flight) ([]byte, *logRefusal) {
	if sent == nil || sent == http.NoBody || length == 0 {
		return nil, nil
	}
	wait := bodyWait
	if limit > maxBody {
		wait = manifestBodyWait
	}
	conn := http.NewResponseController(w)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	inFlight.reading(fl, func() { _ = conn.SetReadDeadline(time.Now()) })
	body, err := io.ReadAll(http.MaxBytesReader(w, sent, limit))
	inFlight.reading(fl, nil)
	var tooLong *http.MaxBytesError
	switch {
	case err == nil:
		_ = conn.SetReadDeadline(time.Time{})
		return body, nil
	case errors.As(err, &tooLong):
		return nil, &logRefusal{http.StatusRequestEntityTooLarge, fmt.Sprintf("The request is larger than this takes (%d KB).", limit>>10)}
	case errors.Is(err, os.ErrDeadlineExceeded):
		return nil, &logRefusal{http.StatusRequestTimeout, "The request's body did not arrive in time."}
	}
	return nil, &logRefusal{http.StatusBadRequest, "The request's body could not be read."}
}

// The longest body that is read of a request refused before it was admitted,
// to name what it was about: see auditMiddleware.
const namedFrom = 16 << 10

func shortBody(w http.ResponseWriter, sent io.Reader, fl *flight) []byte {
	if sent == nil {
		return nil
	}
	conn := http.NewResponseController(w)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	inFlight.reading(fl, func() { _ = conn.SetReadDeadline(time.Now()) })
	body, err := io.ReadAll(io.LimitReader(sent, namedFrom))
	inFlight.reading(fl, nil)
	if err != nil {
		return nil
	}
	return body
}

// lateBody is a body that is read, whole, when it is first asked for.
type lateBody struct {
	read func() ([]byte, error)
	data *bytes.Reader
	err  error
}

func (b *lateBody) Read(p []byte) (int, error) {
	if b.data == nil && b.err == nil {
		var data []byte
		data, b.err = b.read()
		b.data = bytes.NewReader(data)
	}
	if b.err != nil {
		return 0, b.err
	}
	return b.data.Read(p)
}

func (b *lateBody) Close() error { return nil }

// logRefusal is why a request is not carried out for the audit log's sake.
type logRefusal struct {
	status  int
	message string
}

// logGate is where a request is admitted: where it is refused if the audit
// log cannot take its entry, room for the entry is set aside, and the body is
// read. It goes last among the checks of a group of
// routes, so that the account's role and namespaces have had their say first:
// an account that may not do the thing is told so (403), whatever the state of
// the log, and waits for nobody.
func logGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := auditOf(r); a.admit != nil {
			if refusal := a.admit(r); refusal != nil {
				writeError(w, refusal.status, refusal.message)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// takesAway is how an administrator takes from an account the means to do
// harm: by deleting it, giving it another role, or setting its password. For
// an account that manages the accounts of the whole cluster these are not
// refused because all accounts together have written too much: they have room
// of their own in the log, apart from every other change (see
// audit.Store.Reserve), and what stops an account for good needs no room at
// all (see takenAway). They are recorded like any change, and refused like
// any when the volume is full.
var takesAway = map[string]bool{
	"DELETE /api/users/{username}":       true,
	"PUT /api/users/{username}/role":     true,
	"PUT /api/users/{username}/password": true,
}

// administers reports whether the account manages the accounts of the whole
// cluster.
func administers(r *http.Request) bool {
	c := claimsFromCtx(r)
	return c != nil && len(c.Namespaces) == 0 && can(r, auth.AreaSystem, auth.LevelManage)
}

const tooManyAtOnce = "This account has too many changes under way at once. Try again when they are done."

// What the body of a request that changes something may be. One that carries a
// manifest is larger than any other; a manifest the cluster would take is
// well under this.
const (
	maxBody         = 256 << 10
	maxManifestBody = 2 << 20
)

var carriesManifest = map[string]bool{kindTracing: true, kindTemplate: true, kindNetwork: true, kindAdmission: true, kindBinding: true}

func bodyLimit(route string) int64 {
	if spec, ok := auditRoutes[route]; ok && !carriesManifest[spec.kind] {
		return maxBody
	}
	return maxManifestBody
}

// thingsOf are the kinds whose things each have a turn of their own (see
// changing), and whether a thing is known by its name (true) or by an ID.
var thingsOf = map[string]bool{
	kindTracing: true, kindNetwork: true, kindAdmission: true, kindBinding: true,
	kindUser: true, kindRole: true, kindPod: true,
	kindTemplate: false, kindRegistry: false, kindAlert: false, kindSyslog: false,
}

// everyThing are the routes that change every thing of such a kind at once.
var everyThing = map[string]bool{"PUT /api/mode": true}

// turnRefused is what a handler is stopped with when its turn is not free in
// time: see auditRec.on.
type turnRefused struct{}

// unturned is told of a change that was made without its turn, which no
// handler should do.
var unturned = func(route string) { log.Printf("audit: %s changed something without taking its turn", route) }

// enter works out whose turn the request will take: the setting's that the
// route changes; or the kind's, alone when the route changes every thing of
// the kind and shared when it changes one, and then that thing's. It is not
// taken yet. The handler takes it once it has found the request well-formed,
// just before it reads what it is about to change: see on and turn. So a
// request that is refused for what it says waits for nobody.
//
// A route that is not in auditRoutes says nothing of what it changes, and
// takes a turn of its own here.
func (a *auditRec) enter(ctx context.Context, route string, rank int) bool {
	a.ctx, a.rank = ctx, rank
	spec, ok := auditRoutes[route]
	byName, things := thingsOf[spec.kind]
	switch {
	case !ok:
		return a.take(route, false)
	case spec.verb == verbTest:
	case !things:
		a.turnOf, a.alone = route, true
	case everyThing[route]:
		a.turnOf, a.alone = spec.kind, true
	default:
		a.turnOf, a.kind, a.byName = spec.kind, spec.kind, byName
	}
	return true
}

func (a *auditRec) take(key string, shared bool) bool {
	leave, ok := changing.take(a.ctx, key, shared, a.rank, changeWait)
	if ok {
		a.leave = append(a.leave, leave)
	}
	return ok
}

// on takes the request's turn, for the thing it changes. A handler says it
// before it reads the thing as it is: by naming it (target) where a thing is
// known by its name, by its ID where it is known by that. When the turn is
// not free in time the request ends here, refused.
func (a *auditRec) on(thing string) {
	if a.turnOf == "" || a.taken {
		return
	}
	if !a.take(a.turnOf, !a.alone) || !a.alone && !a.take(thingKey(a.kind, thing), false) {
		panic(turnRefused{})
	}
	a.taken = true
}

// turn is on for a request that changes a setting, or every thing of a kind.
func (a *auditRec) turn() { a.on("") }

// gatedRoutes are the routes of a router that have logGate in front of them.
func gatedRoutes(r chi.Routes) map[string]bool {
	gate := reflect.ValueOf(logGate).Pointer()
	out := map[string]bool{}
	_ = chi.Walk(r, func(method, route string, _ http.Handler, middlewares ...func(http.Handler) http.Handler) error {
		for _, m := range middlewares {
			if reflect.ValueOf(m).Pointer() == gate {
				out[method+" "+route] = true
			}
		}
		return nil
	})
	return out
}

// routePattern is the route a request was matched to, with its parameters
// unfilled, which is what an action is known by whatever the names in it.
func routePattern(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil {
		return rc.RoutePattern()
	}
	return ""
}

// auditRec is what a handler says about the request it is serving, for the
// entry the middleware writes once it has answered.
type auditRec struct {
	namespace, name   string
	before, after     any
	named             bool
	hasBefore, hasNow bool
	// It was looked for before the change and was not there: see read.
	absent bool
	// Why it failed, when that came from somewhere else than Sentinel.
	err error
	// How the fields are recorded, when not as the kind's are.
	schema audit.Schema
	// A test is about to reach out: see reachesOut.
	outbound bool
	partly   bool
	// What the request turned out to do, when not what its route says: see as.
	verb, action string
	// The resourceVersion the cluster gave the thing: see wasManifest.
	version string
	// What applies the policy from a repository and will put its own version
	// back over this change: see ownedBy.
	owner string
	// room sets room aside for the entry of an administrator's taking an
	// account away, when that needs room: see takes.
	room func() *logRefusal
	// admit is what the gate asks before the handler runs: see logGate.
	admit func(*http.Request) *logRefusal
	// Room for the entry was set aside: see audit.Store.Reserve.
	reserved bool
	// Whose turn the request takes, and whether alone; of what kind its
	// thing is and whether naming it takes the turn; whether it is taken; and
	// the turns it has, to give up. See enter and on.
	turnOf string
	alone  bool
	kind   string
	byName bool
	taken  bool
	leave  []func()
	ctx    context.Context
	// Where it waits among those that wait for the same turn: see waitsAhead.
	rank int
	// Its entry has room apart from other changes': see takesAway.
	apart bool
}

type auditKey struct{}

// auditOf is where a handler says what it acted on and what changed. Without
// the middleware in front (a handler unit test) it is a record nobody reads.
func auditOf(r *http.Request) *auditRec {
	if a, ok := r.Context().Value(auditKey{}).(*auditRec); ok {
		return a
	}
	return &auditRec{}
}

// takes is asked by the handler of what an administrator does to an account,
// once it has the account's turn: free is true for what cannot be done to the
// account again until something limited has been (see takenAway), and that
// needs no room. Anything else is refused when there is none.
func (a *auditRec) takes(free bool) *logRefusal {
	if free || a.room == nil {
		return nil
	}
	return a.room()
}

// target names the thing acted on; namespace is "" for what has none.
func (a *auditRec) target(namespace, name string) {
	a.namespace, a.name, a.named = namespace, name, true
	if a.byName {
		a.on(namespace + "/" + name)
	}
}

// was is the thing as it was before the request, and now as it is after.
// Either is a value that is saved as JSON, or the tree of a manifest. A create
// has only now, a delete only was. What is secret in them is the schema's to
// keep out: see auditKinds.
func (a *auditRec) was(v any) { a.before, a.hasBefore = audit.Tree(v), true }
func (a *auditRec) now(v any) { a.after, a.hasNow = audit.Tree(v), true }

// wasManifest and nowManifest are was and now for an object in the cluster, as
// the manifest the cluster gave. Its resourceVersion goes into the entry: after
// a change the one the change produced, of a delete the last it had.
func (a *auditRec) wasManifest(raw string) {
	a.was(audit.Manifest(raw))
	a.version = audit.ResourceVersion(raw)
}

func (a *auditRec) nowManifest(raw string) {
	a.now(audit.Manifest(raw))
	a.version = audit.ResourceVersion(raw)
}

// read gives the entry an object as the cluster has it: as it was before the
// change, or as it is after. When the cluster says, before the change, that
// there is no such object, the entry is told that too: a request that then
// succeeds has made it, whatever the route is called (see auditEntry).
func (a *auditRec) read(before bool, raw string, err error) {
	switch {
	case err == nil && before:
		a.wasManifest(raw)
	case err == nil:
		a.nowManifest(raw)
	case before && apierrors.IsNotFound(err):
		a.absent = true
	}
}

// left gives up the turns the request took, the last first.
func (a *auditRec) left() {
	for i := len(a.leave) - 1; i >= 0; i-- {
		a.leave[i]()
	}
	a.leave = nil
}

// cause is the error a request failed with, when it is one the cluster, a
// registry or a directory gave. What such an error says can quote what was
// sent to it, so the entry does not take its words: see reasonWritten.
func (a *auditRec) cause(err error) { a.err = err }

// reachesOut is what a test says just before it connects to what it tests.
// From there on it has done something whether or not it succeeds, and is
// written as that; refused before, it is a refusal like any other.
func (a *auditRec) reachesOut() { a.outbound = true }

// didPartOf is what a handler says when the request failed and had changed
// something by then: was and now are that, and the entry lists it.
func (a *auditRec) didPartOf() { a.partly = true }

// as is what a handler says when the request did something else than its
// route is named for: keep asked of a pod that was quarantined already.
func (a *auditRec) as(verb, action string) { a.verb, a.action = verb, action }

// names says the fields of was and now are names somebody chose (a policy's),
// not fields: none of them is read as a credential's.
func (a *auditRec) names() { a.schema = audit.Schema{"*": {Class: audit.Plain}} }

// auditEntry puts together what the middleware saw and what the handler said.
func auditEntry(r *http.Request, pattern string, body []byte, rec *statusRecorder, detail *auditRec) audit.Entry {
	spec, ok := auditRoutes[r.Method+" "+pattern]
	if !ok {
		// A route without a curated label still records something legible rather
		// than nothing, so a new write route is never silently unlabelled.
		spec = auditSpec{action: r.Method + " " + pattern}
	}
	if detail.action != "" {
		spec.verb, spec.action = detail.verb, detail.action
	}
	e := audit.Entry{
		User:   usernameFromCtx(r),
		Action: spec.action,
		Kind:   spec.kind,
		Verb:   spec.verb,
		Method: r.Method,
		Path:   r.URL.Path,
		Status: rec.status,
		IP:     clientIP(r),
	}
	if c := claimsFromCtx(r); c != nil {
		e.Source = c.Source
	}
	e.Namespace, e.Name = detail.namespace, detail.name
	if !detail.named {
		e.Namespace, e.Name = auditTarget(r, body)
	}
	if rec.status >= 400 {
		e.Reason = reasonWritten(rec.said.Bytes(), detail.err, body, e.Namespace, e.Name, e.User)
		// Nothing changed, so there are no changes to list. A test changes
		// nothing either way: one that reached out lists what was tried.
		if !detail.outbound && !detail.partly {
			return e
		}
		e.Outbound = detail.outbound
	} else if detail.owner != "" {
		e.Reason = detail.owner + " owns it."
	}
	schema, classified := auditKinds[spec.kind]
	if !classified {
		// A kind nobody has classified is not written out value by value.
		schema = audit.Schema{}
	}
	if detail.schema != nil {
		schema = detail.schema
	}
	if spec.verb == verbChange && detail.absent && detail.hasNow && !detail.hasBefore && rec.status < 400 {
		// An update of what was not there made it. That is a creation, and is
		// written as one, with everything it was made with: under the name of
		// an update, with nothing to compare, its content would not be in the
		// log at all.
		e.Verb = verbCreate
		e.Action = strings.Replace(e.Action, "Update", "Create", 1)
	} else if spec.verb == verbChange && detail.hasBefore != detail.hasNow && rec.status < 400 {
		// It was changed, and how it stands now could not be read (or how it
		// stood before). Listing the one side as if the other were empty
		// would say every field was removed, or every field set.
		e.Objects = audit.ObjectsUnread
		return e
	}
	if rec.status < 400 && (e.Verb == verbCreate && !detail.hasNow || e.Verb == verbDelete && !detail.hasBefore) {
		// It was made, or is gone, and what it was could not be read. The
		// entry says that, not nothing.
		e.Objects = audit.ObjectsUnread
		return e
	}
	e.ResourceVersion = detail.version
	describeChange(&e, detail, schema)
	return e
}

// describeChange fills in the fields that changed and the thing whole, before
// and after.
func describeChange(e *audit.Entry, detail *auditRec, schema audit.Schema) {
	e.Changes, e.ChangesOmitted = audit.Diff(detail.before, detail.after, schema)
	before, fits := audit.Render(detail.before, schema)
	after, fitsToo := audit.Render(detail.after, schema)
	if fits && fitsToo {
		e.Before, e.After = before, after
	} else {
		e.Objects = audit.ObjectsTooLarge
	}
	// Switching something on or off is its own thing to look for.
	if len(e.Changes) == 1 && e.Changes[0].Path == "enabled" && detail.hasBefore && detail.hasNow {
		if c := e.Changes[0]; c.After != nil && *c.After == "true" {
			e.Verb = verbEnable
		} else {
			e.Verb = verbDisable
		}
		e.Action = strings.Replace(e.Action, "Update", e.Verb, 1)
	}
}

// reasonWritten is why a request was refused or failed, as it is written down.
//
// It is what the account was told, with this taken out of it. What the
// cluster said is not taken word for word: the API server refuses a manifest
// by quoting the value it will not have, and a CEL expression by quoting the
// expression. The entry says that the cluster refused it, as what, and which
// fields. A quotation of what the request carried under the name of a
// credential (password, token, ...) is taken out. So is a quotation out of a
// manifest the request carried, when it is four characters or more: a
// manifest that cannot be read is refused by quoting the place, and the place
// can be a secret's value. Any other quotation stays: a filter that is not
// valid, the character that was expected. Words that are not quoted are never
// taken out for being in the request: whoever is refused chose the request,
// and would choose what the reason says. The
// name of what was acted on stays, since the entry has it anyway. On top of
// this the store scrubs every reason of what is shaped like a credential: see
// audit.Scrub.
func reasonWritten(said []byte, cause error, body []byte, known ...string) string {
	var status apierrors.APIStatus
	if errors.As(cause, &status) {
		st := status.Status()
		reason := "refused by the cluster"
		if st.Reason != "" {
			reason += " as " + string(st.Reason)
		}
		if st.Details != nil {
			var fields []string
			for _, c := range st.Details.Causes {
				if c.Field != "" && len(fields) < 5 {
					fields = append(fields, c.Field+" ("+string(c.Type)+")")
				}
			}
			if len(fields) > 0 {
				reason += ": " + strings.Join(fields, ", ")
			}
		}
		return reason
	}
	// A URL is cut to its host before anything else: quoted whole it would be
	// taken out whole, host and all.
	reason := audit.Scrub(refusalReason(said), true)
	isKnown := func(text string) bool {
		for _, k := range known {
			if text == k {
				return true
			}
		}
		return false
	}
	var sent any
	manifest, credentials := "", map[string]bool{}
	if json.Unmarshal(body, &sent) == nil {
		if m, ok := sent.(map[string]any); ok {
			manifest, _ = m["rawYaml"].(string)
		}
		for _, c := range credentialsIn(sent, 0, nil) {
			credentials[c] = true
		}
	}
	return quoted.ReplaceAllStringFunc(reason, func(q string) string {
		text := q[1 : len(q)-1]
		if text == "" || isKnown(text) || !credentials[text] && !(len(text) >= 4 && strings.Contains(manifest, text)) {
			return q
		}
		return q[:1] + audit.Withheld + q[len(q)-1:]
	})
}

// credentialsIn are the texts a request's body carries under the name of a
// credential, as far down as a form goes.
func credentialsIn(v any, depth int, out []string) []string {
	if depth > 4 {
		return out
	}
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if text, ok := e.(string); ok && audit.SecretKey(k) {
				out = append(out, text)
				continue
			}
			out = credentialsIn(e, depth+1, out)
		}
	case []any:
		for _, e := range t {
			out = credentialsIn(e, depth+1, out)
		}
	}
	return out
}

// What a message quotes.
var quoted = regexp.MustCompile("\"[^\"]*\"|'[^']*'|`[^`]*`")

// refusalReason is what the account was told, out of the JSON it was told in.
func refusalReason(said []byte) string {
	var m struct {
		Error string `json:"error"`
	}
	reason := strings.TrimSpace(string(said))
	if json.Unmarshal(said, &m) == nil && m.Error != "" {
		reason = m.Error
	}
	return reason
}

// statusRecorder captures the response status the audit entry records, and
// for a refusal the start of what was said.
//
// It also holds the response back until the entry is written (release), so
// that nobody is told a thing was done that the log does not yet have: a
// process killed in between has then either both or the entry alone. A
// response longer than maxHeld is not held past that, which no route that
// changes something comes near.
type statusRecorder struct {
	http.ResponseWriter
	status   int
	written  bool
	said     bytes.Buffer
	held     bytes.Buffer
	headed   bool // WriteHeader was called
	released bool
}

const maxHeld = 1 << 20

// Unwrap lets a handler set deadlines on the connection through the recorder.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusRecorder) WriteHeader(code int) {
	if !s.written {
		s.status = code
		s.written = true
	}
	s.headed = true
	if s.released {
		s.ResponseWriter.WriteHeader(code)
	}
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	s.written = true // a body without an explicit WriteHeader is a 200
	if s.status >= 400 && s.said.Len() < 2048 {
		s.said.Write(b[:min(len(b), 2048-s.said.Len())])
	}
	if !s.released && s.held.Len()+len(b) > maxHeld {
		s.release()
	}
	if s.released {
		return s.ResponseWriter.Write(b)
	}
	return s.held.Write(b)
}

// release sends what was held.
func (s *statusRecorder) release() {
	if s.released {
		return
	}
	s.released = true
	if s.headed {
		s.ResponseWriter.WriteHeader(s.status)
	}
	if s.held.Len() > 0 {
		_, _ = s.ResponseWriter.Write(s.held.Bytes())
		s.held.Reset()
	}
}

// auditTarget names what was acted on when the handler did not get as far as
// saying: the URL params when the route carries them (update/delete/mode/
// release), else the identifying fields of the body (a create names its
// subject there).
func auditTarget(r *http.Request, body []byte) (namespace, name string) {
	namespace = r.URL.Query().Get("namespace")
	if rc := chi.RouteContext(r.Context()); rc != nil {
		if ns, pod := chi.URLParamFromCtx(r.Context(), "namespace"), chi.URLParamFromCtx(r.Context(), "pod"); ns != "" && pod != "" {
			return ns, pod
		}
		for _, k := range []string{"name", "username", "id"} {
			if v := chi.URLParamFromCtx(r.Context(), k); v != "" {
				return namespace, v
			}
		}
	}
	// Body targets, best-effort: the common identifying fields across the
	// create routes. Only the top of the body is read, not what it holds
	// further down. There is a body only when the request was admitted.
	if len(body) > 0 {
		var m map[string]json.RawMessage
		if json.Unmarshal(body, &m) == nil {
			field := func(m map[string]json.RawMessage, k string) string {
				var v string
				if raw, ok := m[k]; ok && len(raw) > 0 && raw[0] == '"' {
					_ = json.Unmarshal(raw, &v)
				}
				return strings.TrimSpace(v)
			}
			if ns, pod := field(m, "namespace"), field(m, "pod"); ns != "" && pod != "" {
				return ns, pod
			}
			if namespace == "" {
				namespace = field(m, "namespace")
			}
			for _, k := range []string{"name", "username"} {
				if v := field(m, k); v != "" {
					return namespace, v
				}
			}
			var form map[string]json.RawMessage
			if json.Unmarshal(m["form"], &form) == nil && field(form, "name") != "" {
				return field(form, "namespace"), field(form, "name")
			}
			// A raw-YAML apply carries the object; name it if the manifest names itself.
			if raw := field(m, "rawYaml"); raw != "" {
				return manifestName(raw)
			}
		}
	}
	return namespace, ""
}

// manifestName reads the name and namespace out of a manifest without reading
// the manifest: the request was refused before anything did, and whoever sent
// it chose every byte. It is the first "name:" and "namespace:" indented under
// a "metadata:" at the start of a line.
func manifestName(raw string) (namespace, name string) {
	in := false
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
		case line == "metadata:":
			in = true
		case in && (line[0] == ' ' || line[0] == '\t'):
			key, value, _ := strings.Cut(trimmed, ":")
			value = strings.Trim(strings.TrimSpace(value), `"'`)
			if key == "name" && name == "" {
				name = value
			}
			if key == "namespace" && namespace == "" {
				namespace = value
			}
		case in:
			return namespace, name
		}
	}
	return namespace, name
}

func str(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}
