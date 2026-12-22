package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
)

// What the middleware reads of a request's body, to name what a request that
// was refused before its handler ran was about. A body longer than this is
// not read for that: the entry has the route and the reason, and what the
// handler said if it got that far.
const auditPeek = 256 << 10

// stillAllowed is what can be done while the audit log cannot take entries
// freely: what frees room on the volume, and what cannot wait. Everything
// else that changes something is refused then. See whenTheLogCannotBeWritten.
var stillAllowed = map[string]string{
	"PUT /api/security-events/retention":       "lowering it frees room",
	"PUT /api/admission-events/retention":      "lowering it frees room",
	"PUT /api/network-topology/retention":      "lowering it frees room",
	"DELETE /api/registries/{id}":              "removes the scan results kept for it",
	"DELETE /api/discovery/profiles":           "removes what was learned",
	"POST /api/quarantine":                     "containing a pod cannot wait for a disk",
	"DELETE /api/quarantine/{namespace}/{pod}": "nor can undoing it",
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
func auditMiddleware(store *audit.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if store == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
				next.ServeHTTP(w, r)
				return
			}
			if _, reads := unauditedWrites[r.Method+" "+routePattern(r)]; reads {
				next.ServeHTTP(w, r)
				return
			}

			// The start of the body is kept so the target can be read from it
			// (a create names its subject in the body, not the URL) and the
			// handler still gets all of it.
			var body []byte
			if r.Body != nil {
				body, _ = io.ReadAll(io.LimitReader(r.Body, auditPeek+1))
				r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
			}

			detail := &auditRec{}
			r = r.WithContext(context.WithValue(r.Context(), auditKey{}, detail))
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			// A handler that panics has failed, and that is recorded too.
			defer func() {
				p := recover()
				if p != nil {
					rec.status = http.StatusInternalServerError
				}
				store.Record(auditEntry(r, routePattern(r), body, rec, detail))
				if p != nil {
					panic(p)
				}
			}()
			if err := store.Ready(); err != nil && whenTheLogCannotBeWritten(r.Method+" "+routePattern(r)) {
				writeError(rec, http.StatusInsufficientStorage, "The audit log cannot be written ("+err.Error()+"), so nothing that would be recorded in it can be done. Free space on Sentinel's data volume.")
				return
			}
			next.ServeHTTP(rec, r)
		})
	}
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
	// Why it failed, when that came from somewhere else than Sentinel.
	err error
	// How the fields are recorded, when not as the kind's are.
	schema audit.Schema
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

// target names the thing acted on; namespace is "" for what has none.
func (a *auditRec) target(namespace, name string) {
	a.namespace, a.name, a.named = namespace, name, true
}

// was is the thing as it was before the request, and now as it is after.
// Either is a value that is saved as JSON, or the tree of a manifest. A create
// has only now, a delete only was. What is secret in them is the schema's to
// keep out: see auditKinds.
func (a *auditRec) was(v any) { a.before, a.hasBefore = audit.Tree(v), true }
func (a *auditRec) now(v any) { a.after, a.hasNow = audit.Tree(v), true }

// cause is the error a request failed with, when it is one the cluster, a
// registry or a directory gave. What such an error says can quote what was
// sent to it, so the entry does not take its words: see reasonWritten.
func (a *auditRec) cause(err error) { a.err = err }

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
		// nothing either way: what it lists is what was tried.
		if spec.verb != verbTest {
			return e
		}
	}
	schema, classified := auditKinds[spec.kind]
	if !classified {
		// A kind nobody has classified is not written out value by value.
		schema = audit.Schema{}
	}
	if detail.schema != nil {
		schema = detail.schema
	}
	if spec.verb == verbChange && detail.hasBefore != detail.hasNow && rec.status < 400 {
		// It was changed, and how it stands now could not be read (or how it
		// stood before). Listing the one side as if the other were empty
		// would say every field was removed, or every field set.
		e.Objects = audit.ObjectsUnread
		return e
	}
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
// It is what the account was told, with two things taken out of it. What the
// cluster said is not taken word for word: the API server refuses a manifest
// by quoting the value it will not have, and a CEL expression by quoting the
// expression. The entry says that the cluster refused it, as what, and which
// fields. And where what the account was told quotes something the request
// itself carried, the quotation is taken out: the account knows what it
// sent, the log need not. The name of what was acted on stays, since the
// entry has it anyway. On top of this the store scrubs every reason of what
// reads like a credential: see audit.Scrub.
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
	// A body that was not read to its end may hold what is quoted.
	whole := len(body) <= auditPeek
	return quoted.ReplaceAllStringFunc(reason, func(q string) string {
		text := q[1 : len(q)-1]
		for _, k := range known {
			if text == k {
				return q
			}
		}
		escaped, _ := json.Marshal(text)
		if text == "" || whole && !bytes.Contains(body, []byte(text)) && !bytes.Contains(body, escaped[1:len(escaped)-1]) {
			return q
		}
		return q[:1] + audit.Withheld + q[len(q)-1:]
	})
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
type statusRecorder struct {
	http.ResponseWriter
	status  int
	written bool
	said    bytes.Buffer
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.written {
		s.status = code
		s.written = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	s.written = true // a body without an explicit WriteHeader is a 200
	if s.status >= 400 && s.said.Len() < 2048 {
		s.said.Write(b[:min(len(b), 2048-s.said.Len())])
	}
	return s.ResponseWriter.Write(b)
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
	// further down, and nothing of a body too long to have been read whole.
	if len(body) > 0 && len(body) <= auditPeek {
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
