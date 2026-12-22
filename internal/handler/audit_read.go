package handler

import (
	"context"
	"encoding/csv"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// auditList is what the Audit Log page is given: a page of entries, where the
// next one starts, what the filters offer, and how much room the log takes
// and has.
type auditList struct {
	audit.Page
	Accounts []string    `json:"accounts"`
	Kinds    []string    `json:"kinds"`
	Verbs    []string    `json:"verbs"`
	Usage    audit.Usage `json:"usage"`
}

// auditQuery reads what a list or an export is asked for. Times are instants
// (RFC 3339); the page turns what was typed, which is Taipei time, into them.
func auditQuery(r *http.Request) audit.Query {
	v := r.URL.Query()
	q := audit.Query{
		Users: v["user"], Kinds: v["kind"], Verbs: v["verb"], Namespaces: v["namespace"],
		Result: v.Get("result"), Search: v.Get("q"), Cursor: v.Get("cursor"),
	}
	q.Limit, _ = strconv.Atoi(v.Get("limit"))
	q.From, _ = time.Parse(time.RFC3339, v.Get("from"))
	q.To, _ = time.Parse(time.RFC3339, v.Get("to"))
	return q
}

// The log is as long as it is, and reading it costs what it costs: a file
// held open, a core kept busy, a response kept in memory until it is taken.
// So only so many requests read it at once, of one account and of all, and a
// response that is not being taken is given up. Some of the places are kept
// for accounts that manage the system: accounts that may only read cannot
// take every place and leave an administrator none.
const (
	// A page or one entry: answered within seconds (see audit.Page).
	auditReaders, auditReadersEach, auditReadersKept = 16, 4, 4
	// An export, which reads the log to its end.
	auditExports, auditExportsEach, auditExportsKept = 4, 1, 1
	// How long an export may run at all.
	auditExportTime = 15 * time.Minute
)

// How long a reader may take nothing of a response before it is dropped.
var auditWriteWait = 30 * time.Second

// readers counts the requests reading the log at once.
type readers struct {
	mu          sync.Mutex
	all         int
	by          map[string]int
	max, maxOne int
	// How many of max are for accounts that manage the system only.
	kept int
}

func newReaders(max, maxOne, kept int) *readers {
	return &readers{by: map[string]int{}, max: max, maxOne: maxOne, kept: kept}
}

// enter lets a request of an account in, or refuses it (429) and says false.
// What it returns is to be called when the request is over.
func (l *readers) enter(w http.ResponseWriter, r *http.Request, what string) (leave func(), ok bool) {
	user := usernameFromCtx(r)
	l.mu.Lock()
	defer l.mu.Unlock()
	max := l.max
	if !can(r, auth.AreaSystem, auth.LevelManage) {
		max -= l.kept
	}
	if l.all >= max || l.by[user] >= l.maxOne {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, "Too many "+what+" of the audit log are running at once. Try again when one has finished.")
		return nil, false
	}
	l.all++
	l.by[user]++
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.all--
		if l.by[user]--; l.by[user] <= 0 {
			delete(l.by, user)
		}
	}, true
}

// takenWithin gives a response so long to be taken by whoever asked for it,
// from now: a write that waits longer fails, and the connection is closed.
// Without it a reader that stops reading holds what the response holds for as
// long as it likes.
func takenWithin(w http.ResponseWriter, d time.Duration) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d))
}

// taken ends what takenWithin began. What is left of the response is sent,
// within the time; when it was taken the limit comes off, since the
// connection may serve other requests after this one. When it was not, the
// limit stays and the connection is closed by it.
func taken(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	if rc.Flush() == nil {
		_ = rc.SetWriteDeadline(time.Time{})
	}
}

// listAudit returns the admin action log, newest first, a page at a time.
// Admin-only, and a GET, so the audit middleware does not record the reading
// of it. Entries in the list are without what they changed; ?id= answers with
// one entry in full.
func listAudit(store *audit.Store) http.HandlerFunc {
	kinds, verbs := auditFacets()
	reading := newReaders(auditReaders, auditReadersEach, auditReadersKept)
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeJSON(w, http.StatusOK, auditList{Page: audit.Page{Entries: []audit.Entry{}}})
			return
		}
		leave, ok := reading.enter(w, r, "readings")
		if !ok {
			return
		}
		defer leave()
		takenWithin(w, auditWriteWait)
		defer taken(w)
		if id := r.URL.Query().Get("id"); id != "" {
			e, found := store.Get(id)
			if !found {
				writeError(w, http.StatusNotFound, "no such entry")
				return
			}
			writeJSON(w, http.StatusOK, e)
			return
		}
		writeJSON(w, http.StatusOK, auditList{
			Page: store.Page(r.Context(), auditQuery(r)), Accounts: store.Accounts(), Kinds: kinds, Verbs: verbs, Usage: store.Usage(),
		})
	}
}

// auditFacets are the kinds and the actions a list can be filtered by: every
// one an entry can have.
func auditFacets() (kinds, verbs []string) {
	k, v := map[string]bool{kindSession: true, audit.KindLog: true}, map[string]bool{verbSignIn: true, verbSignOut: true, verbEnable: true, verbDisable: true}
	for _, spec := range auditRoutes {
		k[spec.kind], v[spec.verb] = true, true
	}
	for name := range k {
		kinds = append(kinds, name)
	}
	for name := range v {
		verbs = append(verbs, name)
	}
	sort.Strings(kinds)
	sort.Strings(verbs)
	return kinds, verbs
}

// DescribeOldAuditEntry gives an entry written before v0.96 the kind and the
// action it did not carry, from the words it has always been labelled with,
// so that it is found by them like any other.
func DescribeOldAuditEntry(e *audit.Entry) {
	switch e.Action {
	case "Sign in":
		e.Kind, e.Verb = kindSession, verbSignIn
		if e.IP == "" {
			e.IP = e.Target
		}
		return
	case "Sign out":
		e.Kind, e.Verb = kindSession, verbSignOut
		return
	}
	for _, spec := range auditRoutes {
		if spec.action == e.Action {
			e.Kind, e.Verb = spec.kind, spec.verb
			// Such an entry has what it was about as its target only.
			if ns, name, ok := strings.Cut(e.Target, "/"); ok {
				e.Namespace, e.Name = ns, name
			} else {
				e.Name = e.Target
			}
			return
		}
	}
}

// Every time the product shows is Taipei time, which has no summer time.
var taipei = time.FixedZone("Asia/Taipei", 8*60*60)

var auditCSVHeader = []string{
	"Time", "User", "Account", "From", "Action", "Kind", "Namespace", "Name", "Result", "Reason",
	"Times", "Until", "Field", "Before", "After", "More changes", "Method", "Path", "Entry", "Resource version",
}

// exportAudit writes the entries a list would show, all of them, as CSV: one
// row for each field an action changed, so a spreadsheet can be filtered by
// field, with what the action was repeated on each. It is written as it is
// read, so its length is not a matter of memory.
//
// One account has one export running, and all of them a few: see readers. It
// stops when whoever asked goes away or stops reading, and after
// auditExportTime at the latest.
func exportAudit(store *audit.Store) http.HandlerFunc {
	exporting := newReaders(auditExports, auditExportsEach, auditExportsKept)
	return func(w http.ResponseWriter, r *http.Request) {
		leave, ok := exporting.enter(w, r, "exports")
		if !ok {
			return
		}
		defer leave()
		// The page asks first whether an export would be let in, so that it
		// can say why not instead of saving the refusal as a file.
		if r.URL.Query().Get("check") != "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), auditExportTime)
		defer cancel()
		takenWithin(w, auditWriteWait)
		defer taken(w)
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="audit-log.csv"`)
		// A mark so a spreadsheet reads it as UTF-8.
		_, _ = w.Write([]byte("\ufeff"))
		out := csv.NewWriter(w)
		out.UseCRLF = true
		_ = out.Write(auditCSVHeader)
		if store == nil {
			out.Flush()
			return
		}
		rows := 0
		store.Each(ctx, auditQuery(r), func(e audit.Entry) bool {
			// So long from this write, not from the last: a search can read
			// for a while between two entries it finds.
			takenWithin(w, auditWriteWait)
			for _, row := range auditCSVRows(e) {
				for i, v := range row {
					row[i] = csvSafe(v)
				}
				if out.Write(row) != nil {
					return false
				}
			}
			if rows++; rows%1000 == 0 {
				out.Flush()
			}
			return ctx.Err() == nil && out.Error() == nil
		})
		takenWithin(w, auditWriteWait)
		out.Flush()
	}
}

// csvSafe keeps a spreadsheet from running a value as a formula: one that
// starts like one is given a leading apostrophe. Some of these values, the
// name on a failed sign-in for one, are typed by whoever is knocking.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func auditCSVRows(e audit.Entry) [][]string {
	account := "Local"
	if e.Source == "ad" {
		account = "Active Directory"
	}
	local := func(at string) string {
		t, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return at
		}
		return t.In(taipei).Format("2006/01/02 15:04:05")
	}
	times := ""
	if e.Count > 0 {
		times = strconv.Itoa(e.Count)
	}
	more := ""
	if e.ChangesOmitted > 0 {
		more = strconv.Itoa(e.ChangesOmitted)
	}
	head := []string{local(e.Time), e.User, account, e.IP, e.Action, e.Kind, e.Namespace, e.Name, auditResult(e.Status), e.Reason, times, local(e.Until)}
	tail := []string{more, e.Method, e.Path, e.ID, e.ResourceVersion}
	row := func(field, before, after string) []string {
		return append(append(append([]string{}, head...), field, before, after), tail...)
	}
	if len(e.Changes) == 0 {
		return [][]string{row("", "", "")}
	}
	rows := make([][]string, 0, len(e.Changes))
	for _, c := range e.Changes {
		before, after := "", ""
		if c.Before != nil {
			before = *c.Before
		}
		if c.After != nil {
			after = *c.After
		}
		// A secret says only what happened to it.
		if c.Secret != "" {
			after = strings.TrimSpace(after + " (secret " + c.Secret + ")")
		}
		rows = append(rows, row(c.Path, before, after))
	}
	return rows
}

// auditResult is how a request ended, in the words the page uses.
func auditResult(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "Success"
	case status == 400:
		return "Rejected"
	case status == 401:
		return "Unauthorized"
	case status == 403:
		return "Denied"
	case status == 404:
		return "Not found"
	case status == 409:
		return "Conflict"
	case status == 429:
		return "Rate limited"
	case status == 507:
		return "Not recorded"
	case status >= 500:
		return "Error"
	}
	return "Failed"
}
