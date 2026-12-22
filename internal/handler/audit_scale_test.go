package handler

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
)

// A log of AUDIT_SCALE entries (a million, say) is written to AUDIT_SCALE_DIR
// (kept, and read again if it is there) and what the Audit Log page asks of
// it is timed:
//
//	AUDIT_SCALE=1000000 AUDIT_SCALE_DIR=/var/tmp/audit-scale go test ./internal/handler -run TestAuditAtScale -v -timeout 1h
func TestAuditAtScale(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("AUDIT_SCALE"))
	if n == 0 {
		t.Skip("AUDIT_SCALE is not set")
	}
	dir := os.Getenv("AUDIT_SCALE_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	path := filepath.Join(dir, "audit.json")
	// Two years of it, to now.
	now := time.Now().UTC()
	step := 2 * 365 * 24 * time.Hour / time.Duration(n)
	at := now.Add(-step * time.Duration(n))
	str := func(s string) *string { return &s }

	if _, err := os.Stat(filepath.Join(dir, "audit")); err != nil {
		store := audit.NewStoreWith(path, audit.Options{NoSync: true, Now: func() time.Time { return at }})
		object := strings.Repeat("    - toPorts: [{port: \"8080\", protocol: TCP}]\n", 24)
		started := time.Now()
		for i := 0; i < n; i++ {
			at = at.Add(step)
			who := fmt.Sprintf("user-%03d", i%200)
			ip := fmt.Sprintf("10.%d.%d.%d", i%7, i%251, i%253)
			switch {
			case i%10 < 6: // a change, with the fields and the thing whole
				name := fmt.Sprintf("policy-%06d", i%50000)
				store.Record(audit.Entry{
					User: who, Action: "Update network policy", Target: "ns-" + strconv.Itoa(i%300) + "/" + name, Method: "PUT", Path: "/api/cnp/" + name, Status: 204, IP: ip,
					Kind: "Network policy", Verb: "Change", Namespace: "ns-" + strconv.Itoa(i%300), Name: name,
					Changes: []audit.Change{
						{Path: "spec.ingress[0].toPorts[0].ports[0].port", Before: str("80"), After: str(strconv.Itoa(8000 + i%1000))},
						{Path: "spec.ingress[0].fromEndpoints[0].matchLabels.app", Before: str("web"), After: str("web-" + strconv.Itoa(i%97))},
						{Path: "metadata.labels.revision", Before: str(strconv.Itoa(i)), After: str(strconv.Itoa(i + 1))},
					},
					Before: "name: " + name + "\nrevision: " + strconv.Itoa(i) + "\n" + object, After: "name: " + name + "\nrevision: " + strconv.Itoa(i+1) + "\n" + object, Objects: audit.ObjectsKept,
				})
			case i%10 < 8: // a sign-in
				store.Record(audit.Entry{User: who, Action: "Sign in", Target: ip, Method: "POST", Path: "/api/auth/login", Status: 204, IP: ip, Kind: kindSession, Verb: verbSignIn})
			case i%10 < 9: // a setting
				store.Record(audit.Entry{
					User: who, Action: "Set session timeout", Method: "PUT", Path: "/api/settings/session-ttl", Status: 204, IP: ip, Kind: "Session timeout", Verb: "Change",
					Changes: []audit.Change{{Path: "sessionTTL", Before: str(strconv.Itoa(i)), After: str(strconv.Itoa(i + 1))}},
				})
			default: // a refusal
				store.Record(audit.Entry{
					User: who, Action: "Delete user", Target: "someone-" + strconv.Itoa(i), Method: "DELETE", Path: "/api/users/someone-" + strconv.Itoa(i), Status: 403, IP: ip,
					Kind: "User", Verb: "Delete", Name: "someone-" + strconv.Itoa(i), Reason: "this account's role does not allow it",
				})
			}
		}
		// One that only a search to the far end finds.
		at = now.Add(-step * time.Duration(n)).Add(-time.Hour)
		store.Record(audit.Entry{User: "first", Action: "Create role", Method: "POST", Path: "/api/roles", Status: 201, Kind: "Role", Verb: "Create", Name: "needle-in-the-first-day"})
		store.Flush()
		t.Logf("written: %d entries in %s", n+1, time.Since(started).Round(time.Millisecond))
	}

	var size int64
	files := 0
	_ = filepath.Walk(filepath.Join(dir, "audit"), func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(info.Name(), ".jsonl") {
			size += info.Size()
			files++
		}
		return nil
	})
	t.Logf("on disk: %d MB in %d day files, %d bytes an entry", size>>20, files, size/int64(n))

	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc >> 10
	}
	before := heap()
	started := time.Now()
	store := audit.NewStoreWith(path, audit.Options{NoSync: true})
	t.Logf("startup: %s, %d KB of heap held for the log", time.Since(started).Round(time.Microsecond), int64(heap())-int64(before))

	list, export := listAudit(store), exportAudit(store)
	get := func(h http.HandlerFunc, query string, w http.ResponseWriter) {
		h(w, httptest.NewRequest(http.MethodGet, "/api/audit?"+query, nil))
	}
	// A list as the page asks for it: page after page until it has entries or
	// the log ends.
	page := func(what, query string) {
		started := time.Now()
		rounds, entries, cursor := 0, 0, ""
		for {
			w := httptest.NewRecorder()
			get(list, query+"&cursor="+url.QueryEscape(cursor), w)
			rounds++
			body := w.Body.String()
			entries = strings.Count(body, `"id":`)
			cursor = ""
			if i := strings.Index(body, `"next":"`); i >= 0 {
				cursor = body[i+8:]
				cursor = cursor[:strings.IndexByte(cursor, '"')]
			}
			if entries > 0 || cursor == "" {
				break
			}
		}
		t.Logf("list, %-34s %10s  (%d entries, %d requests)", what+":", time.Since(started).Round(time.Microsecond), entries, rounds)
	}
	page("newest page", "")
	page("an account", "user=user-007")
	page("failed only", "result=failed")
	page("a kind and a namespace", "kind=Network+policy&namespace=ns-12")
	page("a day a year ago", "from="+now.AddDate(-1, 0, 0).Format(time.RFC3339)+"&to="+now.AddDate(-1, 0, 1).Format(time.RFC3339))
	page("search, a name of last week", "q=policy-0"+fmt.Sprintf("%05d", (n-n/100)%50000))
	page("search, in the oldest day only", "q=needle-in-the-first-day")
	page("search, nothing has it", "q=there-is-no-such-thing")

	newest := store.Page(context.Background(), audit.Query{Limit: 1}).Entries[0]
	started = time.Now()
	full, _ := store.Get(newest.ID)
	t.Logf("detail, newest: %s (%d changes)", time.Since(started).Round(time.Microsecond), len(full.Changes))
	oldest := store.Page(context.Background(), audit.Query{Search: "needle-in-the-first-day"})
	for len(oldest.Entries) == 0 && oldest.Next != "" {
		oldest = store.Page(context.Background(), audit.Query{Search: "needle-in-the-first-day", Cursor: oldest.Next})
	}
	started = time.Now()
	_, found := store.Get(oldest.Entries[0].ID)
	t.Logf("detail, oldest: %s (found %v)", time.Since(started).Round(time.Microsecond), found)

	for what, query := range map[string]string{
		"everything":       "",
		"an account":       "user=user-007",
		"a day a year ago": "from=" + now.AddDate(-1, 0, 0).Format(time.RFC3339) + "&to=" + now.AddDate(-1, 0, 1).Format(time.RFC3339),
	} {
		before := heap()
		started := time.Now()
		w := &counted{}
		get(export, query, w)
		t.Logf("export, %-18s %10s  (%d MB of CSV, %d rows, heap %+d KB)", what+":", time.Since(started).Round(time.Millisecond), w.bytes>>20, w.lines-1, int64(heap())-int64(before))
	}
	status, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "VmHWM") {
			t.Logf("most memory the process held at any time: %s", strings.TrimSpace(strings.TrimPrefix(line, "VmHWM:")))
		}
	}
}

type counted struct {
	bytes, lines int64
	header       http.Header
}

func (c *counted) Header() http.Header {
	if c.header == nil {
		c.header = http.Header{}
	}
	return c.header
}
func (c *counted) WriteHeader(int) {}
func (c *counted) Write(p []byte) (int, error) {
	c.bytes += int64(len(p))
	c.lines += int64(strings.Count(string(p), "\n"))
	return len(p), nil
}

var _ io.Writer = (*counted)(nil)
