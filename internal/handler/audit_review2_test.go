package handler

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/alert"
	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// What the second review of this change found.

func (s *auditServer) token(account string) string {
	u, ok := s.users.Get(account)
	if !ok {
		s.t.Fatalf("no account %s", account)
	}
	token, err := auth.SignToken(s.secret, u, time.Hour)
	if err != nil {
		s.t.Fatal(err)
	}
	return token
}

// Must-fix A. A Sentinel that is killed has, for every change it answered,
// the entry on file, in the order they were made: the last entry about a thing
// says how the thing stands.
//
// The Sentinel is this test binary run again (TestAuditServerToBeKilled), so
// that it can be killed with SIGKILL between two requests: nothing is flushed,
// no handler returns, nothing deferred runs.
func TestKilledBetweenActions(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a process for each round")
	}
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 4; round++ {
		dir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestAuditServerToBeKilled$")
		cmd.Env = append(os.Environ(), "AUDIT_KILL_DIR="+dir)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		killed := false
		kill := func() {
			if !killed {
				killed = true
				_ = cmd.Process.Signal(syscall.SIGKILL)
				_ = cmd.Wait()
			}
		}
		t.Cleanup(kill)
		var where struct{ URL, Token string }
		for i := 0; ; i++ {
			if data, err := os.ReadFile(filepath.Join(dir, "serving")); err == nil && json.Unmarshal(data, &where) == nil {
				break
			}
			if i > 300 {
				t.Fatal("the Sentinel to be killed did not start")
			}
			time.Sleep(50 * time.Millisecond)
		}
		send := func(method, path string, body any) []byte {
			t.Helper()
			data, _ := json.Marshal(body)
			req, _ := http.NewRequest(method, where.URL+path, bytes.NewReader(data))
			req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: where.Token})
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			out, _ := io.ReadAll(res.Body)
			if res.StatusCode >= 300 {
				t.Fatalf("%s %s: %d %s", method, path, res.StatusCode, out)
			}
			return out
		}
		rule := map[string]any{"name": "a2", "webhookURL": "https://hooks.example.com/x", "eventTypes": []string{"security"}, "severities": []string{"critical"}, "enabled": true}
		var made struct{ ID string }
		_ = json.Unmarshal(send("POST", "/api/alerts", rule), &made)
		// The same two changes over and over, well within a minute, and the
		// same account made and removed: what an earlier version counted
		// instead of writing.
		var want []string
		enabled, ghost := true, false
		for i, n := 0, 3+rng.Intn(12); i < n; i++ {
			if rng.Intn(3) > 0 {
				enabled = !enabled
				rule["enabled"] = enabled
				send("PUT", "/api/alerts/"+made.ID, rule)
				want = append(want, map[bool]string{true: "Enable alert rule", false: "Disable alert rule"}[enabled])
			} else if ghost = !ghost; ghost {
				send("POST", "/api/users", map[string]any{"username": "ghost", "password": "Ghost-Password-1", "role": "viewer"})
				want = append(want, "Create user")
			} else {
				send("DELETE", "/api/users/ghost", nil)
				want = append(want, "Delete user")
			}
		}
		// Killed, the moment the last answer is in.
		kill()

		log := audit.NewStore(filepath.Join(dir, "audit.json"))
		var got []string
		for _, e := range log.List() {
			if e.Action != "Create alert rule" {
				got = append([]string{e.Action}, got...)
			}
		}
		if strings.Join(got, ", ") != strings.Join(want, ", ") {
			t.Fatalf("round %d: killed after\n  %s\nthe log has\n  %s", round, strings.Join(want, ", "), strings.Join(got, ", "))
		}
		// And the log against how things stand.
		stands, _ := alert.NewStore(filepath.Join(dir, "alerts.json")).Get(made.ID)
		_, exists := auth.NewUserStore(filepath.Join(dir, "users.json")).Get("ghost")
		lastOf := func(kind string) string {
			for _, e := range log.List() {
				if e.Kind == kind && e.Action != "Create alert rule" {
					return e.Verb
				}
			}
			return ""
		}
		if v := lastOf(kindAlert); v != "" && (v == verbEnable) != stands.Enabled {
			t.Errorf("round %d: the rule is enabled=%v and the log ends on %q", round, stands.Enabled, v)
		}
		if v := lastOf(kindUser); v != "" && (v == verbCreate) != exists {
			t.Errorf("round %d: the account exists=%v and the log ends on %q", round, exists, v)
		}
		if stands.Enabled != enabled || exists != ghost {
			t.Errorf("round %d: what was answered as done is not how things stand", round)
		}
	}
}

// TestAuditServerToBeKilled is the Sentinel TestKilledBetweenActions kills. By
// itself it does nothing.
func TestAuditServerToBeKilled(t *testing.T) {
	dir := os.Getenv("AUDIT_KILL_DIR")
	if dir == "" {
		return
	}
	s := newAuditServerIn(t, dir)
	srv := httptest.NewServer(s.h)
	data, _ := json.Marshal(map[string]string{"URL": srv.URL, "Token": s.token("root")})
	_ = os.WriteFile(filepath.Join(dir, "serving.tmp"), data, 0600)
	_ = os.Rename(filepath.Join(dir, "serving.tmp"), filepath.Join(dir, "serving"))
	select {}
}

// An answer is not on its way before the entry is on file.
func TestTheAnswerWaitsForTheEntry(t *testing.T) {
	s := newAuditServer(t)
	w := &watching{ResponseRecorder: httptest.NewRecorder(), s: s}
	req := httptest.NewRequest("PUT", "/api/settings/session-ttl", strings.NewReader(`{"sessionTTL":4242}`))
	req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: s.token("root")})
	s.h.ServeHTTP(w, req)
	if w.Code >= 300 || !w.wrote {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if !w.onFile {
		t.Error("the answer was sent before the entry was written")
	}
}

type watching struct {
	*httptest.ResponseRecorder
	s             *auditServer
	wrote, onFile bool
}

func (w *watching) seen() {
	if !w.wrote {
		w.wrote = true
		data, _ := os.ReadFile(filepath.Join(w.s.dir, "audit", time.Now().UTC().Format("2006-01-02")+".jsonl"))
		w.onFile = bytes.Contains(data, []byte(`"after":"4242"`))
	}
}

func (w *watching) WriteHeader(code int) {
	w.seen()
	w.ResponseRecorder.WriteHeader(code)
}

func (w *watching) Write(b []byte) (int, error) {
	w.seen()
	return w.ResponseRecorder.Write(b)
}

// logFilesOpen is how many files of the log this process holds open.
func logFilesOpen(dir string) int {
	n := 0
	fds, _ := os.ReadDir("/proc/self/fd")
	for _, fd := range fds {
		if to, err := os.Readlink("/proc/self/fd/" + fd.Name()); err == nil && strings.HasPrefix(to, filepath.Join(dir, "audit")+"/") && strings.HasSuffix(to, ".jsonl") {
			n++
		}
	}
	return n
}

// Must-fix B. Exports are few at a time, one an account; one that is not being
// read is dropped, and gives back what it held; one that is read slowly is
// not.
func TestExportsAreBoundedAndAStalledOneIsDropped(t *testing.T) {
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skip("counts open files through /proc")
	}
	wait := auditWriteWait
	auditWriteWait = time.Second
	t.Cleanup(func() { auditWriteWait = wait })

	s := newAuditServer(t)
	// A day of 60000 entries, 30 MB as CSV: more than a connection holds
	// unread.
	var day bytes.Buffer
	pad := strings.Repeat("x", 200)
	for i := 0; i < 60000; i++ {
		fmt.Fprintf(&day, `{"id":"2026-01-01T00:00:00Z-%d","time":"2026-01-01T00:00:00Z","user":"root","action":"Create user","target":"u%d","method":"POST","path":"/api/users","status":200,"kind":"User","verb":"Create","name":"u%d","reason":"%s"}`+"\n", day.Len(), i, i, pad)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "audit", "2026-01-01.jsonl"), day.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	accounts := []string{"root"}
	for i := 0; i < 7; i++ {
		name := fmt.Sprint("reader", i)
		if err := s.users.Create(name, "longenough", auth.RoleAdmin, nil); err != nil {
			t.Fatal(err)
		}
		accounts = append(accounts, name)
	}
	srv := httptest.NewServer(s.h)
	t.Cleanup(srv.Close)
	baseline := logFilesOpen(s.dir)

	// start asks for an export and reads no further than the headers.
	start := func(account string) (net.Conn, io.Reader, int) {
		t.Helper()
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.(*net.TCPConn).SetReadBuffer(64 << 10)
		fmt.Fprintf(conn, "GET /api/audit/export HTTP/1.1\r\nHost: x\r\nCookie: sentinel_token=%s\r\n\r\n", s.token(account))
		res, err := http.ReadResponse(bufio.NewReaderSize(conn, 4<<10), nil)
		if err != nil {
			t.Fatal(err)
		}
		return conn, res.Body, res.StatusCode
	}

	// Every account asks, several times over, and none of them reads.
	codes := map[int]int{}
	var stalled []net.Conn
	for round := 0; round < 5; round++ {
		for _, account := range accounts {
			conn, _, code := start(account)
			codes[code]++
			if code == 200 {
				stalled = append(stalled, conn)
			}
		}
	}
	if codes[200] != auditExports || codes[429] != 5*len(accounts)-auditExports || len(codes) != 2 {
		t.Errorf("%d exports asked for and not read: answered %v, want %d running and the rest refused", 5*len(accounts), codes, auditExports)
	}
	time.Sleep(300 * time.Millisecond)
	if open := logFilesOpen(s.dir) - baseline; open > auditExports {
		t.Errorf("%d files of the log are open for %d exports", open, auditExports)
	}
	// The list goes on being read meanwhile.
	if !strings.Contains(s.get("/api/audit?limit=5"), `"entries"`) {
		t.Error("the list is not answered while exports are stalled")
	}
	// Nobody reads: they are dropped, and what they held is given back.
	deadline := time.Now().Add(10 * time.Second)
	for logFilesOpen(s.dir) > baseline {
		if time.Now().After(deadline) {
			t.Fatalf("%d files of the log are still open for exports nobody reads", logFilesOpen(s.dir)-baseline)
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, conn := range stalled {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.Copy(io.Discard, conn); err != nil {
			t.Errorf("a dropped export was not closed: %v", err)
		}
	}

	// One that is read slowly, with pauses shorter than the wait, is whole.
	conn, r, code := start("root")
	if code != 200 {
		t.Fatalf("an export after the stalled ones were dropped: %d", code)
	}
	// A second of the same account is refused meanwhile, and one that goes
	// away gives its place back.
	if _, _, again := start("root"); again != 429 {
		t.Errorf("a second export of one account: %d", again)
	}
	other, _, _ := start("reader0")
	other.Close()
	rows, buf, last := 0, make([]byte, 256<<10), []byte{}
	for took, pauses := 0, 0; ; {
		// A few megabytes, then nothing for most of the wait, five times.
		if took > 2<<20 && pauses < 5 {
			time.Sleep(600 * time.Millisecond)
			took, pauses = 0, pauses+1
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := r.Read(buf)
		took += n
		// With the end of what was read before, for what the two halve.
		seen := append(last, buf[:n]...)
		rows += bytes.Count(seen, []byte("Create user"))
		last = append([]byte{}, seen[max(0, len(seen)-10):]...)
		if err != nil {
			break
		}
		rows -= bytes.Count(last, []byte("Create user"))
	}
	if rows != 60000 {
		t.Errorf("an export read slowly has %d of 60000 rows", rows)
	}
	time.Sleep(200 * time.Millisecond)
	if _, _, code := start("reader0"); code != 200 {
		t.Errorf("an export after one went away: %d", code)
	}
}

// And so are the readings of the list: a few an account, and a search that
// whoever asked for has given up is read for no further.
func TestReadingsOfTheListAreBounded(t *testing.T) {
	l := newReaders(3, 2, 0)
	ask := func(account string) (func(), int) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/audit", nil)
		r = r.WithContext(context.WithValue(r.Context(), claimsKey, &auth.Claims{Username: account}))
		leave, _ := l.enter(w, r, "readings")
		return leave, w.Code
	}
	a1, _ := ask("a")
	_, code := ask("a")
	if _, third := ask("a"); code != 200 || third != 429 {
		t.Errorf("the second and third of one account: %d, %d", code, third)
	}
	if _, code := ask("b"); code != 200 {
		t.Errorf("another account: %d", code)
	}
	if _, code := ask("c"); code != 429 {
		t.Errorf("a fourth of three: %d", code)
	}
	a1()
	if _, code := ask("c"); code != 200 {
		t.Errorf("after one left: %d", code)
	}

	// A search to the far end of a long log, given up: it stops.
	s := newAuditServer(t)
	var day bytes.Buffer
	for i := 0; i < 200000; i++ {
		fmt.Fprintf(&day, `{"id":"2026-01-01T00:00:00Z-%d","time":"2026-01-01T00:00:00Z","user":"root","action":"Create user","method":"POST","path":"/api/users","status":200}`+"\n", day.Len())
	}
	if err := os.WriteFile(filepath.Join(s.dir, "audit", "2026-01-01.jsonl"), day.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	read := 0
	s.log.Each(ctx, audit.Query{}, func(audit.Entry) bool { read++; return true })
	if read > 1 {
		t.Errorf("%d entries read for a request that was given up", read)
	}
}

const testKey = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\nMzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\n-----END PRIVATE KEY-----\n"

// Should-fix 1. A field that is no secret can be given one by mistake: a
// private key pasted where the CA certificate goes. What has the shape of key
// material is not written, wherever it is.
func TestAPrivateKeyPastedIntoACertificateFieldIsNotWritten(t *testing.T) {
	s := newAuditServer(t)
	cert := "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUJx\n-----END CERTIFICATE-----\n"
	for name, send := range map[string]func(caCert string) (*httptest.ResponseRecorder, *audit.Entry){
		"a registry": func(caCert string) (*httptest.ResponseRecorder, *audit.Entry) {
			return s.as("root", "POST", "/api/registries", map[string]any{"name": fmt.Sprint("r", len(caCert)), "type": "docker", "url": s.registry, "filters": []string{"a/*"}, "intervalDays": 7, "caCert": caCert})
		},
		"a registry tried": func(caCert string) (*httptest.ResponseRecorder, *audit.Entry) {
			return s.as("root", "POST", "/api/registries/test", map[string]any{"name": "t", "type": "docker", "url": s.registry, "filters": []string{"a/*"}, "caCert": caCert})
		},
		"the directory": func(caCert string) (*httptest.ResponseRecorder, *audit.Entry) {
			return s.as("root", "PUT", "/api/settings/directory", map[string]any{"url": "ldaps://dc.example.com", "baseDN": "DC=x", "caCert": caCert})
		},
	} {
		w, e := send(cert + testKey)
		if e == nil {
			t.Fatalf("%s: no entry (%d %s)", name, w.Code, w.Body)
		}
		if leak := s.grep("MIIEvQIBADANBg"); leak != "" {
			t.Errorf("%s: the key is in the log: %.300s", name, leak)
		}
		if leak := s.grep("SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu"); leak != "" {
			t.Errorf("%s: a line of the key is in the log: %.300s", name, leak)
		}
		// The certificate beside it is no secret, and is kept where the
		// request got as far as being recorded field by field.
		if w.Code < 300 && s.grep("MIIBszCCAVmgAwIBAgIUJx") == "" {
			t.Errorf("%s: the certificate is not in the log", name)
		}
	}
}

// Should-fix 4. One account can add so much to the log and no more: past it
// its changes are refused before they are made, and the refusals are written
// small. What cannot wait is not held up.
func TestAnAccountCannotFillTheLogByChangingThings(t *testing.T) {
	s := newAuditServer(t)
	// The log's clock stands still, so that what a minute gives back is given
	// when the test says a minute has passed.
	at := time.Now()
	s.frozen = &at
	s.do("POST", "/api/users", map[string]any{"username": "erin", "password": "longenough-1", "role": "admin"})
	// As large a change as there is: a policy of 15 KB, every line of it
	// changed each time.
	policy := func(i int) map[string]string {
		var b strings.Builder
		for j := 0; j < 150; j++ {
			fmt.Fprintf(&b, "    a%03d: \"%d-%s\"\n", j, i, strings.Repeat("v", 60))
		}
		return map[string]string{"rawYaml": strings.Replace(cnpYAML, "spec:", "  annotations:\n"+b.String()+"spec:", 1)}
	}
	if w, _ := s.as("root", "POST", "/api/cnp", policy(0)); w.Code >= 300 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	started, before := time.Now(), s.logBytes()
	n := 1
	for ; ; n++ {
		w, e := s.as("root", "PUT", "/api/cnp/allow-web?namespace=shop", policy(n))
		if w.Code == http.StatusTooManyRequests {
			if e == nil || e.Status != 429 || len(e.Changes) > 0 || e.After != "" || !strings.Contains(w.Body.String(), "more changes than the audit log takes") {
				t.Errorf("the refusal: %s, recorded as %+v", w.Body, e)
			}
			break
		}
		if w.Code >= 300 || n > 5000 {
			t.Fatalf("change %d: %d %s", n, w.Code, w.Body)
		}
	}
	wrote := s.logBytes() - before
	t.Logf("one account, as fast as it can: %d changes, %.1f MiB in %s, then refused; after that %d KiB a minute",
		n, float64(wrote)/(1<<20), time.Since(started).Round(time.Millisecond), 512)
	if wrote > 8<<20+256<<10 {
		t.Errorf("%d bytes before the account was held", wrote)
	}
	// It goes on being refused, and that adds next to nothing.
	before = s.logBytes()
	for i := 0; i < 300; i++ {
		if w, _ := s.as("root", "PUT", "/api/cnp/allow-web?namespace=shop", policy(n+i)); w.Code != http.StatusTooManyRequests {
			t.Fatalf("after the budget: %d", w.Code)
		}
	}
	s.log.Flush()
	if grew := s.logBytes() - before; grew > 8<<10 {
		t.Errorf("300 refused changes added %d bytes", grew)
	}
	// The policy stands as the last change that was let through left it.
	if at := s.grep(fmt.Sprintf("%d-vvv", n+5)); at != "" {
		t.Errorf("a refused change is in the log: %.200s", at)
	}
	// Containing a pod and letting it go are not held up, nor is another
	// account, nor is reading. What is allowed on a full volume because it
	// frees room is held up like any change.
	for _, route := range []string{"POST /api/quarantine", "DELETE /api/quarantine/shop/web-1"} {
		method, path, _ := strings.Cut(route, " ")
		if w, _ := s.as("root", method, path, map[string]string{"namespace": "shop", "pod": "web-1"}); w.Code == http.StatusTooManyRequests {
			t.Errorf("%s is held up: %s", route, w.Body)
		}
	}
	if w, _ := s.as("root", "PUT", "/api/security-events/retention", map[string]int{"maxAgeDays": 30}); w.Code != http.StatusTooManyRequests {
		t.Errorf("a retention setting past the budget: %d %s", w.Code, w.Body)
	}
	if w, _ := s.as("erin", "PUT", "/api/settings/session-ttl", map[string]int{"sessionTTL": 4000}); w.Code >= 300 {
		t.Errorf("another account: %d %s", w.Code, w.Body)
	}
	s.get("/api/audit")
	// A minute later it may write what a minute gives, and is held again.
	at = at.Add(time.Minute)
	before = s.logBytes()
	for i := 0; ; i++ {
		if w, _ := s.as("root", "PUT", "/api/cnp/allow-web?namespace=shop", policy(9000+i)); w.Code == http.StatusTooManyRequests {
			break
		} else if w.Code >= 300 || i > 100 {
			t.Fatalf("a minute later, change %d: %d %s", i, w.Code, w.Body)
		}
	}
	if grew := s.logBytes() - before; grew < 256<<10 || grew > 512<<10+256<<10 {
		t.Errorf("%d bytes written in the minute after", grew)
	}
}

// Should-fix 5. The permission check comes before the gate: an account that
// may not do the thing is told that, whatever the state of the log. And the
// list of what is allowed while the log cannot be written is the one at
// stillAllowed, route by route.
func TestTheRoleIsAskedBeforeTheLog(t *testing.T) {
	s := newAuditServer(t)
	s.space.Free = 1 << 20
	var gate []string
	for route := range auditRoutes {
		method, pattern, _ := strings.Cut(route, " ")
		path := pathParam.ReplaceAllString(pattern, "x")
		viewer, _ := s.as("viewer", method, path, map[string]string{})
		root, _ := s.as("root", method, path, map[string]string{})
		_, allowed := stillAllowed[route]
		switch {
		case route == "PUT /api/users/{username}/password":
			// Open to every account for its own password: it has no role to
			// ask, and is refused for the log's sake at once.
			if viewer.Code != http.StatusInsufficientStorage {
				t.Errorf("%s as the viewer: %d", route, viewer.Code)
			}
		case viewer.Code != http.StatusForbidden:
			t.Errorf("%s as an account that may not: %d %s, want 403", route, viewer.Code, viewer.Body)
		case allowed && root.Code == http.StatusInsufficientStorage:
			t.Errorf("%s is refused while the log is full", route)
		case !allowed && root.Code != http.StatusInsufficientStorage:
			t.Errorf("%s as the admin while the log is full: %d %s, want 507", route, root.Code, root.Body)
		}
		if allowed {
			gate = append(gate, route)
		}
	}
	sort.Strings(gate)
	want := []string{
		"DELETE /api/discovery/profiles",
		"DELETE /api/quarantine/{namespace}/{pod}",
		"DELETE /api/registries/{id}",
		"POST /api/quarantine",
		"PUT /api/admission-events/retention",
		"PUT /api/network-topology/retention",
		"PUT /api/security-events/retention",
	}
	if strings.Join(gate, "\n") != strings.Join(want, "\n") || len(stillAllowed) != len(want) {
		t.Errorf("allowed while the log cannot be written:\n%s\nwant:\n%s", strings.Join(gate, "\n"), strings.Join(want, "\n"))
	}
}
