package handler

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// The fifth review: reading the start of a request before it was known to be
// allowed let any signed-in account fill the Pod's memory from outside the
// process; a request that never ended held its account's places; accounts
// together filled the places an administrator waits in; the administrator's
// exemption had no end; an update of what was not there left no content.

// Must-fix 1. Nothing of a request is read before it is admitted: not when
// the role refuses it, nor the namespace limit, nor a full volume, nor a
// spent budget. One whose whole body is short is the exception, read after
// it has been refused, to name what it was about.
func TestARefusedRequestIsNotRead(t *testing.T) {
	s := newAuditServer(t)
	if err := s.users.Create("limited", "longenough", auth.RoleAdmin, []string{"shop"}); err != nil {
		t.Fatal(err)
	}
	send := func(account, method, path string, length int) (*httptest.ResponseRecorder, int) {
		body := &countingBody{left: length}
		req := httptest.NewRequest(method, path, body)
		req.ContentLength = int64(length)
		req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: s.token(account)})
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, req)
		return w, body.read
	}
	const long = 1900 << 10
	for _, c := range []struct {
		why, account, method, path string
		status                     int
	}{
		{"the role", "viewer", http.MethodPut, "/api/cnp/allow-web?namespace=shop", 403},
		{"the role, on a create", "viewer", http.MethodPost, "/api/policies", 403},
		{"the role, on a template", "viewer", http.MethodPost, "/api/templates", 403},
		{"the namespace limit", "limited", http.MethodPost, "/api/templates", 403},
	} {
		w, read := send(c.account, c.method, c.path, long)
		if w.Code != c.status || read != 0 {
			t.Errorf("refused by %s: %d, and %d bytes of its body were read", c.why, w.Code, read)
		}
	}
	// A preview is read when its handler asks, which is after the role.
	s.do(http.MethodPost, "/api/roles", map[string]any{"name": "netonly", "permissions": map[string]string{"network": "manage"}})
	s.do(http.MethodPost, "/api/users", map[string]any{"username": "nell", "password": "Net-Manager-1", "role": "netonly"})
	if w, read := send("nell", http.MethodPost, "/api/policies/preview", 200<<10); w.Code != 403 || read != 0 {
		t.Errorf("a preview the role refuses: %d, %d bytes read", w.Code, read)
	}
	if w, read := send("viewer", http.MethodPost, "/api/selector-preview", maxBody+1); w.Code != http.StatusRequestEntityTooLarge || read != 0 {
		t.Errorf("a preview longer than a preview is: %d, %d bytes read", w.Code, read)
	}
	// A full volume and a spent budget are known from the headers too.
	s.space.Free = 1 << 20
	s.log.Flush()
	until(t, "the log finds the volume full", func() bool { return s.log.Ready() != nil })
	if w, read := send("root", http.MethodPut, "/api/cnp/allow-web?namespace=shop", long); w.Code != http.StatusInsufficientStorage || read != 0 {
		t.Errorf("refused for a full volume: %d, %d bytes read", w.Code, read)
	}
	s.space.Free = 10 << 30
	until(t, "the log finds room again", func() bool { return s.log.Ready() == nil })

	// The short one: read, and named from.
	w, e := s.as("viewer", http.MethodPost, "/api/users", map[string]string{"username": "mallory", "password": "Mallory-Password-1", "role": "admin"})
	if w.Code != 403 || e == nil || e.Name != "mallory" {
		t.Errorf("a short refused create: %d %+v", w.Code, e)
	}
	if len(inFlight.of) != 0 {
		t.Errorf("requests are counted that are over: %v", inFlight.of)
	}
}

// real serves the handler on a connection of its own, which is what a body's
// deadline is set on.
func (s *auditServer) real() string {
	srv := httptest.NewServer(s.h)
	s.t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// stalled sends a request that says it has a body and sends one byte of it.
func (s *auditServer) stalled(addr, token, method, path string, length int) net.Conn {
	s.t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: x\r\nCookie: sentinel_token=%s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n{", method, path, token, length)
	return c
}

// answered is the status a connection is answered with, within a time; 0
// when it is not.
func answered(c net.Conn, within time.Duration) int {
	_ = c.SetReadDeadline(time.Now().Add(within))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func shortBodyWait(t *testing.T, d time.Duration) {
	wait, manifest := bodyWait, manifestBodyWait
	bodyWait, manifestBodyWait = d, d
	t.Cleanup(func() { bodyWait, manifestBodyWait = wait, manifest })
}

// Should-fix 1. A request that does not send its body to the end is given up
// after a time, and its place with it: four of them do not hold an account's
// four places for ever.
func TestABodyThatDoesNotArriveIsGivenUp(t *testing.T) {
	s := newAuditServer(t)
	addr := s.real()
	shortBodyWait(t, 400*time.Millisecond)
	token := s.token("root")
	var conns []net.Conn
	for i := 0; i < maxInFlight; i++ {
		conns = append(conns, s.stalled(addr, token, http.MethodPut, "/api/settings/session-ttl", 40))
	}
	until(t, "the account's places are taken", func() bool {
		inFlight.mu.Lock()
		defer inFlight.mu.Unlock()
		return len(inFlight.of["root"]) == maxInFlight
	})
	if w, _ := s.as("root", http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 1800}); w.Code != http.StatusTooManyRequests {
		t.Errorf("a fifth while four are being sent: %d", w.Code)
	}
	for _, c := range conns {
		if code := answered(c, 5*time.Second); code != http.StatusRequestTimeout {
			t.Errorf("a request whose body did not arrive was answered %d", code)
		}
	}
	until(t, "the places are free again", func() bool { return len(inFlight.of) == 0 })
	w, e := s.as("root", http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 1800})
	if w.Code >= 400 {
		t.Errorf("once they were given up: %d %s", w.Code, w.Body)
	}
	_ = e
	// Refusals that are alike are written once and then counted.
	given := false
	for _, e := range s.oldestFirst() {
		given = given || e.Status == http.StatusRequestTimeout && e.Action == "Set session timeout" && e.User == "root"
	}
	if !given {
		t.Error("the log does not say they were given up")
	}
	// A body that does arrive, slowly but within the time, is taken.
	c := s.stalled(addr, token, http.MethodPut, "/api/settings/session-ttl", len(`{"sessionTTL":3600}`))
	time.Sleep(150 * time.Millisecond)
	fmt.Fprint(c, `"sessionTTL":3600}`)
	if code := answered(c, 5*time.Second); code != http.StatusNoContent && code != http.StatusOK {
		t.Errorf("a body that arrived in two parts: %d", code)
	}
}

// When the session that sent them ends (its password is set by another, it
// signs out, the account is deleted) the requests it was still sending are
// given up at once, and the account has its places back.
func TestTheEndOfASessionFreesItsPlaces(t *testing.T) {
	s := newAuditServer(t)
	s.admins("second")
	addr := s.real()
	for _, end := range []struct {
		how string
		do  func(token string)
	}{
		{"its password is set by another administrator", func(string) {
			if w, _ := s.as("second", http.MethodPut, "/api/users/root/password", map[string]string{"password": "longenough"}); w.Code >= 400 {
				t.Fatalf("setting the password: %d %s", w.Code, w.Body)
			}
		}},
		{"it signs out", func(token string) {
			req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
			req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: token})
			s.h.ServeHTTP(httptest.NewRecorder(), req)
		}},
	} {
		// The second after a password was set belongs to the sessions before it.
		time.Sleep(1100 * time.Millisecond)
		token := s.token("root")
		var conns []net.Conn
		for i := 0; i < maxInFlight; i++ {
			conns = append(conns, s.stalled(addr, token, http.MethodPut, "/api/settings/session-ttl", 40))
		}
		until(t, "the account's places are taken", func() bool {
			inFlight.mu.Lock()
			defer inFlight.mu.Unlock()
			n := 0
			for _, fl := range inFlight.of["root"] {
				if fl.cut != nil {
					n++
				}
			}
			return n == maxInFlight
		})
		began := time.Now()
		end.do(token)
		for _, c := range conns {
			if code := answered(c, 5*time.Second); code == 0 {
				t.Errorf("after %s, a request it was sending was not answered", end.how)
			}
		}
		until(t, "the places are free again", func() bool { return len(inFlight.of) == 0 })
		if took := time.Since(began); took > 3*time.Second {
			t.Errorf("after %s the places were free only after %v", end.how, took)
		}
		time.Sleep(1100 * time.Millisecond)
		if w, _ := s.as("root", http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 1800}); w.Code >= 400 {
			t.Errorf("after %s, the account's next change: %d %s", end.how, w.Code, w.Body)
		}
	}
}

// Should-fix 2. Who waits for a turn, and in what order: past the handful
// that wait, an ordinary change is refused; containing a pod is not, and
// waits last; an administrator's is not, and waits first.
func TestWhoWaitsForATurnAndWhere(t *testing.T) {
	turns := &turns{held: map[string]*turn{}}
	leave, _ := turns.take(context.Background(), "thing", false, waitsLikeAny, time.Second)
	var mu sync.Mutex
	var served []string
	var wg sync.WaitGroup
	wait := func(name string, rank int) {
		wg.Add(1)
		before := func() int {
			turns.mu.Lock()
			defer turns.mu.Unlock()
			return len(turns.held["thing"].waiting)
		}()
		go func() {
			defer wg.Done()
			leave, ok := turns.take(context.Background(), "thing", false, rank, 10*time.Second)
			if !ok {
				t.Errorf("%s was refused", name)
				return
			}
			mu.Lock()
			served = append(served, name)
			mu.Unlock()
			leave()
		}()
		until(t, name+" waits", func() bool {
			turns.mu.Lock()
			defer turns.mu.Unlock()
			return len(turns.held["thing"].waiting) == before+1
		})
	}
	for i := 0; i < maxWaiting; i++ {
		wait(fmt.Sprint("change ", i), waitsLikeAny)
	}
	if _, ok := turns.take(context.Background(), "thing", false, waitsLikeAny, time.Second); ok {
		t.Error("a ninth ordinary change was given a place")
	}
	wait("quarantine", waitsAlways)
	wait("administrator", waitsAhead)
	wait("second administrator", waitsAhead)
	leave()
	wg.Wait()
	want := "administrator, second administrator, change 0, change 1, change 2, change 3, change 4, change 5, change 6, change 7, quarantine"
	if got := strings.Join(served, ", "); got != want {
		t.Errorf("served in the order:\n  %s\nwant\n  %s", got, want)
	}
	if len(turns.held) != 0 {
		t.Errorf("%d turns are kept that nobody has", len(turns.held))
	}
}

// Three accounts that may change tracing policies, asking for it over and
// over, do not keep an administrator from any one policy. (Asking for every
// policy to be set to Monitoring over and over takes one place: see
// TestSetAllAskedAgainJoinsTheOneUnderWay.)
func TestAccountsCannotFillThePlacesAnAdministratorWaitsIn(t *testing.T) {
	s := newAuditServer(t)
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	s.do(http.MethodPost, "/api/roles", map[string]any{"name": "tracer", "permissions": map[string]string{"tracing": "manage"}})
	for _, name := range []string{"t1", "t2", "t3"} {
		s.do(http.MethodPost, "/api/users", map[string]any{"username": name, "password": "Tracing-Manager-1", "role": "tracer"})
	}
	leave := hold(t, kindTracing, false)
	var wg sync.WaitGroup
	for _, account := range []string{"t1", "t2", "t3"} {
		token := s.token(account)
		for i := 0; i < maxInFlight; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.send(token, http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Monitoring"})
			}()
		}
	}
	until(t, "the places are all taken", func() bool { return waitingFor(kindTracing) == maxWaiting && len(inFlight.of) == 3 })
	done := make(chan int)
	go func() {
		done <- s.send(s.token("root"), http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", map[string]string{"mode": "Monitoring"}).Code
	}()
	until(t, "the administrator waits", func() bool { return waitingFor(kindTracing) == maxWaiting+1 })
	leave()
	if code := <-done; code >= 400 {
		t.Errorf("an administrator setting one policy's mode meanwhile: %d", code)
	}
	wg.Wait()
}

// Few long bodies are held at once by accounts that do not manage the whole
// cluster; the next waits, and an administrator's does not.
func TestFewLongBodiesAtOnce(t *testing.T) {
	s := newAuditServer(t)
	shortWait(t)
	s.do(http.MethodPost, "/api/roles", map[string]any{"name": "netmgr", "permissions": map[string]string{"network": "manage"}})
	s.do(http.MethodPost, "/api/users", map[string]any{"username": "n1", "password": "Net-Manager-1", "role": "netmgr"})
	s.do(http.MethodPost, "/api/cnp", map[string]string{"rawYaml": cnpYAML})
	long := map[string]string{"rawYaml": strings.Replace(cnpYAML, "name: allow-web", "name: allow-web\n  annotations:\n    pad: "+strings.Repeat("x", maxBody), 1)}
	for i := 0; i < cap(large); i++ {
		large <- struct{}{}
	}
	w, e := s.as("n1", http.MethodPut, "/api/cnp/allow-web?namespace=shop", long)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "large requests") || e == nil || e.Status != http.StatusServiceUnavailable {
		t.Errorf("one more long body than are held at once: %d %s, entry %+v", w.Code, w.Body, e)
	}
	if w, _ := s.as("n1", http.MethodPut, "/api/cnp/allow-web?namespace=shop", map[string]string{"rawYaml": cnpYAML}); w.Code >= 400 {
		t.Errorf("a body of ordinary length meanwhile: %d %s", w.Code, w.Body)
	}
	if w, _ := s.as("root", http.MethodPut, "/api/cnp/allow-web?namespace=shop", long); w.Code >= 400 {
		t.Errorf("an administrator's long body meanwhile: %d %s", w.Code, w.Body)
	}
	for i := 0; i < cap(large); i++ {
		<-large
	}
	if w, _ := s.as("n1", http.MethodPut, "/api/cnp/allow-web?namespace=shop", long); w.Code >= 400 {
		t.Errorf("once there is room: %d %s", w.Code, w.Body)
	}
	if len(large) != 0 {
		t.Errorf("%d long bodies are counted that are over", len(large))
	}
}

// Should-fix 4. An update of a policy that is not there makes it. The entry
// is the creation it was, with everything the policy was made with and the
// version the cluster gave it, for each of the four kinds the cluster keeps.
func TestAnUpdateOfWhatIsNotThereIsACreation(t *testing.T) {
	s := newAuditServer(t)
	s.do(http.MethodPost, "/api/vap", map[string]string{"rawYaml": vapYAML("Fail")})
	for _, c := range []struct {
		kind, path, action string
		body               any
		line               string
	}{
		{kindNetwork, "/api/cnp/allow-web?namespace=shop", "Create network policy", map[string]string{"rawYaml": cnpYAML}, "metadata.name: ∅ → allow-web"},
		{kindTracing, "/api/policies/watch-shells?namespace=shop", "Create tracing policy", map[string]string{"source": "yaml", "rawYaml": tracingYAML}, "metadata.name: ∅ → watch-shells"},
		{kindBinding, "/api/vap-bindings/verify-no-latest-binding", "Create admission binding", map[string]string{"rawYaml": bindingYAML2("Deny")}, ""},
	} {
		w, e := s.as("root", http.MethodPut, c.path, c.body)
		if w.Code >= 400 || e == nil {
			t.Fatalf("%s: %d %s", c.kind, w.Code, w.Body)
		}
		if e.Verb != verbCreate || e.Action != c.action || e.Objects == audit.ObjectsUnread || len(e.Changes) == 0 || e.After == "" || e.Before != "" {
			t.Errorf("%s made by an update is recorded as %q (%s), objects %q, %d changes, after %d bytes", c.kind, e.Action, e.Verb, e.Objects, len(e.Changes), len(e.After))
		}
		if c.line != "" && !has(changes(e), c.line) {
			t.Errorf("%s: the entry lists %q, without %q", c.kind, changes(e), c.line)
		}
		// The next change starts from what that entry says.
		w, e = s.as("root", http.MethodPut, c.path, c.body)
		if w.Code >= 400 || e == nil || e.Verb != verbChange || e.Objects == audit.ObjectsUnread {
			t.Errorf("%s updated once it is there: %d %+v", c.kind, w.Code, e)
		}
	}
	// An admission policy, deleted and then updated.
	s.do(http.MethodDelete, "/api/vap-bindings/verify-no-latest-binding", nil)
	s.do(http.MethodDelete, "/api/vap/verify-no-latest", nil)
	if _, e := s.as("root", http.MethodPut, "/api/vap/verify-no-latest", map[string]string{"rawYaml": vapYAML("Fail")}); e == nil || e.Verb != verbCreate || e.Action != "Create admission policy" || len(e.Changes) == 0 {
		t.Errorf("an admission policy made by an update: %+v", e)
	}

	// What Sentinel keeps itself is not made by an update: there is no such
	// thing, and nothing changes.
	for _, c := range []struct {
		path string
		body any
	}{
		{"/api/alerts/none", map[string]any{"name": "n", "webhookURL": s.hook + "x", "eventTypes": []string{"security"}, "severities": []string{"critical"}}},
		{"/api/rsyslog/none", map[string]any{"name": "n", "host": "192.0.2.50", "port": 514, "protocol": "udp", "facility": 16, "eventTypes": []string{"security"}, "severities": []string{"critical"}}},
		{"/api/registries/none", map[string]any{"name": "n", "type": "docker", "url": s.registry, "filters": []string{"a/b:*"}, "intervalDays": 1}},
		{"/api/templates/none", map[string]any{"name": "n", "yaml": cnpYAML}},
		{"/api/roles/none", map[string]any{"permissions": map[string]string{"network": "view"}}},
		{"/api/users/none/role", map[string]string{"role": "viewer"}},
		{"/api/users/none/namespaces", map[string][]string{"namespaces": {"shop"}}},
		{"/api/users/none/password", map[string]string{"password": "Another-Password-1"}},
		{"/api/policies/none/mode", map[string]string{"mode": "Monitoring"}},
	} {
		w, e := s.as("root", http.MethodPut, c.path, c.body)
		if w.Code < 400 || e == nil || e.Status < 400 || len(e.Changes) != 0 {
			t.Errorf("PUT %s, which is not there: %d, entry %+v", c.path, w.Code, e)
		}
	}
}

// Two creates of one policy sent at the same moment: one makes it, and the
// other is told it is there.
func TestTwoCreatesOfOnePolicy(t *testing.T) {
	s := newAuditServer(t)
	s.admins("second")
	for round := 0; round < 20; round++ {
		codes := make(chan int, 2)
		for _, account := range []string{"root", "second"} {
			token := s.token(account)
			go func() {
				codes <- s.send(token, http.MethodPost, "/api/cnp", map[string]string{"rawYaml": cnpYAML}).Code
			}()
		}
		a, b := <-codes, <-codes
		if !(a < 300 && b == http.StatusConflict || b < 300 && a == http.StatusConflict) {
			t.Fatalf("round %d: two creates at once were answered %d and %d", round, a, b)
		}
		s.do(http.MethodDelete, "/api/cnp/allow-web?namespace=shop", nil)
	}
}

// Two administrators removing each other at the same moment: one of them is
// refused, and an administrator is left.
func TestTwoAdministratorsCannotRemoveEachOther(t *testing.T) {
	for _, how := range []struct {
		name   string
		remove func(s *auditServer, token, other string) int
	}{
		{"delete", func(s *auditServer, token, other string) int {
			return s.send(token, http.MethodDelete, "/api/users/"+other, nil).Code
		}},
		{"give another role", func(s *auditServer, token, other string) int {
			return s.send(token, http.MethodPut, "/api/users/"+other+"/role", map[string]string{"role": "viewer"}).Code
		}},
		{"limit to a namespace", func(s *auditServer, token, other string) int {
			return s.send(token, http.MethodPut, "/api/users/"+other+"/namespaces", map[string][]string{"namespaces": {"shop"}}).Code
		}},
	} {
		s := newAuditServer(t)
		for round := 0; round < 30; round++ {
			a, b := fmt.Sprint("a", round), fmt.Sprint("b", round)
			s.admins(a, b)
			// Only these two are administrators now.
			for _, u := range s.users.List() {
				if u.Role == auth.RoleAdmin && u.Username != a && u.Username != b {
					s.users.Delete(u.Username)
				}
			}
			codes := make(chan int, 2)
			ta, tb := s.token(a), s.token(b)
			go func() { codes <- how.remove(s, ta, b) }()
			go func() { codes <- how.remove(s, tb, a) }()
			<-codes
			<-codes
			left := 0
			for _, u := range s.users.List() {
				if u.Role == auth.RoleAdmin && len(u.Namespaces) == 0 {
					left++
				}
			}
			if left != 1 {
				t.Fatalf("%s, round %d: %d administrators are left", how.name, round, left)
			}
		}
	}
}
