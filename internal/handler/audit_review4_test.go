package handler

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// The fourth review: the turns and the ceilings let one account keep an
// administrator from acting. What follows is what keeps it from that.

// hold takes a turn as a change that hangs would have it, and gives back how
// to end it.
func hold(t *testing.T, key string, shared bool) func() {
	t.Helper()
	leave, ok := changing.take(context.Background(), key, shared, waitsLikeAny, time.Second)
	if !ok {
		t.Fatalf("no turn to take for %q", key)
	}
	return leave
}

// shortWait makes a change give up waiting for its turn soon.
func shortWait(t *testing.T) {
	wait := changeWait
	changeWait = 150 * time.Millisecond
	t.Cleanup(func() { changeWait = wait })
}

// admins makes accounts that manage everything.
func (s *auditServer) admins(names ...string) {
	for _, name := range names {
		if err := s.users.Create(name, "longenough", auth.RoleAdmin, nil); err != nil {
			s.t.Fatal(err)
		}
	}
}

// until waits for something that other goroutines bring about.
func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for began := time.Now(); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Since(began) > 10*time.Second {
			t.Fatalf("never: %s", what)
		}
	}
}

func waitingFor(key string) int {
	changing.mu.Lock()
	defer changing.mu.Unlock()
	if h := changing.held[key]; h != nil {
		return len(h.waiting)
	}
	return 0
}

// Must-fix 1. A password change with the wrong current password is refused
// before it waits for anything, and while an account sends nothing else an
// administrator deletes, makes and changes accounts as ever, that account
// included.
func TestAWrongPasswordWaitsForNothingAndHoldsUpNobody(t *testing.T) {
	s := newAuditServer(t)
	shortWait(t)
	s.do(http.MethodPost, "/api/users", map[string]any{"username": "erin", "password": "Erin-Password-1", "role": "viewer"})
	wrong := map[string]string{"currentPassword": "not it", "password": "Another-Password-1"}

	// With the account's own turn held, the wrong password is still told so.
	leave := hold(t, thingKey(kindUser, "/viewer"), false)
	if w, _ := s.as("viewer", http.MethodPut, "/api/users/viewer/password", wrong); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "incorrect") {
		t.Errorf("a wrong current password while the account is being changed: %d %s", w.Code, w.Body)
	}
	// The right one waits for the turn, as a change does.
	if w, _ := s.as("viewer", http.MethodPut, "/api/users/viewer/password", map[string]string{"currentPassword": "longenough", "password": "Another-Password-1"}); w.Code != http.StatusServiceUnavailable {
		t.Errorf("the right current password while the account is being changed: %d %s", w.Code, w.Body)
	}
	// Another account's is not held up by it.
	if w, _ := s.as("root", http.MethodPut, "/api/users/erin/role", map[string]string{"role": "admin"}); w.Code != http.StatusNoContent {
		t.Errorf("another account's role meanwhile: %d %s", w.Code, w.Body)
	}
	leave()
	// Somebody else's password is nobody's to try.
	if w, _ := s.as("viewer", http.MethodPut, "/api/users/erin/password", wrong); w.Code != http.StatusForbidden || waitingFor(thingKey(kindUser, "/erin")) != 0 {
		t.Errorf("another account's password as a viewer: %d %s", w.Code, w.Body)
	}

	// A request given up while it waits for its password to be checked is
	// not written down as done.
	proving <- struct{}{}
	proving <- struct{}{}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPut, "/api/users/viewer/password", strings.NewReader(`{"currentPassword":"longenough","password":"Another-Password-1"}`)).WithContext(gone)
	req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: s.token("viewer")})
	s.h.ServeHTTP(httptest.NewRecorder(), req)
	<-proving
	<-proving
	if e := s.log.List()[0]; e.Action != "Change user password" || e.Status != http.StatusServiceUnavailable {
		t.Errorf("a password change that was given up: %+v", e)
	}

	// Forty connections of the view-only account sending wrong passwords.
	token := s.token("viewer")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for c := 0; c < 40; c++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					s.send(token, http.MethodPut, "/api/users/viewer/password", wrong)
				}
			}
		}()
	}
	time.Sleep(100 * time.Millisecond)
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{http.MethodDelete, "/api/users/erin", nil},
		{http.MethodPost, "/api/users", map[string]any{"username": "frank", "password": "Frank-Password-1", "role": "viewer"}},
		{http.MethodPut, "/api/users/viewer/role", map[string]string{"role": "viewer"}},
		{http.MethodPut, "/api/users/frank/namespaces", map[string][]string{"namespaces": {"shop"}}},
		{http.MethodPut, "/api/users/viewer/password", map[string]string{"password": "Reset-By-Admin-1"}},
	} {
		began := time.Now()
		if w, _ := s.as("root", c.method, c.path, c.body); w.Code >= 400 || time.Since(began) > 3*time.Second {
			t.Errorf("%s %s during the flood: %d after %v %s", c.method, c.path, w.Code, time.Since(began), w.Body)
		}
	}
	close(stop)
	wg.Wait()
	if len(changing.held) != 0 || len(inFlight.of) != 0 {
		t.Errorf("%d turns and %d accounts' requests are kept that nobody has", len(changing.held), len(inFlight.of))
	}
}

// An account has a handful of changes under way at once. The next is refused
// at once, with nothing of it read; another account's is not.
func TestAnAccountHasAHandfulOfChangesUnderWay(t *testing.T) {
	s := newAuditServer(t)
	s.admins("second")
	leave := hold(t, "PUT /api/settings/session-ttl", false)
	token := s.token("root")
	var wg sync.WaitGroup
	codes := make(chan int, maxInFlight)
	for i := 0; i < maxInFlight; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- s.send(token, http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 1800 + i}).Code
		}()
	}
	until(t, "the account's changes are under way", func() bool { return waitingFor("PUT /api/settings/session-ttl") == maxInFlight })

	began := time.Now()
	unread := &countingBody{left: 100 << 10}
	req := httptest.NewRequest(http.MethodPost, "/api/alerts", unread)
	req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: token})
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "under way at once") || time.Since(began) > time.Second {
		t.Errorf("one more than a handful: %d after %v %s", w.Code, time.Since(began), w.Body)
	}
	if unread.read != 0 {
		t.Errorf("%d bytes of its body were read", unread.read)
	}
	if e := s.log.List()[0]; e.Status != http.StatusTooManyRequests || e.User != "root" || e.Action != "Create alert rule" {
		t.Errorf("what the log has of it: %+v", e)
	}
	// Reading is not counted, nor is another account held to this one's.
	if !strings.Contains(s.get("/api/audit"), "Create alert rule") {
		t.Error("the account cannot read meanwhile")
	}
	if w, _ := s.as("second", http.MethodPut, "/api/security-events/retention", map[string]int{"maxWarnings": 900, "maxCriticals": 300, "ttlDays": 14}); w.Code >= 400 {
		t.Errorf("another account meanwhile: %d %s", w.Code, w.Body)
	}
	leave()
	wg.Wait()
	for i := 0; i < maxInFlight; i++ {
		if code := <-codes; code >= 400 {
			t.Errorf("one of the handful: %d", code)
		}
	}
	if w, _ := s.as("root", http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 900}); w.Code >= 400 {
		t.Errorf("once they are done: %d %s", w.Code, w.Body)
	}
	if len(inFlight.of) != 0 {
		t.Errorf("requests are counted that are over: %v", inFlight.of)
	}
}

// countingBody is a body of a length, that counts what is read of it.
type countingBody struct{ left, read int }

func (b *countingBody) Read(p []byte) (int, error) {
	if b.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), b.left)
	for i := range p[:n] {
		p[i] = 'x'
	}
	b.left -= n
	b.read += n
	return n, nil
}

// No more than a handful wait for one turn: the next is refused at once, not
// after half a minute. An account that manages the whole cluster is the
// exception (the fifth review): it is never refused a place, and its place is
// ahead of every account's that does not, so that however many accounts ask
// for a thing over and over, an administrator waits for the one change that
// is being made and no longer.
func TestFewWaitForATurnAndAnAdministratorGoesAhead(t *testing.T) {
	s := newAuditServer(t)
	s.do(http.MethodPost, "/api/roles", map[string]any{"name": "netmgr", "permissions": map[string]string{"network": "manage"}})
	for _, name := range []string{"n1", "n2", "n3"} {
		s.do(http.MethodPost, "/api/users", map[string]any{"username": name, "password": "Net-Manager-1", "role": "netmgr"})
	}
	s.do(http.MethodPost, "/api/cnp", map[string]string{"rawYaml": cnpYAML})
	change := func(v int) map[string]string {
		return map[string]string{"rawYaml": strings.Replace(cnpYAML, "name: allow-web", fmt.Sprintf("name: allow-web\n  annotations:\n    v: \"%d\"", v), 1)}
	}
	policy := thingKey(kindNetwork, "shop/allow-web")
	leave := hold(t, policy, false)
	var wg sync.WaitGroup
	for n, account := range []string{"n1", "n2"} {
		token := s.token(account)
		for i := 0; i < maxInFlight; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if w := s.send(token, http.MethodPut, "/api/cnp/allow-web?namespace=shop", change(n*10+i)); w.Code >= 400 {
					t.Errorf("one that waited: %d %s", w.Code, w.Body)
				}
			}()
		}
	}
	until(t, "eight wait for the policy", func() bool { return waitingFor(policy) == maxWaiting })

	began := time.Now()
	w, e := s.as("n3", http.MethodPut, "/api/cnp/allow-web?namespace=shop", change(99))
	if w.Code != http.StatusServiceUnavailable || time.Since(began) > time.Second || e == nil || e.Status != http.StatusServiceUnavailable {
		t.Errorf("the ninth to wait: %d after %v, entry %+v", w.Code, time.Since(began), e)
	}
	// The administrator is not refused, and is the next to be served.
	done := make(chan int)
	go func() {
		done <- s.send(s.token("root"), http.MethodPut, "/api/cnp/allow-web?namespace=shop", change(100)).Code
	}()
	until(t, "the administrator waits too", func() bool { return waitingFor(policy) == maxWaiting+1 })
	mark := len(s.oldestFirst())
	leave()
	wg.Wait()
	if code := <-done; code != http.StatusNoContent {
		t.Errorf("an administrator changing the policy everybody waits for: %d", code)
	}
	var after []audit.Entry
	for _, e := range s.oldestFirst()[mark:] {
		if e.Status < 400 && e.Kind == kindNetwork {
			after = append(after, e)
		}
	}
	if len(after) != maxWaiting+1 || after[0].User != "root" {
		t.Errorf("the administrator was not served first of %d: %+v", len(after), after)
	}

	// Taking an account away waits its turn as before.
	s.admins("a1", "a2", "a3")
	s.do(http.MethodPost, "/api/users", map[string]any{"username": "erin", "password": "Erin-Password-1", "role": "viewer"})
	erin := thingKey(kindUser, "/erin")
	leave = hold(t, erin, false)
	deleted := make(chan int)
	go func() {
		deleted <- s.send(s.token("a3"), http.MethodDelete, "/api/users/erin", nil).Code
	}()
	until(t, "the delete waits", func() bool { return waitingFor(erin) == 1 })
	leave()
	if code := <-deleted; code != http.StatusNoContent {
		t.Errorf("an administrator deleting an account that is being changed: %d", code)
	}
	// A view-only account's own password change is not such an exception.
	if !takesAway["PUT /api/users/{username}/password"] {
		t.Fatal("setting a password does not take an account away")
	}
	leave = hold(t, thingKey(kindUser, "/viewer"), false)
	for i := 0; i < maxInFlight; i++ {
		wg.Add(2)
		for _, account := range []string{"a1", "a2"} {
			go func() {
				defer wg.Done()
				s.send(s.token(account), http.MethodPut, "/api/users/viewer/namespaces", map[string][]string{"namespaces": {"shop"}})
			}()
		}
	}
	until(t, "eight wait for the viewer", func() bool { return waitingFor(thingKey(kindUser, "/viewer")) == maxWaiting })
	if w, _ := s.as("viewer", http.MethodPut, "/api/users/viewer/password", map[string]string{"currentPassword": "longenough", "password": "Another-Password-1"}); w.Code != http.StatusServiceUnavailable {
		t.Errorf("the account's own password change, the ninth to wait: %d %s", w.Code, w.Body)
	}
	leave()
	wg.Wait()
}

// A change waits for the thing it changes and for no other of its kind; what
// changes every thing of a kind waits for them all.
func TestAChangeWaitsOnlyForItsOwnThing(t *testing.T) {
	s := newAuditServer(t)
	shortWait(t)
	busy := func(method, path string, body any) bool {
		t.Helper()
		w, _ := s.as("root", method, path, body)
		if w.Code >= 400 && w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return w.Code == http.StatusServiceUnavailable
	}
	yaml := func(raw string) map[string]string { return map[string]string{"rawYaml": raw} }
	other := strings.Replace(cnpYAML, "allow-web", "allow-api", 1)
	s.do(http.MethodPost, "/api/cnp", yaml(cnpYAML))
	s.do(http.MethodPost, "/api/cnp", yaml(other))

	leave := hold(t, thingKey(kindNetwork, "shop/allow-web"), false)
	if !busy(http.MethodPut, "/api/cnp/allow-web?namespace=shop", yaml(cnpYAML)) || !busy(http.MethodDelete, "/api/cnp/allow-web?namespace=shop", nil) {
		t.Error("a network policy is changed or deleted while it is being changed")
	}
	if busy(http.MethodPut, "/api/cnp/allow-api?namespace=shop", yaml(other)) || busy(http.MethodDelete, "/api/cnp/allow-api?namespace=shop", nil) || busy(http.MethodPost, "/api/cnp", yaml(other)) {
		t.Error("another network policy waits for it")
	}
	leave()

	// A rule is known by its ID.
	rule := func(name string) map[string]any {
		return map[string]any{"name": name, "webhookURL": s.hook + "x", "eventTypes": []string{"security"}, "severities": []string{"critical"}, "enabled": true}
	}
	var ids []string
	for _, name := range []string{"one", "two"} {
		w, _ := s.as("root", http.MethodPost, "/api/alerts", rule(name))
		ids = append(ids, strings.Split(strings.SplitN(w.Body.String(), `"id":"`, 2)[1], `"`)[0])
		time.Sleep(2 * time.Millisecond) // an ID is the millisecond it was made in
	}
	leave = hold(t, thingKey(kindAlert, ids[0]), false)
	if !busy(http.MethodPut, "/api/alerts/"+ids[0], rule("one")) || !busy(http.MethodDelete, "/api/alerts/"+ids[0], nil) {
		t.Error("a rule is changed or deleted while it is being changed")
	}
	if busy(http.MethodPut, "/api/alerts/"+ids[1], rule("two")) || busy(http.MethodPost, "/api/alerts", rule("three")) {
		t.Error("another rule waits for it")
	}
	leave()

	// All tracing policies to Monitoring waits for each, and each for it.
	s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	mode := map[string]string{"mode": "Monitoring"}
	leave = hold(t, thingKey(kindTracing, "shop/watch-shells"), false)
	kind := hold(t, kindTracing, true)
	if !busy(http.MethodPut, "/api/mode", mode) {
		t.Error("all tracing policies are changed while one is being changed")
	}
	kind()
	leave()
	leave = hold(t, kindTracing, false)
	if !busy(http.MethodPut, "/api/policies/watch-shells/mode?namespace=shop", mode) {
		t.Error("a tracing policy is changed while all are being changed")
	}
	if busy(http.MethodPut, "/api/cnp/allow-web?namespace=shop", yaml(cnpYAML)) {
		t.Error("a network policy waits for the tracing policies")
	}
	leave()

	// Each setting by itself.
	leave = hold(t, "PUT /api/security-events/retention", false)
	if !busy(http.MethodPut, "/api/security-events/retention", map[string]int{"maxWarnings": 900, "maxCriticals": 300, "ttlDays": 14}) {
		t.Error("a setting is changed while it is being changed")
	}
	if busy(http.MethodPut, "/api/admission-events/retention", map[string]int{"maxEvents": 500, "ttlDays": 60}) {
		t.Error("another setting waits for it")
	}
	leave()

	// A sign-in through the directory waits for its own account only.
	s.do(http.MethodPut, "/api/settings/directory", map[string]any{"enabled": true, "url": "ldaps://dc.example.com", "bindDN": "CN=svc,DC=example,DC=com", "bindPassword": "Bind-Password-1", "baseDN": "DC=example,DC=com"})
	s.do(http.MethodPost, "/api/users", map[string]any{"username": "dana", "source": "ad", "role": "viewer"})
	signIn := func() int {
		return s.anonymous(http.MethodPost, "/api/auth/login", map[string]string{"username": "dana", "password": adPassword}).Code
	}
	leave = hold(t, thingKey(kindUser, "/viewer"), false)
	if code := signIn(); code != http.StatusOK {
		t.Errorf("a directory account signing in while another account is being changed: %d", code)
	}
	leave()
	leave = hold(t, thingKey(kindUser, "/dana"), false)
	if code := signIn(); code != http.StatusServiceUnavailable {
		t.Errorf("a directory account signing in while it is being changed: %d", code)
	}
	leave()
	if len(changing.held) != 0 {
		t.Errorf("%d turns are kept that nobody has: %+v", len(changing.held), changing.held)
	}
}

// Should-fix 1. With the ceiling of all accounts reached, an administrator
// still deletes an account, gives it another role and sets its password: the
// accounts that reached it can be taken away. Nothing else is let through for
// it, and a full volume refuses these like any change.
func TestAnAdministratorTakesAccountsAwayAtTheCeiling(t *testing.T) {
	s := newAuditServer(t)
	at := time.Now()
	s.frozen = &at
	var n []map[string]string
	for j := 0; j < 200; j++ {
		n = append(n, map[string]string{"name": fmt.Sprintf("net-%04d-%s", j, strings.Repeat("y", 30)), "cidr": fmt.Sprintf("10.%d.%d.0/24", j/250, j%250)})
	}
	for a := 0; a < 6; a++ {
		name := fmt.Sprint("mk", a)
		s.admins(name)
		for i := 0; i < 2000; i++ {
			n[0]["name"] = fmt.Sprint("net-", a, "-", i)
			if w, _ := s.as(name, http.MethodPut, "/api/settings/internal-networks", map[string]any{"networks": n}); w.Code == http.StatusTooManyRequests {
				break
			}
		}
	}
	all := "all accounts together"
	if w, _ := s.as("root", http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 1800}); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), all) {
		t.Fatalf("a change at the ceiling: %d %s", w.Code, w.Body)
	}
	if w, _ := s.as("root", http.MethodPost, "/api/users", map[string]any{"username": "frank", "password": "Frank-Password-1", "role": "viewer"}); w.Code != http.StatusTooManyRequests {
		t.Errorf("making an account at the ceiling: %d %s", w.Code, w.Body)
	}
	for _, c := range []struct {
		method, path string
		body         any
		want         string
	}{
		{http.MethodPut, "/api/users/mk0/role", map[string]string{"role": "viewer"}, "role: admin → viewer"},
		{http.MethodPut, "/api/users/mk1/password", map[string]string{"password": "Reset-By-Admin-1"}, "password"},
		{http.MethodDelete, "/api/users/mk2", nil, "role: admin → ∅"},
	} {
		w, e := s.as("root", c.method, c.path, c.body)
		if w.Code != http.StatusNoContent || e == nil || e.Status != http.StatusNoContent || !strings.Contains(strings.Join(changes(e), "\n"), c.want) {
			t.Errorf("%s %s at the ceiling: %d %s; entry %+v", c.method, c.path, w.Code, w.Body, e)
		}
	}
	// An account that has written all it may is refused at that, as ever, for
	// what needs room: giving a role. Deleting an account needs none.
	if w, _ := s.as("mk1", http.MethodPut, "/api/users/mk4/role", map[string]string{"role": "admin"}); w.Code != http.StatusTooManyRequests || strings.Contains(w.Body.String(), all) {
		t.Errorf("an account past its own budget: %d %s", w.Code, w.Body)
	}
	// A view-only account's own password is not an administrator's doing.
	if w, _ := s.as("viewer", http.MethodPut, "/api/users/viewer/password", map[string]string{"currentPassword": "longenough", "password": "Another-Password-1"}); w.Code != http.StatusTooManyRequests {
		t.Errorf("a view-only account's own password at the ceiling: %d %s", w.Code, w.Body)
	}
	// The volume full: the list of what is still done then is as it was.
	s.space.Free = 1 << 20
	if w, _ := s.as("root", http.MethodDelete, "/api/users/mk5", nil); w.Code != http.StatusInsufficientStorage {
		t.Errorf("deleting an account on a full volume: %d %s", w.Code, w.Body)
	}
	if len(stillAllowed) != 8 {
		t.Errorf("%d routes are allowed on a full volume, which is the owner's list of 7 and the Audit Log's own retention", len(stillAllowed))
	}
}

// Should-fix 3. However many connections an account writes with, it adds no
// more to the log than its budget.
func TestConnectionsAtOnceCannotWritePastTheBudget(t *testing.T) {
	s := newAuditServer(t)
	at := time.Now()
	s.frozen = &at
	s.admins("writer")
	token := s.token("writer")
	before := s.logBytes()
	var wg sync.WaitGroup
	for c := 0; c < 40; c++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var n []map[string]string
			for j := 0; j < 200; j++ {
				n = append(n, map[string]string{"name": fmt.Sprintf("net-%04d-%d-%s", j, c, strings.Repeat("y", 30)), "cidr": fmt.Sprintf("10.%d.%d.0/24", j/250, j%250)})
			}
			for i := 0; ; i++ {
				n[0]["name"] = fmt.Sprint("net-", c, "-", i)
				w := s.send(token, http.MethodPut, "/api/settings/internal-networks", map[string]any{"networks": n})
				if w.Code == http.StatusTooManyRequests && strings.Contains(w.Body.String(), "from one account") {
					return
				}
			}
		}()
	}
	wg.Wait()
	s.log.Flush()
	var refusals int64
	for _, e := range s.oldestFirst() {
		if e.Status >= 400 {
			refusals += 2 << 10 // at most
		}
	}
	const budget = 8 << 20
	if grew := s.logBytes() - before - refusals; grew > budget || grew < budget-(1<<20) {
		t.Errorf("forty connections of one account wrote %.2f MiB of changes; its budget is 8 MiB", float64(grew)/(1<<20))
	}
}

// A body longer than its route takes is refused by its length, with none of
// it read; one that does not say its length is read no further than that.
func TestALongBodyIsRefusedUnread(t *testing.T) {
	s := newAuditServer(t)
	send := func(method, path string, length int, says bool) (*httptest.ResponseRecorder, *countingBody) {
		body := &countingBody{left: length}
		req := httptest.NewRequest(method, path, body)
		if says {
			req.ContentLength = int64(length)
		}
		req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: s.token("root")})
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, req)
		return w, body
	}
	if _, e := s.as("root", http.MethodPost, "/api/users", strings.Repeat("x", maxBody+1)); e == nil || e.Status != http.StatusRequestEntityTooLarge || e.Action != "Create user" {
		t.Errorf("what the log has of one: %+v", e)
	}
	for route := range auditRoutes {
		method, pattern, _ := strings.Cut(route, " ")
		limit := int(bodyLimit(route))
		w, body := send(method, pathParam.ReplaceAllString(pattern, "x"), limit+1, true)
		if w.Code != http.StatusRequestEntityTooLarge || body.read != 0 {
			t.Errorf("%s with a body one byte too long: %d, %d bytes read", route, w.Code, body.read)
		}
		// A handler that reads its body is stopped at the limit.
		w, body = send(method, pathParam.ReplaceAllString(pattern, "x"), 8<<20, false)
		if body.read > limit+(64<<10) {
			t.Errorf("%s with 8 MiB that does not say its length: %d, %d bytes read", route, w.Code, body.read)
		}
	}
	// What changes nothing but has a body is held to the same.
	for route := range unauditedWrites {
		method, path, _ := strings.Cut(route, " ")
		if w, body := send(method, path, maxManifestBody+1, true); w.Code != http.StatusRequestEntityTooLarge || body.read != 0 {
			t.Errorf("%s with a body one byte too long: %d, %d bytes read", route, w.Code, body.read)
		}
		if _, body := send(method, path, 8<<20, false); body.read > maxManifestBody+(64<<10) {
			t.Errorf("%s with 8 MiB that does not say its length: %d bytes read", route, body.read)
		}
	}
	if bodyLimit("PUT /api/users/{username}/password") != maxBody || bodyLimit("POST /api/cnp") != maxManifestBody {
		t.Error("the limits are not what they were")
	}
}
