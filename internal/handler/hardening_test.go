package handler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// Follow-ups of the reviews of the audit log.

// A few hundred sign-ins at once, each from an address of its own, kept the
// Pod's processors on password hashes until the health probe went unanswered.
func TestFewPasswordsAreCheckedAtOnce(t *testing.T) {
	g := newSignInGate()
	ctx := context.Background()
	// One is being checked, from an address nobody has signed in from.
	res, first := g.enter(ctx, "203.0.113.1")
	if res != signInGo {
		t.Fatalf("the first sign-in: %d", res)
	}
	// The same address has to wait for it.
	if res, _ := g.enter(ctx, "203.0.113.1"); res != signInOne {
		t.Errorf("a second sign-in from an address with one under way: %d", res)
	}
	// Others wait in line, so many of them; the rest are told at once.
	var wg sync.WaitGroup
	checking, most := 0, 0
	var mu sync.Mutex
	for i := 0; i < signInLine[2]; i++ {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			res, done := g.enter(ctx, ip)
			if res != signInGo {
				t.Errorf("%s, within the line: %d", ip, res)
				return
			}
			mu.Lock()
			if checking++; checking > most {
				most = checking
			}
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
			checking--
			mu.Unlock()
			done()
		}(fmt.Sprint("198.51.100.", i))
	}
	until(t, "the line is full", func() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.waiting[2] == signInLine[2] })
	began := time.Now()
	if res, _ := g.enter(ctx, "192.0.2.9"); res != signInBusy || time.Since(began) > time.Second {
		t.Errorf("a sign-in with the line full: %d after %v", res, time.Since(began))
	}
	// An address somebody has signed in from does not stand in that line.
	g.knows("root", "192.0.2.77", true)
	began = time.Now()
	res, known := g.enter(ctx, "192.0.2.77")
	if res != signInGo || time.Since(began) > time.Second {
		t.Fatalf("a sign-in from a known address, with the other line full: %d after %v", res, time.Since(began))
	}
	known()
	first()
	wg.Wait()
	if most != 1 {
		t.Errorf("%d passwords from new addresses were checked at once", most)
	}
	if len(g.under) != 0 {
		t.Errorf("addresses still counted as under way: %v", g.under)
	}
	// Whoever gave up while waiting has nothing checked.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if res, _ := g.enter(gone, "192.0.2.10"); res == signInGo {
		t.Error("a password is checked for a request that was given up")
	}
}

// A few accounts that manage nothing, signing in rightly and again and again
// from their own addresses, filled the line an administrator's address stood
// in with theirs.
func TestAnAdministratorsAddressDoesNotWaitBehindOtherAccounts(t *testing.T) {
	g := newSignInGate()
	ctx := context.Background()
	g.knows("root", "198.51.100.7", true)
	var release []func()
	for i := 0; i <= signInLine[1]; i++ {
		ip := fmt.Sprint("10.9.0.", i)
		g.knows(fmt.Sprint("viewer", i/8), ip, false)
		go func() {
			if res, done := g.enter(ctx, ip); res == signInGo {
				g.mu.Lock()
				release = append(release, done)
				g.mu.Unlock()
				<-ctx.Done()
			}
		}()
	}
	until(t, "the line of the other known addresses is full", func() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.waiting[1] == signInLine[1] })
	g.knows("viewer0", "10.9.1.1", false)
	if res, _ := g.enter(ctx, "10.9.1.1"); res != signInBusy {
		t.Errorf("another known address with its line full: %d", res)
	}
	began := time.Now()
	res, done := g.enter(ctx, "198.51.100.7")
	if res != signInGo || time.Since(began) > time.Second {
		t.Fatalf("the administrator's address, with the line of the others full: %d after %v", res, time.Since(began))
	}
	done()
	// An account that no longer manages the system stands with the others.
	g.knows("root", "198.51.100.7", false)
	if res, _ := g.enter(ctx, "198.51.100.7"); res != signInBusy {
		t.Errorf("the address of an account that manages the system no more: %d", res)
	}
	g.knows("root", "198.51.100.7", true)
	if g.admins["198.51.100.7"] != 1 || len(g.admins) != 1 {
		t.Errorf("addresses of administrators: %v", g.admins)
	}
}

// One view-only account that signed in from 4100 addresses had put the
// administrators' addresses out of what was remembered.
func TestAnAccountForgetsOnlyItsOwnAddresses(t *testing.T) {
	g := newSignInGate()
	known := func(ip string) bool { g.mu.Lock(); defer g.mu.Unlock(); return g.known[ip] > 0 }
	g.knows("root", "198.51.100.7", true)
	for i := 0; i < 4100; i++ {
		g.knows("viewer", fmt.Sprint("10.0.", i/256, ".", i%256), false)
	}
	if !known("198.51.100.7") {
		t.Fatal("the administrator's address was forgotten for another account's")
	}
	if n := len(g.accounts["viewer"].from); n != signInEach || len(g.known) != signInEach+1 {
		t.Errorf("%d addresses remembered for the one account, %d in all", n, len(g.known))
	}
	if known("10.0.0.0") || !known("10.0.16.3") {
		t.Error("the account's addresses are not its latest")
	}
	// An address two accounts signed in from is known while either has it.
	g.knows("viewer", "198.51.100.7", false)
	for i := 0; i < signInEach; i++ {
		g.knows("viewer", fmt.Sprint("10.1.0.", i), false)
	}
	if !known("198.51.100.7") {
		t.Error("an address was forgotten that another account still has")
	}
	// Nor do many accounts that do not manage the system put it out.
	for i := 0; i < signInAccounts+50; i++ {
		g.knows(fmt.Sprint("user", i), fmt.Sprint("10.2.", i/256, ".", i%256), false)
	}
	if !known("198.51.100.7") || len(g.accounts) > signInAccounts {
		t.Errorf("after %d more accounts: the administrator's address known %v, %d accounts remembered", signInAccounts+50, known("198.51.100.7"), len(g.accounts))
	}
	if g.accounts["root"] == nil || known("10.2.0.0") {
		t.Error("room was not made by the account that signed in longest ago")
	}
}

// A sign-in that is not checked is answered, and a right password still signs in.
func TestASignInSaysWhenItIsNotChecked(t *testing.T) {
	s := newAuditServer(t)
	signIn := func(ip string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"root","password":"wrong"}`))
		req.RemoteAddr = ip + ":4711"
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, req)
		return w.Code
	}
	if got := signIn("203.0.113.5"); got != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d", got)
	}
	signIns.mu.Lock()
	signIns.under["203.0.113.6"] = true
	signIns.mu.Unlock()
	t.Cleanup(func() { signIns.mu.Lock(); delete(signIns.under, "203.0.113.6"); signIns.mu.Unlock() })
	// Being told to come back is not one of the address's five attempts.
	for i := 0; i < 12; i++ {
		if got := signIn("203.0.113.6"); got != http.StatusTooManyRequests {
			t.Fatalf("sign-in %d from an address with one under way: %d", i, got)
		}
	}
	signIns.mu.Lock()
	delete(signIns.under, "203.0.113.6")
	signIns.mu.Unlock()
	if got := signIn("203.0.113.6"); got != http.StatusUnauthorized {
		t.Errorf("after being told twelve times to come back, the password is not looked at: %d", got)
	}
}

// One view-only account that asked for the list of network policies sixteen
// times at once had the Pod killed for the memory.
func TestListsAreBuiltFewAtOnceAndOneForAnAccount(t *testing.T) {
	s := newAuditServer(t)
	old := lists
	lists = newListGate()
	lists.last["/api/cnp"] = 100 // answered before, and small
	listWait = 300 * time.Millisecond
	t.Cleanup(func() { lists, listWait = old, 20*time.Second })
	var mu sync.Mutex
	building, most := map[string]int{}, map[string]int{}
	hold := make(chan struct{})
	list := bounded(func(w http.ResponseWriter, r *http.Request) {
		user := usernameFromCtx(r)
		mu.Lock()
		building[user]++
		building[""]++
		for _, k := range []string{user, ""} {
			if building[k] > most[k] {
				most[k] = building[k]
			}
		}
		mu.Unlock()
		<-hold
		mu.Lock()
		building[user]--
		building[""]--
		mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"list": strings.Repeat("x", 2<<20)})
	})
	ask := func(account string) int {
		u, _ := s.users.Get(account)
		def, _ := auth.NewRoleStore("").Get(u.Role)
		req := httptest.NewRequest(http.MethodGet, "/api/cnp", nil)
		rctx := chi.NewRouteContext()
		rctx.RoutePatterns = []string{"/api/cnp"}
		ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
		ctx = context.WithValue(ctx, claimsKey, &auth.Claims{Username: account, Role: u.Role, Perms: def.Permissions})
		w := httptest.NewRecorder()
		list(w, req.WithContext(ctx))
		return w.Code
	}
	var wg sync.WaitGroup
	codes := map[int]int{}
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code := ask("viewer")
			mu.Lock()
			codes[code]++
			mu.Unlock()
		}()
	}
	until(t, "the account's one is being built and its others wait or were refused", func() bool {
		lists.mu.Lock()
		defer lists.mu.Unlock()
		mu.Lock()
		defer mu.Unlock()
		return building["viewer"] == 1 && lists.waiting["viewer"] == listWaiting && codes[http.StatusTooManyRequests] == 64-1-listWaiting
	})
	// An administrator is not behind them.
	done := make(chan int)
	go func() { done <- ask("root") }()
	until(t, "the administrator's is being built", func() bool { mu.Lock(); defer mu.Unlock(); return building["root"] == 1 })
	close(hold)
	if code := <-done; code != http.StatusOK {
		t.Errorf("the administrator's list: %d", code)
	}
	wg.Wait()
	if most["viewer"] != 1 {
		t.Errorf("%d lists of one account were built at once", most["viewer"])
	}
	if codes[http.StatusOK] == 0 || codes[http.StatusOK]+codes[http.StatusServiceUnavailable]+codes[http.StatusTooManyRequests] != 64 {
		t.Errorf("the account's 64 were answered: %v", codes)
	}
	// A list that takes longer to build than the others may wait: an
	// administrator waits it out and reads next, where another account is
	// told to come back.
	hold = make(chan struct{})
	go ask("viewer")
	until(t, "a list is being built", func() bool { mu.Lock(); defer mu.Unlock(); return building["viewer"] == 1 })
	lists.mu.Lock()
	lists.last["/api/cnp"] = listLarge + 1
	lists.mu.Unlock()
	if err := s.users.Create("bystander2", "longenough", auth.RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	go func() { done <- ask("root") }()
	if code := ask("bystander2"); code != http.StatusServiceUnavailable {
		t.Errorf("another account behind a list that takes long: %d", code)
	}
	time.Sleep(2 * listWait)
	select {
	case code := <-done:
		t.Fatalf("the administrator was answered %d while the list was still being built", code)
	default:
	}
	close(hold)
	if code := <-done; code != http.StatusOK {
		t.Errorf("the administrator, after a wait longer than the others have: %d", code)
	}
	until(t, "nothing is under way", func() bool { lists.mu.Lock(); defer lists.mu.Unlock(); return len(lists.busy) == 0 })
	// The size of the last answer is kept: the next like it is built alone.
	lists.mu.Lock()
	size, left := lists.last["/api/cnp"], lists.turns+lists.out+lists.outs+len(lists.busy)+len(lists.waiting)
	lists.mu.Unlock()
	if size < 2<<20 || left != 0 {
		t.Errorf("the size of the last answer is %d; still counted as under way: %d", size, left)
	}
}

// Changing what a role grants left the streams of its accounts open: they
// went on receiving the events the role no longer allowed.
func TestAChangeToARoleEndsTheStreamsOfItsAccounts(t *testing.T) {
	s := newAuditServer(t)
	perms := map[string]string{"events": "view"}
	if w, _ := s.as("root", http.MethodPost, "/api/roles", map[string]any{"name": "watchers", "permissions": perms}); w.Code >= 300 {
		t.Fatalf("the role: %d %s", w.Code, w.Body)
	}
	for _, name := range []string{"watcher", "bystander"} {
		role := auth.Role("watchers")
		if name == "bystander" {
			role = auth.RoleViewer
		}
		if err := s.users.Create(name, "longenough", role, nil); err != nil {
			t.Fatal(err)
		}
	}
	open := func(account string) chan struct{} {
		count := func() int {
			liveStreams.mu.Lock()
			defer liveStreams.mu.Unlock()
			return len(liveStreams.of[account])
		}
		before, done := count(), make(chan struct{})
		req := httptest.NewRequest(http.MethodGet, "/api/security-events/stream", nil)
		req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: s.token(account)})
		go func() {
			s.h.ServeHTTP(httptest.NewRecorder(), req)
			close(done)
		}()
		until(t, "the stream of "+account+" is open", func() bool { return count() > before })
		return done
	}
	stream, other := open("watcher"), open("bystander")
	if w, _ := s.as("root", http.MethodPut, "/api/roles/watchers", map[string]any{"permissions": map[string]string{"network": "view"}}); w.Code >= 300 {
		t.Fatalf("changing the role: %d %s", w.Code, w.Body)
	}
	select {
	case <-stream:
	case <-time.After(2 * time.Second):
		t.Error("the role no longer grants the events, and its account's stream stays open")
	}
	select {
	case <-other:
		t.Error("the stream of an account with another role ended")
	default:
	}
	liveStreams.ended("bystander", "")
	<-other
	// Opened again, it is refused: the role does not grant it now.
	req := httptest.NewRequest(http.MethodGet, "/api/security-events/stream", nil)
	req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: s.token("watcher")})
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("the stream asked again: %d", w.Code)
	}
}
