package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// The sixth review, should-fix 1. Administrators can together use up the room
// their deleting users and setting roles and passwords has in the log, and
// some of them may be doing it on purpose. Stopping an account is not refused
// for that: deleting it, taking from it every role that manages something,
// setting its password. Each is done to an account once, and again only after
// something that does need room, or a sign-in.
func TestAnAdministratorCanAlwaysTakeAnAccountAway(t *testing.T) {
	takenAway = &takenOnce{role: map[string]bool{}, password: map[string]bool{}}
	s := newAuditServer(t)
	at := time.Now()
	s.frozen = &at
	s.admins("abuser", "thief", "third")
	usedUp := func() {
		t.Helper()
		for s.log.Reserve("abuser", true) == nil {
		}
		if err := s.log.Reserve("someone", true); err != audit.ErrApart {
			t.Fatalf("the room is not used up: %v", err)
		}
	}
	usedUp()
	put := func(path string, body any) *http.Response {
		t.Helper()
		w, _ := s.as("root", http.MethodPut, path, body)
		return w.Result()
	}
	role := func(account, role string) int {
		t.Helper()
		return put("/api/users/"+account+"/role", map[string]string{"role": role}).StatusCode
	}
	password := func(account, to string) int {
		t.Helper()
		return put("/api/users/"+account+"/password", map[string]string{"password": to}).StatusCode
	}
	// What gives, or takes nothing, needs room, and there is none.
	if w, _ := s.as("root", http.MethodPut, "/api/users/abuser/role", map[string]string{"role": "admin"}); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "Deleting a user") {
		t.Errorf("giving a role with the room used up: %d %s", w.Code, w.Body)
	}
	// Another change is not refused for it: that room is another.
	if w, _ := s.as("root", http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 1800}); w.Code != http.StatusNoContent {
		t.Errorf("another change: %d %s", w.Code, w.Body)
	}
	// Taking the role that manages: always, once.
	if got := role("abuser", "viewer"); got != http.StatusNoContent {
		t.Errorf("taking an administrator's role: %d", got)
	}
	if got := role("abuser", "viewer"); got != http.StatusTooManyRequests {
		t.Errorf("giving the same role again, which takes nothing: %d", got)
	}
	// Setting a password: once, and again once the account has signed in.
	if got := password("thief", "Reset-By-Admin-1"); got != http.StatusNoContent {
		t.Errorf("setting a password: %d", got)
	}
	if got := password("thief", "Reset-By-Admin-2"); got != http.StatusTooManyRequests {
		t.Errorf("setting it again: %d", got)
	}
	if w := s.anonymous(http.MethodPost, "/api/auth/login", map[string]string{"username": "thief", "password": "Reset-By-Admin-1"}); w.Code != http.StatusOK {
		t.Fatalf("the account signs in: %d %s", w.Code, w.Body)
	}
	if got := password("thief", "Reset-By-Admin-3"); got != http.StatusNoContent {
		t.Errorf("setting a password after the account signed in: %d", got)
	}
	// An account that was made and has never signed in: nobody is in it.
	at = at.Add(time.Hour)
	if w, _ := s.as("root", http.MethodPost, "/api/users", map[string]any{"username": "unused", "password": "Never-Signed-In-1", "role": "viewer"}); w.Code != http.StatusCreated {
		t.Fatalf("making an account: %d %s", w.Code, w.Body)
	}
	usedUp()
	if got := password("unused", "Reset-By-Admin-5"); got != http.StatusTooManyRequests {
		t.Errorf("setting the password of an account nobody has signed in to: %d", got)
	}
	if w, _ := s.as("root", http.MethodDelete, "/api/users/unused", nil); w.Code != http.StatusNoContent {
		t.Errorf("deleting it: %d %s", w.Code, w.Body)
	}
	// One that failed took nothing: the next is not refused for it.
	if got := password("third", "x"); got != http.StatusBadRequest {
		t.Errorf("a password that is too short: %d", got)
	}
	if got := password("third", "Reset-By-Admin-4"); got != http.StatusNoContent {
		t.Errorf("setting a password after one that was refused: %d", got)
	}
	// Deleting: always.
	for _, account := range []string{"abuser", "thief", "third"} {
		if w, e := s.as("root", http.MethodDelete, "/api/users/"+account, nil); w.Code != http.StatusNoContent || e == nil || e.Status != http.StatusNoContent {
			t.Errorf("deleting %s: %d %s; entry %+v", account, w.Code, w.Body, e)
		}
	}
	// With room again an account is given a managing role, and that can be
	// taken from it once more when the room is gone.
	s.admins("abuser")
	if got := role("abuser", "viewer"); got != http.StatusNoContent {
		t.Errorf("an account of the same name, made anew: %d", got)
	}
	at = at.Add(30 * time.Minute)
	if got := role("abuser", "admin"); got != http.StatusNoContent {
		t.Fatalf("giving a role with room: %d", got)
	}
	usedUp()
	if got := role("abuser", "viewer"); got != http.StatusNoContent {
		t.Errorf("taking the role it was given since: %d", got)
	}
	// A full volume refuses these as it refuses any change.
	s.space.Free = 1 << 20
	if w, _ := s.as("root", http.MethodDelete, "/api/users/abuser", nil); w.Code != http.StatusInsufficientStorage {
		t.Errorf("deleting an account on a full volume: %d %s", w.Code, w.Body)
	}
}

type connOf struct {
	full, busy bool
	served     []string
	streams    int
	ordinary   int
}

func (c *connOf) Ordinary() bool {
	c.ordinary++
	return !c.busy
}

func (c *connOf) Stream() bool {
	c.streams++
	return !c.full
}

func (c *connOf) Serve(account string) bool {
	c.served = append(c.served, account)
	return !c.full
}

// The sixth review, must-fix 1. The server is told whose request is under way
// on a connection, once the session has been found good, and a request is
// refused when it says the account has as many as it may. Nobody's request is
// not counted to anybody.
func TestTheServerIsToldWhoseRequestIsUnderWay(t *testing.T) {
	s := newAuditServer(t)
	get := func(c *connOf, token string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/audit?limit=1", nil)
		if token != "" {
			req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: token})
		}
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, req.WithContext(WithConn(req.Context(), c)))
		return w.Code
	}
	c := &connOf{}
	if got := get(c, s.token("root")); got != http.StatusOK || len(c.served) != 1 || c.served[0] != "root" {
		t.Errorf("a signed-in request: %d, the server was told %v", got, c.served)
	}
	c = &connOf{}
	if got := get(c, ""); got != http.StatusUnauthorized || len(c.served) != 0 {
		t.Errorf("a request of nobody's: %d, the server was told %v", got, c.served)
	}
	c = &connOf{full: true}
	if got := get(c, s.token("root")); got != http.StatusTooManyRequests {
		t.Errorf("one more than the account may have under way: %d", got)
	}
	// The eighth review: an account that does not administer the cluster is
	// one of those that have only so many places together.
	if err := s.users.Create("looker", "longenough", auth.RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	c = &connOf{busy: true}
	if got := get(c, s.token("root")); got != http.StatusOK || c.ordinary != 0 {
		t.Errorf("an administrator with the others' places taken: %d, counted with them %d times", got, c.ordinary)
	}
	if got := get(c, s.token("looker")); got != http.StatusServiceUnavailable {
		t.Errorf("a viewer with the others' places taken: %d", got)
	}
	c = &connOf{}
	if got := get(c, s.token("looker")); got == http.StatusServiceUnavailable || c.ordinary != 1 {
		t.Errorf("a viewer: %d, counted %d times", got, c.ordinary)
	}
}

// The seventh review, should-fix 2. An event stream that is open ends when
// the account's sessions do, and when what it was opened with is no longer
// what the account has: it does not go on receiving events, or holding its
// connection, until the page is closed.
func TestAnAccountsStreamsEndWithItsSessions(t *testing.T) {
	s := newAuditServer(t)
	if err := s.users.Create("watcher", "longenough", auth.RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	open := func(account, token string) chan struct{} {
		t.Helper()
		count := func() int {
			liveStreams.mu.Lock()
			defer liveStreams.mu.Unlock()
			return len(liveStreams.of[account])
		}
		before, done := count(), make(chan struct{})
		req := httptest.NewRequest(http.MethodGet, "/api/security-events/stream", nil)
		req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: token})
		go func() {
			s.h.ServeHTTP(httptest.NewRecorder(), req)
			close(done)
		}()
		until(t, "the stream of "+account+" is open", func() bool { return count() > before })
		return done
	}
	ended := func(done chan struct{}) bool {
		select {
		case <-done:
			return true
		case <-time.After(2 * time.Second):
			return false
		}
	}
	for _, c := range []struct {
		what, method, path string
		body               any
	}{
		{"its role is changed", http.MethodPut, "/api/users/watcher/role", map[string]string{"role": "admin"}},
		{"it is limited to a namespace", http.MethodPut, "/api/users/watcher/namespaces", map[string][]string{"namespaces": {"shop"}}},
		{"its password is set", http.MethodPut, "/api/users/watcher/password", map[string]string{"password": "Reset-By-Admin-1"}},
		{"it is deleted", http.MethodDelete, "/api/users/watcher", nil},
	} {
		if _, ok := s.users.Get("watcher"); !ok {
			t.Fatal("no account to watch with")
		}
		stream, other := open("watcher", s.token("watcher")), open("root", s.token("root"))
		if w, _ := s.as("root", c.method, c.path, c.body); w.Code >= 300 {
			t.Fatalf("%s: %d %s", c.what, w.Code, w.Body)
		}
		if !ended(stream) {
			t.Errorf("when %s, its stream stays open", c.what)
		}
		select {
		case <-other:
			t.Errorf("when %s, another account's stream ends", c.what)
		default:
		}
		liveStreams.ended("root", "")
		<-other
	}
	// Signing out ends the streams of that session, and of no other.
	one, two := s.token("root"), s.token("root")
	first, second := open("root", one), open("root", two)
	if w := s.send(one, http.MethodPost, "/api/auth/logout", nil); w.Code >= 300 {
		t.Fatalf("signing out: %d %s", w.Code, w.Body)
	}
	if !ended(first) {
		t.Error("after signing out, the session's stream stays open")
	}
	select {
	case <-second:
		t.Error("signing out ended the stream of another session of the account")
	default:
	}
	liveStreams.ended("root", "")
	<-second
	// A stream that is being opened as its session ends is not listed yet
	// when the others are ended: it looks again once it is.
	gone := httptest.NewRequest(http.MethodGet, "/api/security-events/stream", nil)
	gone = gone.WithContext(context.WithValue(gone.Context(), claimsKey, &auth.Claims{Username: "watcher"}))
	late := httptest.NewRecorder()
	liveStream(s.users, auth.NewRoleStore(filepath.Join(t.TempDir(), "roles.json")), func(http.ResponseWriter, *http.Request) { t.Error("a stream is opened for an account that is gone") })(late, gone)
	if late.Code != http.StatusUnauthorized {
		t.Errorf("a stream opened as its account is deleted: %d", late.Code)
	}
	// There are only so many streams: the server says when.
	req := httptest.NewRequest(http.MethodGet, "/api/security-events/stream", nil)
	req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: s.token("root")})
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req.WithContext(WithConn(req.Context(), &refusesStreams{})))
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("a stream with none left: %d %s", w.Code, w.Body)
	}
}

type refusesStreams struct{}

func (refusesStreams) Ordinary() bool { return true }

func (refusesStreams) Serve(string) bool { return true }
func (refusesStreams) Stream() bool      { return false }
