package handler

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// What a review of the first LDAP sign-in found. Each of these failed before
// its fix.

// A session is over for good once its account is gone: an account of that
// name made afterwards is not the one it was made for.
func TestASessionDoesNotComeBackWithAnAccountMadeAgain(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory)

	// By a group: the settings are saved, and she signs in again.
	alice := sessionCookie(s.signIn("alice", adPassword))
	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory); w.Code != http.StatusNoContent {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if w := s.signIn("alice", adPassword); w.Code != http.StatusOK {
		t.Fatalf("alice again: %d", w.Code)
	}
	if w := do(s.h, alice, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("alice's session from before the save, once she has signed in again: %d, want 401", w.Code)
	}

	// By name: deleted, and added again.
	do(s.h, root, http.MethodPost, "/api/users", `{"username":"nora","source":"ad","role":"viewer"}`)
	nora := sessionCookie(s.signIn("nora", adPassword))
	if w := do(s.h, root, http.MethodDelete, "/api/users/nora", ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", w.Code)
	}
	do(s.h, root, http.MethodPost, "/api/users", `{"username":"nora","source":"ad","role":"admin"}`)
	if w := do(s.h, nora, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("nora's session from before she was deleted: %d %s, want 401", w.Code, w.Body.String())
	}

	// A local account, the same.
	do(s.h, root, http.MethodPost, "/api/users", `{"username":"bob","password":"longenough","role":"viewer"}`)
	bob := sessionCookie(s.signIn("bob", "longenough"))
	do(s.h, root, http.MethodDelete, "/api/users/bob", "")
	do(s.h, root, http.MethodPost, "/api/users", `{"username":"bob","password":"longenough","role":"admin"}`)
	if w := do(s.h, bob, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("bob's session from before he was deleted: %d, want 401", w.Code)
	}
}

// Saving the settings ends the sessions of the accounts given a role by name
// too, also the one made a moment before.
func TestSavingDirectorySettingsEndsASessionMadeInTheSameSecond(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory)
	do(s.h, root, http.MethodPost, "/api/users", `{"username":"nora","source":"ad","role":"viewer"}`)
	nora := sessionCookie(s.signIn("nora", adPassword))
	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory); w.Code != http.StatusNoContent {
		t.Fatalf("save: %d", w.Code)
	}
	if w := do(s.h, nora, http.MethodGet, "/api/auth/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("nora's session, made in the second of the save: %d, want 401", w.Code)
	}
}

// A directory that cannot be reached is not a wrong guess: it does not use up
// the attempts of the address, the local administrator's among them.
func TestADirectoryThatIsDownDoesNotUseUpTheAttempts(t *testing.T) {
	s := newDirectoryServer(t)
	do(s.h, s.cookie("root"), http.MethodPut, "/api/settings/directory", validDirectory)
	s.ad.err = fmt.Errorf("%w: connection refused", auth.ErrDirectoryUnavailable)
	for i := 0; i < 8; i++ {
		if w := s.signIn("alice", adPassword); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("attempt %d: %d %s", i+1, w.Code, w.Body.String())
		}
	}
	if w := s.signIn("root", "longenough"); w.Code != http.StatusOK {
		t.Errorf("the local admin after the outage: %d %s", w.Code, w.Body.String())
	}
}

// Somebody who has an account from the directory that is up signs in however
// the name is typed, while the other directory is down.
func TestAnAccountSignsInByAnyFormOfItsNameWhileTheOtherDirectoryIsDown(t *testing.T) {
	s := newTwoDirectories(t)
	if w := s.signIn("alice", adPassword); w.Code != http.StatusOK {
		t.Fatalf("alice, before: %d", w.Code)
	}
	s.ad.accounts["ALICE"] = s.ad.accounts["alice"]
	s.ldap.err = fmt.Errorf("%w: connection refused", auth.ErrLDAPUnavailable)
	for _, typed := range []string{"alice", "ALICE", " Alice ", `EXAMPLE\alice`} {
		if w := s.signIn(typed, adPassword); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"username":"alice"`) {
			t.Errorf("%q: %d %s", typed, w.Code, w.Body.String())
		}
	}
	// A name nobody has an account for still waits for LDAP's answer.
	if w := s.signIn("sam", adPassword); w.Code != http.StatusServiceUnavailable {
		t.Errorf("sam: %d, want 503", w.Code)
	}
}

// The saved bind password goes to the saved server and to no other.
func TestTheSavedBindPasswordIsNotSentToAnotherServer(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory)
	for name, url := range map[string]string{
		"another host": "ldaps://elsewhere.example.test",
		"another port": "ldaps://dc.example.test:6360",
	} {
		s.ad.tested = nil
		w := do(s.h, root, http.MethodPost, "/api/settings/directory/test", `{"config":{"url":"`+url+`","bindDN":"svc@example.test","baseDN":"DC=example,DC=test"}}`)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "bind password") || len(s.ad.tested) != 0 {
			t.Errorf("test of %s: %d %s, reached out %d times; want refused until the password is typed", name, w.Code, w.Body.String(), len(s.ad.tested))
		}
		if w := do(s.h, root, http.MethodPut, "/api/settings/directory", strings.Replace(strings.Replace(validDirectory, "ldaps://dc.example.test", url, 1), `"bindPassword":"svc-password",`, "", 1)); w.Code != http.StatusBadRequest {
			t.Errorf("save of %s without the password: %d, want 400", name, w.Code)
		}
	}
	// The same server, spelled another way, is the same server.
	w := do(s.h, root, http.MethodPost, "/api/settings/directory/test", `{"config":{"url":"ldaps://DC.example.test:636","bindDN":"svc@example.test","baseDN":"DC=example,DC=test"}}`)
	if w.Code != http.StatusOK || len(s.ad.tested) != 1 || s.ad.tested[0].BindPassword != "svc-password" {
		t.Errorf("test of the saved server: %d %s", w.Code, w.Body.String())
	}
	// With the password typed, another server is tested.
	w = do(s.h, root, http.MethodPost, "/api/settings/directory/test", `{"config":{"url":"ldaps://elsewhere.example.test","bindDN":"svc@example.test","bindPassword":"typed","baseDN":"DC=example,DC=test"}}`)
	if w.Code != http.StatusOK {
		t.Errorf("test with the password typed: %d %s", w.Code, w.Body.String())
	}
}

// A sign-in that was decided under settings saved over while it was under way
// makes no account and no session.
func TestASignInUnderWayWhileTheSettingsAreSavedIsNotLetIn(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory)
	do(s.h, root, http.MethodPost, "/api/users", `{"username":"nora","source":"ad","role":"viewer"}`)
	for _, name := range []string{"alice", "nora"} {
		// The directory has said yes; the administrator saves before the
		// account is written.
		s.ad.checking = func() {
			s.ad.checking = nil
			if w := do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory); w.Code != http.StatusNoContent {
				t.Errorf("save: %d %s", w.Code, w.Body.String())
			}
		}
		w := s.signIn(name, adPassword)
		if w.Code != http.StatusServiceUnavailable || sessionCookie(w) != nil {
			t.Errorf("%s: %d %s; want refused, to try again", name, w.Code, w.Body.String())
		}
		if w := s.signIn(name, adPassword); w.Code != http.StatusOK {
			t.Errorf("%s, again: %d", name, w.Code)
		}
	}
}

// Without a password no directory is asked anything.
func TestWithoutAPasswordNoDirectoryIsAsked(t *testing.T) {
	s := newTwoDirectories(t)
	if w := s.signIn("lena", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("no password: %d", w.Code)
	}
	if n := len(s.ad.found) + len(s.ldap.found) + len(s.ad.asked) + len(s.ldap.asked); n != 0 {
		t.Errorf("the directories were asked %d things", n)
	}
}

// With two directories, the one a name is found in is asked who it is once.
func TestADirectoryIsAskedOnceWhoANameIs(t *testing.T) {
	s := newTwoDirectories(t)
	if w := s.signIn("lena", adPassword); w.Code != http.StatusOK {
		t.Fatalf("lena: %d", w.Code)
	}
	if len(s.ldap.found) != 1 || len(s.ad.found) != 1 || len(s.ldap.asked) != 1 || len(s.ad.asked) != 0 {
		t.Errorf("LDAP was asked who %v and for the password of %v; Active Directory who %v and for the password of %v", s.ldap.found, s.ldap.asked, s.ad.found, s.ad.asked)
	}
}

// An account in more groups than can be read is refused, and that is not an
// outage.
func TestAnAccountWithTooManyGroupsIsRefusedNotUnavailable(t *testing.T) {
	for name, s := range map[string]directoryServer{"one directory": newDirectoryServer(t), "two": newTwoDirectories(t).directoryServer} {
		do(s.h, s.cookie("root"), http.MethodPut, "/api/settings/directory", validDirectory)
		s.ad.err = fmt.Errorf("%w: more than 1000", auth.ErrDirectoryGroups)
		if w := s.signIn("alice", adPassword); w.Code != http.StatusUnauthorized || strings.TrimSpace(w.Body.String()) != "invalid credentials" {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
}
