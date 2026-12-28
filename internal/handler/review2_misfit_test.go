package handler

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// auth.ErrDirectorySettings is new with the second review: this test has
// nothing to be compiled against before it.

// A directory that answers, and is not what its settings say, is not said to
// be unreachable, and nobody's password is said to be wrong.
func TestSettingsThatDoNotFitTheDirectoryAreSaidToBeThat(t *testing.T) {
	for name, adOff := range map[string]bool{"both directories": false, "LDAP alone": true} {
		s := newTwoDirectories(t)
		s.ad.off = adOff
		s.ldap.err = fmt.Errorf("%w: the group base DN ou=nope,dc=example,dc=test was not found in the directory", auth.ErrDirectorySettings)
		for i := 0; i < 8; i++ {
			w := s.signIn("lena", adPassword)
			if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "LDAP sign-in is set up wrongly: its group base DN was not found") || strings.Contains(w.Body.String(), "reached") {
				t.Fatalf("%s, attempt %d: %d %s", name, i+1, w.Code, w.Body.String())
			}
		}
		if e := s.lastSignIn(t); e.Status != http.StatusServiceUnavailable || !strings.Contains(e.Reason, "group base DN") {
			t.Errorf("%s: recorded %d %q", name, e.Status, e.Reason)
		}
		// It was nobody's wrong guess, and the others are not kept out by it.
		if w := s.signIn("root", "longenough"); w.Code != http.StatusOK {
			t.Errorf("%s: the local admin: %d %s", name, w.Code, w.Body.String())
		}
	}
}
