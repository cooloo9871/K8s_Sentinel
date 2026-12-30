package handler

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

func TestTheServersCertificateIsFetchedAndNothingIsSaved(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory)
	before := s.settings.Get()
	s.ad.certificate = auth.ServerCertificate{
		Subject: "CN=dc1", Names: []string{"dc1.example.test"}, Issuer: "CN=Example Root", Fingerprint: "AB:CD",
		Trusts: auth.TrustsCA, TrustedSubject: "CN=Example Root", CACert: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", TLSServerName: "dc1.example.test",
	}
	w := do(s.h, root, http.MethodPost, "/api/settings/directory/certificate", `{"url":" ldaps://10.0.0.5 "}`)
	if w.Code != http.StatusOK {
		t.Fatalf("certificate: %d %s", w.Code, w.Body.String())
	}
	for _, want := range []string{`"fingerprint":"AB:CD"`, `"names":["dc1.example.test"]`, `"issuer":"CN=Example Root"`, `"trusts":"ca"`, `"tlsServerName":"dc1.example.test"`, `"caCert":"-----BEGIN CERTIFICATE-----`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("answer has no %s: %s", want, w.Body.String())
		}
	}
	if len(s.ad.fetched) != 1 || s.ad.fetched[0] != "ldaps://10.0.0.5" {
		t.Errorf("asked for the certificate of %q", s.ad.fetched)
	}
	// It is the form that takes it, on Trust; saving is Save's.
	if got := s.settings.Get(); got.CACert != before.CACert || got.TLSServerName != before.TLSServerName {
		t.Errorf("fetching the certificate changed the saved settings: %+v", got)
	}
	// Neither the bind account nor its password went anywhere.
	if len(s.ad.tested) != 0 || len(s.ad.asked) != 0 {
		t.Errorf("the directory was bound to: %v %v", s.ad.tested, s.ad.asked)
	}
	var found bool
	for _, e := range s.audit.List() {
		if e.Action == "Get the Active Directory server's certificate" {
			found = true
			detail := do(s.h, root, http.MethodGet, "/api/audit?id="+url.QueryEscape(e.ID), "").Body.String()
			if e.User != "root" || e.Status != http.StatusOK || !strings.Contains(detail, "ldaps://10.0.0.5") {
				t.Errorf("audit entry = %+v\n%s", e, detail)
			}
		}
	}
	if !found {
		t.Error("no audit entry for fetching the certificate")
	}
}

func TestFetchingACertificateIsForWhoManagesTheSystem(t *testing.T) {
	s := newDirectoryServer(t)
	if err := s.users.Create("vera", "longenough", auth.RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	if w := do(s.h, s.cookie("vera"), http.MethodPost, "/api/settings/directory/certificate", `{"url":"ldaps://dc.example.test"}`); w.Code != http.StatusForbidden {
		t.Errorf("a viewer fetched a certificate: %d", w.Code)
	}
	if w := do(s.h, &http.Cookie{Name: "none"}, http.MethodPost, "/api/settings/directory/certificate", `{"url":"ldaps://dc.example.test"}`); w.Code != http.StatusUnauthorized {
		t.Errorf("nobody fetched a certificate: %d", w.Code)
	}
	if len(s.ad.fetched) != 0 {
		t.Errorf("the server was connected to: %v", s.ad.fetched)
	}
}

func TestWhyACertificateCouldNotBeFetchedIsSaid(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	s.ad.certificateErr = errors.New("the server URL must look like ldaps://dc.example.com (only ldaps is accepted)")
	if w := do(s.h, root, http.MethodPost, "/api/settings/directory/certificate", `{"url":"http://x"}`); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "server URL") {
		t.Errorf("a URL that is not one: %d %s", w.Code, w.Body.String())
	}
	s.ad.certificateErr = fmt.Errorf("%w: dial tcp: connection refused", auth.ErrDirectoryUnavailable)
	if w := do(s.h, root, http.MethodPost, "/api/settings/directory/certificate", `{"url":"ldaps://dc.example.test"}`); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "connection refused") {
		t.Errorf("a server that is not there: %d %s", w.Code, w.Body.String())
	}
	if w := do(s.h, root, http.MethodPost, "/api/settings/directory/certificate", `{`); w.Code != http.StatusBadRequest {
		t.Errorf("a body that is not JSON: %d", w.Code)
	}
}

// An empty list of namespaces is the whole cluster, so it has to be said: a
// tick that was missed must not be what gives a group everything.
func TestAMappingWithNoNamespaceIsTheWholeClusterOnlyWhenItSaysSo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "directory.json")
	s := newDirectoryServer(t)
	s.settings = auth.NewDirectoryStore(path)
	s.h = New(Config{Users: s.users, Secret: []byte("0123456789abcdef0123456789abcdef"), Audit: s.audit, Directory: s.ad, DirectorySettings: s.settings})
	root := s.cookie("root")
	settings := func(mapping string) string {
		return `{"enabled":true,"url":"ldaps://dc.example.test","bindDN":"svc@example.test","bindPassword":"svc-password","baseDN":"DC=example,DC=test","mappings":[{"group":"Viewers","role":"viewer","namespaces":["team-a"]},` + mapping + `]}`
	}
	for name, mapping := range map[string]string{
		"nothing ticked":             `{"group":"Ops","role":"admin","namespaces":[]}`,
		"no list":                    `{"group":"Ops","role":"admin"}`,
		"blanks only":                `{"group":"Ops","role":"admin","namespaces":[" "]}`,
		"said not to be":             `{"group":"Ops","role":"admin","namespaces":[],"wholeCluster":false}`,
		"the whole cluster and some": `{"group":"Ops","role":"admin","namespaces":["team-a"],"wholeCluster":true}`,
	} {
		for _, at := range []struct{ method, path, body string }{
			{http.MethodPut, "/api/settings/directory", settings(mapping)},
			{http.MethodPost, "/api/settings/directory/test", `{"config":` + settings(mapping) + `}`},
		} {
			w := do(s.h, root, at.method, at.path, at.body)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Ops") || !strings.Contains(w.Body.String(), "namespace") {
				t.Errorf("%s, %s %s: %d %s; want it refused, naming the mapping", name, at.method, at.path, w.Code, w.Body.String())
			}
		}
	}
	if len(s.settings.Get().Mappings) != 0 || len(s.ad.tested) != 0 {
		t.Fatalf("something was saved or tried: %+v", s.settings.Get().Mappings)
	}
	// Switched off they are checked all the same: what is saved is what is
	// there when it is switched on.
	off := strings.Replace(settings(`{"group":"Ops","role":"admin","namespaces":[]}`), `"enabled":true`, `"enabled":false`, 1)
	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", off); w.Code != http.StatusBadRequest {
		t.Errorf("switched off: %d %s", w.Code, w.Body.String())
	}

	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", settings(`{"group":"Ops","role":"admin","namespaces":[],"wholeCluster":true}`)); w.Code != http.StatusNoContent {
		t.Fatalf("the whole cluster, said so: %d %s", w.Code, w.Body.String())
	}
	got := do(s.h, root, http.MethodGet, "/api/settings/directory", "").Body.String()
	for _, want := range []string{
		`{"group":"Viewers","role":"viewer","namespaces":["team-a"],"wholeCluster":false}`,
		`{"group":"Ops","role":"admin","namespaces":[],"wholeCluster":true}`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("settings have no %s: %s", want, got)
		}
	}
	// What was read can be sent back as it is.
	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", strings.Replace(got, `"bindPasswordSet":true`, `"bindPasswordSet":true,"bindPassword":"svc-password"`, 1)); w.Code != http.StatusNoContent {
		t.Errorf("the settings as they were read: %d %s", w.Code, w.Body.String())
	}
	// The file is as it always was: settings saved by an earlier version read
	// the same, and an earlier version reads these.
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(file), "wholeCluster") {
		t.Errorf("the settings file says wholeCluster: %s", file)
	}
}

// Settings from before: an empty list was the whole cluster, and is read as
// that with nothing done by hand. A namespace the cluster no longer has is
// the handler's to keep, not to judge.
func TestMappingsSavedBeforeCarryOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "directory.json")
	saved := `{"enabled":true,"url":"ldaps://dc.example.test","tlsServerName":"","caCert":"","bindDN":"svc@example.test","bindPassword":"svc-password","baseDN":"DC=example,DC=test","mappings":[{"group":"Admins","role":"admin","namespaces":null},{"group":"Old","role":"viewer","namespaces":["long-gone"]}]}`
	if err := os.WriteFile(path, []byte(saved), 0600); err != nil {
		t.Fatal(err)
	}
	s := newDirectoryServer(t)
	s.settings = auth.NewDirectoryStore(path)
	s.h = New(Config{Users: s.users, Secret: []byte("0123456789abcdef0123456789abcdef"), Audit: s.audit, Directory: s.ad, DirectorySettings: s.settings})
	root := s.cookie("root")
	got := do(s.h, root, http.MethodGet, "/api/settings/directory", "").Body.String()
	for _, want := range []string{
		`{"group":"Admins","role":"admin","namespaces":[],"wholeCluster":true}`,
		`{"group":"Old","role":"viewer","namespaces":["long-gone"],"wholeCluster":false}`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("settings have no %s: %s", want, got)
		}
	}
	if w := do(s.h, root, http.MethodPut, "/api/settings/directory", got); w.Code != http.StatusNoContent {
		t.Fatalf("saved again as read: %d %s", w.Code, w.Body.String())
	}
	if ms := s.settings.Get().Mappings; len(ms) != 2 || len(ms[0].Namespaces) != 0 || len(ms[1].Namespaces) != 1 || ms[1].Namespaces[0] != "long-gone" {
		t.Errorf("mappings = %+v", ms)
	}
}

// What a directory server answers, or has in its certificate, is in the
// reason a sign-in failed. It is one line of the log, whatever is in it.
func TestWhatAServerSaysCannotWriteLinesIntoTheLog(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	forged := "\n2026/12/28 10:00:00 auth: Active Directory sign-in of \"admin\" succeeded; since Sentinel started: 1\x1b[2J"
	for _, err := range []error{
		fmt.Errorf("%w: it presented CN=dc1%s%s", auth.ErrDirectoryUnavailable, forged, strings.Repeat("A", 50000)),
		fmt.Errorf("%w: %s", auth.ErrDirectorySettings, forged),
		fmt.Errorf("the server said%s", forged),
	} {
		// A line that an earlier test left to be written some seconds later
		// (a count of lost audit requests) can land here, once. A forged line
		// is there every time: so the sign-in is made again, and has to come
		// out clean. No line is left out of the count for what it says.
		var s directoryServer
		logged := ""
		for range 3 {
			out.Reset()
			s = newDirectoryServer(t)
			s.ad.err = err
			s.signIn("olga", adPassword)
			if logged = out.String(); strings.Count(logged, "\n") == 2 {
				break
			}
		}
		// The request itself is a line of the log too.
		if strings.Count(logged, "\n") != 2 || strings.Contains(logged, "\x1b") || len(logged) > 3000 {
			t.Errorf("the log got %d lines and %d bytes:\n%.300s", strings.Count(logged, "\n"), len(logged), logged)
		}
		if !strings.Contains(logged, `sign-in of "olga"`) {
			t.Errorf("the log has no line of the sign-in: %.300s", logged)
		}
	}
}
