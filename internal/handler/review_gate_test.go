package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A test of settings whose server never answers ends when the browser gives
// up, and takes nothing with it: the administrator can go on changing things.
func TestAnAbandonedTestDoesNotKeepTheAdministratorFromChanges(t *testing.T) {
	s := newDirectoryServer(t)
	root := s.cookie("root")
	do(s.h, root, http.MethodPut, "/api/settings/directory", validDirectory)
	srv := httptest.NewServer(s.h)
	defer srv.Close()
	s.ad.hang.Store(true)
	for i := 0; i < 6; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/settings/directory/test",
			strings.NewReader(`{"config":{"url":"ldaps://dc.example.test","bindDN":"svc@example.test","baseDN":"DC=example,DC=test"},"username":"alice"}`))
		req.AddCookie(root)
		req.Header.Set("Content-Type", "application/json")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
			t.Fatalf("test %d was answered: %d", i+1, resp.StatusCode)
		}
		cancel()
	}
	s.ad.hang.Store(false)
	// Each of them has let go by the time the server has seen its browser leave.
	deadline := time.Now().Add(5 * time.Second)
	for {
		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/settings/directory", strings.NewReader(validDirectory))
		req.AddCookie(root)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNoContent {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a change after six abandoned tests: %d", resp.StatusCode)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
