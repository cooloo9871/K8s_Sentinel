package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// Settings made in the same millisecond had the same id: the second Syslog
// destination or alert rule was refused, and the second registry took the
// place of the first.
func TestSettingsMadeAtTheSameMomentHaveTheirOwnID(t *testing.T) {
	const made = 40
	for _, kind := range []struct {
		path string
		body func(s *auditServer, name string) map[string]any
	}{
		{"/api/rsyslog", func(_ *auditServer, name string) map[string]any {
			return map[string]any{"name": name, "host": "192.0.2.5", "port": 514, "protocol": "tcp", "facility": 16, "eventTypes": []string{"security"}, "severities": []string{"critical"}, "enabled": false}
		}},
		{"/api/alerts", func(s *auditServer, name string) map[string]any {
			return map[string]any{"name": name, "webhookURL": s.hook + "first", "eventTypes": []string{"security"}, "severities": []string{"critical"}, "cooldownMin": 5, "enabled": false}
		}},
		{"/api/registries", func(s *auditServer, name string) map[string]any {
			return map[string]any{"name": name, "type": "docker", "url": s.registry, "filters": []string{"team/app:*"}, "intervalDays": 7}
		}},
	} {
		t.Run(kind.path, func(t *testing.T) {
			s := newAuditServer(t)
			root, _ := s.users.Get("root")
			token, err := auth.SignToken(s.secret, root, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			// At once, as two administrators or a script do: the ids were the
			// millisecond. An account has only so many changes under way.
			answers := make([]*httptest.ResponseRecorder, made)
			for first := 0; first < made; first += maxInFlight {
				var wg sync.WaitGroup
				for i := first; i < first+maxInFlight; i++ {
					data, _ := json.Marshal(kind.body(s, fmt.Sprintf("n%02d", i)))
					req := httptest.NewRequest(http.MethodPost, kind.path, bytes.NewReader(data))
					req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: token})
					answers[i] = httptest.NewRecorder()
					wg.Add(1)
					go func() {
						defer wg.Done()
						s.h.ServeHTTP(answers[i], req)
					}()
				}
				wg.Wait()
			}
			ids := map[string]bool{}
			for i, w := range answers {
				if w.Code != http.StatusCreated {
					t.Fatalf("the %d. made: %d %s", i+1, w.Code, w.Body)
				}
				var got struct{ ID string }
				_ = json.Unmarshal(w.Body.Bytes(), &got)
				if got.ID == "" || ids[got.ID] {
					t.Fatalf("the %d. made has the id %q, which another has", i+1, got.ID)
				}
				ids[got.ID] = true
			}
			w, _ := s.as("root", http.MethodGet, kind.path, nil)
			var listed []struct{ ID, Name string }
			if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil || len(listed) != made {
				t.Fatalf("%d listed, want the %d that were made (%v)", len(listed), made, err)
			}
			// Each is its own to delete, which also ends a registry's scan
			// before the directory of the test goes.
			for id := range ids {
				if w, _ := s.as("root", http.MethodDelete, kind.path+"/"+id, nil); w.Code != http.StatusNoContent {
					t.Errorf("deleting %s: %d %s", id, w.Code, w.Body)
				}
			}
		})
	}
}
