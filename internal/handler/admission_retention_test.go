package handler

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
)

const admissionRetention = "/api/admission-events/retention"

func (s *auditServer) admissionRetention() admission.RetentionConfig {
	s.t.Helper()
	var cfg admission.RetentionConfig
	if err := json.Unmarshal([]byte(s.get(admissionRetention)), &cfg); err != nil {
		s.t.Fatal(err)
	}
	return cfg
}

func TestAdmissionRetentionIsSetForEachSeverity(t *testing.T) {
	s := newAuditServer(t)
	if got, want := s.admissionRetention(), (admission.RetentionConfig{MaxWarnings: 500, MaxCriticals: 500, TTLDays: 30}); got != want {
		t.Fatalf("starts as %+v, want %+v", got, want)
	}

	e := s.do(http.MethodPut, admissionRetention, map[string]int{"maxWarnings": 800, "maxCriticals": 200, "ttlDays": 60})
	s.want(e, kindRetention, verbChange, "", "Admission events", "maxWarnings: 500 → 800", "maxCriticals: 500 → 200", "ttlDays: 30 → 60")
	if got, want := s.admissionRetention(), (admission.RetentionConfig{MaxWarnings: 800, MaxCriticals: 200, TTLDays: 60}); got != want {
		t.Errorf("holds %+v, want %+v", got, want)
	}

	// One number changed is one line.
	e = s.do(http.MethodPut, admissionRetention, map[string]int{"maxWarnings": 800, "maxCriticals": 250, "ttlDays": 60})
	s.want(e, kindRetention, verbChange, "", "Admission events", "maxCriticals: 200 → 250")
	if len(e.Changes) != 1 {
		t.Errorf("changes: %v, want the one", changes(e))
	}
}

// A caller written for v0.98.0 or before sends one number.
func TestAdmissionRetentionTakesTheSingleNumberForBoth(t *testing.T) {
	s := newAuditServer(t)
	e := s.do(http.MethodPut, admissionRetention, map[string]int{"maxEvents": 700, "ttlDays": 30})
	s.want(e, kindRetention, verbChange, "", "Admission events", "maxWarnings: 500 → 700", "maxCriticals: 500 → 700")
	if got, want := s.admissionRetention(), (admission.RetentionConfig{MaxWarnings: 700, MaxCriticals: 700, TTLDays: 30}); got != want {
		t.Errorf("holds %+v, want %+v", got, want)
	}
}

func TestAdmissionRetentionRefusesWhatIsOutOfRange(t *testing.T) {
	s := newAuditServer(t)
	for _, c := range []struct {
		body   map[string]int
		reason string
	}{
		{map[string]int{"maxWarnings": 0, "maxCriticals": 500, "ttlDays": 30}, "maxWarnings must be 1–5000"},
		{map[string]int{"maxWarnings": 5001, "maxCriticals": 500, "ttlDays": 30}, "maxWarnings must be 1–5000"},
		{map[string]int{"maxWarnings": 500, "maxCriticals": 0, "ttlDays": 30}, "maxCriticals must be 1–5000"},
		{map[string]int{"maxWarnings": 500, "maxCriticals": 5001, "ttlDays": 30}, "maxCriticals must be 1–5000"},
		{map[string]int{"maxWarnings": 500, "maxCriticals": 500, "ttlDays": 0}, "ttlDays must be 1–365"},
		{map[string]int{"maxWarnings": 500, "maxCriticals": 500, "ttlDays": 366}, "ttlDays must be 1–365"},
		{map[string]int{"maxEvents": 5001, "ttlDays": 30}, "maxWarnings must be 1–5000"},
		{map[string]int{"ttlDays": 30}, "maxWarnings must be 1–5000"},
	} {
		// Refusals are not each given an entry; the first one's is the reason.
		w, e := s.as("root", http.MethodPut, admissionRetention, c.body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), c.reason) || (e != nil && e.Reason != c.reason) {
			t.Errorf("%v: answered %d %s, entry %+v, want 400 %q", c.body, w.Code, w.Body.String(), e, c.reason)
		}
	}
	if got, want := s.admissionRetention(), (admission.RetentionConfig{MaxWarnings: 500, MaxCriticals: 500, TTLDays: 30}); got != want {
		t.Errorf("a refused request left %+v, want %+v", got, want)
	}
}
