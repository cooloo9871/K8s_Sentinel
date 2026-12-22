package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// send is a request as an account, with nothing read back from the log: for
// requests sent side by side.
func (s *auditServer) send(token, method, path string, body any) *httptest.ResponseRecorder {
	raw, _ := body.(string)
	if body != nil && raw == "" {
		data, _ := json.Marshal(body)
		raw = string(data)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(raw))
	req.RemoteAddr = "192.0.2.10:4711"
	req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: token})
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	return w
}

// oldestFirst is every entry of the log in full, in the order it was written.
func (s *auditServer) oldestFirst() []audit.Entry {
	var out []audit.Entry
	q := audit.Query{Limit: 200}
	for {
		p := s.log.Page(context.Background(), q)
		for _, e := range p.Entries {
			full, _ := s.log.Get(e.ID)
			out = append(out, full)
		}
		if p.Next == "" {
			break
		}
		q.Cursor = p.Next
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// chain reads the entries about each thing in the order they were written and
// reports every field whose value before is not what the entry before it left.
func chain(entries []audit.Entry) (breaks []string, things map[string]int) {
	text := func(v *string) string {
		if v == nil {
			return "∅"
		}
		return *v
	}
	last, things := map[string]string{}, map[string]int{}
	for _, e := range entries {
		if e.Status >= 400 || e.Verb == verbTest || e.Kind == audit.KindLog {
			continue
		}
		thing := e.Kind + " " + e.Namespace + "/" + e.Name
		things[thing]++
		for _, c := range e.Changes {
			at := thing + " " + c.Path
			if was, seen := last[at]; seen && was != text(c.Before) {
				breaks = append(breaks, fmt.Sprintf("%s: was left at %q, and the next entry (%s) says it was %q", at, was, e.ID, text(c.Before)))
			}
			last[at] = text(c.After)
		}
	}
	return breaks, things
}

// The entries about one thing are in the order the changes took effect, and
// each says the thing was what the one before it says it became: for every
// kind of thing Sentinel stores, and for the objects it applies to the
// cluster, with six connections changing the same thing at once.
//
// A pod is not among them: quarantine has no cluster behind it here. Its turn
// is its own (TestAPodWaitsForNoOtherPod).
func TestTheLogOfAThingIsInTheOrderItChanged(t *testing.T) {
	s := newAuditServer(t)
	at := time.Now()
	s.frozen = &at // no budget runs out while this goes on
	yaml := func(raw string) map[string]string { return map[string]string{"rawYaml": raw} }
	made := func(path string, body any) string {
		w, _ := s.as("root", http.MethodPost, path, body)
		if w.Code >= 400 {
			t.Fatalf("POST %s: %d %s", path, w.Code, w.Body)
		}
		var m struct{ ID string }
		_ = json.Unmarshal(w.Body.Bytes(), &m)
		return m.ID
	}

	made("/api/policies", map[string]string{"source": "yaml", "rawYaml": tracingYAML})
	made("/api/policies", map[string]string{"source": "yaml", "rawYaml": strings.Replace(tracingYAML, "watch-shells", "watch-mode", 1)})
	made("/api/cnp", yaml(cnpYAML))
	made("/api/vap", yaml(vapYAML("Fail")))
	made("/api/vap-bindings", yaml(bindingYAML2("Deny")))
	made("/api/templates", map[string]any{"id": "t1", "name": "Web ingress", "description": "start", "yaml": cnpYAML})
	rule := func(i int) map[string]any {
		return map[string]any{"name": "Critical to chat", "webhookURL": s.hook + "first", "eventTypes": []string{"security"}, "severities": []string{"critical"}, "cooldownMin": i + 1, "enabled": i%3 != 0}
	}
	alertID := made("/api/alerts", rule(0))
	syslog := func(i int) map[string]any {
		return map[string]any{"name": "SIEM", "host": "192.0.2.50", "port": 1000 + i, "protocol": "udp", "facility": 16, "eventTypes": []string{"security"}, "severities": []string{"critical"}, "enabled": true}
	}
	syslogID := made("/api/rsyslog", syslog(0))
	reg := func(i int) map[string]any {
		return map[string]any{"name": "internal", "type": "docker", "url": s.registry, "filters": []string{"team/app:*"}, "intervalDays": 1 + i%30}
	}
	registryID := made("/api/registries", reg(0))
	made("/api/users", map[string]any{"username": "erin", "password": "Erin-Password-1", "role": "viewer"})
	made("/api/roles", map[string]any{"name": "netops", "permissions": map[string]string{"network": "view"}})
	directory := func(i int) map[string]any {
		return map[string]any{"enabled": true, "url": "ldaps://dc.example.com", "bindDN": "CN=svc,DC=example,DC=com", "bindPassword": "Bind-Password-1", "baseDN": "DC=example,DC=com",
			"mappings": []map[string]any{{"group": "k8s-admins", "role": "viewer", "namespaces": []string{fmt.Sprint("ns", i)}}}}
	}
	levels := []string{"view", "manage"}
	modes := []string{"Protect", "Monitoring"}
	actions := []string{"Deny", "Warn", "Audit"}

	// What the i-th request of each kind is. Each changes the same thing as
	// the others of its kind, to a value of its own where the field takes one.
	kinds := map[string]func(i int) (method, path string, body any){
		"tracing policy": func(i int) (string, string, any) {
			return http.MethodPut, "/api/policies/watch-shells?namespace=shop", map[string]string{"source": "yaml", "rawYaml": strings.Replace(tracingYAML, "/bin/sh", fmt.Sprint("/bin/sh", i), 1)}
		},
		"tracing policy mode": func(i int) (string, string, any) {
			return http.MethodPut, "/api/policies/watch-mode/mode?namespace=shop", map[string]string{"mode": modes[i%2]}
		},
		"network policy": func(i int) (string, string, any) {
			return http.MethodPut, "/api/cnp/allow-web?namespace=shop&scope=namespace", yaml(strings.Replace(cnpYAML, `"80"`, fmt.Sprintf(`"%d"`, 1000+i), 1))
		},
		"admission policy": func(i int) (string, string, any) {
			return http.MethodPut, "/api/vap/verify-no-latest", yaml(strings.Replace(vapYAML("Fail"), `"true"`, fmt.Sprintf(`"%d > 0"`, i+1), 1))
		},
		"admission binding": func(i int) (string, string, any) {
			return http.MethodPut, "/api/vap-bindings/verify-no-latest-binding", yaml(bindingYAML2(actions[i%3]))
		},
		"policy template": func(i int) (string, string, any) {
			return http.MethodPut, "/api/templates/t1", map[string]any{"id": "t1", "name": "Web ingress", "description": fmt.Sprint("d", i), "yaml": cnpYAML}
		},
		"alert rule": func(i int) (string, string, any) { return http.MethodPut, "/api/alerts/" + alertID, rule(i + 1) },
		"syslog":     func(i int) (string, string, any) { return http.MethodPut, "/api/rsyslog/" + syslogID, syslog(i + 1) },
		"registry":   func(i int) (string, string, any) { return http.MethodPut, "/api/registries/" + registryID, reg(i + 1) },
		"user namespaces": func(i int) (string, string, any) {
			return http.MethodPut, "/api/users/erin/namespaces", map[string]any{"namespaces": []string{fmt.Sprint("ns", i)}}
		},
		"user role": func(i int) (string, string, any) {
			return http.MethodPut, "/api/users/erin/role", map[string]string{"role": []string{"viewer", "admin"}[i%2]}
		},
		"role": func(i int) (string, string, any) {
			return http.MethodPut, "/api/roles/netops", map[string]any{"permissions": map[string]string{"network": levels[i%2], "events": levels[(i/2)%2]}}
		},
		// One that is made and removed over and over, by name.
		"role made and removed": func(i int) (string, string, any) {
			if i%2 == 0 {
				return http.MethodPost, "/api/roles", map[string]any{"name": "comes-and-goes", "permissions": map[string]string{"network": levels[(i/2)%2]}}
			}
			return http.MethodDelete, "/api/roles/comes-and-goes", nil
		},
		"user made and removed": func(i int) (string, string, any) {
			if i%2 == 0 {
				return http.MethodPost, "/api/users", map[string]any{"username": "comes-and-goes", "password": "Comes-And-Goes-1", "role": []string{"viewer", "admin"}[(i/2)%2]}
			}
			return http.MethodDelete, "/api/users/comes-and-goes", nil
		},
		"network policy made and removed": func(i int) (string, string, any) {
			if i%2 == 0 {
				return http.MethodPost, "/api/cnp", yaml(strings.Replace(strings.Replace(cnpYAML, "allow-web", "comes-and-goes", 1), `"80"`, fmt.Sprintf("%q", fmt.Sprint(8000+i)), 1))
			}
			return http.MethodDelete, "/api/cnp/comes-and-goes?namespace=shop", nil
		},
		"tracing policy made and removed": func(i int) (string, string, any) {
			if i%2 == 0 {
				return http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": strings.Replace(strings.Replace(tracingYAML, "watch-shells", "comes-and-goes", 1), "/bin/sh", fmt.Sprint("/bin/sh", i), 1)}
			}
			return http.MethodDelete, "/api/policies/comes-and-goes?namespace=shop", nil
		},
		"template made and removed": func(i int) (string, string, any) {
			if i%2 == 0 {
				return http.MethodPost, "/api/templates", map[string]any{"id": "t9", "name": "Comes and goes", "description": fmt.Sprint("d", i), "yaml": cnpYAML}
			}
			return http.MethodDelete, "/api/templates/t9", nil
		},
		"session timeout": func(i int) (string, string, any) {
			return http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 1800 + i}
		},
		"security event retention": func(i int) (string, string, any) {
			return http.MethodPut, "/api/security-events/retention", map[string]int{"maxWarnings": 800 + i, "maxCriticals": 300, "ttlDays": 14}
		},
		"admission event retention": func(i int) (string, string, any) {
			return http.MethodPut, "/api/admission-events/retention", map[string]int{"maxEvents": 500 + i, "ttlDays": 60}
		},
		"topology retention": func(i int) (string, string, any) {
			return http.MethodPut, "/api/network-topology/retention", map[string]int{"days": 1 + i%7}
		},
		"internal networks": func(i int) (string, string, any) {
			return http.MethodPut, "/api/settings/internal-networks", map[string]any{"networks": []map[string]string{{"name": "office", "cidr": fmt.Sprintf("10.%d.0.0/16", i)}}}
		},
		"Active Directory": func(i int) (string, string, any) {
			return http.MethodPut, "/api/settings/directory", directory(i)
		},
	}

	// An account has so many changes under way at once and no more, so the
	// connections are those of as many administrators as it takes.
	const connections, each = 6, 12
	var tokens []string
	for i := 0; i < (len(kinds)*connections+maxInFlight-1)/maxInFlight; i++ {
		name := fmt.Sprint("root", i)
		if err := s.users.Create(name, "longenough", auth.RoleAdmin, nil); err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, s.token(name))
	}
	token := s.token("root")
	next := 0
	// Nor do more wait for one thing than this, which here they do.
	waiting := maxWaiting
	maxWaiting = 1000
	t.Cleanup(func() { maxWaiting = waiting })
	done := map[string]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for kind, request := range kinds {
		for c := 0; c < connections; c++ {
			wg.Add(1)
			token := tokens[next/maxInFlight]
			next++
			go func() {
				defer wg.Done()
				for j := 0; j < each; j++ {
					method, path, body := request(c*each + j)
					if w := s.send(token, method, path, body); w.Code < 400 {
						mu.Lock()
						done[kind]++
						mu.Unlock()
					} else if w.Code != http.StatusConflict && w.Code != http.StatusNotFound && !(method == http.MethodDelete && strings.HasPrefix(path, "/api/policies/comes")) {
						// Made twice or removed twice is how making and removing
						// side by side goes (a tracing policy that is not there
						// is a 500 to delete); nothing else is refused.
						t.Errorf("%s: %s %s: %d %s", kind, method, path, w.Code, w.Body)
					}
				}
			}()
		}
	}
	wg.Wait()
	// One more of each, alone: what it says the thing was is how the others
	// left it.
	for kind, request := range kinds {
		method, path, body := request(connections*each + 1)
		if w := s.send(token, method, path, body); w.Code >= 400 && w.Code != http.StatusConflict && w.Code != http.StatusNotFound && !strings.HasSuffix(kind, "made and removed") {
			t.Errorf("%s: %d %s", kind, w.Code, w.Body)
		}
	}

	breaks, things := chain(s.oldestFirst())
	for _, b := range breaks {
		t.Error(b)
	}
	for _, thing := range []string{kindUser + " /comes-and-goes", kindRole + " /comes-and-goes", kindNetwork + " shop/comes-and-goes", kindTracing + " shop/comes-and-goes", kindTemplate + " /Comes and goes"} {
		if things[thing] < 4 {
			t.Errorf("%s was made and removed %d times, which tests little", thing, things[thing])
		}
	}
	for kind, n := range done {
		// Making and removing side by side mostly finds it made, or gone.
		if n < connections*each/4 && !strings.HasSuffix(kind, "made and removed") {
			t.Errorf("%s: only %d of %d changes were made, which tests little", kind, n, connections*each)
		}
	}
	for _, thing := range []string{
		kindTracing + " shop/watch-shells", kindTracing + " shop/watch-mode", kindNetwork + " shop/allow-web", kindAdmission + " /verify-no-latest",
		kindBinding + " /verify-no-latest-binding", kindTemplate + " /Web ingress", kindAlert + " /Critical to chat", kindSyslog + " /SIEM",
		kindRegistry + " /internal", kindUser + " /erin", kindRole + " /netops", kindSessionTTL + " /",
		kindRetention + " /Security events", kindRetention + " /Admission events", kindRetention + " /Topology history", kindNetworks + " /", kindDirectory + " /",
	} {
		if things[thing] < connections*each/4 {
			t.Errorf("%s has %d entries; the things in the log are %v", thing, things[thing], things)
		}
	}
}

// A change that hangs holds up the next change of its kind for so long and no
// longer, and nothing else: another kind is changed, the log is read, and an
// account that may not make the change is told so at once.
func TestAChangeThatHangsHoldsUpOnlyItsKind(t *testing.T) {
	s := newAuditServer(t)
	rule := map[string]any{"name": "r", "webhookURL": s.hook + "x", "eventTypes": []string{"security"}, "severities": []string{"critical"}, "enabled": true}
	leave, ok := changing.take(context.Background(), kindAlert, false, waitsLikeAny, time.Second)
	if !ok {
		t.Fatal("no turn to take")
	}
	wait := changeWait
	changeWait = 200 * time.Millisecond
	t.Cleanup(func() { changeWait = wait })

	began := time.Now()
	if w, _ := s.as("viewer", http.MethodPost, "/api/alerts", rule); w.Code != http.StatusForbidden || time.Since(began) > 150*time.Millisecond {
		t.Errorf("a viewer: %d after %v, want 403 at once", w.Code, time.Since(began))
	}
	w, e := s.as("root", http.MethodPost, "/api/alerts", rule)
	if w.Code != http.StatusServiceUnavailable || e == nil || e.Status != http.StatusServiceUnavailable || !strings.Contains(e.Reason, "still being carried out") {
		t.Errorf("a change behind one that hangs: %d, entry %+v", w.Code, e)
	}
	if w, _ := s.as("root", http.MethodPost, "/api/roles", map[string]any{"name": "netops", "permissions": map[string]string{"network": "view"}}); w.Code >= 400 {
		t.Errorf("another kind: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(s.get("/api/audit"), "Create role") {
		t.Error("the log is not read meanwhile")
	}
	// A test takes no turn: it can be minutes about it.
	if w, _ := s.as("root", http.MethodPost, "/api/alerts/test", map[string]string{"webhookURL": s.hook + "x"}); w.Code >= 400 {
		t.Errorf("a test: %d %s", w.Code, w.Body)
	}
	leave()
	if w, _ := s.as("root", http.MethodPost, "/api/alerts", rule); w.Code >= 400 {
		t.Errorf("once it is over: %d %s", w.Code, w.Body)
	}
	if len(changing.held) != 0 {
		t.Errorf("%d turns are kept that nobody has", len(changing.held))
	}
}

// Containing one pod never waits for a change to another.
func TestAPodWaitsForNoOtherPod(t *testing.T) {
	wait := changeWait
	changeWait = 100 * time.Millisecond
	t.Cleanup(func() { changeWait = wait })
	// What a request to quarantine or release a pod has once it is admitted.
	admitted := func() *auditRec {
		return &auditRec{ctx: context.Background(), turnOf: kindPod, kind: kindPod, byName: true}
	}
	refused := func(a *auditRec, namespace, pod string) (refused bool) {
		defer func() { _, refused = recover().(turnRefused) }()
		a.target(namespace, pod)
		return false
	}
	first, other, again := admitted(), admitted(), admitted()
	if refused(first, "shop", "web-1") || refused(other, "shop", "web-2") {
		t.Fatal("one pod waits for another")
	}
	if !refused(again, "shop", "web-1") {
		t.Error("the same pod is changed twice at once")
	}
	first.left()
	if refused(again, "shop", "web-1") {
		t.Error("the pod is not free once the change to it is over")
	}
	other.left()
	again.left()
	if len(changing.held) != 0 {
		t.Errorf("%d turns are kept that nobody has", len(changing.held))
	}
}

// A request for a test that is refused before the test is made is a refusal
// like any other, on each of the routes that test something: a view-only
// account cannot write the log full with them.
func TestATestThatIsRefusedIsARefusalLikeAnyOther(t *testing.T) {
	for _, path := range []string{"/api/alerts/test", "/api/rsyslog/test", "/api/registries/test", "/api/settings/directory/test"} {
		s := newAuditServer(t)
		before := s.logBytes()
		for i := 0; i < 2000; i++ {
			s.as("viewer", http.MethodPost, path, map[string]any{"name": fmt.Sprint("t", i, strings.Repeat("N", 120)), "webhookURL": fmt.Sprint("https://hooks.example.invalid/", i)})
		}
		s.log.Flush()
		if grew, n := s.logBytes()-before, len(s.oldestFirst()); n > 32 || grew > 32<<10 {
			t.Errorf("%s: 2000 refused tests left %d entries and %d bytes", path, n, grew)
		}
		if s.log.Reserve("viewer", false) != nil {
			t.Errorf("%s: a refusal is charged to the account", path)
		}
		// So is one that is not valid, sent by an account that may test.
		before = s.logBytes()
		for i := 0; i < 2000; i++ {
			s.as("root", http.MethodPost, path, fmt.Sprintf(`{"name":"t%d","config":"%d",`, i, i))
		}
		s.log.Flush()
		if grew := s.logBytes() - before; grew > 32<<10 {
			t.Errorf("%s: 2000 tests that were not valid left %d bytes", path, grew)
		}
	}
}

// A test that reached out and failed is written each time and charged, and the
// budget stops it.
func TestATestThatReachedOutIsChargedAndStopped(t *testing.T) {
	s := newAuditServer(t)
	at := time.Now()
	s.frozen = &at
	refused := 0
	for i := 0; i < 40000 && refused == 0; i++ {
		// Nothing listens there: the connection is tried and fails.
		w, e := s.as("root", http.MethodPost, "/api/rsyslog/test", map[string]any{"name": fmt.Sprint(i, strings.Repeat("x", 100)), "host": "127.0.0.1", "port": 1, "protocol": "tcp"})
		switch {
		case w.Code == http.StatusTooManyRequests:
			refused = i
		case w.Code != http.StatusBadGateway || e == nil || e.Verb != verbTest:
			t.Fatalf("test %d: %d %s, entry %+v", i, w.Code, w.Body, e)
		}
	}
	if refused == 0 {
		t.Fatal("tests that fail are never stopped by the budget")
	}
	if grew := s.logBytes(); grew > 9<<20 {
		t.Errorf("%d tests wrote %d bytes before the budget stopped them", refused, grew)
	}
}

// What all accounts together write has a ceiling: an account that makes
// accounts does not get a budget with each. When it is reached the log says
// so, changes are refused, containing a pod is not, and it passes.
func TestAccountsTogetherCannotFillTheLog(t *testing.T) {
	s := newAuditServer(t)
	at := time.Now()
	s.frozen = &at
	nets := func(i int) map[string]any {
		var n []map[string]string
		for j := 0; j < 200; j++ {
			n = append(n, map[string]string{"name": fmt.Sprintf("net-%04d-%d-%s", j, i, strings.Repeat("y", 30)), "cidr": fmt.Sprintf("10.%d.%d.0/24", j/250, j%250)})
		}
		return map[string]any{"networks": n}
	}
	before := s.logBytes()
	var last string
	for a := 0; a < 6; a++ {
		s.as("root", http.MethodPost, "/api/users", map[string]any{"username": fmt.Sprint("mk", a), "password": "longenough-1", "role": "admin"})
	}
	for a := 0; a < 6; a++ {
		name := fmt.Sprint("mk", a)
		for i := 0; i < 2000; i++ {
			w, _ := s.as(name, http.MethodPut, "/api/settings/internal-networks", nets(i))
			if w.Code == http.StatusTooManyRequests {
				last = w.Body.String()
				break
			}
		}
	}
	if grew := s.logBytes() - before; grew > 24<<20+(64<<10) {
		t.Errorf("six accounts made by one wrote %.1f MiB with no time passing", float64(grew)/(1<<20))
	}
	if !strings.Contains(last, "all accounts together") {
		t.Errorf("the last was refused with %q", last)
	}
	// An account that has written nothing is refused as well, and told why.
	if w, _ := s.as("root", http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 1800}); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "all accounts together") {
		t.Errorf("a change by another account: %d %s", w.Code, w.Body)
	}
	// One that may not make the change is told that.
	if w, _ := s.as("viewer", http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 1800}); w.Code != http.StatusForbidden {
		t.Errorf("a viewer: %d", w.Code)
	}
	// Containing a pod and undoing it are not refused for it. (No pod is there
	// to contain: what matters is that the answer is the cluster's.)
	for _, req := range [][2]string{{http.MethodPost, "/api/quarantine"}, {http.MethodDelete, "/api/quarantine/shop/web-1"}} {
		if w, _ := s.as("mk0", req[0], req[1], map[string]string{"namespace": "shop", "pod": "web-1"}); w.Code == http.StatusTooManyRequests {
			t.Errorf("%s %s is refused for the log's sake: %s", req[0], req[1], w.Body)
		}
	}
	// The log says so, once, with who wrote the most; and so does the page.
	var said []audit.Entry
	for _, e := range s.oldestFirst() {
		if e.Action == audit.ActionCeiling {
			said = append(said, e)
		}
	}
	if len(said) != 1 || len(said[0].Changes) < 3 || !strings.HasPrefix(said[0].Changes[0].Path, "mk") {
		t.Errorf("what the log says of it: %+v", said)
	}
	if !strings.Contains(s.get("/api/audit"), `"ceiling":true`) {
		t.Error("the page is not told")
	}
	// It passes.
	at = at.Add(3 * time.Minute)
	if w, _ := s.as("root", http.MethodPut, "/api/settings/session-ttl", map[string]int{"sessionTTL": 1800}); w.Code >= 400 {
		t.Errorf("three minutes later: %d %s", w.Code, w.Body)
	}
	if strings.Contains(s.get("/api/audit"), `"ceiling":true`) {
		t.Error("the page still says so")
	}
}

// Accounts that may only read the log cannot take every place there is for an
// export, or for a reading: some are kept for accounts that manage the system.
func TestPlacesAreKeptForAnAdministrator(t *testing.T) {
	s := newAuditServer(t)
	admin, _ := s.users.Get("root")
	viewer, _ := s.users.Get("viewer")
	roles := auth.NewRoleStore(filepath.Join(t.TempDir(), "roles.json"))
	ask := func(l *readers, u auth.User, name string) int {
		def, _ := roles.Get(u.Role)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/api/audit/export", nil)
		r = r.WithContext(context.WithValue(r.Context(), claimsKey, &auth.Claims{Username: name, Perms: def.Permissions}))
		l.enter(w, r, "exports")
		return w.Code
	}
	for what, l := range map[string]*readers{
		"exports":  newReaders(auditExports, auditExportsEach, auditExportsKept),
		"readings": newReaders(auditReaders, 1, auditReadersKept),
	} {
		in := 0
		for i := 0; i < 40; i++ {
			if ask(l, viewer, fmt.Sprint("sv", i)) == http.StatusOK {
				in++
			}
		}
		if in != l.max-l.kept {
			t.Errorf("%s: %d accounts that only read are let in, want %d", what, in, l.max-l.kept)
		}
		for i := 0; i < l.kept; i++ {
			if code := ask(l, admin, fmt.Sprint("admin", i)); code != http.StatusOK {
				t.Errorf("%s: with every other place taken, an administrator gets %d", what, code)
			}
		}
		if code := ask(l, admin, "one-more"); code != http.StatusTooManyRequests {
			t.Errorf("%s: past every place: %d", what, code)
		}
	}
}

// The page asks whether an export would be let in before it starts one, and
// asking takes no place.
func TestAnExportCanBeAskedFor(t *testing.T) {
	s := newAuditServer(t)
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/audit/export?check=1", nil)
		req.AddCookie(&http.Cookie{Name: "sentinel_token", Value: s.token("root")})
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
			t.Fatalf("asked %d: %d %q", i, w.Code, w.Body)
		}
	}
}
