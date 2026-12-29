package handler

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

func postWebhook(h http.Handler, auth string) *httptest.ResponseRecorder {
	return postWebhookPath(h, "/api/admission-events/webhook", auth)
}

func postWebhookPath(h http.Handler, path, auth string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"items":[]}`))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// With a token configured, the webhook stops being an open write path: anything
// in the cluster could otherwise forge admission events and flood the retention
// cap until the real ones are evicted. The apiserver carries the same token in
// its audit-webhook kubeconfig.
func TestAuditWebhookRequiresTheConfiguredToken(t *testing.T) {
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: "s3cret"})

	if w := postWebhook(h, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("no token: status = %d, want 401", w.Code)
	}
	if w := postWebhook(h, "Bearer wrong"); w.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: status = %d, want 401", w.Code)
	}
	if w := postWebhook(h, "Bearer s3cret"); w.Code != http.StatusOK {
		t.Errorf("correct token: status = %d, want 200", w.Code)
	}
}

// The token's primary carrier is the webhook URL's last path segment, because
// that is the one place a kubeconfig can reliably deliver a secret to a
// plain-HTTP server — client-go silently refuses to send bearer tokens over
// http, so the kubeconfig's user.token never arrives at all.
func TestAuditWebhookAcceptsTheTokenInThePath(t *testing.T) {
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: "s3cret"})

	if w := postWebhookPath(h, "/api/admission-events/webhook/s3cret", ""); w.Code != http.StatusOK {
		t.Errorf("token in path: status = %d, want 200", w.Code)
	}
	if w := postWebhookPath(h, "/api/admission-events/webhook/wrong", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("wrong token in path: status = %d, want 401", w.Code)
	}
	// The apiserver appends ?timeout=30s to whatever the kubeconfig's server
	// URL says, so the token segment has to survive alongside a query string.
	if w := postWebhookPath(h, "/api/admission-events/webhook/s3cret?timeout=30s", ""); w.Code != http.StatusOK {
		t.Errorf("token in path with query: status = %d, want 200", w.Code)
	}
}

// A token is whatever follows the base path — slashes included. A base64
// token carries them, and refusing to lift it turned every delivery into a
// 404 with the secret printed verbatim in the access log on each retry.
func TestAuditWebhookAcceptsATokenContainingSlashes(t *testing.T) {
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: "s3/cr=t"})
	if w := postWebhookPath(h, "/api/admission-events/webhook/s3/cr=t", ""); w.Code != http.StatusOK {
		t.Errorf("slash token: status = %d, want 200", w.Code)
	}
	// And a wrong multi-segment token is refused, not routed into the void.
	if w := postWebhookPath(h, "/api/admission-events/webhook/a/b/c", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("wrong slash token: status = %d, want 401", w.Code)
	}
}

// The lift happens before the access logger, and has to scrub every place the
// logger reads from — RequestURI is the raw string, unaffected by a Path
// rewrite, and is exactly what the logger prints.
func TestTheTokenNeverReachesTheAccessLog(t *testing.T) {
	var seen *http.Request
	probe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r })
	r := httptest.NewRequest(http.MethodPost, "/api/admission-events/webhook/s3/cret?timeout=30s", nil)
	liftWebhookToken(probe).ServeHTTP(httptest.NewRecorder(), r)

	if seen.Header.Get("X-Audit-Webhook-Token") != "s3/cret" {
		t.Errorf("token header = %q, want s3/cret", seen.Header.Get("X-Audit-Webhook-Token"))
	}
	for what, got := range map[string]string{
		"URL.Path":   seen.URL.Path,
		"RequestURI": seen.RequestURI,
	} {
		if strings.Contains(got, "s3") && strings.Contains(got, "cret") {
			t.Errorf("%s still carries the token: %q", what, got)
		}
	}
	if seen.RequestURI != "/api/admission-events/webhook?timeout=30s" {
		t.Errorf("RequestURI = %q — the query has to survive, the token has to go", seen.RequestURI)
	}
}

// A post that would be recorded if it were let in: one refusal by a policy.
const refusedByPolicy = `{"items":[{"auditID":"a1","verb":"create",
	"objectRef":{"resource":"pods","namespace":"default","name":"p"},
	"responseStatus":{"code":422,"message":"ValidatingAdmissionPolicy 'p' with binding 'b' denied request: no"}}]}`

func postBatch(h http.Handler, path, auth, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// A Sentinel that has no token takes nothing: the endpoint is outside the
// sign-in, and open it let anything in the cluster forge Admission Events and
// push the real ones out. There is no way of sending that gets in.
func TestAuditWebhookWithoutATokenRefusesEveryPost(t *testing.T) {
	store := admission.NewStore("")
	h := New(Config{Admission: store})
	for name, w := range map[string]*httptest.ResponseRecorder{
		"no token":         postBatch(h, webhookPath, "", refusedByPolicy),
		"a token in path":  postBatch(h, webhookPath+"/anything", "", refusedByPolicy),
		"a bearer token":   postBatch(h, webhookPath, "Bearer anything", refusedByPolicy),
		"an empty bearer":  postBatch(h, webhookPath, "Bearer ", refusedByPolicy),
		"an empty segment": postBatch(h, webhookPath+"/", "", refusedByPolicy),
	} {
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s: status = %d, want 401", name, w.Code)
		}
	}
	if got := store.List(); len(got) != 0 {
		t.Errorf("stored %d events with no token configured, want none", len(got))
	}
}

// With a token, a post without it or with another stores nothing either.
func TestAuditWebhookStoresNothingOfARefusedPost(t *testing.T) {
	store := admission.NewStore("")
	h := New(Config{Admission: store, AuditWebhookToken: "s3cret"})
	postBatch(h, webhookPath, "", refusedByPolicy)
	postBatch(h, webhookPath+"/wrong", "", refusedByPolicy)
	postBatch(h, webhookPath, "Bearer s3cre", refusedByPolicy)
	postBatch(h, webhookPath, "Bearer s3cret0", refusedByPolicy)
	if got := store.List(); len(got) != 0 {
		t.Fatalf("stored %d events of refused posts, want none", len(got))
	}
	if w := postBatch(h, webhookPath+"/s3cret", "", refusedByPolicy); w.Code != http.StatusOK {
		t.Fatalf("right token: status = %d, want 200", w.Code)
	}
	if got := store.List(); len(got) != 1 {
		t.Errorf("stored %d events of the post with the token, want 1", len(got))
	}
}

// The installers keep the token in a Secret, which the manifest mounts as a
// file. It is read when a post arrives: a Secret made after Sentinel started
// opens the endpoint without a restart, and one that is not there leaves it
// closed.
func TestAuditWebhookReadsTheTokenFromAFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookTokenFile: file})

	if w := postWebhookPath(h, webhookPath+"/fromfile", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("no file yet: status = %d, want 401", w.Code)
	}
	if err := os.WriteFile(file, []byte("fromfile\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if w := postWebhookPath(h, webhookPath+"/fromfile", ""); w.Code != http.StatusOK {
		t.Errorf("token from the file, in the path: status = %d, want 200", w.Code)
	}
	if w := postWebhook(h, "Bearer fromfile"); w.Code != http.StatusOK {
		t.Errorf("token from the file, as bearer: status = %d, want 200", w.Code)
	}
	if w := postWebhookPath(h, webhookPath+"/other", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("another token: status = %d, want 401", w.Code)
	}
	// A Secret with an empty value is no token, not a token that nothing matches.
	if err := os.WriteFile(file, []byte("\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{webhookPath, webhookPath + "/", webhookPath + "/fromfile"} {
		if w := postWebhookPath(h, path, ""); w.Code != http.StatusUnauthorized {
			t.Errorf("empty file, %s: status = %d, want 401", path, w.Code)
		}
	}
}

// A token set as AUDIT_WEBHOOK_TOKEN before the Secret existed goes on being
// taken beside the one in the Secret: the API server still sends the old one.
func TestAuditWebhookTakesTheEnvironmentTokenBesideTheFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("fromfile"), 0600); err != nil {
		t.Fatal(err)
	}
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: "fromenv", AuditWebhookTokenFile: file})
	for _, token := range []string{"fromenv", "fromfile"} {
		if w := postWebhookPath(h, webhookPath+"/"+token, ""); w.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", token, w.Code)
		}
	}
	if w := postWebhookPath(h, webhookPath+"/fromenvfromfile", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("neither: status = %d, want 401", w.Code)
	}
}

// unread fails the test when anything is read from it.
type unread struct{ t *testing.T }

func (u unread) Read([]byte) (int, error) {
	u.t.Error("the body of a refused post was read")
	return 0, io.EOF
}

// Whoever has no token does not get Sentinel to read what it sends.
func TestAuditWebhookRefusesBeforeTheBodyIsRead(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no token configured": {Admission: admission.NewStore("")},
		"a token configured":  {Admission: admission.NewStore(""), AuditWebhookToken: "s3cret"},
	} {
		r := httptest.NewRequest(http.MethodPost, webhookPath+"/wrong", unread{t})
		w := httptest.NewRecorder()
		New(cfg).ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s: status = %d, want 401", name, w.Code)
		}
	}
}

// What is logged of a refusal: one line a minute, which says whether Sentinel
// has a token at all, and never the token that was sent or the one expected.
func TestARefusalIsLoggedOnceAMinuteAndWithoutTheToken(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	reset := func() {
		auditReject.mu.Lock()
		auditReject.last = time.Time{}
		auditReject.mu.Unlock()
		out.Reset()
	}

	reset()
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: "expected-s3cret"})
	for i := 0; i < 5; i++ {
		postWebhookPath(h, webhookPath+"/sent-in-path?timeout=30s", "Bearer sent-as-bearer")
	}
	logged := out.String()
	if n := strings.Count(logged, "audit-webhook:"); n != 1 {
		t.Errorf("%d lines for five refusals within a minute, want 1:\n%s", n, logged)
	}
	for _, secret := range []string{"expected-s3cret", "sent-in-path", "sent-as-bearer"} {
		if strings.Contains(logged, secret) {
			t.Errorf("the log carries %q:\n%s", secret, logged)
		}
	}
	if !strings.Contains(logged, "wrong or missing") {
		t.Errorf("the line does not say the token was wrong or missing:\n%s", logged)
	}

	reset()
	postWebhookPath(New(Config{Admission: admission.NewStore("")}), webhookPath+"/sent-in-path", "")
	logged = out.String()
	if !strings.Contains(logged, "no token") {
		t.Errorf("with no token configured the line does not say so:\n%s", logged)
	}
	if strings.Contains(logged, "sent-in-path") {
		t.Errorf("the log carries the token that was sent:\n%s", logged)
	}
}

// Event Sources goes by what the API server sends, and that is every batch:
// one with no refusal in it says as much about the connection as one with.
func TestAuditWebhookTellsEventSourcesOfEveryBatchAndEveryRefusal(t *testing.T) {
	health := k8s.NewIngestionHealth()
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: "s3cret", Ingestion: health})
	state := func() string {
		for _, s := range health.Snapshot() {
			if s.Kind == "audit-webhook" {
				return s.State
			}
		}
		return "(no audit webhook source)"
	}
	if got := state(); got != "none" {
		t.Errorf("before any post: state = %q, want none", got)
	}
	if w := postWebhookPath(h, webhookPath+"/s3cret", ""); w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if got := state(); got != "receiving" {
		t.Errorf("after a batch without a violation: state = %q, want receiving", got)
	}
	// A refusal is told as well: it shows as a time, and as the state only
	// when nothing gets in (the rules are the health's own).
	postWebhookPath(h, webhookPath+"/wrong", "")
	refused := ""
	for _, s := range health.Snapshot() {
		if s.Kind == "audit-webhook" {
			refused = s.LastRefusedAt
		}
	}
	if refused == "" {
		t.Error("after a refused post: no time of it on the source")
	}
}

// A batch that is told to come again for want of room is the API server
// sending all the same.
func TestABatchToldToComeAgainCountsAsReceived(t *testing.T) {
	setAuditRoom(t, 1<<20, 10*time.Millisecond)
	auditRoom.take(context.Background(), 1<<20, 0)
	t.Cleanup(func() { auditRoom.give(1 << 20) })
	health := k8s.NewIngestionHealth()
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: "s3cret", Ingestion: health})
	if w := postBatch(h, webhookPath+"/s3cret", "", refusedByPolicy); w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", w.Code)
	}
	for _, s := range health.Snapshot() {
		if s.Kind == "audit-webhook" && s.State != "receiving" {
			t.Errorf("state = %q, want receiving", s.State)
		}
	}
}

// AUDIT_WEBHOOK_TOKEN is trimmed as the file is: one of spaces is no token,
// and a post that ends in spaces is not let in by it.
func TestAnEnvironmentTokenOfSpacesIsNoToken(t *testing.T) {
	store := admission.NewStore("")
	h := New(Config{Admission: store, AuditWebhookToken: "  "})
	for _, path := range []string{webhookPath, webhookPath + "/", webhookPath + "/%20%20", webhookPath + "/%20"} {
		if w := postBatch(h, path, "", refusedByPolicy); w.Code != http.StatusUnauthorized {
			t.Errorf("POST %s: status = %d, want 401", path, w.Code)
		}
	}
	if n := len(store.List()); n != 0 {
		t.Errorf("%d events stored", n)
	}
	h = New(Config{Admission: store, AuditWebhookToken: " s3cret\n"})
	if w := postBatch(h, webhookPath+"/s3cret", "", refusedByPolicy); w.Code != http.StatusOK {
		t.Errorf("a token set with a newline after it: status = %d, want 200", w.Code)
	}
}

// No access-log line carries the token, wherever in the URL it was sent: a
// webhook address mistyped before the token is not this route, and is logged
// like any request that is not found.
func TestNoAccessLogLineCarriesTheToken(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("f1le+t0k/en=\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	was := middleware.DefaultLogger
	middleware.DefaultLogger = middleware.RequestLogger(&middleware.DefaultLogFormatter{Logger: log.New(&out, "", 0), NoColor: true})
	defer func() { middleware.DefaultLogger = was }()
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: "s3cret-env", AuditWebhookTokenFile: file})
	for _, target := range []string{
		"/api/admission-events/webhook/s3cret-env?timeout=30s",
		"/api/admission-event/webhook/s3cret-env?timeout=30s",
		"/api/admission-events/webhok/s3cret-env",
		"/API/admission-events/webhook/s3cret-env",
		"/api/admission-events/webhook?token=s3cret-env&timeout=30s",
		"/api/admission-events/webhook?token=guess",
		"/api/admission-events?token=s3cret-env",
		"/api/admission-event/webhook/f1le+t0k/en=",
		"/api/admission-event/webhook/f1le%2Bt0k%2Fen%3D",
		"/api/admission-events/webhook?token=f1le%2Bt0k%2Fen%3D",
		"/s3cret-env/s3cret-env",
	} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, target, strings.NewReader("{}")))
	}
	logged := out.String()
	if n := strings.Count(logged, "\n"); n < 11 {
		t.Fatalf("%d access-log lines for 11 requests:\n%s", n, logged)
	}
	for _, secret := range []string{"s3cret-env", "f1le+t0k/en=", "f1le%2Bt0k%2Fen%3D", "t0k", "guess"} {
		if strings.Contains(logged, secret) {
			t.Errorf("the access log carries %q:\n%s", secret, logged)
		}
	}
	// What was asked for is still told.
	for _, want := range []string{"/api/admission-event/webhook/", "/api/admission-events/webhook ", "/api/admission-events/webhok/"} {
		if !strings.Contains(logged, want) {
			t.Errorf("the access log does not say %q:\n%s", want, logged)
		}
	}
}

// On a path that is no route the token may not be the one known here: one
// character short, in upper case, cut in two. Nothing after the first parts
// of such a path is printed, and they say what was got wrong. A route is
// printed as it was asked for.
func TestTheAccessLogCutsAPathThatIsNoRoute(t *testing.T) {
	var out bytes.Buffer
	was := middleware.DefaultLogger
	middleware.DefaultLogger = middleware.RequestLogger(&middleware.DefaultLogFormatter{Logger: log.New(&out, "", 0), NoColor: true})
	defer func() { middleware.DefaultLogger = was }()
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef"
	h := New(Config{Admission: admission.NewStore(""), AuditWebhookToken: token})
	for target, want := range map[string]string{
		"/api/admission-event/webhook/" + token[1:] + "?timeout=30s":      "/api/admission-event/webhook/… ",
		"/api/admission-event/webhook/" + token[:47]:                      "/api/admission-event/webhook/… ",
		"/api/admission-event/webhook/" + strings.ToUpper(token):          "/api/admission-event/webhook/… ",
		"/api/admission-event/webhook/" + token[:24] + "%2F" + token[24:]: "/api/admission-event/webhook/… ",
		"/api/admission-event/webhook/" + token[:24] + "/" + token[24:]:   "/api/admission-event/webhook/… ",
		"/api/admission-events/webhok/" + token[:47]:                      "/api/admission-events/webhok/… ",
		"/api/admission-events/webhook-" + token[:47]:                     "/api/admission-events/… ",
		"/api/admission-events/" + token[:47]:                             "/api/admission-events/… ",
		"/API/admission-events/webhook/" + token[:47]:                     "/API/admission-events/webhook/… ",
		"/api/" + token[:47]:                        "/api/… ",
		"/webhook/" + token[:47]:                    "/webhook/… ",
		"/api/admission-events?token=" + token[:47]: "/api/admission-events ",
		"/api/nothing/here?token=" + token[:47]:     "/api/nothing/here ",
		"/api/admission-event/webhook/" + token:     "/api/admission-event/webhook/… ",
	} {
		out.Reset()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, target, strings.NewReader("{}")))
		line := out.String()
		if !strings.Contains(line, want) {
			t.Errorf("POST %s: logged %q, want %q in it", strings.ReplaceAll(target, token[:24], "<half>"), line, want)
		}
		for _, part := range []string{token[:8], token[40:], strings.ToUpper(token[:8]), "timeout"} {
			if strings.Contains(line, part) {
				t.Errorf("POST %s: the line carries %q: %q", target, part, line)
			}
		}
	}
	// Routes, with what was asked of them.
	for _, target := range []string{
		"/api/auth/login?next=1", "/api/admission-events?source=audit&limit=20", "/api/tetragon/agents",
		"/assets/index-abc123.js", "/cluster/tetragon?tab=1",
	} {
		out.Reset()
		method := http.MethodGet
		if strings.HasPrefix(target, "/api/auth/") {
			method = http.MethodPost
		}
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, target, strings.NewReader("{}")))
		if line := out.String(); !strings.Contains(line, target+" ") {
			t.Errorf("%s %s: logged %q, want the request as it was", method, target, line)
		}
	}
}
