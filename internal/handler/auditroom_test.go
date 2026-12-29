package handler

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
	"github.com/cooloo9871/K8s_Sentinel/internal/security"
)

// setAuditRoom gives the audit requests of a test this much room between
// them, and this long to wait for it.
func setAuditRoom(t *testing.T, bytes int, wait time.Duration) {
	room, waited := auditRoom, auditRoomWait
	auditRoom, auditRoomWait = newByteRoom(bytes), wait
	t.Cleanup(func() { auditRoom, auditRoomWait = room, waited })
}

func roomLeft() int {
	auditRoom.mu.Lock()
	defer auditRoom.mu.Unlock()
	return auditRoom.free
}

// openPost is a request to the audit webhook whose body is still being sent.
type openPost struct {
	body   *io.PipeWriter
	answer chan *httptest.ResponseRecorder
}

func openAudit(store *admission.Store) *openPost {
	read, write := io.Pipe()
	p := &openPost{write, make(chan *httptest.ResponseRecorder, 1)}
	go func() {
		defer read.Close() // answered before its end, the rest is not read
		p.answer <- postAudit(store, read)
	}()
	return p
}

// send returns when Sentinel has read the events, or has answered.
func (p *openPost) send(events ...string) *openPost {
	io.WriteString(p.body, strings.Join(events, "\n")+"\n")
	// Read, and a moment later held.
	for left := -1; left != roomLeft(); time.Sleep(10 * time.Millisecond) {
		left = roomLeft()
	}
	return p
}

func (p *openPost) end() *httptest.ResponseRecorder {
	p.body.Close()
	return <-p.answer
}

// refusals makes n refusals, numbered from first, each with a message of 5 KB:
// what is held of one is a little more than that.
func refusals(first, n int) []string {
	events := make([]string, n)
	for i := range events {
		events[i] = vapRefusal(first+i, strings.Repeat("m", 5000))
	}
	return events
}

// What the requests under way hold between them is bounded. One that finds no
// room is told to send again, has nothing of it stored, and is taken whole
// when it does: a sender holding requests open cannot grow memory with them.
func TestAuditRequestsTogetherHoldNoMoreThanTheirRoom(t *testing.T) {
	setAuditRoom(t, 200<<10, 20*time.Millisecond)
	store := auditStore(t)
	first := openAudit(store).send(refusals(0, 20)...)

	second := openAudit(store).send(refusals(100, 20)...).end()
	if second.Code != http.StatusTooManyRequests || second.Header().Get("Retry-After") == "" {
		t.Fatalf("with no room left: answered %d, Retry-After %q", second.Code, second.Header().Get("Retry-After"))
	}
	if n := len(store.List()); n != 0 {
		t.Fatalf("%d events are stored of a request that is to be sent again and one not ended", n)
	}

	if w := first.end(); w.Code != http.StatusOK {
		t.Fatalf("the request that had room was answered %d", w.Code)
	}
	if w := openAudit(store).send(refusals(100, 20)...).end(); w.Code != http.StatusOK {
		t.Fatalf("sent again when there was room: answered %d", w.Code)
	}
	if n := len(store.List()); n != 40 {
		t.Fatalf("%d events are stored, want 40", n)
	}
	if lostCount(store) != 0 {
		t.Fatalf("a request that was asked for again is counted as not read")
	}
	if left := roomLeft(); left != 200<<10 {
		t.Fatalf("with no request under way, %d of %d bytes are free", left, 200<<10)
	}
}

// A request that finds no room waits a short time for it before it is told to
// send again.
func TestAnAuditRequestWaitsAShortTimeForRoom(t *testing.T) {
	setAuditRoom(t, 200<<10, 10*time.Second)
	store := auditStore(t)
	first := openAudit(store).send(refusals(0, 20)...)
	second := openAudit(store)
	go second.send(refusals(100, 20)...)
	time.Sleep(50 * time.Millisecond)
	if w := first.end(); w.Code != http.StatusOK {
		t.Fatalf("the first was answered %d", w.Code)
	}
	if w := second.end(); w.Code != http.StatusOK {
		t.Fatalf("the one that waited was answered %d", w.Code)
	}
	if n := len(store.List()); n != 40 {
		t.Fatalf("%d events are stored, want 40", n)
	}
}

// The event being read takes room as well: a sender cannot hold megabytes of
// an event that never ends on every connection.
func TestAnEventBeingReadTakesRoom(t *testing.T) {
	setAuditRoom(t, 1<<20, 20*time.Millisecond)
	store := auditStore(t)
	p := openAudit(store)
	go func() {
		io.WriteString(p.body, `{"auditID":"`+strings.Repeat("x", 2<<20))
		p.body.Close()
	}()
	if w := <-p.answer; w.Code != http.StatusTooManyRequests {
		t.Fatalf("2 MiB of one event with 1 MiB of room: answered %d", w.Code)
	}
}

// A request with more in it than there is room for at all is still taken:
// past maxHeldAuditEvents what it held is stored, and its room given back.
func TestARequestLargerThanTheRoomIsTaken(t *testing.T) {
	setAuditRoom(t, 1<<20, 20*time.Millisecond)
	store := auditStore(t)
	store.SetRetention(admission.RetentionConfig{MaxWarnings: 5000, MaxCriticals: 5000, TTLDays: 30})
	events := make([]string, 5000)
	for i := range events {
		events[i] = vapRefusal(i, strings.Repeat("m", 500))
	}
	if w := postAudit(store, strings.NewReader(strings.Join(events, "\n"))); w.Code != http.StatusOK || len(store.List()) != 5000 {
		t.Fatalf("answered %d, stored %d of 5000", w.Code, len(store.List()))
	}
}

// Three API servers sending every batch they may at once, 400 events in
// each, are far inside the room: none waits and none is asked for again.
func TestBatchesOfAPIServersAreNotMadeToWait(t *testing.T) {
	setAuditRoom(t, maxHeldAuditBytes, 0)
	store := auditStore(t)
	message := "Deployment/payments must set resources.limits.memory and resources.limits.cpu on every container; container \"api\" sets neither, and the namespace has no LimitRange to default them"
	open := make([]*openPost, 50)
	for k := range open {
		batch := make([]string, 400)
		for i := range batch {
			batch[i] = vapRefusal(k*400+i, message)
		}
		open[k] = openAudit(store).send(batch...)
	}
	if left := roomLeft(); left < maxHeldAuditBytes/2 {
		t.Errorf("50 batches of 400 leave %d of %d bytes", left, maxHeldAuditBytes)
	}
	for k, p := range open {
		if w := p.end(); w.Code != http.StatusOK {
			t.Fatalf("batch %d was answered %d", k, w.Code)
		}
	}
}

// A sender that stops in the middle of a request does not keep its room: the
// request is given up after auditReadTime. On the agents' port as well.
func TestASenderThatStopsDoesNotKeepItsRoom(t *testing.T) {
	for name, handler := range map[string]func(*admission.Store) http.Handler{
		"the webhook": func(s *admission.Store) http.Handler { return admissionWebhook(s) },
		"the agents' port": func(s *admission.Store) http.Handler {
			return AgentAuditHandler(s, k8s.NewIngestionHealth())
		},
		"behind everything a request goes through": func(s *admission.Store) http.Handler {
			dir := t.TempDir()
			return New(Config{Users: auth.NewUserStore(filepath.Join(dir, "users.json")), Secret: []byte("0123456789abcdef0123456789abcdef"),
				Store: k8s.NewStore(nil, nil, nil, filepath.Join(dir, "templates.json")), Security: security.NewStore(filepath.Join(dir, "security.json")), Admission: s, AuditWebhookToken: "the-token"})
		},
	} {
		setAuditRoom(t, 1<<20, 20*time.Millisecond)
		was := auditReadTime
		auditReadTime = 200 * time.Millisecond
		t.Cleanup(func() { auditReadTime = was })
		store := auditStore(t)
		srv := httptest.NewServer(handler(store))
		t.Cleanup(srv.Close)

		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		body := strings.Join(refusals(0, 20), "\n") + "\n"
		fmt.Fprintf(conn, "POST "+webhookPath+"/the-token HTTP/1.1\r\nHost: x\r\n%s: node-1\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", k8s.AuditNodeHeader, len(body), body)

		took := false
		for end := time.Now().Add(150 * time.Millisecond); time.Now().Before(end) && !took; time.Sleep(5 * time.Millisecond) {
			took = roomLeft() < 1<<20
		}
		if !took {
			t.Fatalf("%s: the request under way holds no room", name)
		}
		for end := time.Now().Add(5 * time.Second); roomLeft() != 1<<20; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: a sender that stopped still holds %d bytes after 5s", name, 1<<20-roomLeft())
			}
		}
		if n := len(store.List()); n != 0 {
			t.Fatalf("%s: %d events of a request that was not ended are stored", name, n)
		}
	}
}

// The short time is for the request, not for each event in it: where room
// comes free a little at a time, a request does not wait that long over and
// over.
func TestAnAuditRequestWaitsForRoomOnceInAll(t *testing.T) {
	setAuditRoom(t, 1<<20, 100*time.Millisecond)
	store := auditStore(t)
	auditRoom.take(context.Background(), 1<<20, 0)
	stop := make(chan struct{})
	defer close(stop)
	go func() { // room for one more event every 30 ms
		for {
			select {
			case <-stop:
				return
			case <-time.After(30 * time.Millisecond):
				auditRoom.give(6000)
			}
		}
	}()
	start := time.Now()
	p := openAudit(store)
	go io.WriteString(p.body, strings.Join(refusals(0, 40), "\n")+"\n")
	select {
	case w := <-p.answer:
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("answered %d after %v", w.Code, time.Since(start))
		}
	case <-time.After(time.Second):
		t.Fatalf("a request that may wait 100ms for room is still waiting after a second")
	}
}
