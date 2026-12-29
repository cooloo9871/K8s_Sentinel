package handler

// The token check is in front of the room audit requests hold between them
// and of the time a request is given to be read: what is refused takes none
// of either, however much of it there is.

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTheTokenCheckIsInFrontOfTheRoom(t *testing.T) {
	setAuditRoom(t, 1<<20, 2*time.Second)
	store := auditStore(t)
	srv := httptest.NewServer(New(Config{Admission: store, AuditWebhookToken: "the-token"}))
	t.Cleanup(srv.Close)

	// 1. A hundred requests without the token, each with a body under way
	// that is never ended: none holds room.
	body := strings.Join(refusals(0, 20), "\n") + "\n"
	for i := 0; i < 100; i++ {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		fmt.Fprintf(conn, "POST %s/guess%d HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", webhookPath, i, len(body), body)
	}
	time.Sleep(300 * time.Millisecond)
	if left := roomLeft(); left != 1<<20 {
		t.Fatalf("requests without the token hold %d bytes of the room", 1<<20-left)
	}
	if n := len(store.List()); n != 0 {
		t.Fatalf("%d events stored", n)
	}

	// 2. With the room full, a post without the token is told 401 at once,
	// not 429 after the wait; one with the token is told 429.
	auditRoom.take(context.Background(), 1<<20, 0)
	post := func(path string) (int, time.Duration) {
		start := time.Now()
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, time.Since(start)
	}
	code, took := post(webhookPath)
	if code != 401 || took > 500*time.Millisecond {
		t.Errorf("no token with the room full: %d after %v, want 401 at once", code, took)
	}
	code, took = post(webhookPath + "/wrong")
	if code != 401 || took > 500*time.Millisecond {
		t.Errorf("wrong token with the room full: %d after %v, want 401 at once", code, took)
	}
	code, _ = post(webhookPath + "/the-token")
	if code != 429 {
		t.Errorf("the token with the room full: %d, want 429", code)
	}
	auditRoom.give(1 << 20)
	code, _ = post(webhookPath + "/the-token")
	if code != 200 || len(store.List()) == 0 {
		t.Errorf("the token with room: %d, %d stored", code, len(store.List()))
	}
}
