package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/admission"
	"github.com/cooloo9871/K8s_Sentinel/internal/handler"
	k8sclient "github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// A forwarder that was not running for a while passes on, when it starts
// again, what was refused in that while, and nothing it had passed on before.
func TestAForwarderThatStartsAgainGoesOnFromWhereItWas(t *testing.T) {
	dir := t.TempDir()
	health := k8sclient.NewIngestionHealth()
	health.LoadAuditPositions(filepath.Join(dir, "positions.json"))
	store := admission.NewStore(filepath.Join(dir, "events.json"))
	srv := httptest.NewTLSServer(handler.AgentAuditHandler(store, health))
	defer srv.Close()

	// The certificate files the forwarder reads: the server's as the CA, and
	// one of its own to show.
	pemFile := func(name, kind string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "forwarder"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	u, _ := url.Parse(srv.URL)
	logPath := filepath.Join(dir, "audit.log")
	t.Setenv("TARGET_TLS_CA_CERT_PATH", pemFile("ca.crt", "CERTIFICATE", srv.Certificate().Raw))
	t.Setenv("TARGET_TLS_USER_CERT_PATH", pemFile("tls.crt", "CERTIFICATE", certDER))
	t.Setenv("TARGET_TLS_USER_KEY_PATH", pemFile("tls.key", "EC PRIVATE KEY", keyDER))
	t.Setenv("TARGET_HOST", u.Hostname())
	t.Setenv("TARGET_PORT", u.Port())
	t.Setenv("AUDIT_LOG_PATHS", logPath)
	t.Setenv("NODE_NAME", "master1")

	n := 0
	base := time.Now().UTC().Add(-time.Minute) // recent: an old event is past its keeping
	refuse := func(name string) {
		t.Helper()
		n++
		stamp := base.Add(time.Duration(n) * time.Second).Format("2006-01-02T15:04:05.000000Z")
		line := fmt.Sprintf(`{"auditID":"id-%d","verb":"create","objectRef":{"resource":"pods","namespace":"ns","name":%q},`+
			`"responseStatus":{"code":422,"message":"ValidatingAdmissionPolicy 'p' with binding 'b' denied request: no"},`+
			`"requestReceivedTimestamp":%q,"stageTimestamp":%q}`+"\n", n, name, stamp, stamp)
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(line); err != nil {
			t.Fatal(err)
		}
	}
	names := func() map[string]int {
		got := map[string]int{}
		for _, e := range store.List() {
			got[e.Name] += e.Count
		}
		return got
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("%s: events are %v", what, names())
	}
	run := func() (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { forwardAuditLog(ctx); close(done) }()
		return func() { cancel(); <-done }
	}

	refuse("before-anything") // written before any forwarder ran: not sent
	stop := run()
	waitFor("the forwarder is heard from", func() bool { return len(health.Snapshot()) > 1 })
	time.Sleep(1500 * time.Millisecond) // it is at the end of the log by now
	refuse("while-running")
	waitFor("an event written while it runs", func() bool { return names()["while-running"] == 1 })
	stop()

	refuse("while-stopped")
	stop = run()
	defer stop()
	waitFor("an event written while it was stopped", func() bool { return names()["while-stopped"] == 1 })
	refuse("after-restart")
	waitFor("an event written after it started again", func() bool { return names()["after-restart"] == 1 })

	if got := names(); got["before-anything"] != 0 || got["while-running"] != 1 {
		t.Fatalf("events are %v: what was sent before must not be sent again, nor what predates the first start", got)
	}
}
