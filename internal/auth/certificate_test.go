package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// issued is a certificate and the key it is used with.
type issued struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func (i issued) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.cert.Raw}))
}

// issue makes a certificate from tmpl, signed by parent, or by itself with none.
func issue(t *testing.T, parent *issued, tmpl x509.Certificate) issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber, _ = rand.Int(rand.Reader, big.NewInt(1<<62))
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(time.Hour)
	}
	if tmpl.IsCA {
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	signer, signerKey := &tmpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return issued{cert, key}
}

func ca(t *testing.T, parent *issued, name string) issued {
	return issue(t, parent, x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true})
}

func leaf(t *testing.T, parent *issued, names ...string) issued {
	tmpl := x509.Certificate{Subject: pkix.Name{CommonName: "directory server"}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	return issue(t, parent, tmpl)
}

// presenting is a TLS server that presents own and then the rest, and can be
// told to present something else. It records what it is sent after the
// handshake.
type presenting struct {
	mu    sync.Mutex
	chain tls.Certificate
	heard []byte
}

func (p *presenting) present(own issued, rest ...issued) {
	c := tls.Certificate{Certificate: [][]byte{own.cert.Raw}, PrivateKey: own.key}
	for _, r := range rest {
		c.Certificate = append(c.Certificate, r.cert.Raw)
	}
	p.mu.Lock()
	p.chain = c
	p.mu.Unlock()
}

func (p *presenting) config() *tls.Config {
	return &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		return &p.chain, nil
	}}
}

func (p *presenting) serve(conn net.Conn) {
	secured := tls.Server(conn, p.config())
	if secured.Handshake() != nil {
		return
	}
	buf := make([]byte, 4096)
	for {
		n, err := secured.Read(buf)
		p.mu.Lock()
		p.heard = append(p.heard, buf[:n]...)
		p.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (p *presenting) sent() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return string(p.heard)
}

// ldapsServer is a server on an ldaps:// URL that presents own and the rest.
func ldapsServer(t *testing.T, own issued, rest ...issued) (*presenting, string) {
	t.Helper()
	p := &presenting{}
	p.present(own, rest...)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); p.serve(conn) }()
		}
	}()
	return p, "ldaps://" + ln.Addr().String()
}

func fingerprintOf(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func certificateOf(t *testing.T, source, url string) ServerCertificate {
	t.Helper()
	got, err := NewDirectory(newDirectoryStore("", source)).Certificate(context.Background(), url)
	if err != nil {
		t.Fatalf("Certificate(%s): %v", url, err)
	}
	return got
}

// connects makes the connection a sign-in would, with what Trust put in the
// settings, and gives the error of it.
func connects(t *testing.T, url string, got ServerCertificate) error {
	t.Helper()
	conn, err := dialLDAPS(context.Background(), DirectoryConfig{URL: url, CACert: got.CACert, TLSServerName: got.TLSServerName})
	if err == nil {
		conn.Close()
	}
	return err
}

func TestTheCAAServerSendsIsWhatIsTrusted(t *testing.T) {
	root := ca(t, nil, "Example Root")
	server := leaf(t, &root, "ldap.example.test", "ldap2.example.test")
	_, url := ldapsServer(t, server, root)

	got := certificateOf(t, SourceLDAP, url)
	if got.Problem != "" {
		t.Fatalf("problem = %q, want none", got.Problem)
	}
	if got.Trusts != TrustsCA || got.CACert != root.pem() {
		t.Errorf("trusts %q with\n%s\nwant the CA the server sent", got.Trusts, got.CACert)
	}
	if got.TrustedSubject != "CN=Example Root" {
		t.Errorf("trusted subject = %q", got.TrustedSubject)
	}
	// The URL has an address the certificate does not: the name is one it has.
	if got.TLSServerName != "ldap.example.test" {
		t.Errorf("certificate name = %q, want the first name of the certificate", got.TLSServerName)
	}
	if strings.Join(got.Names, ",") != "ldap.example.test,ldap2.example.test" {
		t.Errorf("names = %v", got.Names)
	}
	if got.Issuer != "CN=Example Root" || got.Subject != "CN=directory server" {
		t.Errorf("subject %q issuer %q", got.Subject, got.Issuer)
	}
	if got.Fingerprint != fingerprintOf(server.cert) {
		t.Errorf("fingerprint = %q, want the server certificate's %q", got.Fingerprint, fingerprintOf(server.cert))
	}
	if !got.NotAfter.Equal(server.cert.NotAfter) {
		t.Errorf("expiry = %v, want %v", got.NotAfter, server.cert.NotAfter)
	}
	if err := connects(t, url, got); err != nil {
		t.Errorf("the connection after Trust: %v", err)
	}
}

func TestTheTopOfTheChainAServerSendsIsWhatIsTrusted(t *testing.T) {
	root := ca(t, nil, "Example Root")
	issuing := ca(t, &root, "Example Issuing CA")
	server := leaf(t, &issuing, "127.0.0.1")

	// The root is not sent: the issuing CA is as far up as the server shows.
	_, url := ldapsServer(t, server, issuing)
	got := certificateOf(t, SourceLDAP, url)
	if got.Problem != "" || got.Trusts != TrustsCA || got.CACert != issuing.pem() {
		t.Errorf("without the root: problem %q, trusts %q %q; want the issuing CA", got.Problem, got.Trusts, got.TrustedSubject)
	}
	if got.TLSServerName != "" {
		t.Errorf("certificate name = %q, want none: the URL's address is in the certificate", got.TLSServerName)
	}
	if err := connects(t, url, got); err != nil {
		t.Errorf("the connection after Trust: %v", err)
	}

	// In whatever order the rest is sent.
	_, url = ldapsServer(t, server, root, issuing)
	got = certificateOf(t, SourceLDAP, url)
	if got.Problem != "" || got.Trusts != TrustsCA || got.CACert != root.pem() {
		t.Errorf("with the root: problem %q, trusts %q %q; want the root", got.Problem, got.Trusts, got.TrustedSubject)
	}
	if err := connects(t, url, got); err != nil {
		t.Errorf("the connection after Trust: %v", err)
	}
}

// A certificate sent beside the server's that did not issue it is not trusted
// for being there.
func TestACertificateThatDidNotIssueTheServersIsNotTrusted(t *testing.T) {
	root := ca(t, nil, "Example Root")
	other := ca(t, nil, "Somebody Else")
	server := leaf(t, &root, "127.0.0.1")
	_, url := ldapsServer(t, server, other)
	got := certificateOf(t, SourceLDAP, url)
	if got.Trusts != TrustsServer || got.CACert != server.pem() {
		t.Errorf("trusts %q %q, want the server's own certificate", got.Trusts, got.TrustedSubject)
	}
}

func TestWithNoCASentTheServersOwnCertificateIsTrustedAndAnotherIsRefused(t *testing.T) {
	root := ca(t, nil, "Example Root")
	server := leaf(t, &root, "127.0.0.1")
	p, url := ldapsServer(t, server)

	got := certificateOf(t, SourceDirectory, url)
	if got.Problem != "" || got.Trusts != TrustsServer || got.CACert != server.pem() {
		t.Fatalf("problem %q, trusts %q; want the server's own certificate", got.Problem, got.Trusts)
	}
	if err := connects(t, url, got); err != nil {
		t.Fatalf("the connection after Trust: %v", err)
	}

	// The same CA issues the server another: it is not the one trusted.
	renewed := leaf(t, &root, "127.0.0.1")
	p.present(renewed)
	err := connects(t, url, got)
	if err == nil {
		t.Fatal("a connection to a server with another certificate was made")
	}
	for _, want := range []string{"has changed", fingerprintOf(renewed.cert)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to say %q", err, want)
		}
	}
}

func TestASelfSignedCertificateIsTrustedAsItselfAndAnotherIsRefused(t *testing.T) {
	for _, isCA := range []bool{false, true} {
		make := func() issued {
			return issue(t, nil, x509.Certificate{Subject: pkix.Name{CommonName: "self"}, DNSNames: []string{"self.example.test"}, IsCA: isCA})
		}
		server := make()
		p, url := ldapsServer(t, server)
		got := certificateOf(t, SourceLDAP, url)
		// One that is a CA is trusted as one: what it issues is taken afterwards.
		want := TrustsServer
		if isCA {
			want = TrustsCA
		}
		if got.Problem != "" || got.Trusts != want || got.CACert != server.pem() || got.TLSServerName != "self.example.test" {
			t.Fatalf("CA=%v: problem %q, trusts %q, name %q", isCA, got.Problem, got.Trusts, got.TLSServerName)
		}
		if got.TrustedFingerprint != got.Fingerprint {
			t.Errorf("CA=%v: fingerprint of what is trusted = %q, want the certificate's own", isCA, got.TrustedFingerprint)
		}
		if err := connects(t, url, got); err != nil {
			t.Fatalf("CA=%v: the connection after Trust: %v", isCA, err)
		}
		p.present(make())
		if err := connects(t, url, got); err == nil || !strings.Contains(err.Error(), "has changed") {
			t.Errorf("CA=%v: another self-signed certificate of the same name: err = %v, want it refused as changed", isCA, err)
		}
	}
}

func TestACertificateFromAnotherCAIsRefusedAsChanged(t *testing.T) {
	root := ca(t, nil, "Example Root")
	p, url := ldapsServer(t, leaf(t, &root, "127.0.0.1"), root)
	got := certificateOf(t, SourceLDAP, url)

	// The CA's next certificate for the server is taken.
	p.present(leaf(t, &root, "127.0.0.1"), root)
	if err := connects(t, url, got); err != nil {
		t.Errorf("a new certificate from the trusted CA: %v", err)
	}
	other := ca(t, nil, "Example Root")
	p.present(leaf(t, &other, "127.0.0.1"), other)
	if err := connects(t, url, got); err == nil || !strings.Contains(err.Error(), "has changed") {
		t.Errorf("a certificate from another CA of the same name: err = %v, want it refused as changed", err)
	}
}

func TestTheNameThatIsFilledIn(t *testing.T) {
	root := ca(t, nil, "Example Root")
	for _, tc := range []struct {
		names   []string
		want    string
		problem string
	}{
		// The URL's host is 127.0.0.1.
		{[]string{"ldap.example.test", "127.0.0.1"}, "", ""},
		{[]string{"*.example.test", "dc1.example.test"}, "dc1.example.test", ""},
		{[]string{"10.1.2.3"}, "10.1.2.3", ""},
		{[]string{"*.example.test"}, "", "*.example.test"},
		// A name of its own before one any machine has.
		{[]string{"localhost", "dc9.other.test"}, "dc9.other.test", ""},
		{[]string{"localhost", "10.1.2.3", "dc9.other.test"}, "dc9.other.test", ""},
		{[]string{"localhost", "dc9"}, "dc9", ""},
		{[]string{"localhost", "10.1.2.3"}, "10.1.2.3", ""},
		{[]string{"localhost"}, "localhost", ""},
	} {
		_, url := ldapsServer(t, leaf(t, &root, tc.names...), root)
		got := certificateOf(t, SourceLDAP, url)
		if got.TLSServerName != tc.want {
			t.Errorf("%v: certificate name = %q, want %q", tc.names, got.TLSServerName, tc.want)
		}
		if (got.Problem == "") != (tc.problem == "") || !strings.Contains(got.Problem, tc.problem) {
			t.Errorf("%v: problem = %q, want %q in it", tc.names, got.Problem, tc.problem)
		}
		if got.Problem != "" {
			if got.CACert != "" || got.Trusts != "" {
				t.Errorf("%v: a certificate with a problem is offered to trust", tc.names)
			}
			continue
		}
		if err := connects(t, url, got); err != nil {
			t.Errorf("%v: the connection after Trust: %v", tc.names, err)
		}
	}
}

func TestCertificatesThatCannotBeTrusted(t *testing.T) {
	root := ca(t, nil, "Example Root")
	for name, tc := range map[string]struct {
		cert issued
		want string
	}{
		"only a common name": {issue(t, &root, x509.Certificate{Subject: pkix.Name{CommonName: "127.0.0.1"}}), "subject alternative name"},
		"no name at all":     {issue(t, &root, x509.Certificate{}), "subject alternative name"},
		"expired":            {issue(t, &root, x509.Certificate{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}), "expired"},
		"not yet valid":      {issue(t, &root, x509.Certificate{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(time.Hour), NotAfter: time.Now().Add(2 * time.Hour)}), "not valid before"},
		"for clients only":   {issue(t, &root, x509.Certificate{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}), "could not verify"},
	} {
		_, url := ldapsServer(t, tc.cert, root)
		got := certificateOf(t, SourceLDAP, url)
		if !strings.Contains(got.Problem, tc.want) {
			t.Errorf("%s: problem = %q, want %q in it", name, got.Problem, tc.want)
		}
		if got.CACert != "" || got.TLSServerName != "" || got.Trusts != "" {
			t.Errorf("%s: offered to trust all the same", name)
		}
		// It is still shown.
		if got.Fingerprint != fingerprintOf(tc.cert.cert) || got.Issuer != "CN=Example Root" {
			t.Errorf("%s: shown as %q issued by %q", name, got.Fingerprint, got.Issuer)
		}
		// And nothing gets it past the check: with the CA typed by hand the
		// connection is refused as it always was.
		if err := connects(t, url, ServerCertificate{CACert: root.pem()}); err == nil {
			t.Errorf("%s: a connection was made", name)
		}
	}
}

func TestACertificateFromACAThatIsTrustedAlreadyNeedsNoCA(t *testing.T) {
	root := ca(t, nil, "Public Root")
	issuing := ca(t, &root, "Public Issuing CA")
	was := systemRoots
	systemRoots = func() (*x509.CertPool, error) {
		pool := x509.NewCertPool()
		pool.AddCert(root.cert)
		return pool, nil
	}
	t.Cleanup(func() { systemRoots = was })
	_, url := ldapsServer(t, leaf(t, &issuing, "127.0.0.1"), issuing)
	got := certificateOf(t, SourceLDAP, url)
	if got.Problem != "" || got.Trusts != TrustsSystem || got.CACert != "" {
		t.Errorf("problem %q, trusts %q, CA %q; want none needed", got.Problem, got.Trusts, got.CACert)
	}
}

func TestGettingACertificateSendsNothingButTheHandshake(t *testing.T) {
	root := ca(t, nil, "Example Root")
	p, url := ldapsServer(t, leaf(t, &root, "127.0.0.1"), root)
	certificateOf(t, SourceLDAP, url)
	time.Sleep(100 * time.Millisecond)
	if sent := p.sent(); sent != "" {
		t.Errorf("the server was sent %q after the handshake", sent)
	}

	// With StartTLS: the request for it, and nothing after.
	q := &presenting{}
	q.present(leaf(t, &root, "127.0.0.1"), root)
	url = startTLSServer(t, func(conn net.Conn) { q.serve(conn) })
	got := certificateOf(t, SourceLDAP, url)
	if got.Problem != "" || got.CACert != root.pem() {
		t.Errorf("over StartTLS: problem %q, trusts %q", got.Problem, got.Trusts)
	}
	if err := connects(t, url, got); err != nil {
		t.Errorf("the StartTLS connection after Trust: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if sent := q.sent(); sent != "" {
		t.Errorf("the server was sent %q after the handshake", sent)
	}
}

func TestACertificateThatChangedIsSaidSoOverStartTLSToo(t *testing.T) {
	root := ca(t, nil, "Example Root")
	q := &presenting{}
	q.present(leaf(t, &root, "127.0.0.1"))
	url := startTLSServer(t, func(conn net.Conn) { q.serve(conn) })
	got := certificateOf(t, SourceLDAP, url)
	q.present(leaf(t, &root, "127.0.0.1"))
	if err := connects(t, url, got); err == nil || !strings.Contains(err.Error(), "has changed") {
		t.Errorf("err = %v, want it refused as changed", err)
	}
}

func TestAServerWithNoCertificateIsSaidToHaveNone(t *testing.T) {
	// Port 636 of a domain controller that has no certificate: it takes the
	// connection and ends it at the first byte of a handshake.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { conn.Read(make([]byte, 1)); conn.Close() }()
		}
	}()
	d := NewDirectory(NewDirectoryStore(""))
	_, err = d.Certificate(context.Background(), "ldaps://"+ln.Addr().String())
	if err == nil || !strings.Contains(err.Error(), "presented no certificate") {
		t.Errorf("err = %v, want it to say that no certificate was presented", err)
	}

	// Nothing listening is not that.
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln2.Addr().String()
	ln2.Close()
	_, err = d.Certificate(context.Background(), "ldaps://"+addr)
	if err == nil || strings.Contains(err.Error(), "presented no certificate") || !strings.Contains(err.Error(), "could not be reached") {
		t.Errorf("nothing listening: err = %v, want it to say the server could not be reached", err)
	}
}

func TestAServerThatNeverAnswersIsGivenUp(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
		}
	}()
	was := connectTimeout
	connectTimeout = 300 * time.Millisecond
	t.Cleanup(func() { connectTimeout = was })
	start := time.Now()
	_, err = NewDirectory(NewLDAPStore("")).Certificate(context.Background(), "ldaps://"+ln.Addr().String())
	if err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("err = %v after %v, want it given up after the time a connection has", err, time.Since(start))
	}
}

func TestWhichURLsACertificateIsFetchedFrom(t *testing.T) {
	for _, tc := range []struct {
		source, url string
	}{
		{SourceDirectory, "ldap://dc.example.test"}, // Active Directory is LDAPS only
		{SourceDirectory, "https://dc.example.test"},
		{SourceDirectory, ""},
		{SourceLDAP, "https://ldap.example.test"},
		{SourceLDAP, "ldaps://a.example.test,ldaps://b.example.test"},
		{SourceLDAP, "ldaps://"},
	} {
		_, err := NewDirectory(newDirectoryStore("", tc.source)).Certificate(context.Background(), tc.url)
		if err == nil || Unavailable(err) || !strings.Contains(err.Error(), "server URL") {
			t.Errorf("%s %q: err = %v, want the URL refused before anything is connected to", tc.source, tc.url, err)
		}
	}
}

func TestTheFingerprintOfWhatIsTrustedIsGiven(t *testing.T) {
	root := ca(t, nil, "Example Root")
	_, url := ldapsServer(t, leaf(t, &root, "127.0.0.1"), root)
	got := certificateOf(t, SourceLDAP, url)
	if got.TrustedFingerprint != fingerprint(root.cert) || got.TrustedFingerprint == got.Fingerprint {
		t.Errorf("with a CA: trusted fingerprint %q, the server's %q, the CA's %q", got.TrustedFingerprint, got.Fingerprint, fingerprint(root.cert))
	}
	if got.Host != "127.0.0.1" {
		t.Errorf("host = %q, want the server URL's", got.Host)
	}

	was := systemRoots
	systemRoots = func() (*x509.CertPool, error) {
		pool := x509.NewCertPool()
		pool.AddCert(root.cert)
		return pool, nil
	}
	t.Cleanup(func() { systemRoots = was })
	if got := certificateOf(t, SourceLDAP, url); got.Trusts != TrustsSystem || got.TrustedFingerprint != "" {
		t.Errorf("trusted already: trusts %q, trusted fingerprint %q, want none", got.Trusts, got.TrustedFingerprint)
	}
}

func TestTextFromAServerIsOneBoundedLine(t *testing.T) {
	for in, want := range map[string]string{
		"CN=dc1":                    "CN=dc1",
		"CN=dc1\n2026 auth: forged": `CN=dc1\n2026 auth: forged`,
		"a\x1b[31mb\r\x00":          `a\x1b[31mb\r\x00`,
		"left\u202eright":           `left\u202eright`,
		"名稱 ü":                      "名稱 ü",
	} {
		if got := Printable(in, 100); got != want {
			t.Errorf("Printable(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Printable(strings.Repeat("x", 5000), 100); len(got) > 110 || !strings.HasSuffix(got, "…") {
		t.Errorf("a long text: %d bytes, ending %q", len(got), got[len(got)-5:])
	}
}

func TestACertificateThatChangedCannotWriteLinesIntoTheLog(t *testing.T) {
	root := ca(t, nil, "Example Root")
	p, url := ldapsServer(t, leaf(t, &root, "127.0.0.1"), root)
	got := certificateOf(t, SourceLDAP, url)

	other := issue(t, nil, x509.Certificate{Subject: pkix.Name{CommonName: "Other\n2026/12/28 10:00:00 auth: forged issuer"}, IsCA: true})
	hostile := issue(t, &other, x509.Certificate{
		Subject:     pkix.Name{CommonName: "dc1\n2026/12/28 10:00:00 auth: forged\x1b[2J", Organization: []string{strings.Repeat("A", 20000)}},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	})
	p.present(hostile, other)
	err := connects(t, url, got)
	if err == nil || !strings.Contains(err.Error(), "has changed") || !strings.Contains(err.Error(), fingerprint(hostile.cert)) {
		t.Fatalf("err = %v, want it refused as changed, with the fingerprint", err)
	}
	if said := err.Error(); strings.ContainsAny(said, "\n\r\x1b") || len(said) > 2000 {
		t.Errorf("the message has %d bytes; control characters in it: %v", len(said), strings.ContainsAny(said, "\n\r\x1b"))
	}
}
