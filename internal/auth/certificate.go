package auth

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// What trusting a server's certificate puts in the settings.
const (
	// The CA furthest up the chain the server sent. Any certificate it
	// issues the server later is taken. A server's own certificate that is
	// a CA, as a self-signed one often is, is one too.
	TrustsCA = "ca"
	// The server's own certificate, when it sent no CA of its own and is
	// none. Another certificate, also one from the same CA, is refused.
	TrustsServer = "server"
	// Nothing: a CA this system trusts already issued it.
	TrustsSystem = "system"
)

// ServerCertificate is the certificate a directory server presented, and what
// trusting it would put in the settings. With a problem it cannot be trusted:
// the connections made afterwards would all be refused.
type ServerCertificate struct {
	Subject string `json:"subject"`
	// The DNS names and addresses it is for.
	Names     []string  `json:"names"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
	// SHA-256 of the certificate, as openssl and Windows show it.
	Fingerprint string `json:"fingerprint"`

	// The host of the server URL it was fetched from.
	Host string `json:"host"`

	Problem string `json:"problem,omitempty"`
	// One of the Trusts values, and the subject and the fingerprint of the
	// certificate that is trusted.
	Trusts             string `json:"trusts,omitempty"`
	TrustedSubject     string `json:"trustedSubject,omitempty"`
	TrustedFingerprint string `json:"trustedFingerprint,omitempty"`
	// What the settings' CA certificate and certificate name become.
	CACert        string `json:"caCert"`
	TLSServerName string `json:"tlsServerName"`
}

// systemRoots is the CAs this system trusts without being told.
var systemRoots = x509.SystemCertPool

// serverURL reads a server URL of this kind of directory.
func serverURL(source, raw string) (*url.URL, error) {
	if strings.Contains(raw, ",") {
		return nil, errors.New("the server URL names one server; several are not tried in turn")
	}
	u, err := url.Parse(raw)
	if source == SourceLDAP {
		if err != nil || (u.Scheme != "ldaps" && u.Scheme != "ldap") || u.Hostname() == "" {
			return nil, errors.New("the server URL must look like ldaps://ldap.example.com, or ldap://ldap.example.com for StartTLS")
		}
		return u, nil
	}
	if err != nil || u.Scheme != "ldaps" || u.Hostname() == "" {
		return nil, errors.New("the server URL must look like ldaps://dc.example.com (only ldaps is accepted)")
	}
	return u, nil
}

// Certificate connects to a server URL and reports the certificate the server
// presents. Nothing is verified, which is why nothing is sent either: no bind
// and no password, only the TLS handshake, after the request for StartTLS on
// an ldap:// URL. The connection has what any other has to be made in, and
// is closed at once.
func (d *Directory) Certificate(ctx context.Context, rawURL string) (ServerCertificate, error) {
	if strings.TrimSpace(rawURL) == "" {
		return ServerCertificate{}, errors.New("the server URL is required")
	}
	u, err := serverURL(d.store.source, strings.TrimSpace(rawURL))
	if err != nil {
		return ServerCertificate{}, err
	}
	chain, err := presented(ctx, u)
	if err != nil {
		if errors.Is(err, ErrNoCertificate) {
			return ServerCertificate{}, err
		}
		return ServerCertificate{}, fmt.Errorf("%w: %v", d.unavailable(), err)
	}
	return appraise(chain, u.Hostname(), time.Now()), nil
}

// ErrNoCertificate is a server that was reached and showed no certificate.
var ErrNoCertificate = errors.New("the server presented no certificate")

// noCertificate is ErrNoCertificate with what the server did instead.
type noCertificate struct{ why string }

func (e noCertificate) Error() string        { return e.why }
func (e noCertificate) Is(target error) bool { return target == ErrNoCertificate }

// presented is the certificates a server sends, its own first. They are not
// checked here: see appraise, and dialLDAPS for every connection after this.
func presented(ctx context.Context, u *url.URL) ([]*x509.Certificate, error) {
	// The name is sent so that a server with several certificates shows the
	// one it would show a sign-in.
	tc := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	until := time.Now().Add(connectTimeout)
	connecting, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	at := net.JoinHostPort(u.Hostname(), portOf(u))
	raw, err := (&net.Dialer{}).DialContext(connecting, "tcp", at)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	stop := context.AfterFunc(connecting, func() { raw.Close() })
	defer stop()
	raw.SetDeadline(until)
	var state tls.ConnectionState
	if u.Scheme == "ldaps" {
		secured := tls.Client(raw, tc)
		if err := secured.HandshakeContext(connecting); err != nil {
			return nil, noCertificate{fmt.Sprintf("%s took the connection and presented no certificate: the TLS handshake failed (%v). A directory server that has no certificate for LDAPS does this", at, err)}
		}
		state = secured.ConnectionState()
	} else {
		conn := ldap.NewConn(raw, false)
		conn.Start()
		defer conn.Close()
		if err := conn.StartTLS(tc); err != nil {
			return nil, noCertificate{fmt.Sprintf("%s presented no certificate: StartTLS failed (%s). A directory server that has no certificate, or does not offer StartTLS, does this", at, said(err))}
		}
		state, _ = conn.TLSConnectionState()
	}
	if len(state.PeerCertificates) == 0 {
		return nil, noCertificate{at + " presented no certificate"}
	}
	return state.PeerCertificates, nil
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func certPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// appraise describes the certificate at the head of a chain a server sent,
// and decides what trusting it means for a connection to host.
//
// What is trusted is the CA furthest up the chain that was sent, as long as
// each certificate on the way was issued by the next; a server that sends
// nothing above its own certificate has that one trusted, and no other. A
// certificate a CA of this system's already vouches for needs neither.
//
// Trust changes what a connection is checked against and never whether it is
// checked. So what is offered has passed the check a connection makes, at
// this moment: a certificate that would be refused afterwards (expired,
// without a subject alternative name, not for a server) has a problem
// instead, and the server needs another.
func appraise(chain []*x509.Certificate, host string, now time.Time) ServerCertificate {
	own := chain[0]
	out := ServerCertificate{
		Subject: own.Subject.String(), Issuer: own.Issuer.String(),
		NotBefore: own.NotBefore, NotAfter: own.NotAfter,
		Fingerprint: fingerprint(own), Names: []string{}, Host: host,
	}
	out.Names = append(out.Names, own.DNSNames...)
	for _, ip := range own.IPAddresses {
		out.Names = append(out.Names, ip.String())
	}
	const stamp = "2006-01-02 15:04 MST"
	switch {
	case now.After(own.NotAfter):
		out.Problem = fmt.Sprintf("the certificate expired on %s, so no connection to this server would be accepted; it needs a new certificate", own.NotAfter.UTC().Format(stamp))
		return out
	case now.Before(own.NotBefore):
		out.Problem = fmt.Sprintf("the certificate is not valid before %s, so no connection to this server would be accepted", own.NotBefore.UTC().Format(stamp))
		return out
	case len(out.Names) == 0:
		out.Problem = "the certificate has no subject alternative name, which is what a connection checks the server's name against (a common name in the subject is not taken for one): no connection to this server would be accepted. It needs a certificate with its DNS name as a subject alternative name"
		return out
	}

	// The name a connection checks: the URL's own when the certificate has
	// it, else one the certificate has that a server can go by.
	name := ""
	if own.VerifyHostname(host) != nil {
		name = ownName(own)
		if name == "" {
			out.Problem = fmt.Sprintf("the certificate is for %s and the server URL has %s: put the server's DNS name in the server URL", strings.Join(out.Names, ", "), host)
			return out
		}
	}
	checked := name
	if checked == "" {
		checked = host
	}

	rest := x509.NewCertPool()
	for _, c := range chain[1:] {
		rest.AddCert(c)
	}
	verifies := func(roots *x509.CertPool) error {
		_, err := own.Verify(x509.VerifyOptions{Roots: roots, Intermediates: rest, DNSName: checked, CurrentTime: now})
		return err
	}
	if roots, err := systemRoots(); err == nil && roots != nil && verifies(roots) == nil {
		out.Trusts, out.TLSServerName = TrustsSystem, name
		return out
	}

	top := own
	for range chain {
		var next *x509.Certificate
		for _, c := range chain[1:] {
			if c.IsCA && !bytes.Equal(c.Raw, top.Raw) && bytes.Equal(c.RawSubject, top.RawIssuer) && top.CheckSignatureFrom(c) == nil {
				next = c
				break
			}
		}
		if next == nil {
			break
		}
		top = next
	}
	roots := x509.NewCertPool()
	roots.AddCert(top)
	if err := verifies(roots); err != nil {
		out.Problem = fmt.Sprintf("Sentinel could not verify this certificate even with it trusted, so no connection to this server would be accepted: %v", err)
		return out
	}
	out.Trusts = TrustsCA
	if top == own && !own.IsCA {
		out.Trusts = TrustsServer
	}
	out.TrustedSubject, out.TrustedFingerprint = top.Subject.String(), fingerprint(top)
	out.CACert, out.TLSServerName = certPEM(top), name
	return out
}

// ownName is the name of a certificate that says most about which server it
// is: a DNS name with a domain, before an address, before a short name, and
// localhost, which every machine is, last. A wildcard is no server's name.
func ownName(c *x509.Certificate) string {
	var short, local string
	for _, n := range c.DNSNames {
		switch {
		case strings.Contains(n, "*"):
		case n == "localhost" || strings.HasPrefix(n, "localhost."):
			local = cmp.Or(local, n)
		case strings.Contains(n, "."):
			return n
		default:
			short = cmp.Or(short, n)
		}
	}
	for _, ip := range c.IPAddresses {
		if !ip.IsLoopback() {
			return ip.String()
		}
	}
	if len(c.IPAddresses) > 0 {
		local = cmp.Or(local, c.IPAddresses[0].String())
	}
	return cmp.Or(short, local)
}

// Printable is text that came from a server, as one line of at most about
// limit bytes: what is not a printable character is written as Go would
// escape it. A certificate's subject and an LDAP answer are such text.
func Printable(text string, limit int) string {
	var b strings.Builder
	for _, r := range text {
		if b.Len() >= limit {
			b.WriteString("…")
			break
		}
		if strconv.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		quoted := strconv.QuoteRune(r)
		b.WriteString(quoted[1 : len(quoted)-1])
	}
	return b.String()
}

// unknownAuthority is how Go says a certificate is not vouched for by what
// is trusted. The LDAP library passes a failed StartTLS handshake on as text.
const unknownAuthority = "certificate signed by unknown authority"

// certificateChanged makes of a refused handshake one that says so, when the
// server's certificate is not what the settings' CA certificate vouches for:
// the CA, or the server's own certificate, that was trusted before.
func certificateChanged(err error, c DirectoryConfig) error {
	if c.CACert == "" || !strings.Contains(err.Error(), unknownAuthority) {
		return err
	}
	what := ""
	var refused *tls.CertificateVerificationError
	if errors.As(err, &refused) && len(refused.UnverifiedCertificates) > 0 {
		own := refused.UnverifiedCertificates[0]
		what = fmt.Sprintf(" It presented %s, issued by %s, SHA-256 %s.", Printable(own.Subject.String(), 200), Printable(own.Issuer.String(), 200), fingerprint(own))
	}
	return fmt.Errorf("the server's certificate is not the one in the settings, nor issued by it: the certificate has changed, or this is another server.%s (%s)", what, Printable(err.Error(), 500))
}
