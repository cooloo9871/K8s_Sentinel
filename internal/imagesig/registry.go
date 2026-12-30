package imagesig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The bounds on what one check may cost, whatever a registry answers.
const (
	// Requests of one check, with those that log in and follow a redirect.
	maxRequests = 50
	// Signatures read for one image, of each of the two formats.
	maxSignatures = 10
	maxRedirects  = 3

	maxManifestBytes  = 1 << 20
	maxSignatureBytes = 256 << 10
	maxTokenBytes     = 64 << 10

	requestTimeout = 10 * time.Second
	checkTimeout   = 30 * time.Second
	dialTimeout    = 5 * time.Second

	// Checks under way at one time over all registries, each sending one
	// request at a time: what bounds the memory held. Of one registry, one.
	maxConcurrent = 4
	// To one registry, no closer together than this: 10 a second.
	requestSpacing = 100 * time.Millisecond

	// A registry that failed is left alone for this long, and every check of
	// it in that time is answered with the failure, without a request.
	holdOff        = 30 * time.Second
	minRateHoldOff = 60 * time.Second
	maxRateHoldOff = time.Hour

	// Pages of a registry's list of what refers to an image that are read.
	maxReferrerPages = 5
	maxTokens        = 256
)

// Registry is a registry entered in Sentinel (Vulnerabilities, Registries):
// the only ones the verifier logs in to, trusts a private certificate
// authority for, speaks plain HTTP to, or reaches at a private address.
type Registry struct {
	// Host as it is written in an image name: host or host:port.
	Host          string
	PlainHTTP     bool
	Username      string
	Password      string
	CACert        string
	SkipTLSVerify bool
}

// Why an image could not be checked. The text is for a person and holds
// nothing a registry sent but its status.
type failure struct {
	code string
	msg  string
	// Leave the registry alone for this long.
	hold time.Duration
}

func (f *failure) Error() string { return f.msg }

// down tells whether the failure is the registry not answering as a registry
// should, as against an answer about one image.
func (f *failure) down() bool {
	switch f.code {
	case CodeUnreachable, CodeTimeout, CodeCertificate, CodeRateLimited, CodeRegistry, CodeCredentials:
		return true
	}
	return false
}

func fail(code, format string, a ...any) *failure {
	return &failure{code: code, msg: fmt.Sprintf(format, a...)}
}

// The codes of Result.Code when an image could not be checked.
const (
	CodeImageName   = "image-name"
	CodeAddress     = "address-not-allowed"
	CodeUnreachable = "registry-unreachable"
	CodeTimeout     = "registry-timeout"
	CodeCertificate = "registry-certificate"
	CodeCredentials = "registry-credentials"
	CodeRateLimited = "registry-rate-limited"
	CodeRegistry    = "registry-error"
	CodeAnswer      = "registry-answer"
	CodeNotFound    = "image-not-found"
	CodeTooMany     = "too-many-signatures"
	CodeLimit       = "request-limit"
)

// publicAddr tells whether an address is out on the Internet: not this
// machine, not a private network, not the cloud's metadata service, not
// anything else a cluster keeps to itself.
func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // shared address space, used for Pods by some clouds
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // IPv4 reached through IPv6
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"), // 6to4: an IPv4 address inside
	netip.MustParsePrefix("2001::/32"), // Teredo: likewise
}

// publicName tells whether a host name could be one on the Internet. A name
// of one part, or under a cluster's own domains, is not.
func publicName(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return publicAddr(ip)
	}
	if !strings.Contains(host, ".") {
		return false
	}
	for _, suffix := range []string{".svc", ".local", ".internal", ".localhost", ".lan", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

const notAllowed = "is not a public address, and the registry is not one entered under Registries"

// endpoint is one registry as the verifier knows it: how to reach it, and
// what it has learnt of it.
type endpoint struct {
	host string // as in an image name
	base string // scheme://host
	// entered is nil for a registry that is not in Sentinel's Registries.
	entered *Registry
	sig     string // what of the entry the transport was built from

	direct, proxied *http.Client

	mu        sync.Mutex
	tokens    map[string]token
	nextAt    time.Time
	holdUntil time.Time
	holdFor   *failure
	// turn is held by the one check of this registry that is under way.
	turn chan struct{}
}

type token struct {
	value   string
	expires time.Time
}

func (c *Checker) endpoint(registry string) *endpoint {
	var entered *Registry
	if c.opts.Registries != nil {
		for _, r := range c.opts.Registries() {
			if sameRegistry(r.Host, registry) {
				r := r
				entered = &r
				break
			}
		}
	}
	sig := "-"
	if entered != nil {
		sum := sha256.Sum256(fmt.Appendf(nil, "%v\x00%s\x00%s\x00%s\x00%v", entered.PlainHTTP, entered.Username, entered.Password, entered.CACert, entered.SkipTLSVerify))
		sig = hex.EncodeToString(sum[:])
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.endpoints[registry]; e != nil {
		if e.sig == sig {
			return e
		}
		// The entry changed: what was learnt with the old one goes with it.
		e.direct.CloseIdleConnections()
		e.proxied.CloseIdleConnections()
	}
	if len(c.endpoints) >= maxEndpoints {
		for k, e := range c.endpoints {
			e.direct.CloseIdleConnections()
			e.proxied.CloseIdleConnections()
			delete(c.endpoints, k)
		}
	}
	e := &endpoint{host: registry, entered: entered, sig: sig, tokens: map[string]token{}, turn: make(chan struct{}, 1)}
	scheme := "https"
	if entered != nil && entered.PlainHTTP {
		scheme = "http"
	}
	e.base = scheme + "://" + apiHost(registry)
	e.direct, e.proxied = c.clients(entered)
	c.endpoints[registry] = e
	return e
}

// clients builds the two ways out: straight, where the address connected to
// can be looked at, and through the proxy of the environment, where it
// cannot and the name has to do.
func (c *Checker) clients(entered *Registry) (direct, proxied *http.Client) {
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.opts.roots}
	if entered != nil {
		switch {
		case entered.SkipTLSVerify:
			tlsConf.InsecureSkipVerify = true
		case entered.CACert != "":
			// Added to the public roots: a registry's token service may be on
			// another host with a public certificate.
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			pool.AppendCertsFromPEM([]byte(entered.CACert))
			tlsConf.RootCAs = pool
		}
	}
	guard := func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !c.public(ap.Addr()) {
			return fail(CodeAddress, "%s %s", address, notAllowed)
		}
		return nil
	}
	build := func(proxy func(*http.Request) (*url.URL, error), guarded bool) *http.Client {
		d := &net.Dialer{Timeout: dialTimeout}
		if guarded {
			d.Control = guard
		}
		return &http.Client{
			Timeout: c.opts.timeout,
			// Redirects are followed by hand, one at a time, so that each is
			// counted, looked at, and sent no credentials meant for another.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				Proxy:                  proxy,
				DialContext:            d.DialContext,
				TLSClientConfig:        tlsConf,
				TLSHandshakeTimeout:    dialTimeout,
				ResponseHeaderTimeout:  c.opts.timeout,
				MaxResponseHeaderBytes: 64 << 10,
				MaxIdleConns:           4,
				MaxIdleConnsPerHost:    2,
				IdleConnTimeout:        30 * time.Second,
				ForceAttemptHTTP2:      true,
			},
		}
	}
	return build(nil, entered == nil), build(c.opts.proxy, false)
}

func (c *Checker) public(ip netip.Addr) bool {
	if c.opts.public != nil {
		return c.opts.public(ip)
	}
	return publicAddr(ip)
}

// session is one check's dealings with one registry.
type session struct {
	c        *Checker
	e        *endpoint
	ctx      context.Context
	requests int
}

type response struct {
	status int
	header http.Header
	body   []byte
}

// send makes one request and reads no more of the answer than limit. It
// follows redirects itself. authorization goes to the registry only, never to
// where it redirects.
func (s *session) send(method, rawURL, accept, authorization string, limit int64) (*response, error) {
	origin, err := url.Parse(rawURL)
	if err != nil {
		return nil, fail(CodeAnswer, "the registry named an address that cannot be read")
	}
	u := origin
	for hop := 0; ; hop++ {
		if hop > maxRedirects {
			return nil, fail(CodeAnswer, "the registry redirected more than %d times", maxRedirects)
		}
		if u.Scheme != "https" && (u.Scheme != "http" || s.e.entered == nil || !s.e.entered.PlainHTTP) {
			return nil, fail(CodeAddress, "the registry sent the verifier to an address without TLS")
		}
		if u.User != nil {
			return nil, fail(CodeAnswer, "the registry named an address with a login in it")
		}
		req, err := http.NewRequestWithContext(s.ctx, method, u.String(), nil)
		if err != nil {
			return nil, fail(CodeAnswer, "the registry named an address that cannot be read")
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		req.Header.Set("User-Agent", "sentinel-image-verifier")
		if authorization != "" && u.Host == origin.Host && u.Scheme == origin.Scheme {
			req.Header.Set("Authorization", authorization)
		}
		client := s.e.direct
		if s.c.opts.proxy != nil {
			if p, _ := s.c.opts.proxy(req); p != nil {
				client = s.e.proxied
				if err := s.allowedByName(u.Hostname()); err != nil {
					return nil, err
				}
			}
		}
		if s.e.entered == nil && !s.c.publicHost(u.Hostname()) {
			return nil, fail(CodeAddress, "%.255s %s", u.Host, notAllowed)
		}
		resp, err := s.do(client, req, limit)
		if err != nil {
			// Named as it is written, not by the address it was found at:
			// where a name leads inside the network is not for the page.
			if f, ok := err.(*failure); ok && f.code == CodeAddress {
				return nil, fail(CodeAddress, "%.255s %s", u.Host, notAllowed)
			}
			return nil, err
		}
		if resp.status < 300 || resp.status > 399 || resp.status == http.StatusNotModified {
			return resp, nil
		}
		next, err := u.Parse(resp.header.Get("Location"))
		if err != nil || resp.header.Get("Location") == "" {
			return nil, fail(CodeAnswer, "the registry redirected to nowhere")
		}
		u = next
	}
}

// allowedByName is the check for a request that leaves through a proxy: the
// address is the proxy's to find, so the name's own addresses are looked up
// here, and all of them must be public. A name that cannot be looked up here
// is left to the proxy.
func (s *session) allowedByName(host string) error {
	if s.e.entered != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, dialTimeout)
	defer cancel()
	addrs, err := s.c.opts.lookup(ctx, host)
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if !s.c.public(a) {
			return fail(CodeAddress, "%.255s %s", host, notAllowed)
		}
	}
	return nil
}

func (c *Checker) publicHost(host string) bool {
	if c.opts.public != nil {
		if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			return c.opts.public(ip)
		}
		return true
	}
	return publicName(host)
}

func (s *session) do(client *http.Client, req *http.Request, limit int64) (*response, error) {
	if s.requests >= maxRequests {
		return nil, fail(CodeLimit, "the check needed more than %d requests to the registry", maxRequests)
	}
	s.requests++
	if err := s.e.pace(s.ctx, s.c); err != nil {
		return nil, err
	}
	s.c.count(s.e.host)
	resp, err := client.Do(req)
	if err != nil {
		return nil, s.e.transportFailure(err)
	}
	defer resp.Body.Close()
	out := &response{status: resp.StatusCode, header: resp.Header}
	if req.Method != http.MethodHead && resp.StatusCode == http.StatusOK {
		out.body, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return nil, s.e.transportFailure(err)
		}
		if int64(len(out.body)) > limit {
			return nil, fail(CodeAnswer, "the registry's answer is larger than the %d KiB the verifier reads", limit>>10)
		}
	}
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		f := fail(CodeRateLimited, "the registry limits how often it is asked (HTTP 429)")
		f.hold = retryAfter(resp.Header.Get("Retry-After"), s.c.now())
		return nil, f
	case resp.StatusCode >= 500:
		f := fail(CodeRegistry, "the registry answered HTTP %d", resp.StatusCode)
		f.hold = holdOff
		return nil, f
	}
	return out, nil
}

// retryAfter is how long a registry that limits requests is left alone: what
// it asks for, within bounds, and a minute when it does not say.
func retryAfter(header string, now time.Time) time.Duration {
	d := minRateHoldOff
	if n, err := strconv.Atoi(strings.TrimSpace(header)); err == nil {
		d = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(header); err == nil {
		d = t.Sub(now)
	}
	return min(max(d, minRateHoldOff), maxRateHoldOff)
}

// pace keeps requests to one registry apart.
func (e *endpoint) pace(ctx context.Context, c *Checker) error {
	e.mu.Lock()
	now := c.now()
	wait := e.nextAt.Sub(now)
	if wait < 0 {
		wait = 0
	}
	e.nextAt = now.Add(wait + c.opts.spacing)
	e.mu.Unlock()
	if wait == 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return e.transportFailure(ctx.Err())
	}
}

// transportFailure says in a person's words why no answer came.
func (e *endpoint) transportFailure(err error) *failure {
	var f *failure
	if errors.As(err, &f) {
		return f
	}
	var (
		unknown  x509.UnknownAuthorityError
		hostname x509.HostnameError
		invalid  x509.CertificateInvalidError
		certErr  *tls.CertificateVerificationError
		dns      *net.DNSError
		netErr   net.Error
	)
	switch {
	case errors.As(err, &unknown):
		f = fail(CodeCertificate, "the registry's certificate is signed by an authority that is not trusted; add its CA certificate under Registries")
	case errors.As(err, &hostname), errors.As(err, &invalid), errors.As(err, &certErr):
		f = fail(CodeCertificate, "the registry's certificate is not valid for it")
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		f = fail(CodeTimeout, "the registry did not answer in time")
	case errors.As(err, &dns) && dns.IsNotFound:
		f = fail(CodeUnreachable, "the registry's name is not known")
	case errors.Is(err, context.Canceled):
		return fail(CodeTimeout, "the check was stopped")
	case strings.Contains(err.Error(), "server gave HTTP response to HTTPS client"):
		f = fail(CodeUnreachable, "the registry does not speak TLS; a registry on plain HTTP has to be entered under Registries")
	default:
		f = fail(CodeUnreachable, "the registry could not be reached")
	}
	f.hold = holdOff
	return f
}

var challengeParam = regexp.MustCompile(`(\w+)="([^"]*)"`)

// get fetches a path of the registry, logging in the way the registry asks.
func (s *session) get(method, path, accept, scope string, limit int64) (*response, error) {
	u := s.e.base + path
	auth := ""
	if t, ok := s.e.token(scope, s.c.now()); ok {
		auth = "Bearer " + t
	} else if s.e.basicOnly() {
		auth = s.e.basic()
	}
	resp, err := s.send(method, u, accept, auth, limit)
	if err != nil {
		return nil, err
	}
	if resp.status != http.StatusUnauthorized {
		return s.refused(resp)
	}
	scheme, rest, _ := strings.Cut(resp.header.Get("WWW-Authenticate"), " ")
	switch strings.ToLower(scheme) {
	case "basic":
		if s.e.basic() == "" || auth != "" {
			return s.refused(resp)
		}
		s.e.setBasicOnly()
		resp, err = s.send(method, u, accept, s.e.basic(), limit)
	case "bearer":
		params := map[string]string{}
		for _, m := range challengeParam.FindAllStringSubmatch(rest, -1) {
			params[m[1]] = m[2]
		}
		s.e.dropToken(scope)
		t, err2 := s.fetchToken(params["realm"], params["service"], scope)
		if err2 != nil {
			return nil, err2
		}
		resp, err = s.send(method, u, accept, "Bearer "+t, limit)
	default:
		return nil, fail(CodeAnswer, "the registry asks for a login the verifier does not know")
	}
	if err != nil {
		return nil, err
	}
	return s.refused(resp)
}

// refused turns a registry's "no" into its reason. A 404 is an answer, not a
// refusal, and is the caller's to read.
func (s *session) refused(resp *response) (*response, error) {
	switch resp.status {
	case http.StatusUnauthorized, http.StatusForbidden:
		if s.e.entered == nil || s.e.entered.Username == "" {
			return nil, fail(CodeCredentials, "the registry wants a login; enter the registry with a username and password under Registries")
		}
		// Not asked again at once: some registries lock an account that
		// keeps failing to log in.
		f := fail(CodeCredentials, "the registry refused the login entered under Registries (HTTP %d)", resp.status)
		f.hold = holdOff
		return nil, f
	}
	return resp, nil
}

func (s *session) fetchToken(realm, service, scope string) (string, error) {
	u, err := url.Parse(realm)
	if err != nil || u.Host == "" {
		return "", fail(CodeAnswer, "the registry named a token service that cannot be read")
	}
	q := u.Query()
	if service != "" {
		q.Set("service", service)
	}
	q.Set("scope", scope)
	u.RawQuery = q.Encode()
	// The login goes to the token service the registry names, as a container
	// runtime sends it, and only over TLS unless the registry itself is
	// entered as plain HTTP.
	resp, err := s.send(http.MethodGet, u.String(), "application/json", s.e.basic(), maxTokenBytes)
	if err != nil {
		return "", err
	}
	if resp.status != http.StatusOK {
		if _, err := s.refused(resp); err != nil {
			return "", err
		}
		return "", fail(CodeRegistry, "the registry's token service answered HTTP %d", resp.status)
	}
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if json.Unmarshal(resp.body, &body) != nil {
		return "", fail(CodeAnswer, "the registry's token service gave an answer that cannot be read")
	}
	t := body.Token
	if t == "" {
		t = body.AccessToken
	}
	if t == "" {
		return "", fail(CodeAnswer, "the registry's token service gave no token")
	}
	// 60 seconds is what a token lasts when the service does not say.
	life := 60 * time.Second
	if body.ExpiresIn > 0 {
		life = min(time.Duration(body.ExpiresIn)*time.Second, 10*time.Minute)
	}
	s.e.keepToken(scope, t, s.c.now().Add(life-life/10))
	return t, nil
}

func (e *endpoint) basic() string {
	if e.entered == nil || e.entered.Username == "" {
		return ""
	}
	r := &http.Request{Header: http.Header{}}
	r.SetBasicAuth(e.entered.Username, e.entered.Password)
	return r.Header.Get("Authorization")
}

const basicScope = "\x00basic"

func (e *endpoint) basicOnly() bool {
	_, ok := e.token(basicScope, time.Time{})
	return ok
}

func (e *endpoint) setBasicOnly() {
	e.keepToken(basicScope, "-", time.Unix(1<<40, 0))
}

func (e *endpoint) token(scope string, now time.Time) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.tokens[scope]
	if !ok || !now.Before(t.expires) {
		return "", false
	}
	return t.value, true
}

func (e *endpoint) dropToken(scope string) {
	e.mu.Lock()
	delete(e.tokens, scope)
	e.mu.Unlock()
}

func (e *endpoint) keepToken(scope, value string, expires time.Time) {
	e.mu.Lock()
	if len(e.tokens) >= maxTokens {
		clear(e.tokens)
	}
	e.tokens[scope] = token{value, expires}
	e.mu.Unlock()
}

// apiHost is where the registry of an image name answers.
func apiHost(registry string) string {
	if registry == "docker.io" {
		return "registry-1.docker.io"
	}
	return registry
}

// sameRegistry tells whether a registry entered in Sentinel is the one an
// image name means. Docker Hub goes by three names.
func sameRegistry(entered, registry string) bool {
	entered = strings.ToLower(entered)
	if entered == "index.docker.io" || entered == "registry-1.docker.io" {
		entered = "docker.io"
	}
	return entered == registry
}

// HasLogin says whether a registry is among those entered with a login.
func HasLogin(entered []Registry, registry string) bool {
	for _, r := range entered {
		if r.Username != "" && sameRegistry(r.Host, registry) {
			return true
		}
	}
	return false
}
