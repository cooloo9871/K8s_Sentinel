package imagesig

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWhichAddressesArePublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2001:4860:4860::8888": true,
		"127.0.0.1": false, "::1": false, "0.0.0.0": false,
		"10.96.0.1": false, "172.16.5.4": false, "192.168.1.10": false,
		"169.254.169.254": false, // the cloud's metadata service
		"100.64.0.1":      false,
		"fd00::1":         false, "fe80::1": false,
		"::ffff:10.0.0.1": false, "::ffff:127.0.0.1": false,
		"64:ff9b::a00:1": false,
		"224.0.0.1":      false, "255.255.255.255": false,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicAddr(%s) = %v", addr, got)
		}
	}
	for name, want := range map[string]bool{
		"registry.example.com": true, "ghcr.io": true, "8.8.8.8": true,
		"kubernetes": false, "sentinel": false, "localhost": false,
		"kubernetes.default.svc": false, "harbor.registry.svc.cluster.local": false,
		"registry.internal": false, "nas.lan": false, "10.96.0.1": false, "[::1]": false,
		"KUBERNETES.DEFAULT.SVC.": false,
	} {
		if got := publicName(name); got != want {
			t.Errorf("publicName(%s) = %v", name, got)
		}
	}
}

// An image name is written by whoever deploys. It must not send the verifier
// to something inside the cluster.
func TestARegistryThatIsNotEnteredIsOnlyReachedAtAPublicAddress(t *testing.T) {
	reg := newRegistry(t, true)
	teamA := newSigner(t, "team-a")
	d := reg.image("shop/app", "v1", "v1")
	reg.sign3("shop/app", d, teamA)
	image := reg.host + "/shop/app:v1"
	roots := x509.NewCertPool()
	roots.AddCert(reg.srv.Certificate())

	// As it is: the registry is on this machine, so it is not asked at all.
	c := New(Options{roots: roots})
	got := c.Check(bg, image, "", []Key{teamA.Key})
	if got.Status != NotChecked || got.Code != CodeAddress || len(reg.requests()) != 0 {
		t.Errorf("not entered, on loopback: %+v, requests %v", got, reg.requests())
	}
	for _, name := range []string{"kubernetes.default.svc/app", "sentinel.sentinel-system.svc.cluster.local:80/app", "10.96.0.1/app", "169.254.169.254/latest/meta-data", "[::1]:5000/app"} {
		if got := c.Check(bg, name, "", []Key{teamA.Key}); got.Status != NotChecked || got.Code != CodeAddress || got.Requests != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// The reason names the registry as it is written, not as a sentence begins.
	if got := c.Check(bg, "kubernetes.default.svc/app", "", []Key{teamA.Key}); !strings.HasPrefix(got.Reason, "kubernetes.default.svc is not a public address") {
		t.Errorf("reason %q", got.Reason)
	}

	// A name that leads inside is stopped where the connection is made,
	// whatever the name was. (The test's hook lets every name through.)
	c = New(Options{roots: roots, public: func(netip.Addr) bool { return false }})
	_, port, _ := net.SplitHostPort(reg.host)
	if got := c.Check(bg, "localhost:"+port+"/shop/app:v1", "", []Key{teamA.Key}); got.Code != CodeAddress || len(reg.requests()) != 0 {
		t.Errorf("stopped at the connection: %+v", got)
	}
	// And the reason names the host as the image does, not where it leads.
	if got := c.Check(bg, "localhost:"+port+"/shop/app:v1", "", []Key{teamA.Key}); !strings.HasPrefix(got.Reason, "localhost:"+port+" is not a public address") {
		t.Errorf("reason %q", got.Reason)
	}

	// Entered under Registries, it is reached where it is.
	c = New(Options{roots: roots, Registries: func() []Registry { return []Registry{{Host: reg.host, SkipTLSVerify: true}} }})
	if got := c.Check(bg, image, "", []Key{teamA.Key}); got.Status != Signed {
		t.Errorf("entered: %+v", got)
	}
}

// inside is a server that stands for something in the cluster, on an address
// of its own, and counts what reaches it.
func inside(t *testing.T, tlsToo bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("no second loopback address here: %v", err)
	}
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"token":"t"}`)
	}))
	srv.Listener.Close()
	srv.Listener = l
	if tlsToo {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv, &hits
}

// A registry answers with redirects and names where to fetch a token. Neither
// may send the verifier inside either.
func TestARegistryCannotSendTheVerifierInside(t *testing.T) {
	teamA := newSigner(t, "team-a")
	only127001 := func(ip netip.Addr) bool { return ip == netip.MustParseAddr("127.0.0.1") }

	for _, tc := range []struct {
		name string
		tls  bool
		hook func(target string) func(http.ResponseWriter, *http.Request) bool
	}{
		{"a redirect to an address inside", true, func(target string) func(http.ResponseWriter, *http.Request) bool {
			return func(w http.ResponseWriter, r *http.Request) bool {
				http.Redirect(w, r, target+"/secret", http.StatusTemporaryRedirect)
				return true
			}
		}},
		{"a redirect to plain HTTP", false, func(target string) func(http.ResponseWriter, *http.Request) bool {
			return func(w http.ResponseWriter, r *http.Request) bool {
				http.Redirect(w, r, target+"/secret", http.StatusFound)
				return true
			}
		}},
		{"a token service inside", true, func(target string) func(http.ResponseWriter, *http.Request) bool {
			return func(w http.ResponseWriter, r *http.Request) bool {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+target+`/token",service="registry"`)
				w.WriteHeader(http.StatusUnauthorized)
				return true
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := newRegistry(t, true)
			target, hits := inside(t, tc.tls)
			roots := x509.NewCertPool()
			roots.AddCert(reg.srv.Certificate())
			if tc.tls {
				roots.AddCert(target.Certificate())
			} else {
				// At an address that is allowed, so that it is the missing
				// TLS alone that stops it.
				var n atomic.Int32
				plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n.Add(1) }))
				defer plain.Close()
				target, hits = plain, &n
			}
			reg.image("shop/app", "v1", "v1")
			reg.hook = tc.hook(target.URL)
			c := New(Options{roots: roots, public: only127001, spacing: time.Nanosecond})
			got := c.Check(bg, reg.host+"/shop/app:v1", "", []Key{teamA.Key})
			if got.Status != NotChecked || got.Code != CodeAddress {
				t.Errorf("%+v", got)
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("%d requests reached the address inside", n)
			}
		})
	}

	t.Run("through a proxy, by the addresses of the name", func(t *testing.T) {
		var proxied atomic.Int32
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxied.Add(1) }))
		defer proxy.Close()
		u, _ := url.Parse(proxy.URL)
		c := New(Options{
			proxy: func(*http.Request) (*url.URL, error) { return u, nil },
			lookup: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("10.96.0.10")}, nil
			},
		})
		got := c.Check(bg, "registry.example.com/shop/app:v1", "", []Key{teamA.Key})
		if got.Status != NotChecked || got.Code != CodeAddress || proxied.Load() != 0 {
			t.Errorf("%+v, %d requests to the proxy", got, proxied.Load())
		}
	})
}

func TestALoginIsNotSentWhereTheRegistryRedirects(t *testing.T) {
	var seen atomic.Value
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Get("Authorization"))
		http.NotFound(w, r)
	}))
	defer storage.Close()
	reg := newRegistry(t, false)
	teamA := newSigner(t, "team-a")
	d := reg.image("shop/app", "v1", "v1")
	reg.sign2("shop/app", d, teamA)
	var withLogin atomic.Int32
	reg.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if u, p, ok := r.BasicAuth(); !ok || u != "puller" || p != "s3cret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		withLogin.Add(1)
		if strings.Contains(r.URL.Path, "/blobs/") {
			http.Redirect(w, r, storage.URL+r.URL.Path, http.StatusTemporaryRedirect)
			return true
		}
		return false
	}
	c := New(Options{Registries: func() []Registry {
		return []Registry{{Host: reg.host, PlainHTTP: true, Username: "puller", Password: "s3cret"}}
	}, spacing: time.Nanosecond})
	got := c.Check(bg, reg.host+"/shop/app:v1", "", []Key{teamA.Key})
	if withLogin.Load() == 0 {
		t.Fatalf("the registry was never logged in to: %+v", got)
	}
	if auth, ok := seen.Load().(string); !ok || auth != "" {
		t.Errorf("the storage the registry redirected to was sent %q (reached: %v)", auth, ok)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "s3cret") {
		t.Errorf("the password is in the answer: %+v", got)
	}
}

func TestLoggingIn(t *testing.T) {
	teamA := newSigner(t, "team-a")
	setup := func(t *testing.T) (*fakeRegistry, string, *atomic.Int32) {
		reg := newRegistry(t, false)
		d := reg.image("shop/app", "v1", "v1")
		reg.sign2("shop/app", d, teamA)
		var tokens atomic.Int32
		reg.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/token" {
				if u, p, ok := r.BasicAuth(); ok && (u != "puller" || p != "s3cret") {
					w.WriteHeader(http.StatusUnauthorized)
					return true
				}
				_, _, login := r.BasicAuth()
				if r.URL.Query().Get("scope") != "repository:shop/app:pull" || r.URL.Query().Get("service") != "registry" {
					w.WriteHeader(http.StatusBadRequest)
					return true
				}
				tokens.Add(1)
				fmt.Fprintf(w, `{"token":"%s","expires_in":300}`, map[bool]string{true: "for-puller", false: "for-anyone"}[login])
				return true
			}
			if r.Header.Get("Authorization") != "Bearer for-puller" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+reg.srv.URL+`/token",service="registry",scope="repository:shop/app:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return true
			}
			return false
		}
		return reg, reg.host + "/shop/app:v1", &tokens
	}
	with := func(reg *fakeRegistry, user, password string, clk *clock) *Checker {
		return New(Options{Registries: func() []Registry {
			return []Registry{{Host: reg.host, PlainHTTP: true, Username: user, Password: password}}
		}, spacing: time.Nanosecond, now: clk.now})
	}

	t.Run("a token is fetched once for a repository", func(t *testing.T) {
		reg, image, tokens := setup(t)
		clk := newClock()
		c := with(reg, "puller", "s3cret", clk)
		got := c.Check(bg, image, "", []Key{teamA.Key})
		// The five of a first cosign 2 signature, the refusal and the token.
		if got.Status != Signed || got.Requests != 7 || tokens.Load() != 1 {
			t.Errorf("%+v, %d tokens", got, tokens.Load())
		}
		clk.pass(time.Minute)
		if got := c.Check(bg, image, "", []Key{teamA.Key}); got.Requests != 1 || tokens.Load() != 1 {
			t.Errorf("a minute later: %d requests, %d tokens", got.Requests, tokens.Load())
		}
	})
	t.Run("no login entered", func(t *testing.T) {
		reg, image, _ := setup(t)
		got := with(reg, "", "", newClock()).Check(bg, image, "", []Key{teamA.Key})
		if got.Status != NotChecked || got.Code != CodeCredentials || !strings.Contains(got.Reason, "wants a login") {
			t.Errorf("%+v", got)
		}
	})
	t.Run("the wrong password, and the registry is not asked again at once", func(t *testing.T) {
		reg, image, _ := setup(t)
		c := with(reg, "puller", "wrong", newClock())
		got := c.Check(bg, image, "", []Key{teamA.Key})
		if got.Status != NotChecked || got.Code != CodeCredentials || !strings.Contains(got.Reason, "refused the login") || strings.Contains(got.Reason, "wrong") {
			t.Errorf("%+v", got)
		}
		reg.requests()
		if again := c.Check(bg, image, "", []Key{teamA.Key}); again.Code != CodeCredentials || len(reg.requests()) != 0 {
			t.Errorf("asked again: %+v", again)
		}
	})
}

func TestItsOwnCertificateAuthority(t *testing.T) {
	reg := newRegistry(t, true)
	teamA := newSigner(t, "team-a")
	d := reg.image("shop/app", "v1", "v1")
	reg.sign3("shop/app", d, teamA)
	image := reg.host + "/shop/app:v1"
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: reg.srv.Certificate().Raw}))

	check := func(r Registry) Result {
		r.Host = reg.host
		return New(Options{Registries: func() []Registry { return []Registry{r} }, spacing: time.Nanosecond}).Check(bg, image, "", []Key{teamA.Key})
	}
	if got := check(Registry{}); got.Status != NotChecked || got.Code != CodeCertificate || !strings.Contains(got.Reason, "add its CA certificate under Registries") {
		t.Errorf("without the CA: %+v", got)
	}
	if got := check(Registry{CACert: ca}); got.Status != Signed {
		t.Errorf("with the CA: %+v", got)
	}
	if got := check(Registry{SkipTLSVerify: true}); got.Status != Signed {
		t.Errorf("with the check of the certificate switched off: %+v", got)
	}
	// Entered as plain HTTP while it speaks TLS, and the other way round.
	if got := check(Registry{PlainHTTP: true}); got.Status != NotChecked {
		t.Errorf("entered as plain HTTP: %+v", got)
	}
	plain := newRegistry(t, false)
	plain.image("shop/app", "v1", "v1")
	got := New(Options{Registries: func() []Registry { return []Registry{{Host: plain.host}} }}).Check(bg, plain.host+"/shop/app:v1", "", []Key{teamA.Key})
	if got.Status != NotChecked || got.Code != CodeUnreachable || !strings.Contains(got.Reason, "plain HTTP") {
		t.Errorf("a plain HTTP registry entered with https: %+v", got)
	}
}

// Whatever a registry does, a check ends, says it could not check, and says
// why. None of these is "not signed".
func TestARegistryThatDoesNotAnswerAsItShould(t *testing.T) {
	teamA := newSigner(t, "team-a")
	endless := func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("a", 64))
		if r.Method == http.MethodHead {
			return true
		}
		chunk := []byte(strings.Repeat("x", 64<<10))
		for {
			if _, err := w.Write(chunk); err != nil {
				return true
			}
		}
	}
	for _, tc := range []struct {
		name string
		hook func(w http.ResponseWriter, r *http.Request) bool
		code string
		say  string
		// The most the registry may have been asked.
		most int
	}{
		{"slow", func(w http.ResponseWriter, r *http.Request) bool {
			select {
			case <-time.After(3 * time.Second):
			case <-r.Context().Done():
			}
			return true
		}, CodeTimeout, "did not answer in time", 1},
		{"an error of its own", func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}, CodeRegistry, "HTTP 503", 1},
		{"asked too often", func(w http.ResponseWriter, r *http.Request) bool {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}, CodeRateLimited, "HTTP 429", 1},
		{"an answer without end", endless, CodeAnswer, "larger than the 1024 KiB", 2},
		{"rubbish for a list", func(w http.ResponseWriter, r *http.Request) bool {
			if strings.Contains(r.URL.Path, "/referrers/") {
				fmt.Fprint(w, "<html>welcome</html>")
				return true
			}
			return false
		}, CodeAnswer, "cannot be read", 2},
		{"something else than what was asked for", func(w http.ResponseWriter, r *http.Request) bool {
			if strings.Contains(r.URL.Path, "/blobs/") {
				fmt.Fprint(w, `{"critical":{}}`)
				return true
			}
			return false
		}, CodeAnswer, "other than what was asked for", 5},
		{"redirects in a circle", func(w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, r.URL.Path+"x", http.StatusFound)
			return true
		}, CodeAnswer, "redirected more than 3 times", 4},
		{"a refusal it does not explain", func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(http.StatusForbidden)
			return true
		}, CodeCredentials, "wants a login", 1},
		{"a status that means nothing here", func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				w.WriteHeader(http.StatusTeapot)
				return true
			}
			return false
		}, CodeAnswer, "HTTP 418", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := newRegistry(t, false)
			d := reg.image("shop/app", "v1", "v1")
			reg.sign2("shop/app", d, teamA)
			reg.hook = tc.hook
			c := entered(reg, newClock())
			c.opts.timeout = 300 * time.Millisecond
			c = New(c.opts)
			start := time.Now()
			got := c.Check(bg, reg.host+"/shop/app:v1", "", []Key{teamA.Key})
			if got.Status != NotChecked || got.Code != tc.code || !strings.Contains(got.Reason, tc.say) {
				t.Errorf("%+v", got)
			}
			if took := time.Since(start); took > 3*time.Second {
				t.Errorf("took %s", took)
			}
			if n := len(reg.requests()); n > tc.most {
				t.Errorf("%d requests, at most %d expected", n, tc.most)
			}
		})
	}

	t.Run("down", func(t *testing.T) {
		reg := newRegistry(t, false)
		host := reg.host
		reg.srv.Close()
		c := New(Options{Registries: func() []Registry { return []Registry{{Host: host, PlainHTTP: true}} }})
		got := c.Check(bg, host+"/shop/app:v1", "", []Key{teamA.Key})
		if got.Status != NotChecked || got.Code != CodeUnreachable {
			t.Errorf("%+v", got)
		}
	})

	t.Run("more signatures than are read", func(t *testing.T) {
		reg := newRegistry(t, false)
		d := reg.image("shop/app", "v1", "v1")
		stranger := newSigner(t, "stranger")
		for i := 0; i < maxSignatures+4; i++ {
			reg.attach("shop/app", d, stranger.bundle(d, fmt.Sprint("https://example.com/", i)))
		}
		got := entered(reg, newClock()).Check(bg, reg.host+"/shop/app:v1", "", []Key{teamA.Key})
		if got.Status != NotChecked || got.Code != CodeTooMany || got.Requests > maxRequests {
			t.Errorf("%+v", got)
		}
		// The newest of cosign 2's are the ones read.
		reg2 := newRegistry(t, false)
		d = reg2.image("shop/app", "v1", "v1")
		for i := 0; i < maxSignatures+4; i++ {
			reg2.addLegacy("shop/app", d, []byte(fmt.Sprint(`{"n":`, i, `}`)), stranger)
		}
		reg2.sign2("shop/app", d, teamA)
		if got := entered(reg2, newClock()).Check(bg, reg2.host+"/shop/app:v1", "", []Key{teamA.Key}); got.Status != Signed {
			t.Errorf("the newest of many: %+v", got)
		}
	})

	t.Run("never more requests than the bound", func(t *testing.T) {
		reg := newRegistry(t, false)
		d := reg.image("shop/app", "v1", "v1")
		stranger := newSigner(t, "stranger")
		for i := 0; i < maxSignatures; i++ {
			reg.attach("shop/app", d, stranger.bundle(d, signPredicate))
			reg.sign2("shop/app", d, stranger)
		}
		// Every signature is somewhere else, as on a registry that keeps
		// its blobs in other storage.
		reg.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.Contains(r.URL.Path, "/blobs/") && r.URL.RawQuery == "" {
				http.Redirect(w, r, r.URL.Path+"?from=storage", http.StatusTemporaryRedirect)
				return true
			}
			return false
		}
		got := entered(reg, newClock()).Check(bg, reg.host+"/shop/app:v1", "", []Key{teamA.Key})
		if n := len(reg.requests()); n != maxRequests || got.Status != NotChecked || got.Code != CodeLimit {
			t.Errorf("%d requests: %+v", n, got)
		}
	})
}

func TestARegistryThatFailedIsLeftAlone(t *testing.T) {
	reg := newRegistry(t, false)
	teamA := newSigner(t, "team-a")
	d := reg.image("shop/app", "v1", "v1")
	reg.sign2("shop/app", d, teamA)
	other := reg.image("shop/app", "v2", "v2")
	reg.sign2("shop/app", other, teamA)
	clk := newClock()
	c := entered(reg, clk)
	v1, v2 := reg.host+"/shop/app:v1", reg.host+"/shop/app:v2"
	keys := []Key{teamA.Key}
	if got := c.Check(bg, v1, "", keys); got.Status != Signed {
		t.Fatalf("%+v", got)
	}

	var retryAfter atomic.Value
	retryAfter.Store("300")
	reg.hook = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Retry-After", retryAfter.Load().(string))
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	clk.pass(time.Minute)
	reg.requests()

	// What was checked before is still known: by digest, and by the tag as
	// it last was.
	if got := c.Check(bg, v1, "", keys); got.Status != Signed || len(reg.requests()) != 1 {
		t.Errorf("checked before, registry failing: %+v", got)
	}
	// What was not is "could not be checked", with the reason, and the
	// registry is not asked for it.
	got := c.Check(bg, v2, "", keys)
	if got.Status != NotChecked || got.Code != CodeRateLimited || !strings.Contains(got.Reason, "not asked again until 12:06:00 UTC") || len(reg.requests()) != 0 {
		t.Errorf("not checked before: %+v", got)
	}
	clk.pass(4 * time.Minute)
	if got := c.Check(bg, v2, "", keys); got.Status != NotChecked || len(reg.requests()) != 0 {
		t.Errorf("before the registry said to come back: %+v", got)
	}
	reg.mu.Lock()
	reg.hook = nil
	reg.mu.Unlock()
	clk.pass(61 * time.Second)
	if got := c.Check(bg, v2, "", keys); got.Status != Signed {
		t.Errorf("after: %+v", got)
	}

	// What a registry asks for is kept within a minute and an hour.
	now := clk.now()
	for header, want := range map[string]time.Duration{
		"": time.Minute, "1": time.Minute, "90": 90 * time.Second, "86400": time.Hour, "soon": time.Minute,
		now.Add(10 * time.Minute).UTC().Format(http.TimeFormat): 10 * time.Minute,
	} {
		if got := retryAfter2(header, now); got != want {
			t.Errorf("Retry-After %q: left alone for %s, want %s", header, got, want)
		}
	}
}

func retryAfter2(header string, now time.Time) time.Duration {
	return retryAfter(header, now).Round(time.Second)
}

// What bounds the memory is how many answers are read at one time.
func TestNoMoreThanFourRequestsAtATime(t *testing.T) {
	reg := newRegistry(t, false)
	teamA := newSigner(t, "team-a")
	var now, most atomic.Int32
	reg.hook = func(w http.ResponseWriter, r *http.Request) bool {
		n := now.Add(1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		now.Add(-1)
		return false
	}
	var names []string
	for i := 0; i < 24; i++ {
		repo := fmt.Sprint("shop/app-", i)
		reg.sign2(repo, reg.image(repo, "v1", repo), teamA)
		names = append(names, reg.host+"/"+repo+":v1")
	}
	c := entered(reg, newClock())
	done := make(chan Status)
	for _, name := range names {
		go func() { done <- c.Check(bg, name, "", []Key{teamA.Key}).Status }()
	}
	for range names {
		if s := <-done; s != Signed {
			t.Errorf("%s", s)
		}
	}
	if m := most.Load(); m > 4 {
		t.Errorf("%d requests at one time", m)
	}
}

func TestRequestsToOneRegistryAreSpacedOut(t *testing.T) {
	reg := newRegistry(t, false)
	teamA := newSigner(t, "team-a")
	reg.sign2("shop/app", reg.image("shop/app", "v1", "v1"), teamA)
	c := New(Options{Registries: func() []Registry { return []Registry{{Host: reg.host, PlainHTTP: true}} }, spacing: 30 * time.Millisecond})
	start := time.Now()
	got := c.Check(bg, reg.host+"/shop/app:v1", "", []Key{teamA.Key})
	if took := time.Since(start); got.Requests != 5 || took < 120*time.Millisecond {
		t.Errorf("%d requests in %s", got.Requests, took)
	}
}
