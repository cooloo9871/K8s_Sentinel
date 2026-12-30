package imagesig

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// What the review of the verifier found, each held to here.

// A Pod may name any repository. One the registry does not have, whose
// referrers path answers 404, says nothing of the registry's other
// repositories.
func TestOneRepositoryWithoutReferrersHidesNoSignature(t *testing.T) {
	f := newRegistry(t, false)
	f.referrersAPI = true
	s := newSigner(t, "k")
	d := f.image("shop/app", "v1", "a")
	// On a registry with the referrers API cosign 3 leaves no tag to fall back on.
	f.sign3("shop/app", d, s)
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/v2/other/") {
			http.NotFound(w, r)
			return true
		}
		return false
	}
	clk := newClock()
	c := entered(f, clk)
	c.Check(bg, f.host+"/other/thing@sha256:"+strings.Repeat("1", 64), "", []Key{s.Key})
	for _, after := range []time.Duration{0, 31 * time.Second, 30 * time.Minute} {
		clk.pass(after)
		if r := c.Check(bg, f.host+"/shop/app:v1", "", []Key{s.Key}); r.Status != Signed {
			t.Errorf("after %v: %s %q", after, r.Status, r.Reason)
		}
	}
}

// Waiting for the verifier's own pacing is not the registry being slow.
func TestManyImagesOfOneHealthyRegistryAtOnce(t *testing.T) {
	f := newRegistry(t, false)
	s := newSigner(t, "k")
	const n = 90
	for i := 0; i < n; i++ {
		d := f.image(fmt.Sprintf("shop/app%d", i), "v1", fmt.Sprint(i))
		f.sign2(fmt.Sprintf("shop/app%d", i), d, s)
	}
	// As the real bounds are to each other: all the checks together take
	// several times what one check may.
	c := New(Options{
		Registries: func() []Registry { return []Registry{{Host: f.host, PlainHTTP: true}} },
		spacing:    2 * time.Millisecond, checkTimeout: 300 * time.Millisecond,
	})
	var wg sync.WaitGroup
	var mu sync.Mutex
	tally := map[string]int{}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := c.Check(bg, fmt.Sprintf("%s/shop/app%d:v1", f.host, i), "", []Key{s.Key})
			mu.Lock()
			tally[string(r.Status)+" "+r.Reason]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if tally["signed "] != n {
		t.Errorf("%v", tally)
	}
	if got := len(f.requests()); got > 5*n {
		t.Errorf("%d requests for %d images", got, n)
	}
	// And the registry is not left alone for it.
	if r := c.Check(bg, f.host+"/shop/app0:v1", "", []Key{s.Key}); r.Status != Signed {
		t.Errorf("straight after: %s %q", r.Status, r.Reason)
	}
}

// The same image asked about by many at once is asked of the registry once.
func TestOneImageAskedAboutByManyAtOnce(t *testing.T) {
	f := newRegistry(t, false)
	s := newSigner(t, "k")
	d := f.image("shop/app", "v1", "a")
	f.sign2("shop/app", d, s)
	c := entered(f, newClock())
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := c.Check(bg, f.host+"/shop/app:v1", "", []Key{s.Key}); r.Status != Signed {
				t.Errorf("%s %q", r.Status, r.Reason)
			}
		}()
	}
	wg.Wait()
	if got := len(f.requests()); got > 5 {
		t.Errorf("%d requests", got)
	}
}

// A check that is given up while it waits its turn has asked nothing, and
// says so without blaming the registry.
func TestACheckGivenUpWhileItWaits(t *testing.T) {
	f := newRegistry(t, false)
	s := newSigner(t, "k")
	d := f.image("shop/app", "v1", "a")
	f.sign2("shop/app", d, s)
	release := make(chan struct{})
	f.hook = func(http.ResponseWriter, *http.Request) bool { <-release; return false }
	c := entered(f, newClock())
	first := make(chan Result)
	go func() { first <- c.Check(bg, f.host+"/shop/app:v1", "", []Key{s.Key}) }()
	for len(f.requests()) == 0 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	r := c.Check(ctx, f.host+"/shop/other:v1", "", []Key{s.Key})
	if r.Status != NotChecked || r.Code != CodeTimeout || r.Requests != 0 {
		t.Errorf("%+v", r)
	}
	close(release)
	if r := <-first; r.Status != Signed {
		t.Errorf("the one before it: %+v", r)
	}
	if r := c.Check(bg, f.host+"/shop/app:v1", "", []Key{s.Key}); r.Status != Signed {
		t.Errorf("the registry was left alone for it: %+v", r)
	}
}

// "Not signed" is said of an image the registry has.
func TestNotSignedIsNotSaidOfAnImageTheRegistryDoesNotHave(t *testing.T) {
	f := newRegistry(t, false)
	s := newSigner(t, "k")
	have := f.image("shop/app", "v1", "a")
	missing := "sha256:" + strings.Repeat("1", 64)
	for _, referrersAPI := range []bool{false, true} {
		f.referrersAPI = referrersAPI
		for _, tc := range []struct{ image, running string }{
			{f.host + "/no/such@" + missing, ""},
			{f.host + "/no/such:v1", missing},
			{f.host + "/shop/app@" + missing, ""},
			{f.host + "/shop/app:v1", missing},
		} {
			r := entered(f, newClock()).Check(bg, tc.image, tc.running, []Key{s.Key})
			if r.Status != NotChecked || r.Code != CodeNotFound {
				t.Errorf("%s running %.14s: %s %s %q", tc.image, tc.running, r.Status, r.Code, r.Reason)
			}
		}
		// One it has, and that nobody signed, is not signed.
		for _, tc := range []struct{ image, running string }{{f.host + "/shop/app@" + have, ""}, {f.host + "/shop/app:v1", have}, {f.host + "/shop/app:v1", ""}} {
			if r := entered(f, newClock()).Check(bg, tc.image, tc.running, []Key{s.Key}); r.Status != NotSigned {
				t.Errorf("%s: %s %s %q", tc.image, r.Status, r.Code, r.Reason)
			}
		}
	}
	// A registry that will not say whether it has it: not known either.
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		return false
	}
	if r := entered(f, newClock()).Check(bg, f.host+"/shop/app@"+have, "", []Key{s.Key}); r.Status != NotChecked {
		t.Errorf("%s %q", r.Status, r.Reason)
	}
}

func TestReferrersInPages(t *testing.T) {
	f := newRegistry(t, false)
	f.referrersAPI = true
	s := newSigner(t, "k")
	d := f.image("shop/app", "v1", "a")
	f.sign3("shop/app", d, s)
	pages := func(last int, link func(next int) string) {
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.Contains(r.URL.Path, "/referrers/") {
				return false
			}
			page := 1
			fmt.Sscan(r.URL.Query().Get("page"), &page)
			if page == last {
				return false
			}
			w.Header().Set("Link", link(page+1))
			w.Header().Set("Content-Type", acceptIndex)
			w.Write(indexOf(nil))
			return true
		}
	}
	relative := func(next int) string {
		return fmt.Sprintf(`</v2/shop/app/referrers/%s?page=%d>; rel="next"`, d, next)
	}

	pages(2, relative)
	if r := entered(f, newClock()).Check(bg, f.host+"/shop/app:v1", "", []Key{s.Key}); r.Status != Signed {
		t.Errorf("the signature on the second page: %s %q", r.Status, r.Reason)
	}
	pages(2, func(next int) string {
		return fmt.Sprintf(`<http://%s/v2/shop/app/referrers/%s?page=%d>; rel="next", <http://%s/other>; rel="last"`, f.host, d, next, f.host)
	})
	if r := entered(f, newClock()).Check(bg, f.host+"/shop/app:v1", "", []Key{s.Key}); r.Status != Signed {
		t.Errorf("a link with the host in it: %s %q", r.Status, r.Reason)
	}

	// More pages than are read: it is not known, and the reading stops.
	pages(1000, relative)
	f.requests()
	r := entered(f, newClock()).Check(bg, f.host+"/shop/app:v1", "", []Key{s.Key})
	if r.Status != NotChecked || r.Code != CodeTooMany {
		t.Errorf("pages without end: %s %s %q", r.Status, r.Code, r.Reason)
	}
	if got := len(f.requests()); got > maxReferrerPages+4 {
		t.Errorf("%d requests", got)
	}

	// The next page is on the registry, wherever the link points.
	other := newRegistry(t, false)
	pages(2, func(int) string { return `<http://` + other.host + `/v2/shop/app/referrers/x>; rel="next"` })
	c := New(Options{
		Registries: func() []Registry { return []Registry{{Host: f.host, PlainHTTP: true}} },
		spacing:    time.Nanosecond,
	})
	if r := c.Check(bg, f.host+"/shop/app:v1", "", []Key{s.Key}); r.Status != NotChecked || r.Code != CodeAnswer {
		t.Errorf("a next page on another host: %s %s %q", r.Status, r.Code, r.Reason)
	}
	if got := other.requests(); len(got) != 0 {
		t.Errorf("the other host was asked: %v", got)
	}
}

func TestASignatureTagThatIsNotOne(t *testing.T) {
	f := newRegistry(t, false)
	s := newSigner(t, "k")
	d := f.image("shop/app", "v1", "a")
	f.put("shop/app", "manifests", "sha256-"+strings.TrimPrefix(d, "sha256:")+".sig", []byte("<html>"))
	if r := entered(f, newClock()).Check(bg, f.host+"/shop/app:v1", "", []Key{s.Key}); r.Status != NotChecked || r.Code != CodeAnswer {
		t.Errorf("%s %s %q", r.Status, r.Code, r.Reason)
	}
}

// A node that reports its platform's digest of a signed multi-platform image
// costs the registry no more at the next look than one that reports the
// image's own.
func TestSignedThroughTheIndexIsKept(t *testing.T) {
	f := newRegistry(t, false)
	s := newSigner(t, "k")
	amd := f.image("shop/app", "amd64", "amd64")
	arm := f.image("shop/app", "arm64", "arm64")
	top := f.index("shop/app", "v1", amd, arm)
	f.sign3("shop/app", top, s)
	clk := newClock()
	c := entered(f, clk)
	if r := c.Check(bg, f.host+"/shop/app:v1", amd, []Key{s.Key}); r.Status != Signed || r.SignedDigest != top || r.Digest != amd {
		t.Fatalf("%+v", r)
	}
	f.requests()
	for i := 0; i < 5; i++ {
		clk.pass(31 * time.Second)
		if r := c.Check(bg, f.host+"/shop/app:v1", amd, []Key{s.Key}); r.Status != Signed || r.SignedDigest != top || r.Requests != 0 {
			t.Errorf("look %d: %+v", i, r)
		}
	}
	if got := f.requests(); len(got) != 0 {
		t.Errorf("asked again: %v", got)
	}
	// By the key it was signed with, and no other.
	other := newSigner(t, "o")
	if r := c.Check(bg, f.host+"/shop/app:v1", amd, []Key{other.Key}); r.Status != NotSigned {
		t.Errorf("another key: %+v", r)
	}
}

func TestAddressesThatLeadInsideThroughIPv6(t *testing.T) {
	for _, addr := range []string{"2002:0a00:0001::1", "2002:7f00:0001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2"} {
		if publicAddr(netip.MustParseAddr(addr)) {
			t.Errorf("%s is taken for a public address", addr)
		}
	}
}
