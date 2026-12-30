// Package imagesig is what Signed Images rules are made of: image names as
// a container runtime reads them, the patterns a policy names images by, and
// the public keys it trusts. And it checks whether an image is signed by one
// of a policy's keys. It only looks: it admits and refuses nothing.
//
// It reads the two ways cosign leaves a signature beside an image in its
// registry. cosign 3 writes a Sigstore bundle that refers to the image: found
// through the registry's referrers API, or, on a registry without it, under
// the tag "sha256-<digest>". cosign 2 writes the signature under the tag
// "sha256-<digest>.sig". Signing is by public key only; a certificate
// (keyless signing) is not a key of a policy, and the transparency log is not
// asked.
//
// # What it costs a registry
//
// The first check of an image is, at most, one request for what the tag
// points to (none when the digest is known), one or two for the list of what
// refers to the image, and two for each signature read, until one is by a
// key: 4 or 5 requests for a signed image, 3 or 4 for one that is not signed.
// A registry that hands out tokens is asked for one per repository, two more
// requests, and again when it runs out (60 seconds to 10 minutes).
//
// After that the answers are kept in memory: "signed by this key" for 24
// hours, "not signed" for 30 seconds, what a tag points to for 10 seconds. So
// a cluster of N signed images costs their registries about 5 N requests
// when Sentinel starts and once a day after, and one request for each look at
// a tag in between. Whoever calls decides how often that is.
//
// Every one of these is bounded whatever the registry answers: 50 requests
// and 30 seconds a check, 10 seconds and 1 MiB an answer, 10 signatures of
// each format an image, 4 requests at a time over all registries and 10 a
// second to one. A registry that fails, or says it is asked too often, is
// left alone for a while, and the checks of it in that time are answered
// from the failure.
//
// # Where it will go
//
// An image name is written by whoever deploys, and a registry answers with
// redirects and names a token service. None of these may send the verifier
// to an address inside the cluster or the network around it: only public
// addresses, and only over TLS. The exceptions are the registries entered in
// Sentinel under Registries, which is for an Admin of the whole cluster to
// do: those are reached wherever they are, with their login, their
// certificate authority, and over plain HTTP if entered so.
package imagesig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	signedFor    = 24 * time.Hour
	notSignedFor = 30 * time.Second
	tagFor       = 10 * time.Second
	// While its registry does not answer, a tag is taken to point where it
	// last did, for this long.
	tagRemembered = 24 * time.Hour

	// Answers kept. One is a few hundred bytes.
	maxCached    = 20000
	maxEndpoints = 256
)

// Status is what a check found.
type Status string

const (
	// Signed: a signature of this digest by one of the keys was read.
	Signed Status = "signed"
	// NotSigned: the registry answered, and no such signature is there.
	NotSigned Status = "not-signed"
	// NotChecked: it is not known. Reason and Code say why.
	NotChecked Status = "not-checked"
)

// Result is the answer for one image and one set of keys.
type Result struct {
	Status Status
	// Digest is the image that was checked.
	Digest string
	// SignedDigest is the digest the signature is of: Digest, or the
	// multi-platform image it is one platform of.
	SignedDigest string
	// Key and Fingerprint name the key that signed.
	Key         string
	Fingerprint string
	// Format is "cosign bundle" or "cosign signature tag".
	Format string
	// Reason is why the image is not signed or could not be checked.
	Reason string
	// Code is the kind of reason when the image could not be checked.
	Code string
	// Signatures is how many were read and found to be by no key.
	Signatures int
	// At is when the registry was asked; earlier than now for a kept answer.
	At time.Time
	// Requests is how many requests this check made.
	Requests int
}

// Options are what a Checker is given.
type Options struct {
	// Registries returns the registries entered in Sentinel. It is called
	// for every check, so a change takes effect at once.
	Registries func() []Registry

	// For tests.
	now     func() time.Time
	public  func(netip.Addr) bool
	roots   *x509.CertPool
	proxy   func(*http.Request) (*url.URL, error)
	lookup  func(context.Context, string) ([]netip.Addr, error)
	spacing time.Duration
	timeout time.Duration
	onSend  func(host string)
}

// Checker checks images and remembers the answers. One is enough for a
// process; it is safe to use from many goroutines.
type Checker struct {
	opts  Options
	slots chan struct{}

	mu        sync.Mutex
	endpoints map[string]*endpoint
	signed    map[string]Result   // repository@digest|fingerprint
	unsigned  map[string]Result   // repository@digest|every fingerprint
	tags      map[string]tagEntry // repository:tag
}

type tagEntry struct {
	digest string
	at     time.Time
}

func New(opts Options) *Checker {
	if opts.proxy == nil {
		opts.proxy = http.ProxyFromEnvironment
	}
	if opts.lookup == nil {
		opts.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if opts.timeout == 0 {
		opts.timeout = requestTimeout
	}
	if opts.spacing == 0 {
		opts.spacing = requestSpacing
	}
	return &Checker{
		opts:      opts,
		slots:     make(chan struct{}, maxConcurrent),
		endpoints: map[string]*endpoint{},
		signed:    map[string]Result{},
		unsigned:  map[string]Result{},
		tags:      map[string]tagEntry{},
	}
}

func (c *Checker) now() time.Time {
	if c.opts.now != nil {
		return c.opts.now()
	}
	return time.Now()
}

func (c *Checker) count(host string) {
	if c.opts.onSend != nil {
		c.opts.onSend(host)
	}
}

// Check tells whether an image is signed by one of the keys.
//
// image is the name as a Pod has it. running is the digest a node says the
// container runs, or "" when only the name is known; the digest in the name,
// or else what the tag points to now, is checked then.
//
// A node may report the digest of its own platform's image where the
// signature is of the multi-platform image the tag points to. Such an image
// is signed if that multi-platform image is, and lists this digest.
func (c *Checker) Check(ctx context.Context, image, running string, keys []Key) Result {
	ref, err := ParseRef(image)
	if err != nil {
		return Result{Status: NotChecked, Code: CodeImageName, Reason: "The image name cannot be read: " + err.Error(), At: c.now()}
	}
	if running != "" && !digestRE.MatchString(running) {
		return Result{Status: NotChecked, Code: CodeImageName, Reason: "The digest the node reports is not sha256: and 64 hexadecimal digits", At: c.now()}
	}
	if len(keys) == 0 {
		return Result{Status: NotChecked, Code: CodeImageName, Reason: "The policy has no key", At: c.now()}
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	s := &session{c: c, e: c.endpoint(ref.Registry), ctx: ctx}

	res := c.check(s, ref, running, keys)
	res.Requests = s.requests
	return res
}

func (c *Checker) check(s *session, ref Ref, running string, keys []Key) Result {
	digest := running
	if digest == "" {
		digest = ref.Digest
	}
	known := digest != ""
	if !known {
		d, err := c.resolve(s, ref)
		if err != nil {
			return c.notChecked(s, "", err)
		}
		digest = d
	}
	res, err := c.checkDigest(s, ref, digest, keys)
	if err != nil {
		return c.notChecked(s, digest, err)
	}
	// The name's own tag, if it has one, may be a multi-platform image that
	// this digest is one platform of.
	if res.Status != NotSigned || !known || ref.Tag == "" {
		return res
	}
	top, err := c.resolve(s, ref)
	if err != nil {
		return c.notChecked(s, digest, err)
	}
	if top == digest {
		return res
	}
	lists, err := c.lists(s, ref, top, digest)
	if err != nil {
		return c.notChecked(s, digest, err)
	}
	if !lists {
		return res
	}
	via, err := c.checkDigest(s, ref, top, keys)
	if err != nil {
		return c.notChecked(s, digest, err)
	}
	if via.Status != Signed {
		return res
	}
	via.Digest = digest
	return via
}

// notChecked is the answer when the registry did not give one. The registry
// is left alone for a while if the failure was the registry's own.
func (c *Checker) notChecked(s *session, digest string, err error) Result {
	f, ok := err.(*failure)
	if !ok {
		f = fail(CodeRegistry, "%v", err)
	}
	c.hold(s.e, f)
	msg := f.msg
	return Result{Status: NotChecked, Digest: digest, Code: f.code, Reason: strings.ToUpper(msg[:1]) + msg[1:], At: c.now()}
}

func (c *Checker) hold(e *endpoint, f *failure) {
	if f.hold > 0 {
		e.mu.Lock()
		e.holdUntil, e.holdFor = c.now().Add(f.hold), f
		e.mu.Unlock()
	}
}

// held returns the failure a registry is being left alone for.
func (c *Checker) held(e *endpoint) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.holdFor != nil && c.now().Before(e.holdUntil) {
		f := *e.holdFor
		f.hold = 0
		f.msg += fmt.Sprintf("; not asked again until %s", e.holdUntil.UTC().Format("15:04:05 UTC"))
		return &f
	}
	return nil
}

const (
	acceptManifest = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
	acceptIndex    = "application/vnd.oci.image.index.v1+json"
)

func scope(ref Ref) string { return "repository:" + ref.Repository + ":pull" }

// resolve asks what the name's tag points to now.
func (c *Checker) resolve(s *session, ref Ref) (string, error) {
	if ref.Tag == "" {
		return ref.Digest, nil
	}
	key := ref.Registry + "/" + ref.Repository + ":" + ref.Tag
	c.mu.Lock()
	kept, ok := c.tags[key]
	c.mu.Unlock()
	if ok && c.now().Sub(kept.at) < tagFor {
		return kept.digest, nil
	}
	digest, err := c.askTag(s, ref)
	if err != nil {
		// A registry that is not answering has not moved the tag.
		if f, _ := err.(*failure); ok && f != nil && f.down() && c.now().Sub(kept.at) < tagRemembered {
			c.hold(s.e, f)
			return kept.digest, nil
		}
		return "", err
	}
	c.mu.Lock()
	if len(c.tags) >= maxCached {
		clear(c.tags)
	}
	c.tags[key] = tagEntry{digest, c.now()}
	c.mu.Unlock()
	return digest, nil
}

func (c *Checker) askTag(s *session, ref Ref) (string, error) {
	if err := c.held(s.e); err != nil {
		return "", err
	}
	path := "/v2/" + ref.Repository + "/manifests/" + ref.Tag
	resp, err := s.get(http.MethodHead, path, acceptManifest, scope(ref), 0)
	if err != nil {
		return "", err
	}
	if resp.status == http.StatusOK {
		if d := resp.header.Get("Docker-Content-Digest"); digestRE.MatchString(d) {
			return d, nil
		}
		// A registry that does not name the digest: it is that of the bytes.
		if resp, err = s.get(http.MethodGet, path, acceptManifest, scope(ref), maxManifestBytes); err != nil {
			return "", err
		}
	}
	switch resp.status {
	case http.StatusOK:
		return digestOf(resp.body), nil
	case http.StatusNotFound:
		return "", fail(CodeNotFound, "the registry has no image of this name and tag")
	}
	return "", fail(CodeAnswer, "the registry answered HTTP %d for the tag", resp.status)
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type descriptor struct {
	MediaType    string            `json:"mediaType"`
	ArtifactType string            `json:"artifactType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	Annotations  map[string]string `json:"annotations"`
}

type manifest struct {
	MediaType string       `json:"mediaType"`
	Manifests []descriptor `json:"manifests"`
	Layers    []descriptor `json:"layers"`
}

// fetch gets a manifest or a blob by its digest and holds the registry to it.
// found is false when the registry has none.
func (s *session) fetch(ref Ref, kind, digest, accept string, limit int64) (body []byte, found bool, err error) {
	resp, err := s.get(http.MethodGet, "/v2/"+ref.Repository+"/"+kind+"/"+digest, accept, scope(ref), limit)
	if err != nil {
		return nil, false, err
	}
	switch resp.status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, false, nil
	default:
		return nil, false, fail(CodeAnswer, "the registry answered HTTP %d", resp.status)
	}
	if digestOf(resp.body) != digest {
		return nil, false, fail(CodeAnswer, "the registry sent something other than what was asked for by digest")
	}
	return resp.body, true, nil
}

// lists tells whether top is a multi-platform image that has digest as one
// of its platforms.
func (c *Checker) lists(s *session, ref Ref, top, digest string) (bool, error) {
	if err := c.held(s.e); err != nil {
		return false, err
	}
	body, found, err := s.fetch(ref, "manifests", top, acceptManifest, maxManifestBytes)
	if err != nil || !found {
		return false, err
	}
	var m manifest
	if json.Unmarshal(body, &m) != nil {
		return false, nil
	}
	for _, d := range m.Manifests {
		if d.Digest == digest {
			return true, nil
		}
	}
	return false, nil
}

func keysID(keys []Key) string {
	fps := make([]string, len(keys))
	for i, k := range keys {
		fps[i] = k.Fingerprint
	}
	sort.Strings(fps)
	return strings.Join(fps, ",")
}

// checkDigest answers for one digest in one repository: from what is kept,
// or from the registry. A signature is looked for where the image is: one
// beside the same digest in another repository is not read.
func (c *Checker) checkDigest(s *session, ref Ref, digest string, keys []Key) (Result, error) {
	at := ref.Registry + "/" + ref.Repository + "@" + digest
	now := c.now()
	c.mu.Lock()
	// Only the keys the policy has now are asked about, so what a removed
	// key once signed is not found again.
	for _, k := range keys {
		if r, ok := c.signed[at+"|"+k.Fingerprint]; ok && now.Sub(r.At) < signedFor {
			c.mu.Unlock()
			r.Key = k.Name
			return r, nil
		}
	}
	// And "not signed" was said of exactly these keys.
	r, ok := c.unsigned[at+"|"+keysID(keys)]
	c.mu.Unlock()
	if ok && now.Sub(r.At) < notSignedFor {
		return r, nil
	}
	if err := c.held(s.e); err != nil {
		return Result{}, err
	}

	res, err := c.read(s, ref, digest, keys)
	if err != nil {
		return Result{}, err
	}
	res.Digest, res.At = digest, c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if res.Status == Signed {
		keep(c.signed, at+"|"+res.Fingerprint, res, signedFor, res.At)
	} else {
		keep(c.unsigned, at+"|"+keysID(keys), res, notSignedFor, res.At)
	}
	return res, nil
}

// keep stores an answer, making room first: of what has run out, and if the
// store is still full, of everything.
func keep(m map[string]Result, key string, r Result, life time.Duration, now time.Time) {
	if len(m) >= maxCached {
		for k, v := range m {
			if now.Sub(v.At) >= life {
				delete(m, k)
			}
		}
		if len(m) >= maxCached {
			clear(m)
		}
	}
	r.Requests = 0
	m[key] = r
}

// read looks in the registry for a signature of the digest by one of the
// keys, in both places cosign leaves one.
func (c *Checker) read(s *session, ref Ref, digest string, keys []Key) (Result, error) {
	var other, none, more int
	signed := func(k Key, format string) Result {
		return Result{Status: Signed, SignedDigest: digest, Key: k.Name, Fingerprint: k.Fingerprint, Format: format}
	}
	tally := func(v verdict) {
		if v == otherImage {
			other++
		} else {
			none++
		}
	}

	bundles, err := c.referrers(s, ref, digest)
	if err != nil {
		return Result{}, err
	}
	if len(bundles) > maxSignatures {
		more += len(bundles) - maxSignatures
		bundles = bundles[:maxSignatures]
	}
	for _, d := range bundles {
		raw, err := s.bundle(ref, d)
		if err != nil {
			return Result{}, err
		}
		v, k := checkBundle(raw, digest, keys)
		if v == byKey {
			return signed(k, "cosign bundle"), nil
		}
		tally(v)
	}

	hex := strings.TrimPrefix(digest, "sha256:")
	resp, err := s.get(http.MethodGet, "/v2/"+ref.Repository+"/manifests/sha256-"+hex+".sig", acceptManifest, scope(ref), maxManifestBytes)
	if err != nil {
		return Result{}, err
	}
	if resp.status != http.StatusOK && resp.status != http.StatusNotFound {
		return Result{}, fail(CodeAnswer, "the registry answered HTTP %d for the image's signatures", resp.status)
	}
	var m manifest
	if resp.status == http.StatusOK && json.Unmarshal(resp.body, &m) == nil {
		var layers []descriptor
		for _, l := range m.Layers {
			if l.Annotations[legacyAnnotation] != "" {
				layers = append(layers, l)
			}
		}
		// The newest is the last: cosign adds to the end.
		if len(layers) > maxSignatures {
			more += len(layers) - maxSignatures
			layers = layers[len(layers)-maxSignatures:]
		}
		for i := len(layers) - 1; i >= 0; i-- {
			l := layers[i]
			if !digestRE.MatchString(l.Digest) || l.Size > maxSignatureBytes {
				none++
				continue
			}
			payload, found, err := s.fetch(ref, "blobs", l.Digest, "", maxSignatureBytes)
			if err != nil {
				return Result{}, err
			}
			if !found {
				none++
				continue
			}
			v, k := checkLegacy(payload, l.Annotations[legacyAnnotation], digest, keys)
			if v == byKey {
				return signed(k, "cosign signature tag"), nil
			}
			tally(v)
		}
	}

	switch {
	case more > 0:
		// Not "not signed": the one by a key may be among those not read.
		return Result{}, fail(CodeTooMany, "the image has %d more signatures than the %d of each kind the verifier reads, and none of those read is by one of the policy's keys", more, maxSignatures)
	case other+none == 0:
		return Result{Status: NotSigned, Reason: "No signature"}, nil
	case none == 0:
		return Result{Status: NotSigned, Signatures: other, Reason: "Signed by one of the policy's keys, but for another image: the signature was copied here"}, nil
	}
	return Result{Status: NotSigned, Signatures: other + none, Reason: plural(other+none, "signature") + ", none by one of the policy's keys"}, nil
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// referrers lists the Sigstore bundles that refer to a digest: from the
// referrers API, or on a registry without it from the tag that stands in.
func (c *Checker) referrers(s *session, ref Ref, digest string) ([]descriptor, error) {
	e := s.e
	e.mu.Lock()
	skipAPI := !e.referrers && c.now().Sub(e.referrersAt) < referrersMemory && !e.referrersAt.IsZero()
	e.mu.Unlock()

	var body []byte
	if !skipAPI {
		resp, err := s.get(http.MethodGet, "/v2/"+ref.Repository+"/referrers/"+digest, acceptIndex, scope(ref), maxManifestBytes)
		if err != nil {
			return nil, err
		}
		// A registry without the API answers 404, or 400 or 405 for a path
		// it takes to be something else.
		has := resp.status == http.StatusOK
		if !has && resp.status != http.StatusNotFound && resp.status != http.StatusBadRequest && resp.status != http.StatusMethodNotAllowed {
			return nil, fail(CodeAnswer, "the registry answered HTTP %d for what refers to the image", resp.status)
		}
		e.mu.Lock()
		e.referrers, e.referrersAt = has, c.now()
		e.mu.Unlock()
		if has {
			body = resp.body
		}
	}
	if body == nil {
		hex := strings.TrimPrefix(digest, "sha256:")
		resp, err := s.get(http.MethodGet, "/v2/"+ref.Repository+"/manifests/sha256-"+hex, acceptIndex, scope(ref), maxManifestBytes)
		if err != nil {
			return nil, err
		}
		switch resp.status {
		case http.StatusOK:
			body = resp.body
		case http.StatusNotFound:
			return nil, nil
		default:
			return nil, fail(CodeAnswer, "the registry answered HTTP %d for what refers to the image", resp.status)
		}
	}
	var index manifest
	if json.Unmarshal(body, &index) != nil {
		return nil, fail(CodeAnswer, "the registry's list of what refers to the image cannot be read")
	}
	var out []descriptor
	for _, d := range index.Manifests {
		if strings.HasPrefix(d.ArtifactType, bundleTypePrefix) && digestRE.MatchString(d.Digest) {
			out = append(out, d)
		}
	}
	return out, nil
}

// bundle fetches the Sigstore bundle a referrer holds. What is not one comes
// back empty and counts as a signature by no key.
func (s *session) bundle(ref Ref, d descriptor) ([]byte, error) {
	body, found, err := s.fetch(ref, "manifests", d.Digest, "application/vnd.oci.image.manifest.v1+json", maxManifestBytes)
	if err != nil || !found {
		return nil, err
	}
	var m manifest
	if json.Unmarshal(body, &m) != nil {
		return nil, nil
	}
	for _, l := range m.Layers {
		if !strings.HasPrefix(l.MediaType, bundleTypePrefix) || !digestRE.MatchString(l.Digest) || l.Size > maxSignatureBytes {
			continue
		}
		raw, _, err := s.fetch(ref, "blobs", l.Digest, "", maxSignatureBytes)
		return raw, err
	}
	return nil, nil
}
