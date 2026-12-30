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
// key: 4 requests for a signed image on a registry with the referrers API
// and 5 on one without, 3 and 4 for one that is not signed, and one more for
// an unsigned image known by a digest, to ask whether the registry has it. A
// registry that hands out tokens is asked for one per repository, two more
// requests, and again when it runs out (60 seconds to 10 minutes).
//
// After that the answers are kept in memory: "signed by this key" for 24
// hours, "not signed" for 30 seconds, what a tag points to for 10 seconds. So
// an image that is signed and known by its digest costs nothing more for a
// day; one known by its tag costs one request at each look more than 10
// seconds after the last; and one that is not signed is asked about in full
// at each look more than 30 seconds after the last. Whoever calls decides
// how often it looks.
//
// Every one of these is bounded whatever the registry answers: 50 requests
// and 30 seconds a check, 10 seconds and 1 MiB an answer, 10 signatures of
// each format an image and 5 pages of a list, one check at a time of one
// registry and 4 over all, each sending one request at a time, and no more
// than 10 requests a second to one registry. A check waits its turn for as
// long as it must, and its 30 seconds begin when the turn comes. A registry
// that fails, or says it is asked too often, is left alone for a while, and
// the checks of it in that time are answered from the failure.
//
// # What "signed" means
//
// That a signature by the key over this digest is in the registry: what
// `cosign verify --key KEY --insecure-ignore-tlog` means (cosign 3:
// `--rekor-threshold=0`). The transparency log is not asked, signed
// timestamps are not read, and a certificate is not a key: a keyless
// signature is "not signed". An answer of "signed" is kept for 24 hours, so a
// signature taken out of the registry is missed for up to that long; a key
// taken out of the policy is missed at once.
//
// A node may report the digest of its own platform's image where the
// signature is of the multi-platform image a tag points to. Such a digest is
// signed once a signed multi-platform image of its repository is found to
// list it, and that is kept for the digest, under whatever tag it is named.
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
//
// The login of an entered registry goes to the registry and to the token
// service the registry names, on whatever host that is, as a container
// runtime's does; it is not sent where the registry merely redirects. For
// an entered registry neither of those is held to public addresses: such a
// registry keeps its images in a store of its own often enough.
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
	// How long one check may take, once its turn has come.
	checkTimeout time.Duration
	onSend       func(host string)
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
	if opts.checkTimeout == 0 {
		opts.checkTimeout = checkTimeout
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
	if res, ok := c.remembered(ref, running, keys); ok {
		return res
	}
	// One check of a registry at a time, and four over all. A check waits
	// here for as long as it must: once it has begun, what it waits for is
	// its registry and nothing else, so that a registry is never said to be
	// slow because the verifier was busy.
	e := c.endpoint(ref.Registry)
	for _, place := range []chan struct{}{e.turn, c.slots} {
		select {
		case place <- struct{}{}:
			defer func() { <-place }()
		case <-ctx.Done():
			return Result{Status: NotChecked, Code: CodeTimeout, Reason: "The check was given up before its turn came", At: c.now()}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, c.opts.checkTimeout)
	defer cancel()
	s := &session{c: c, e: e, ctx: ctx}

	res := c.check(s, ref, running, keys)
	res.Requests = s.requests
	return res
}

// remembered answers without a turn for an image known to be signed.
func (c *Checker) remembered(ref Ref, running string, keys []Key) (Result, bool) {
	digest := running
	if digest == "" {
		digest = ref.Digest
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if digest == "" {
		kept, ok := c.tags[ref.Registry+"/"+ref.Repository+":"+ref.Tag]
		if !ok || now.Sub(kept.at) >= tagFor {
			return Result{}, false
		}
		digest = kept.digest
	}
	return c.keptSigned(ref.Registry+"/"+ref.Repository+"@"+digest, keys, now)
}

// keptSigned is the kept answer that one of the keys signed. Only the keys
// the policy has now are asked about, so what a removed key once signed is
// not found again. c.mu is held.
func (c *Checker) keptSigned(at string, keys []Key, now time.Time) (Result, bool) {
	for _, k := range keys {
		if r, ok := c.signed[at+"|"+k.Fingerprint]; ok && now.Sub(r.At) < signedFor {
			r.Key = k.Name
			return r, true
		}
	}
	return Result{}, false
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
	// A digest that was not just read from the registry may be one it does
	// not have.
	res, err := c.checkDigest(s, ref, digest, keys, !known)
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
	via, err := c.checkDigest(s, ref, top, keys, true)
	if err != nil {
		return c.notChecked(s, digest, err)
	}
	if via.Status != Signed {
		return res
	}
	// Kept for this digest too: neither what the multi-platform image lists
	// nor its signature can change.
	via.Digest = digest
	c.mu.Lock()
	keep(c.signed, ref.Registry+"/"+ref.Repository+"@"+digest+"|"+via.Fingerprint, via, signedFor, c.now())
	c.mu.Unlock()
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
	// A message that begins with a registry's name keeps it as it is written.
	if !strings.HasSuffix(msg, notAllowed) {
		msg = strings.ToUpper(msg[:1]) + msg[1:]
	}
	return Result{Status: NotChecked, Digest: digest, Code: f.code, Reason: msg, At: c.now()}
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
//
// exists says the registry is known to have the image. Of one it may not
// have, "not signed" is not said before it has been asked.
func (c *Checker) checkDigest(s *session, ref Ref, digest string, keys []Key, exists bool) (Result, error) {
	at := ref.Registry + "/" + ref.Repository + "@" + digest
	now := c.now()
	c.mu.Lock()
	if r, ok := c.keptSigned(at, keys, now); ok {
		c.mu.Unlock()
		return r, nil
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
	if res.Status == NotSigned && res.Signatures == 0 && !exists {
		if err := s.has(ref, digest); err != nil {
			return Result{}, err
		}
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

// has asks the registry whether it has the image.
func (s *session) has(ref Ref, digest string) error {
	resp, err := s.get(http.MethodHead, "/v2/"+ref.Repository+"/manifests/"+digest, acceptManifest, scope(ref), 0)
	if err != nil {
		return err
	}
	switch resp.status {
	case http.StatusOK:
		return nil
	case http.StatusNotFound:
		return fail(CodeNotFound, "the registry has no image of this name and digest")
	}
	return fail(CodeAnswer, "the registry answered HTTP %d for the image", resp.status)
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

	bundles, unread, err := c.referrers(s, ref, digest)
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
	if resp.status == http.StatusOK {
		if json.Unmarshal(resp.body, &m) != nil {
			return Result{}, fail(CodeAnswer, "the registry's signature tag of the image cannot be read")
		}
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
	case unread:
		return Result{}, fail(CodeTooMany, "the registry lists what refers to the image in more than the %d pages the verifier reads, and no signature by one of the policy's keys is in those", maxReferrerPages)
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
// unread says the list went on beyond the pages that are read.
//
// Whether a registry has the API is asked every time. What one repository
// answers says nothing of the next: a Pod may name a repository the registry
// does not have.
func (c *Checker) referrers(s *session, ref Ref, digest string) (out []descriptor, unread bool, err error) {
	add := func(body []byte) error {
		var index manifest
		if json.Unmarshal(body, &index) != nil {
			return fail(CodeAnswer, "the registry's list of what refers to the image cannot be read")
		}
		for _, d := range index.Manifests {
			if strings.HasPrefix(d.ArtifactType, bundleTypePrefix) && digestRE.MatchString(d.Digest) {
				out = append(out, d)
			}
		}
		return nil
	}

	path := "/v2/" + ref.Repository + "/referrers/" + digest
	for page := 1; ; page++ {
		resp, err := s.get(http.MethodGet, path, acceptIndex, scope(ref), maxManifestBytes)
		if err != nil {
			return nil, false, err
		}
		// A registry without the API answers 404, or 400 or 405 for a path
		// it takes to be something else.
		if page == 1 && (resp.status == http.StatusNotFound || resp.status == http.StatusBadRequest || resp.status == http.StatusMethodNotAllowed) {
			break
		}
		if resp.status != http.StatusOK {
			return nil, false, fail(CodeAnswer, "the registry answered HTTP %d for what refers to the image", resp.status)
		}
		if err := add(resp.body); err != nil {
			return nil, false, err
		}
		next := nextPage(resp.header.Get("Link"))
		if next == "" {
			return out, false, nil
		}
		if page == maxReferrerPages {
			return out, true, nil
		}
		// The next page is on the registry, wherever the link points.
		u, err := url.Parse(next)
		if err != nil || (u.Host != "" && "//"+u.Host != strings.TrimPrefix(strings.TrimPrefix(s.e.base, "https:"), "http:")) || !strings.HasPrefix(u.Path, "/v2/") {
			return nil, false, fail(CodeAnswer, "the registry names a next page of what refers to the image that is not its own")
		}
		path = u.RequestURI()
	}

	hex := strings.TrimPrefix(digest, "sha256:")
	resp, err := s.get(http.MethodGet, "/v2/"+ref.Repository+"/manifests/sha256-"+hex, acceptIndex, scope(ref), maxManifestBytes)
	if err != nil {
		return nil, false, err
	}
	switch resp.status {
	case http.StatusOK:
		return out, false, add(resp.body)
	case http.StatusNotFound:
		return nil, false, nil
	}
	return nil, false, fail(CodeAnswer, "the registry answered HTTP %d for what refers to the image", resp.status)
}

// nextPage is the address a Link header gives for the next page, "" for none.
func nextPage(link string) string {
	for _, part := range strings.Split(link, ",") {
		target, params, _ := strings.Cut(strings.TrimSpace(part), ">")
		if !strings.HasPrefix(target, "<") {
			continue
		}
		for _, p := range strings.Split(params, ";") {
			if p = strings.TrimSpace(p); p == `rel="next"` || p == "rel=next" {
				return target[1:]
			}
		}
	}
	return ""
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
