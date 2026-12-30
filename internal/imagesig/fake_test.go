package imagesig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A registry in memory, holding what cosign would have pushed.
type fakeRegistry struct {
	t   *testing.T
	srv *httptest.Server
	// host as an image name has it.
	host string

	mu sync.Mutex
	// "repository/manifests/reference" and "repository/blobs/digest".
	objects map[string][]byte
	// What refers to "repository@digest".
	refs map[string][]descriptor
	// Whether it has the referrers API. Without it the list of what refers
	// to an image is under the tag sha256-<digest>, as cosign leaves it.
	referrersAPI bool
	// Answers in place of the registry when it returns true.
	hook func(w http.ResponseWriter, r *http.Request) bool
	log  []string
}

func newRegistry(t *testing.T, tlsToo bool) *fakeRegistry {
	f := &fakeRegistry{t: t, objects: map[string][]byte{}, refs: map[string][]descriptor{}}
	if tlsToo {
		f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	} else {
		f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	}
	t.Cleanup(f.srv.Close)
	f.host = strings.TrimPrefix(strings.TrimPrefix(f.srv.URL, "https://"), "http://")
	return f
}

func (f *fakeRegistry) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.log = append(f.log, r.Method+" "+r.URL.Path)
	hook := f.hook
	f.mu.Unlock()
	if hook != nil && hook(w, r) {
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v2/")
	f.mu.Lock()
	defer f.mu.Unlock()
	if repo, digest, ok := strings.Cut(path, "/referrers/"); ok {
		if !f.referrersAPI {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", acceptIndex)
		w.Write(indexOf(f.refs[repo+"@"+digest]))
		return
	}
	body, ok := f.objects[path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Docker-Content-Digest", digestOf(body))
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

func indexOf(ds []descriptor) []byte {
	if ds == nil {
		ds = []descriptor{}
	}
	b, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": acceptIndex, "manifests": ds})
	return b
}

// requests returns what was asked since the last call.
func (f *fakeRegistry) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.log
	f.log = nil
	return out
}

func (f *fakeRegistry) put(repo, kind, ref string, body []byte) {
	f.mu.Lock()
	f.objects[repo+"/"+kind+"/"+ref] = body
	f.mu.Unlock()
}

// image puts an image under a tag and returns its digest.
func (f *fakeRegistry) image(repo, tag, content string) string {
	body := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","content":"` + content + `"}`)
	d := digestOf(body)
	f.put(repo, "manifests", tag, body)
	f.put(repo, "manifests", d, body)
	return d
}

// index puts a multi-platform image of the given platforms under a tag.
func (f *fakeRegistry) index(repo, tag string, platforms ...string) string {
	var ds []descriptor
	for _, p := range platforms {
		ds = append(ds, descriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: p})
	}
	body := indexOf(ds)
	d := digestOf(body)
	f.put(repo, "manifests", tag, body)
	f.put(repo, "manifests", d, body)
	return d
}

type signer struct {
	priv *ecdsa.PrivateKey
	Key
}

func newSigner(t *testing.T, name string) signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{priv, keyOf(t, name, &priv.PublicKey)}
}

func keyOf(t *testing.T, name string, pub crypto.PublicKey) Key {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseKey(name, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (s signer) sign(msg []byte) string {
	h := sha256.Sum256(msg)
	sig, _ := ecdsa.SignASN1(rand.Reader, s.priv, h[:])
	return base64.StdEncoding.EncodeToString(sig)
}

// bundle is what cosign 3 writes for a signature of a digest.
func (s signer) bundle(digest, predicateType string) []byte {
	payload := fmt.Appendf(nil, `{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":%q}}],"predicateType":%q,"predicate":{}}`,
		strings.TrimPrefix(digest, "sha256:"), predicateType)
	typ := "application/vnd.in-toto+json"
	pae := fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(typ), typ, len(payload), payload)
	b, _ := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"dsseEnvelope": map[string]any{
			"payload": base64.StdEncoding.EncodeToString(payload), "payloadType": typ,
			"signatures": []map[string]string{{"sig": s.sign(pae)}},
		},
	})
	return b
}

const bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"

// attach puts a bundle beside an image, as cosign 3 does.
func (f *fakeRegistry) attach(repo, digest string, bundle []byte) {
	f.put(repo, "blobs", digestOf(bundle), bundle)
	m, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "artifactType": bundleType,
		"layers":  []descriptor{{MediaType: bundleType, Digest: digestOf(bundle), Size: int64(len(bundle))}},
		"subject": descriptor{Digest: digest},
	})
	f.put(repo, "manifests", digestOf(m), m)
	f.mu.Lock()
	f.refs[repo+"@"+digest] = append(f.refs[repo+"@"+digest], descriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", ArtifactType: bundleType, Digest: digestOf(m), Size: int64(len(m))})
	list := indexOf(f.refs[repo+"@"+digest])
	api := f.referrersAPI
	f.mu.Unlock()
	if !api {
		f.put(repo, "manifests", "sha256-"+strings.TrimPrefix(digest, "sha256:"), list)
	}
}

// sign3 signs an image as cosign 3 does.
func (f *fakeRegistry) sign3(repo, digest string, s signer) {
	f.attach(repo, digest, s.bundle(digest, signPredicate))
}

// sign2 signs an image as cosign 2 does: one more layer under the .sig tag.
func (f *fakeRegistry) sign2(repo, digest string, s signer) {
	f.addLegacy(repo, digest, legacyPayload(digest), s)
}

func legacyPayload(digest string) []byte {
	return []byte(`{"critical":{"identity":{"docker-reference":"registry.example.com/shop/app"},"image":{"docker-manifest-digest":"` + digest + `"},"type":"cosign container image signature"},"optional":null}`)
}

// addLegacy puts a signed payload beside digest, whatever image it names.
func (f *fakeRegistry) addLegacy(repo, digest string, payload []byte, s signer) {
	f.put(repo, "blobs", digestOf(payload), payload)
	tag := repo + "/manifests/sha256-" + strings.TrimPrefix(digest, "sha256:") + ".sig"
	f.mu.Lock()
	defer f.mu.Unlock()
	var m manifest
	json.Unmarshal(f.objects[tag], &m)
	m.MediaType = "application/vnd.oci.image.manifest.v1+json"
	m.Layers = append(m.Layers, descriptor{
		MediaType: "application/vnd.dev.cosign.simplesigning.v1+json", Digest: digestOf(payload), Size: int64(len(payload)),
		Annotations: map[string]string{legacyAnnotation: s.sign(payload)},
	})
	f.objects[tag], _ = json.Marshal(m)
}

// clock is a time that moves only when told.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) pass(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// entered is a Checker that has the registry under Registries, as one on
// plain HTTP at a private address has to be.
func entered(f *fakeRegistry, clk *clock) *Checker {
	return New(Options{
		Registries: func() []Registry { return []Registry{{Host: f.host, PlainHTTP: true}} },
		now:        clk.now, spacing: time.Nanosecond, timeout: 2 * time.Second,
	})
}
