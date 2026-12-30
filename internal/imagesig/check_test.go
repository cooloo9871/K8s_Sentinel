package imagesig

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

var bg = context.Background()

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixtureKey(t *testing.T, name string) Key {
	t.Helper()
	k, err := ParseKey(name, string(fixture(t, name+".pub")))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The files in testdata are what cosign 3.1.7 and cosign 2.6.6 pushed to a
// registry for an image signed with the key team-a.
func TestSignaturesWrittenByCosignAreRead(t *testing.T) {
	teamA, other := fixtureKey(t, "team-a"), fixtureKey(t, "other")
	reg := newRegistry(t, false)

	d3 := strings.TrimSpace(string(fixture(t, "cosign3-image-digest.txt")))
	bundle, bundleManifest := fixture(t, "cosign3-bundle.json"), fixture(t, "cosign3-bundle-manifest.json")
	reg.put("shop/app", "manifests", "sha256-"+strings.TrimPrefix(d3, "sha256:"), fixture(t, "cosign3-fallback-index.json"))
	reg.put("shop/app", "manifests", digestOf(bundleManifest), bundleManifest)
	reg.put("shop/app", "blobs", digestOf(bundle), bundle)

	d2 := strings.TrimSpace(string(fixture(t, "cosign2-image-digest.txt")))
	payload := fixture(t, "cosign2-payload.json")
	reg.put("shop/app", "manifests", "sha256-"+strings.TrimPrefix(d2, "sha256:")+".sig", fixture(t, "cosign2-signature-manifest.json"))
	reg.put("shop/app", "blobs", digestOf(payload), payload)

	for _, tc := range []struct{ name, digest, format string }{
		{"cosign 3", d3, "cosign bundle"},
		{"cosign 2", d2, "cosign signature tag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := entered(reg, newClock())
			image := reg.host + "/shop/app@" + tc.digest
			got := c.Check(bg, image, "", []Key{other, teamA})
			if got.Status != Signed || got.Key != "team-a" || got.Fingerprint != teamA.Fingerprint || got.Format != tc.format || got.SignedDigest != tc.digest {
				t.Errorf("by its key: %+v", got)
			}
			if got := c.Check(bg, image, "", []Key{other}); got.Status != NotSigned || got.Signatures != 1 {
				t.Errorf("by another key: %+v", got)
			}
		})
	}
}

func TestEveryKindOfKeyCosignSignsWith(t *testing.T) {
	msg := []byte("what is signed")
	h256, h384, h512 := sha256.Sum256(msg), sha512.Sum384(msg), sha512.Sum512(msg)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ec := func(k *ecdsa.PrivateKey, h []byte) []byte { s, _ := ecdsa.SignASN1(rand.Reader, k, h); return s }
	pkcs1, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, h256[:])
	pss, _ := rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, h256[:], nil)
	edph, _ := edPriv.Sign(rand.Reader, h512[:], &ed25519.Options{Hash: crypto.SHA512})

	for _, tc := range []struct {
		name string
		pub  crypto.PublicKey
		sig  []byte
	}{
		{"ECDSA P-256", &p256.PublicKey, ec(p256, h256[:])},
		{"ECDSA P-384 with SHA-384", &p384.PublicKey, ec(p384, h384[:])},
		{"ECDSA P-384 with SHA-256", &p384.PublicKey, ec(p384, h256[:])},
		{"ECDSA P-521 with SHA-512", &p521.PublicKey, ec(p521, h512[:])},
		{"RSA PKCS#1", &rsaKey.PublicKey, pkcs1},
		{"RSA PSS", &rsaKey.PublicKey, pss},
		{"Ed25519", edPub, ed25519.Sign(edPriv, msg)},
		{"Ed25519ph", edPub, edph},
	} {
		k := keyOf(t, tc.name, tc.pub)
		if !signedBy(k, msg, tc.sig) {
			t.Errorf("%s: its own signature is not taken", tc.name)
		}
		if signedBy(k, []byte("something else"), tc.sig) {
			t.Errorf("%s: a signature of something else is taken", tc.name)
		}
		if signedBy(keyOf(t, "other", &newSigner(t, "x").priv.PublicKey), msg, tc.sig) {
			t.Errorf("%s: taken as another key's", tc.name)
		}
	}
}

func TestSignedNotSignedAndWhy(t *testing.T) {
	for _, api := range []bool{false, true} {
		name := "the tag that stands in for it"
		if api {
			name = "the referrers API"
		}
		t.Run(name, func(t *testing.T) {
			reg := newRegistry(t, false)
			reg.referrersAPI = api
			teamA, teamB, other := newSigner(t, "team-a"), newSigner(t, "team-b"), newSigner(t, "other")
			img := func(tag string) (string, string) {
				d := reg.image("shop/app", tag, tag)
				return reg.host + "/shop/app:" + tag, d
			}

			v3, d := img("v3")
			reg.sign3("shop/app", d, teamA)
			v2, d := img("v2")
			reg.sign2("shop/app", d, teamA)
			unsigned, _ := img("unsigned")
			otherKey, d := img("otherkey")
			reg.sign3("shop/app", d, other)
			reg.sign2("shop/app", d, other)
			several, d := img("several")
			reg.sign3("shop/app", d, other)
			reg.sign2("shop/app", d, other)
			reg.sign2("shop/app", d, teamB)
			// The signature of v2, by team-a, put beside another image.
			copied, d := img("copied")
			_, dv2 := img("v2")
			reg.addLegacy("shop/app", d, legacyPayload(dv2), teamA)
			copied3, d := img("copied3")
			reg.attach("shop/app", d, teamA.bundle(dv2, signPredicate))
			// Signed by team-a, but saying something else than "this is it".
			attested, d := img("attested")
			reg.attach("shop/app", d, teamA.bundle(d, "https://spdx.dev/Document"))
			// A signature whose payload was changed after signing.
			tampered, d := img("tampered")
			reg.sign2("shop/app", d, teamA)
			reg.addLegacy("shop/app", d, legacyPayload(d), teamA)
			var m manifest
			tag := "shop/app/manifests/sha256-" + strings.TrimPrefix(d, "sha256:") + ".sig"
			json.Unmarshal(reg.objects[tag], &m)
			other2 := []byte(strings.Replace(string(legacyPayload(d)), "optional\":null", "optional\":{}", 1))
			reg.put("shop/app", "blobs", digestOf(other2), other2)
			for i := range m.Layers {
				m.Layers[i].Digest = digestOf(other2)
			}
			reg.objects[tag], _ = json.Marshal(m)
			junk, d := img("junk")
			reg.attach("shop/app", d, []byte("not a bundle"))

			keys := []Key{teamA.Key, teamB.Key}
			for _, tc := range []struct {
				name, image string
				status      Status
				key, format string
				signatures  int
				reason      string
			}{
				{"cosign 3", v3, Signed, "team-a", "cosign bundle", 0, ""},
				{"cosign 2", v2, Signed, "team-a", "cosign signature tag", 0, ""},
				{"no signature", unsigned, NotSigned, "", "", 0, "No signature"},
				{"another key", otherKey, NotSigned, "", "", 2, "2 signatures, none by one of the policy's keys"},
				{"several signatures, one by the second key", several, Signed, "team-b", "cosign signature tag", 0, ""},
				{"copied from another image, cosign 2", copied, NotSigned, "", "", 1, "Signed by one of the policy's keys, but for another image: the signature was copied here"},
				{"copied from another image, cosign 3", copied3, NotSigned, "", "", 1, "Signed by one of the policy's keys, but for another image: the signature was copied here"},
				{"an attestation is not a signature", attested, NotSigned, "", "", 1, "1 signature, none by one of the policy's keys"},
				{"payload changed after signing", tampered, NotSigned, "", "", 2, "2 signatures, none by one of the policy's keys"},
				{"what refers to it is not a signature", junk, NotSigned, "", "", 1, "1 signature, none by one of the policy's keys"},
			} {
				c := entered(reg, newClock())
				got := c.Check(bg, tc.image, "", keys)
				if got.Status != tc.status || got.Key != tc.key || got.Format != tc.format || got.Signatures != tc.signatures || got.Reason != tc.reason || got.Code != "" {
					t.Errorf("%s: %+v", tc.name, got)
				}
			}
		})
	}
}

func TestAMultiPlatformImage(t *testing.T) {
	reg := newRegistry(t, false)
	teamA := newSigner(t, "team-a")
	keys := []Key{teamA.Key}
	amd, arm := reg.image("shop/app", "amd64", "amd64"), reg.image("shop/app", "arm64", "arm64")
	elsewhere := reg.image("shop/app", "elsewhere", "elsewhere")
	top := reg.index("shop/app", "multi", amd, arm)
	reg.sign3("shop/app", top, teamA)
	reg.index("shop/app", "unsigned", arm, amd)
	onePlatform := reg.index("shop/app", "one", amd, arm, elsewhere)
	_ = onePlatform
	c := entered(reg, newClock())
	repo := reg.host + "/shop/app"

	// What `cosign sign` of a tag signs is the multi-platform image.
	if got := c.Check(bg, repo+":multi", "", keys); got.Status != Signed || got.Digest != top || got.SignedDigest != top {
		t.Errorf("by tag: %+v", got)
	}
	// A node that reports its own platform's digest runs a signed image.
	if got := c.Check(bg, repo+":multi", arm, keys); got.Status != Signed || got.Digest != arm || got.SignedDigest != top {
		t.Errorf("one platform of it: %+v", got)
	}
	// A digest the signed image does not list is not covered by it.
	if got := c.Check(bg, repo+":multi", elsewhere, keys); got.Status != NotSigned || got.Digest != elsewhere {
		t.Errorf("not one of its platforms: %+v", got)
	}
	if got := entered(reg, newClock()).Check(bg, repo+":unsigned", arm, keys); got.Status != NotSigned {
		t.Errorf("one platform of an unsigned one: %+v", got)
	}
	// Once a signed multi-platform image is known to list a digest, that
	// holds for the digest under whatever tag a Pod names it.
	if got := c.Check(bg, repo+":unsigned", arm, keys); got.Status != Signed || got.SignedDigest != top {
		t.Errorf("a platform known to be of a signed one, under another tag: %+v", got)
	}
	// Without a tag there is nothing to say which multi-platform image.
	if got := c.Check(bg, repo+"@"+amd, "", keys); got.Status != NotSigned {
		t.Errorf("a platform by digest alone: %+v", got)
	}
	// Signing one platform does not sign the whole.
	reg.sign3("shop/app", elsewhere, teamA)
	if got := c.Check(bg, repo+":one", "", keys); got.Status != NotSigned {
		t.Errorf("only one platform signed: %+v", got)
	}
}

// The package comment states these numbers; this is where they are counted.
func TestWhatACheckAsksOfTheRegistry(t *testing.T) {
	teamA := newSigner(t, "team-a")
	keys := []Key{teamA.Key}
	type want struct{ signed3, signed2, unsigned []string }
	for _, tc := range []struct {
		name string
		api  bool
		want
	}{
		{"without the referrers API", false, want{
			signed3:  []string{"HEAD manifests/TAG", "GET referrers/IMAGE", "GET manifests/sha256-IMAGE", "GET manifests/BUNDLE", "GET blobs/BLOB"},
			signed2:  []string{"HEAD manifests/TAG", "GET referrers/IMAGE", "GET manifests/sha256-IMAGE", "GET manifests/sha256-IMAGE.sig", "GET blobs/BLOB"},
			unsigned: []string{"HEAD manifests/TAG", "GET referrers/IMAGE", "GET manifests/sha256-IMAGE", "GET manifests/sha256-IMAGE.sig"},
		}},
		{"with the referrers API", true, want{
			signed3:  []string{"HEAD manifests/TAG", "GET referrers/IMAGE", "GET manifests/BUNDLE", "GET blobs/BLOB"},
			signed2:  []string{"HEAD manifests/TAG", "GET referrers/IMAGE", "GET manifests/sha256-IMAGE.sig", "GET blobs/BLOB"},
			unsigned: []string{"HEAD manifests/TAG", "GET referrers/IMAGE", "GET manifests/sha256-IMAGE.sig"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := newRegistry(t, false)
			reg.referrersAPI = tc.api
			c := entered(reg, newClock())
			asked := func(tag string, sign func(string)) []string {
				d := reg.image("shop/app", tag, tag)
				if sign != nil {
					sign(d)
				}
				reg.requests()
				image := reg.host + "/shop/app:" + tag
				first := c.Check(bg, image, "", keys)
				log := reg.requests()
				if first.Requests != len(log) {
					t.Errorf("%s: the check says %d requests, the registry saw %d", tag, first.Requests, len(log))
				}
				if again := c.Check(bg, image, "", keys); again.Requests != 0 || again.Status != first.Status || len(reg.requests()) != 0 {
					t.Errorf("%s: asked again at once, %d more requests", tag, again.Requests)
				}
				// Digests differ from run to run: name them by what they are.
				hex := strings.TrimPrefix(d, "sha256:")
				for i, l := range log {
					l = strings.Replace(l, "/v2/shop/app/", "", 1)
					l = strings.Replace(l, "manifests/"+tag, "manifests/TAG", 1)
					l = strings.Replace(l, d, "IMAGE", 1)
					l = strings.Replace(l, hex, "IMAGE", 1)
					if i := strings.Index(l, "sha256:"); i >= 0 {
						l = l[:i] + map[bool]string{true: "BLOB", false: "BUNDLE"}[strings.Contains(l, "blobs/")]
					}
					log[i] = l
				}
				return log
			}
			if got := asked("v3", func(d string) { reg.sign3("shop/app", d, teamA) }); !reflect.DeepEqual(got, tc.signed3) {
				t.Errorf("signed with cosign 3:\n got %q\nwant %q", got, tc.signed3)
			}
			if got := asked("v2", func(d string) { reg.sign2("shop/app", d, teamA) }); !reflect.DeepEqual(got, tc.signed2) {
				t.Errorf("signed with cosign 2:\n got %q\nwant %q", got, tc.signed2)
			}
			if got := asked("unsigned", nil); !reflect.DeepEqual(got, tc.unsigned) {
				t.Errorf("not signed:\n got %q\nwant %q", got, tc.unsigned)
			}
		})
	}
}

func TestWhatIsKeptAndForHowLong(t *testing.T) {
	reg := newRegistry(t, false)
	teamA, teamB := newSigner(t, "team-a"), newSigner(t, "team-b")
	clk := newClock()
	c := entered(reg, clk)
	image := reg.host + "/shop/app:1.0"
	d := reg.image("shop/app", "1.0", "one")
	reg.sign2("shop/app", d, teamA)

	check := func(keys ...Key) Result {
		t.Helper()
		reg.requests()
		return c.Check(bg, image, "", keys)
	}
	if got := check(teamA.Key); got.Status != Signed {
		t.Fatalf("%+v", got)
	}

	t.Run("a key taken out of the policy no longer signs", func(t *testing.T) {
		if got := check(teamB.Key); got.Status != NotSigned || got.Requests == 0 {
			t.Errorf("with team-a removed: %+v", got)
		}
		// And a key put in its place under the same name is another key.
		renamed := teamB.Key
		renamed.Name = "team-a"
		if got := check(renamed); got.Status != NotSigned {
			t.Errorf("with team-a's key changed: %+v", got)
		}
		if got := check(teamB.Key, teamA.Key); got.Status != Signed || got.Key != "team-a" {
			t.Errorf("with team-a back: %+v", got)
		}
	})

	t.Run("a key added to the policy is asked about at once", func(t *testing.T) {
		d := reg.image("shop/app", "2.0", "two")
		reg.sign2("shop/app", d, teamB)
		two := reg.host + "/shop/app:2.0"
		if got := c.Check(bg, two, "", []Key{teamA.Key}); got.Status != NotSigned {
			t.Fatalf("%+v", got)
		}
		if got := c.Check(bg, two, "", []Key{teamA.Key, teamB.Key}); got.Status != Signed || got.Key != "team-b" {
			t.Errorf("with team-b added: %+v", got)
		}
	})

	t.Run("not signed is asked again after 30 seconds", func(t *testing.T) {
		d := reg.image("shop/app", "3.0", "three")
		three := reg.host + "/shop/app:3.0"
		if got := c.Check(bg, three, "", []Key{teamA.Key}); got.Status != NotSigned {
			t.Fatalf("%+v", got)
		}
		reg.sign2("shop/app", d, teamA)
		clk.pass(29 * time.Second)
		if got := c.Check(bg, three, "", []Key{teamA.Key}); got.Status != NotSigned {
			t.Errorf("after 29 s: %+v", got)
		}
		clk.pass(2 * time.Second)
		if got := c.Check(bg, three, "", []Key{teamA.Key}); got.Status != Signed {
			t.Errorf("after 31 s: %+v", got)
		}
	})

	t.Run("a tag that moved is seen after 10 seconds", func(t *testing.T) {
		clk.pass(time.Minute)
		check(teamA.Key)
		moved := reg.image("shop/app", "1.0", "one, rebuilt")
		clk.pass(9 * time.Second)
		if got := check(teamA.Key); got.Status != Signed || got.Digest != d || got.Requests != 0 {
			t.Errorf("after 9 s: %+v", got)
		}
		clk.pass(2 * time.Second)
		if got := check(teamA.Key); got.Status != NotSigned || got.Digest != moved {
			t.Errorf("after 11 s: %+v", got)
		}
		reg.image("shop/app", "1.0", "one")
	})

	t.Run("signed is read again after 24 hours", func(t *testing.T) {
		clk.pass(time.Minute)
		if got := check(teamA.Key); got.Status != Signed || got.Requests != 1 {
			t.Fatalf("within the day, the tag alone is asked: %+v", got)
		}
		clk.pass(24 * time.Hour)
		if got := check(teamA.Key); got.Status != Signed || got.Requests < 3 {
			t.Errorf("a day later: %+v", got)
		}
	})

	t.Run("the same digest in another repository is another question", func(t *testing.T) {
		reg.image("shop/copy", "1.0", "one")
		if got := c.Check(bg, reg.host+"/shop/copy:1.0", "", []Key{teamA.Key}); got.Status != NotSigned {
			t.Errorf("%+v", got)
		}
	})
}

// A cluster of thousands of images must not cost Sentinel its memory: its
// container is limited to 512 MiB for everything it does.
func TestMemoryForACheckerThatHasSeenManyImages(t *testing.T) {
	if testing.Short() {
		t.Skip("checks 6000 images")
	}
	reg := newRegistry(t, false)
	teamA := newSigner(t, "team-a")
	const images = 6000
	names := make([]string, images)
	for i := range names {
		repo := fmt.Sprintf("team-%d/app-%d", i%50, i)
		d := reg.image(repo, "1.0", repo)
		if i%2 == 0 {
			reg.sign2(repo, d, teamA)
		}
		names[i] = reg.host + "/" + repo + ":1.0"
	}
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	c := entered(reg, newClock())
	signed := 0
	for _, name := range names {
		if c.Check(bg, name, "", []Key{teamA.Key}).Status == Signed {
			signed++
		}
	}
	grew := int64(heap()) - int64(before)
	t.Logf("%d images checked, %d signed: the heap grew by %.1f MiB", images, signed, float64(grew)/(1<<20))
	if signed != images/2 {
		t.Errorf("%d signed, want %d", signed, images/2)
	}
	if grew > 16<<20 {
		t.Errorf("the heap grew by %d MiB", grew>>20)
	}
	runtime.KeepAlive(c)
}

func TestWhatIsKeptHasAnEnd(t *testing.T) {
	m := map[string]Result{}
	now := time.Now()
	for i := 0; i < maxCached+10; i++ {
		keep(m, fmt.Sprint(i), Result{At: now}, time.Hour, now)
	}
	if len(m) > maxCached {
		t.Errorf("%d answers kept, the most is %d", len(m), maxCached)
	}
}
