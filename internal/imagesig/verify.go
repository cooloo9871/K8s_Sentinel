package imagesig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// signedBy tells whether sig is the key's signature of msg, in the ways
// cosign signs with each kind of key.
func signedBy(k Key, msg, sig []byte) bool {
	h256 := sha256.Sum256(msg)
	switch pub := k.pub.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(pub, h256[:], sig) {
			return true
		}
		// cosign hashes with the curve's own size. SHA-256, above, is taken
		// for every curve: what older versions signed with.
		switch pub.Curve.Params().BitSize {
		case 384:
			h := sha512.Sum384(msg)
			return ecdsa.VerifyASN1(pub, h[:], sig)
		case 521:
			h := sha512.Sum512(msg)
			return ecdsa.VerifyASN1(pub, h[:], sig)
		}
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h256[:], sig) == nil ||
			rsa.VerifyPSS(pub, crypto.SHA256, h256[:], sig, nil) == nil
	case ed25519.PublicKey:
		if ed25519.Verify(pub, msg, sig) {
			return true
		}
		h := sha512.Sum512(msg)
		return ed25519.VerifyWithOptions(pub, h[:], sig, &ed25519.Options{Hash: crypto.SHA512}) == nil
	}
	return false
}

// What one signature found beside an image turned out to be.
type verdict int

const (
	// Not a signature that can be read, or by none of the keys.
	byNone verdict = iota
	// By one of the keys, but it signs another image: copied here.
	otherImage
	byKey
)

const (
	bundleTypePrefix = "application/vnd.dev.sigstore.bundle."
	signPredicate    = "https://sigstore.dev/cosign/sign/v1"
	legacyAnnotation = "dev.cosignproject.cosign/signature"
)

// checkBundle verifies a signature as cosign 3 writes it: a Sigstore bundle
// holding a DSSE envelope, whose payload is an in-toto statement that names
// the image's digest. The transparency log entry a bundle may carry is not
// looked at: a public key is trusted for as long as it is in the policy.
func checkBundle(raw []byte, digest string, keys []Key) (verdict, Key) {
	var b struct {
		Envelope struct {
			Payload     string `json:"payload"`
			PayloadType string `json:"payloadType"`
			Signatures  []struct {
				Sig string `json:"sig"`
			} `json:"signatures"`
		} `json:"dsseEnvelope"`
	}
	if json.Unmarshal(raw, &b) != nil || b.Envelope.PayloadType != "application/vnd.in-toto+json" {
		return byNone, Key{}
	}
	payload, err := base64.StdEncoding.DecodeString(b.Envelope.Payload)
	if err != nil {
		return byNone, Key{}
	}
	// What is signed is not the payload alone but the envelope's
	// "pre-authentication encoding" of its type and itself.
	pae := fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(b.Envelope.PayloadType), b.Envelope.PayloadType, len(payload), payload)
	var signer *Key
	for i, s := range b.Envelope.Signatures {
		if i == maxSignatures {
			break
		}
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		for k := range keys {
			if signedBy(keys[k], pae, sig) {
				signer = &keys[k]
				break
			}
		}
		if signer != nil {
			break
		}
	}
	if signer == nil {
		return byNone, Key{}
	}
	var st struct {
		PredicateType string `json:"predicateType"`
		Subject       []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	// An attestation (an SBOM, a provenance) is signed the same way with
	// another predicate type. It says something about the image; it is not
	// the signature of it.
	if json.Unmarshal(payload, &st) != nil || st.PredicateType != signPredicate {
		return byNone, Key{}
	}
	for _, s := range st.Subject {
		if "sha256:"+s.Digest["sha256"] == digest {
			return byKey, *signer
		}
	}
	return otherImage, *signer
}

// checkLegacy verifies a signature as cosign 2 writes it: the signature, in
// an annotation, of a "simple signing" payload that names the image's digest.
func checkLegacy(payload []byte, sigB64, digest string, keys []Key) (verdict, Key) {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return byNone, Key{}
	}
	for _, k := range keys {
		if !signedBy(k, payload, sig) {
			continue
		}
		var p struct {
			Critical struct {
				Image struct {
					Digest string `json:"docker-manifest-digest"`
				} `json:"image"`
			} `json:"critical"`
		}
		if json.Unmarshal(payload, &p) != nil {
			return byNone, Key{}
		}
		if p.Critical.Image.Digest != digest {
			return otherImage, k
		}
		return byKey, k
	}
	return byNone, Key{}
}
