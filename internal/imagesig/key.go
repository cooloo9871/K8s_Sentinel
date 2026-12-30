package imagesig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Key is a public key of a policy.
type Key struct {
	Name string
	// Fingerprint is "SHA256:" and the SHA-256 of the key in DER form, as
	// `openssl pkey -pubin -outform DER | sha256sum` prints it: the name the
	// Audit Log gives the key.
	Fingerprint string
	pub         crypto.PublicKey
}

const pemHeader = "-----BEGIN PUBLIC KEY-----"

// ParseKey reads a text that is one PEM public key and nothing else.
//
// The error never repeats the text: what was pasted may be a private key.
func ParseKey(name, text string) (Key, error) {
	if strings.Contains(text, "PRIVATE KEY") {
		return Key{}, errors.New("is a private key. Paste the public key (cosign.pub); a private key is never needed here")
	}
	block, rest := pem.Decode([]byte(text))
	// From its first character: that is what the resource kind asks too.
	if block == nil || block.Type != "PUBLIC KEY" || !strings.HasPrefix(text, pemHeader) || len(strings.TrimSpace(string(rest))) > 0 {
		return Key{}, errors.New("must be one PEM public key, from -----BEGIN PUBLIC KEY----- to -----END PUBLIC KEY-----")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return Key{}, errors.New("is not a public key that can be read")
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey:
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return Key{}, fmt.Errorf("is an RSA key of %d bits; 2048 or more are needed", k.N.BitLen())
		}
	default:
		return Key{}, errors.New("must be an ECDSA, RSA or Ed25519 key")
	}
	sum := sha256.Sum256(block.Bytes)
	return Key{Name: name, Fingerprint: "SHA256:" + hex.EncodeToString(sum[:]), pub: pub}, nil
}
