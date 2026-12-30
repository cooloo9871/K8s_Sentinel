package imagesig

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func pemOf(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestWhichKeysAreTaken(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	good := pemOf(t, &ec.PublicKey)

	for name, text := range map[string]string{"ECDSA": good, "RSA 2048": pemOf(t, &rsa2048.PublicKey), "Ed25519": pemOf(t, ed), "without the last line break": strings.TrimSpace(good)} {
		k, err := ParseKey("k", text)
		if err != nil || !strings.HasPrefix(k.Fingerprint, "SHA256:") || len(k.Fingerprint) != 7+64 || k.Name != "k" {
			t.Errorf("%s: %+v, %v", name, k.Fingerprint, err)
		}
	}
	for name, tc := range map[string]struct{ text, say string }{
		"an RSA key too short to trust": {pemOf(t, &rsa1024.PublicKey), "RSA key of 1024 bits; 2048 or more"},
		"two keys":                      {good + good, "must be one PEM public key"},
		"text after the key":            {good + "and more", "must be one PEM public key"},
		// The resource kind asks for the first line first; so does this.
		"a blank line before the key": {"\n" + good, "must be one PEM public key"},
		"the header and nothing":      {pemHeader + "\nnot a key at all\n-----END PUBLIC KEY-----\n", "public key"},
		"not a key inside":            {string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not a key")})), "is not a public key that can be read"},
		"a private key":               {"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMG\n-----END PRIVATE KEY-----\n", "is a private key"},
		"a private key after the key": {good + "-----BEGIN EC PRIVATE KEY-----\nMIGHAgEAMBMG\n-----END EC PRIVATE KEY-----\n", "is a private key"},
	} {
		_, err := ParseKey("k", tc.text)
		if err == nil || !strings.Contains(err.Error(), tc.say) || strings.Contains(err.Error(), "MIGH") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
