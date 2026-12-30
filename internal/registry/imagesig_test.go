package registry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/imagesig"
)

func TestRegistriesAsTheCheckOfSignaturesIsGivenThem(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "registries.json"))
	s.Create(Config{ID: "1", Name: "a anonymous", URL: "https://harbor.example.com:8443"})
	s.Create(Config{ID: "2", Name: "b with a login", URL: "https://harbor.example.com:8443", Username: "robot", Password: "s3cret", CACert: "PEM\n"})
	s.Create(Config{ID: "3", Name: "c plain", URL: "http://10.0.0.5:5000", SkipTLSVerify: true})
	want := []imagesig.Registry{
		{Host: "harbor.example.com:8443", Username: "robot", Password: "s3cret", CACert: "PEM\n"},
		{Host: "harbor.example.com:8443"},
		{Host: "10.0.0.5:5000", PlainHTTP: true, SkipTLSVerify: true},
	}
	if got := s.ImageSignatureRegistries(); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// A registry at a private address, with a login, is reached and logged in to
// once it is entered, and not before.
func TestAnEnteredRegistryIsWhatTheCheckOfSignaturesLogsInTo(t *testing.T) {
	var loggedIn int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "robot" || p != "s3cret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		loggedIn++
		http.NotFound(w, r)
	}))
	defer srv.Close()
	s := NewStore(filepath.Join(t.TempDir(), "registries.json"))
	c := imagesig.New(imagesig.Options{Registries: s.ImageSignatureRegistries})
	key, err := imagesig.ParseKey("team-a", "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHXdyCu8aNHyNIR1e3484y/0cFQsO\nAE3CBKGKfFgwsIwTF2rRA9azzQolfhtQSTA8Cjua1DulwE6L6aKmLl7pgg==\n-----END PUBLIC KEY-----\n")
	if err != nil {
		t.Fatal(err)
	}
	image := strings.TrimPrefix(srv.URL, "http://") + "/shop/app:v1"

	if got := c.Check(context.Background(), image, "", []imagesig.Key{key}); got.Code != imagesig.CodeAddress || loggedIn != 0 {
		t.Errorf("before it is entered: %+v", got)
	}
	s.Create(Config{ID: "1", Name: "lab", URL: srv.URL, Username: "robot", Password: "s3cret"})
	if got := c.Check(context.Background(), image, "", []imagesig.Key{key}); got.Code != imagesig.CodeNotFound || loggedIn == 0 {
		t.Errorf("once entered: %+v, logged in %d times", got, loggedIn)
	}
	// And a changed entry is used at the next check.
	cfg, _ := s.Get("1")
	cfg.Password = "other"
	s.Update(cfg)
	if got := c.Check(context.Background(), image, "", []imagesig.Key{key}); got.Code != imagesig.CodeCredentials {
		t.Errorf("with the password changed: %+v", got)
	}
}
