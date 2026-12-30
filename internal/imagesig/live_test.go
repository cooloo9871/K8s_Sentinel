package imagesig

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

// TestLive checks images in real registries. It runs only when IMAGESIG_LIVE
// names a file that says which, since it needs registries with images signed
// for it:
//
//	{
//	  "registries": [{"host": "127.0.0.1:5000", "plainHTTP": true, "username": "", "password": "", "caCertFile": ""}],
//	  "keys": {"team-a": "/path/to/team-a.pub"},
//	  "cases": [{"name": "signed with cosign 3", "image": "127.0.0.1:5000/shop/app:v3", "running": "",
//	             "keys": ["team-a"], "status": "signed", "format": "cosign bundle", "code": ""}]
//	}
//
// Each case is checked twice, the second time to see what is kept.
func TestLive(t *testing.T) {
	path := os.Getenv("IMAGESIG_LIVE")
	if path == "" {
		t.Skip("IMAGESIG_LIVE is not set")
	}
	var spec struct {
		Registries []struct {
			Host, Username, Password, CACertFile string
			PlainHTTP, SkipTLSVerify             bool
		}
		Keys  map[string]string
		Cases []struct {
			Name, Image, Running, Status, Format, Code string
			Keys                                       []string
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	var registries []Registry
	for _, r := range spec.Registries {
		reg := Registry{Host: r.Host, PlainHTTP: r.PlainHTTP, Username: r.Username, Password: r.Password, SkipTLSVerify: r.SkipTLSVerify}
		if r.CACertFile != "" {
			ca, err := os.ReadFile(r.CACertFile)
			if err != nil {
				t.Fatal(err)
			}
			reg.CACert = string(ca)
		}
		registries = append(registries, reg)
	}
	keys := map[string]Key{}
	for name, file := range spec.Keys {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ParseKey(name, string(text))
		if err != nil {
			t.Fatalf("key %s %v", name, err)
		}
		keys[name] = k
	}
	c := New(Options{Registries: func() []Registry { return registries }})
	for _, tc := range spec.Cases {
		var ks []Key
		for _, name := range tc.Keys {
			ks = append(ks, keys[name])
		}
		first := c.Check(context.Background(), tc.Image, tc.Running, ks)
		again := c.Check(context.Background(), tc.Image, tc.Running, ks)
		t.Logf("%-44s %-11s requests %d, again %d  %s %s %s %s", tc.Name, first.Status, first.Requests, again.Requests, first.Format, first.Key, first.Code, first.Reason)
		if string(first.Status) != tc.Status || first.Code != tc.Code || (tc.Format != "" && first.Format != tc.Format) {
			t.Errorf("%s: got %s %q %q (%s), want %s %q %q", tc.Name, first.Status, first.Code, first.Format, first.Reason, tc.Status, tc.Code, tc.Format)
		}
		if again.Status != first.Status {
			t.Errorf("%s: the second check says %s (%s), the first %s", tc.Name, again.Status, again.Reason, first.Status)
		}
	}
}
