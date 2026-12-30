package imagesig

import (
	"strings"
	"testing"
)

func TestImageNames(t *testing.T) {
	for _, tc := range []struct {
		image string
		want  Ref
	}{
		{"nginx", Ref{"docker.io", "library/nginx", "latest", ""}},
		{"bitnami/nginx:1.27", Ref{"docker.io", "bitnami/nginx", "1.27", ""}},
		{"index.docker.io/library/nginx", Ref{"docker.io", "library/nginx", "latest", ""}},
		{"docker.io/nginx:1.27", Ref{"docker.io", "library/nginx", "1.27", ""}},
		{"Registry.Example.com:5000/Team/app", Ref{}},
		{"registry.example.com:5000/team/app:v1", Ref{"registry.example.com:5000", "team/app", "v1", ""}},
		{"localhost/app", Ref{"localhost", "app", "latest", ""}},
		{"registry.example.com/a/b/c@sha256:" + strings.Repeat("a", 64), Ref{"registry.example.com", "a/b/c", "", "sha256:" + strings.Repeat("a", 64)}},
		{"registry.example.com/app:v1@sha256:" + strings.Repeat("a", 64), Ref{"registry.example.com", "app", "v1", "sha256:" + strings.Repeat("a", 64)}},
		// What must never become part of a request.
		{"registry.example.com/a/../../v2/_catalog", Ref{}},
		{"registry.example.com/app?x=1", Ref{}},
		{"registry.example.com/app#x", Ref{}},
		{"registry.example.com/app%2f..", Ref{}},
		{"user:password@registry.example.com/app", Ref{}},
		{"registry.example.com/app@sha256:short", Ref{}},
		{"registry.example.com/app@sha512:" + strings.Repeat("a", 128), Ref{}},
		{"registry.example.com//app", Ref{}},
		{"registry.example.com/app:tag with space", Ref{}},
		{"http://registry.example.com/app", Ref{}},
		{"", Ref{}},
	} {
		got, err := ParseRef(tc.image)
		if got != tc.want || (err == nil) != (tc.want != Ref{}) {
			t.Errorf("ParseRef(%q) = %+v, %v; want %+v", tc.image, got, err, tc.want)
		}
	}
}
