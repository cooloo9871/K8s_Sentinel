package imagesig

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestWhatAnImagePatternMayBe(t *testing.T) {
	for _, ok := range []string{
		"*",
		"nginx", "bitnami/nginx", "registry.example.com/team/app", "registry.example.com:5000/team/app",
		"registry.example.com/team/*", "registry.example.com/a/b/c/*", "registry.example.com/*", "team/*",
		"localhost/app", "10.0.0.5:5000/shop/*", "registry.example.com/my_app.v2-x",
	} {
		if _, err := ParsePattern(ok); err != nil {
			t.Errorf("%q is refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", " ", "  ", "**", "*/*", "*/app", "registry.example.com/*/app", "registry.example.com/team*",
		"registry.example.com/te*am/app", "harbor.example.com*", "*.example.com/app",
		// A tag and a digest are not part of a pattern.
		"nginx:1.27", "registry.example.com/app:v1", "registry.example.com/app@sha256:" + strings.Repeat("a", 64),
		// Only what a registry's names are made of.
		"Registry.example.com/app", "registry.example.com/App", "r/x,y", "r/x\ry", "r/x\u00a0y", "r/x y", "r/x\ny",
		"https://registry.example.com/app", "https://x y", "registry.example.com//app", "registry.example.com/app/",
		"/app", "registry.example.com/../app", "TWFuIGlzIGRpc3Rpbmd1aXNoZWQsIG5vdCBvbmx5IGJ5IGhpcyByZWFzb24sIGJ1dCBieSB0aGlzIHNpbmd1bGFyIHBhc3Npb24=",
		// A host alone would be read as an image of Docker Hub.
		"registry.example.com", "registry.example.com:5000", "localhost",
		strings.Repeat("a/", 300) + "a",
	} {
		if _, err := ParsePattern(bad); err == nil {
			t.Errorf("%q is taken", bad)
		} else if !strings.Contains(err.Error(), PatternRule) {
			t.Errorf("%q: the refusal does not say what a pattern is: %v", bad, err)
		}
	}
	if _, err := ParsePattern("registry.example.com"); !strings.Contains(err.Error(), "write registry.example.com/*") {
		t.Errorf("a host alone: %v", err)
	}
}

func TestWhichImagesAPatternNames(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		pattern string
		yes, no []string
	}{
		{"*", []string{"nginx", "registry.example.com/a/b:1", "10.0.0.5:5000/x" + digest}, nil},
		{"registry.example.com/team/app",
			[]string{"registry.example.com/team/app", "registry.example.com/team/app:1.0", "registry.example.com/team/app" + digest, "registry.example.com/team/app:1.0" + digest},
			[]string{"registry.example.com/team/app2", "registry.example.com/team/app/sub", "registry.example.com/team/ap", "registry.example.com:5000/team/app", "other.example.com/team/app", "team/app"}},
		{"registry.example.com/team/*",
			[]string{"registry.example.com/team/app", "registry.example.com/team/a/b/c:1"},
			// Not by being a longer word, and not the path itself.
			[]string{"registry.example.com/team-evil/x", "registry.example.com/teamx/app", "registry.example.com/team", "registry.example.com/other/team/app", "registry.example.com.evil.io/team/app"}},
		{"harbor.example.com/*",
			[]string{"harbor.example.com/x", "harbor.example.com/a/b"},
			[]string{"harbor.example.com.evil.io/x", "harbor.example.com:8443/x", "evil.io/harbor.example.com/x"}},
		{"registry.example.com:5000/*", []string{"registry.example.com:5000/x"}, []string{"registry.example.com/x", "registry.example.com:50000/x"}},
		// As a container runtime reads a name.
		{"nginx",
			[]string{"nginx", "nginx:1.27", "library/nginx", "docker.io/library/nginx", "index.docker.io/library/nginx:1.27", "docker.io/nginx"},
			[]string{"bitnami/nginx", "registry.example.com/nginx", "registry.example.com/library/nginx", "nginx2"}},
		{"docker.io/library/nginx", []string{"nginx", "docker.io/library/nginx:1"}, []string{"docker.io/bitnami/nginx"}},
		{"docker.io/nginx", []string{"nginx", "docker.io/nginx:1", "docker.io/library/nginx"}, []string{"docker.io/bitnami/nginx"}},
		{"index.docker.io/nginx", []string{"nginx"}, nil},
		{"docker.io/nginx/*", []string{"nginx/unit"}, []string{"nginx"}},
		{"index.docker.io/library/nginx", []string{"nginx"}, nil},
		{"bitnami/*", []string{"bitnami/nginx", "docker.io/bitnami/redis:7"}, []string{"nginx", "registry.example.com/bitnami/nginx", "bitnami2/nginx"}},
		{"docker.io/*", []string{"nginx", "bitnami/nginx"}, []string{"registry.example.com/nginx", "ghcr.io/a/b"}},
		{"library/*", []string{"nginx", "busybox:1"}, []string{"bitnami/nginx"}},
	} {
		p, err := ParsePattern(tc.pattern)
		if err != nil {
			t.Errorf("%s: %v", tc.pattern, err)
			continue
		}
		for _, image := range tc.yes {
			if r, err := ParseRef(image); err != nil || !p.Match(r) {
				t.Errorf("%s does not name %s (%v)", tc.pattern, image, err)
			}
		}
		for _, image := range tc.no {
			if r, err := ParseRef(image); err != nil || p.Match(r) {
				t.Errorf("%s names %s (%v)", tc.pattern, image, err)
			}
		}
	}
}

// The API server refuses what Sentinel refuses: the resource kind holds the
// same expression.
func TestTheResourceKindHoldsTheSameSyntax(t *testing.T) {
	manifest, err := os.ReadFile("../../deploy/sentinel.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), "pattern: '"+PatternSyntax+"'") {
		t.Errorf("deploy/sentinel.yaml does not hold the pattern %s", PatternSyntax)
	}
	// A host alone is refused there as here, "localhost" too, which has no
	// dot to know it by.
	if !strings.Contains(string(manifest), `rule: "self == '*' || self.contains('/') || (!self.contains('.') && self != 'localhost')"`) {
		t.Error("deploy/sentinel.yaml does not refuse a host alone as ParsePattern does")
	}
}

// And the form refuses it before it is sent, with the same sentence.
func TestTheFormHoldsTheSameSyntax(t *testing.T) {
	form, err := os.ReadFile("../../web/src/pages/vapSignedImages.tsx")
	if err != nil {
		t.Fatal(err)
	}
	// A / is escaped in a JavaScript expression, and nothing else differs.
	if want := "IMAGE_PATTERN = /" + strings.ReplaceAll(PatternSyntax, "/", `\/`) + "/\n"; !strings.Contains(string(form), want) {
		t.Errorf("the form does not hold %s", want)
	}
	if want := "IMAGE_RULE = '" + PatternRule + "'\n"; !strings.Contains(string(form), want) {
		t.Errorf("the form does not hold %s", want)
	}
}

// The offline bundle's build (deploy/offline/build.sh) takes every line that
// names an image of a public registry for one the install would still pull,
// and stops. The words of the resource kinds must not read as one.
func TestTheResourceKindsNameNoImageOfAPublicRegistry(t *testing.T) {
	manifest, err := os.ReadFile("../../deploy/sentinel.yaml")
	if err != nil {
		t.Fatal(err)
	}
	public := regexp.MustCompile(`(quay\.io|ghcr\.io|gcr\.io|docker\.io|registry\.k8s\.io|public\.ecr\.aws)/[a-z0-9]`)
	for i, line := range strings.Split(string(manifest), "\n") {
		text := strings.TrimSpace(line)
		if public.MatchString(text) && !strings.HasPrefix(text, "#") && !strings.HasPrefix(text, "description:") && !strings.HasPrefix(text, "image: ghcr.io/cooloo9871/sentinel:") {
			t.Errorf("deploy/sentinel.yaml:%d reads as an image to pull: %s", i+1, text)
		}
	}
}
