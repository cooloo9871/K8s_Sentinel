package imagesig

import (
	"errors"
	"regexp"
	"strings"
)

// PatternSyntax is what an image pattern may be written as. The resource
// kind and the form hold the same expression, so that all three refuse the
// same text.
const PatternSyntax = `^(\*|([a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?/)?([a-z0-9]+([._-]+[a-z0-9]+)*/)*([a-z0-9]+([._-]+[a-z0-9]+)*|\*))$`

// PatternRule says in one sentence what an image pattern is. It is the
// message wherever one is refused, and the sentence of the documentation.
const PatternRule = "An image is one repository (registry.example.com/team/app) or everything under a path (registry.example.com/team/*); * alone is every image. Lower case, without tag or digest."

var patternRE = regexp.MustCompile(PatternSyntax)

// Pattern is the images a policy names with one line.
type Pattern struct {
	// every is the pattern "*".
	every bool
	// under is a pattern that ends in "/*": everything below name.
	under bool
	// name is the registry and the path, as ParseRef gives them.
	name string
}

// ParsePattern reads a pattern. A name is taken as a container runtime takes
// it: "nginx" is docker.io/library/nginx, and "team/*" is everything under
// docker.io/team.
func ParsePattern(text string) (Pattern, error) {
	if !patternRE.MatchString(text) || len(text) > 512 {
		return Pattern{}, errors.New(PatternRule)
	}
	if text == "*" {
		return Pattern{every: true}, nil
	}
	body, under := strings.CutSuffix(text, "/*")
	first, rest, slash := strings.Cut(body, "/")
	host := strings.ContainsAny(first, ".:") || first == "localhost"
	switch {
	case host && (slash || under):
		if first == "index.docker.io" || first == "registry-1.docker.io" {
			first = "docker.io"
		}
		if !slash {
			return Pattern{under: true, name: first}, nil
		}
		// Docker Hub's own images are in its library, named or not.
		if first == "docker.io" && !under && !strings.Contains(rest, "/") {
			rest = "library/" + rest
		}
		return Pattern{under: under, name: first + "/" + rest}, nil
	case host:
		// A runtime would read this as an image of Docker Hub's library,
		// which is not what a host name is written to mean.
		return Pattern{}, errors.New("To name every image of a registry, write " + text + "/*. " + PatternRule)
	case slash || under:
		return Pattern{under: under, name: "docker.io/" + body}, nil
	}
	return Pattern{name: "docker.io/library/" + body}, nil
}

// Match tells whether the pattern names the image. The tag and the digest
// are not part of a pattern, and nothing matches by being a longer word:
// registry.example.com/team/* is not registry.example.com/team-b/app.
func (p Pattern) Match(r Ref) bool {
	name := r.Registry + "/" + r.Repository
	switch {
	case p.every:
		return true
	case p.under:
		return strings.HasPrefix(name, p.name+"/")
	}
	return name == p.name
}
