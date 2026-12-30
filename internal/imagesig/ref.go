// Package imagesig is what Signed Images rules are made of: image names as
// a container runtime reads them, the patterns a policy names images by, and
// the public keys it trusts.
package imagesig

import (
	"errors"
	"regexp"
	"strings"
)

// Ref is an image name taken apart as a container runtime does it.
type Ref struct {
	// Registry is the host as written, lower case, "docker.io" when none was.
	Registry   string
	Repository string
	// Tag is "latest" when the name has neither a tag nor a digest.
	Tag    string
	Digest string
}

var (
	hostRE   = regexp.MustCompile(`^([a-z0-9]([a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:]+\])(:[0-9]{1,5})?$`)
	repoRE   = regexp.MustCompile(`^[a-z0-9]+([._-]+[a-z0-9]+)*(/[a-z0-9]+([._-]+[a-z0-9]+)*)*$`)
	tagRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	digestRE = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// ParseRef reads an image name. What it lets through is put into the path of
// a request to a registry, so it takes only what a registry's names are made
// of: nothing that could become another path, a query or a login.
func ParseRef(image string) (Ref, error) {
	var r Ref
	name := image
	if i := strings.LastIndex(name, "@"); i >= 0 {
		r.Digest = name[i+1:]
		name = name[:i]
		if !digestRE.MatchString(r.Digest) {
			return Ref{}, errors.New("the digest is not sha256: and 64 hexadecimal digits")
		}
	}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		r.Tag = name[i+1:]
		name = name[:i]
		if !tagRE.MatchString(r.Tag) {
			return Ref{}, errors.New("the tag is not one a registry accepts")
		}
	}
	first, rest, hasSlash := strings.Cut(name, "/")
	if hasSlash && (strings.ContainsAny(first, ".:") || first == "localhost") {
		r.Registry, r.Repository = strings.ToLower(first), rest
	} else {
		r.Registry, r.Repository = "docker.io", name
	}
	if r.Registry == "index.docker.io" || r.Registry == "registry-1.docker.io" {
		r.Registry = "docker.io"
	}
	if r.Registry == "docker.io" && !strings.Contains(r.Repository, "/") {
		r.Repository = "library/" + r.Repository
	}
	if !hostRE.MatchString(r.Registry) || len(r.Registry) > 255 {
		return Ref{}, errors.New("the registry is not a host name")
	}
	if !repoRE.MatchString(r.Repository) || len(r.Repository) > 255 {
		return Ref{}, errors.New("the repository is not a name a registry accepts")
	}
	if r.Tag == "" && r.Digest == "" {
		r.Tag = "latest"
	}
	return r, nil
}
