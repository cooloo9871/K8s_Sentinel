package registry

import (
	"net/url"
	"sort"

	"github.com/cooloo9871/K8s_Sentinel/internal/imagesig"
)

// ImageSignatureRegistries is the registries as the check of image
// signatures is given them: where each is, how to log in, and what to trust.
// Of two entries for one host, the one with a login comes first and is the
// one used.
func (s *Store) ImageSignatureRegistries() []imagesig.Registry {
	list := s.List()
	sort.SliceStable(list, func(i, j int) bool { return list[i].Username != "" && list[j].Username == "" })
	out := make([]imagesig.Registry, 0, len(list))
	for _, c := range list {
		u, err := url.Parse(c.URL)
		if err != nil || u.Host == "" {
			continue
		}
		out = append(out, imagesig.Registry{
			Host:          u.Host,
			PlainHTTP:     u.Scheme == "http",
			Username:      c.Username,
			Password:      c.Password,
			CACert:        c.CACert,
			SkipTLSVerify: c.SkipTLSVerify,
		})
	}
	return out
}
