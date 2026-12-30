package handler

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/cooloo9871/K8s_Sentinel/internal/imagesig"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// Which of the images a cluster runs are signed as a Signed Images policy
// asks. It only tells: no deployment is looked at, admitted or refused.
//
// A registry is asked only when someone opens a policy's images, and then no
// more often than imagesig.Survey says. The list of policies shows what was
// found the last time, and asks nothing.

// What a line of the page says of an image. The three answers of a check are
// never put together, and neither is an image the policy does not name, or
// one whose answer has not come yet.
const (
	imageSigned     = "signed"
	imageNotSigned  = "not-signed"
	imageNotChecked = "not-checked"
	imageChecking   = "checking"
	imageNotCovered = "not-covered"

	imagePageSize = 100
)

// The order of the page: what a person has to do something about first.
var imageResultOrder = map[string]int{imageNotSigned: 0, imageNotChecked: 1, imageChecking: 2, imageSigned: 3, imageNotCovered: 4}

type imageSurvey interface {
	Look(keys []imagesig.Key, images []imagesig.Image, again bool) (map[imagesig.Image]imagesig.Result, int)
	Peek(keys []imagesig.Key, images []imagesig.Image) map[imagesig.Image]imagesig.Result
	AgainAt(keys []imagesig.Key, images []imagesig.Image) time.Time
}

// What is said of an image no node has pulled, in a registry entered with a
// login. Nothing of the registry is in it.
const notPulled = "No node has pulled this image for the Pod"

type imageRow struct {
	Result string `json:"result"`
	Image  string `json:"image"`
	Digest string `json:"digest"`
	// ByTag says the node reported no digest of this image's repository, so
	// the answer is about what the tag points to now, which may not be what
	// runs.
	ByTag     bool   `json:"byTag,omitempty"`
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	// Key is the key that signed.
	Key string `json:"key,omitempty"`
	// Reason is why the image is not signed or could not be checked.
	Reason string `json:"reason,omitempty"`
	// Registry is the registry to enter under Registries, when that is what
	// the reason asks for.
	Registry  string `json:"registry,omitempty"`
	CheckedAt string `json:"checkedAt,omitempty"`
}

type imageCounts struct {
	Images     int `json:"images"`
	Signed     int `json:"signed"`
	NotSigned  int `json:"notSigned"`
	NotChecked int `json:"notChecked"`
	Checking   int `json:"checking"`
	NotCovered int `json:"notCovered"`
}

func (c *imageCounts) add(result string) {
	c.Images++
	switch result {
	case imageSigned:
		c.Signed++
	case imageNotSigned:
		c.NotSigned++
	case imageNotChecked:
		c.NotChecked++
	case imageChecking:
		c.Checking++
	case imageNotCovered:
		c.NotCovered++
	}
}

type signedImages struct {
	store  *k8s.Store
	survey imageSurvey
	// entered is the registries entered under Registries.
	entered func() []imagesig.Registry

	// What the cluster runs, read at most every fifteen seconds: the page
	// asks again every few seconds while answers are coming.
	mu      sync.Mutex
	running []k8s.RunningImage
	readAt  time.Time
}

// cluster reads what the lines are made from. The bindings and namespaces
// are read each time: someone who has just made a binding looks for it.
func (si *signedImages) cluster(r *http.Request) (cluster, error) {
	running, err := si.runningImages(r)
	if err != nil {
		return cluster{}, err
	}
	c := cluster{running: running}
	if c.bound, c.namespaces, err = si.store.ImageSignatureBindingNamespaces(r.Context()); err != nil {
		return cluster{}, err
	}
	if si.entered != nil {
		c.entered = si.entered()
	}
	return c, nil
}

func (si *signedImages) runningImages(r *http.Request) ([]k8s.RunningImage, error) {
	si.mu.Lock()
	defer si.mu.Unlock()
	if si.running != nil && time.Since(si.readAt) < 15*time.Second {
		return si.running, nil
	}
	running, err := si.store.RunningImages(r.Context())
	if err != nil {
		return nil, err
	}
	if running == nil {
		running = []k8s.RunningImage{}
	}
	si.running, si.readAt = running, time.Now()
	return running, nil
}

// cluster is what the lines of a policy are made from beside the policy: what
// runs, where bindings put each policy, which registries have a login, and
// the cluster's namespaces.
type cluster struct {
	running    []k8s.RunningImage
	bound      map[string]k8s.ImageSignatureBound
	entered    []imagesig.Registry
	namespaces map[string]bool
}

// inside says whether a registry's name is one of the cluster's own, a
// Service's: such a name is not what a person enters under Registries.
func (c cluster) inside(registry string) bool {
	host := registry
	if h, _, err := net.SplitHostPort(registry); err == nil {
		host = h
	}
	if strings.HasSuffix(host, ".svc") || strings.Contains(host, ".svc.") || strings.HasSuffix(host, ".cluster.local") {
		return true
	}
	service, namespace, two := strings.Cut(host, ".")
	return two && service != "" && c.namespaces[namespace]
}

// imageRows is the lines of a policy for an account: every image that runs in
// the namespaces the policy is for and the account may see. Once the policy
// has a binding, those are the namespaces its bindings select and no others:
// the page says where the rule is, not where it could be. look answers for
// the images the policy names.
//
// A registry entered with a login is asked only about a digest a node
// reports for the Pod. An account that may write a Pod could otherwise name
// any image of that registry and read, through the login an Admin entered,
// whether it exists and who signed it; what a node pulled for the Pod, the
// account's namespace was let to pull.
//
// problems are what keeps the policy from being what its author wrote: a
// pattern that cannot be read names no image, a key that cannot be read
// signs none, and a binding whose selector cannot be read is for no
// namespace.
func imageRows(policy k8s.ImageSignaturePolicyRecord, sc scope, c cluster,
	look func([]imagesig.Key, []imagesig.Image) map[imagesig.Image]imagesig.Result) (rows []imageRow, problems []string) {
	var patterns []imagesig.Pattern
	for _, text := range policy.Images {
		p, err := imagesig.ParsePattern(text)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%q names no image: it is not a pattern Sentinel reads.", text))
			continue
		}
		patterns = append(patterns, p)
	}
	if unread := len(policy.Keys) - len(policy.PublicKeys); unread > 0 {
		problems = append(problems, fmt.Sprintf("%d of the %d keys cannot be read as a public key, and no signature is checked against it.", unread, len(policy.Keys)))
	}

	bound, isBound := c.bound[policy.Name]
	for _, name := range bound.Unread {
		problems = append(problems, fmt.Sprintf("The binding %q is for no namespace: its namespace selector cannot be read.", name))
	}

	rows = []imageRow{}
	var named []imagesig.Image
	seen := map[imagesig.Image]bool{}
	for _, im := range c.running {
		if !sc.allows(im.Namespace) || !scope(policy.Namespaces).allows(im.Namespace) {
			continue
		}
		if isBound && !bound.Namespaces[im.Namespace] {
			continue
		}
		row := imageRow{Result: imageNotCovered, Image: im.Image, Digest: im.Digest, Namespace: im.Namespace, Kind: im.Kind, Name: im.Name}
		// A name that cannot be read is still an image, to the pattern that
		// names every image.
		ref, _ := imagesig.ParseRef(im.Image)
		for _, p := range patterns {
			if p.Match(ref) {
				row.Result = imageChecking
				if im.Digest == "" && imagesig.HasLogin(c.entered, ref.Registry) {
					row.Result, row.Reason = imageNotChecked, notPulled
					break
				}
				if key := (imagesig.Image{Name: im.Image, Digest: im.Digest}); !seen[key] {
					seen[key] = true
					named = append(named, key)
				}
				break
			}
		}
		rows = append(rows, row)
	}

	var found map[imagesig.Image]imagesig.Result
	if len(policy.PublicKeys) > 0 && len(named) > 0 {
		found = look(policy.PublicKeys, named)
	}
	for i := range rows {
		row := &rows[i]
		if row.Result != imageChecking {
			continue
		}
		if len(policy.PublicKeys) == 0 {
			row.Result, row.Reason = imageNotChecked, "The policy has no public key that can be read"
			continue
		}
		res, ok := found[imagesig.Image{Name: row.Image, Digest: row.Digest}]
		if !ok {
			continue
		}
		row.Result = string(res.Status)
		row.Key, row.Reason = res.Key, res.Reason
		row.CheckedAt = res.At.UTC().Format(time.RFC3339)
		if row.Digest == "" {
			row.Digest, row.ByTag = res.Digest, true
		}
		if strings.Contains(res.Reason, "under Registries") {
			if ref, err := imagesig.ParseRef(row.Image); err == nil && !c.inside(ref.Registry) {
				row.Registry = ref.Registry
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return imageResultOrder[rows[i].Result] < imageResultOrder[rows[j].Result]
	})
	return rows, problems
}

type imagesPage struct {
	Problems   []string    `json:"problems"`
	Counts     imageCounts `json:"counts"`
	Namespaces []string    `json:"namespaces"`
	// Asking is how many of the policy's images a registry is being asked
	// about now: there is more to come.
	Asking int `json:"asking"`
	// AgainAt is when "check again" will next ask a registry anything; left
	// out when it would now.
	AgainAt string `json:"againAt,omitempty"`
	// Total is how many lines the filter leaves; Rows is one page of them.
	Total    int        `json:"total"`
	Page     int        `json:"page"`
	PageSize int        `json:"pageSize"`
	Rows     []imageRow `json:"rows"`
}

func (si *signedImages) list(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	policy, err := si.store.GetImageSignaturePolicy(r.Context(), name)
	if errors.Is(err, k8s.ErrImageSignatureKinds) {
		imageSigFailed(w, err, 0)
		return
	}
	sc := scopeOf(r)
	if err != nil || !sc.manages(policy.Namespaces) {
		http.Error(w, fmt.Sprintf("Signed Images policy %q not found", name), http.StatusNotFound)
		return
	}
	c, err := si.cluster(r)
	if err != nil {
		http.Error(w, "The cluster could not be read: "+err.Error(), http.StatusBadGateway)
		return
	}
	q := r.URL.Query()
	again := q.Get("refresh") == "1"
	asking := 0
	var againAt time.Time
	rows, problems := imageRows(policy, sc, c, func(keys []imagesig.Key, images []imagesig.Image) (found map[imagesig.Image]imagesig.Result) {
		found, asking = si.survey.Look(keys, images, again)
		againAt = si.survey.AgainAt(keys, images)
		return found
	})

	page := imagesPage{Problems: problems, Namespaces: []string{}, Asking: asking, PageSize: imagePageSize, Rows: []imageRow{}}
	if !againAt.IsZero() {
		page.AgainAt = againAt.UTC().Format(time.RFC3339)
	}
	if page.Problems == nil {
		page.Problems = []string{}
	}
	namespaces := map[string]bool{}
	for _, row := range rows {
		page.Counts.add(row.Result)
		namespaces[row.Namespace] = true
	}
	for ns := range namespaces {
		page.Namespaces = append(page.Namespaces, ns)
	}
	sort.Strings(page.Namespaces)

	text, namespace := strings.ToLower(strings.TrimSpace(q.Get("q"))), q.Get("namespace")
	results := map[string]bool{}
	for _, v := range strings.Split(q.Get("result"), ",") {
		if v != "" {
			results[v] = true
		}
	}
	kept := rows[:0:0]
	for _, row := range rows {
		if namespace != "" && row.Namespace != namespace {
			continue
		}
		if len(results) > 0 && !results[row.Result] {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(row.Image+" "+row.Digest+" "+row.Kind+" "+row.Name), text) {
			continue
		}
		kept = append(kept, row)
	}
	page.Total = len(kept)
	page.Page, _ = strconv.Atoi(q.Get("page"))
	if last := (page.Total + imagePageSize - 1) / imagePageSize; page.Page > last {
		page.Page = last
	}
	if page.Page < 1 {
		page.Page = 1
	}
	if from := (page.Page - 1) * imagePageSize; from < len(kept) {
		page.Rows = kept[from:min(from+imagePageSize, len(kept))]
	}
	writeJSON(w, http.StatusOK, page)
}

// found is what the list of policies says of a policy's images: what was
// found the last time someone opened them. Nothing is asked for it, and a
// policy nobody has looked at since Sentinel started has none.
func (si *signedImages) found(r *http.Request, policy k8s.ImageSignaturePolicyRecord, cl cluster) *imageCounts {
	rows, _ := imageRows(policy, scopeOf(r), cl, si.survey.Peek)
	var c imageCounts
	for _, row := range rows {
		c.add(row.Result)
	}
	if c.Signed+c.NotSigned+c.NotChecked == 0 {
		return nil
	}
	return &c
}
