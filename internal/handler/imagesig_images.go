package handler

import (
	"errors"
	"fmt"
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
}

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

	// What the cluster runs, read at most every fifteen seconds: the page
	// asks again every few seconds while answers are coming.
	mu      sync.Mutex
	running []k8s.RunningImage
	readAt  time.Time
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

// imageRows is the lines of a policy for an account: every image that runs in
// the namespaces the policy is for and the account may see. look answers for
// the images the policy names.
//
// problems are what keeps the policy from being what its author wrote: a
// pattern that cannot be read names no image, and a key that cannot be read
// signs none.
func imageRows(policy k8s.ImageSignaturePolicyRecord, sc scope, running []k8s.RunningImage,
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

	rows = []imageRow{}
	var named []imagesig.Image
	seen := map[imagesig.Image]bool{}
	for _, im := range running {
		if !sc.allows(im.Namespace) || !scope(policy.Namespaces).allows(im.Namespace) {
			continue
		}
		row := imageRow{Result: imageNotCovered, Image: im.Image, Digest: im.Digest, Namespace: im.Namespace, Kind: im.Kind, Name: im.Name}
		// A name that cannot be read is still an image, to the pattern that
		// names every image.
		ref, _ := imagesig.ParseRef(im.Image)
		for _, p := range patterns {
			if p.Match(ref) {
				row.Result = imageChecking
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
		if row.Result == imageNotCovered {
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
			if ref, err := imagesig.ParseRef(row.Image); err == nil {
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
	running, err := si.runningImages(r)
	if err != nil {
		http.Error(w, "The cluster's Pods could not be listed: "+err.Error(), http.StatusBadGateway)
		return
	}
	q := r.URL.Query()
	again := q.Get("refresh") == "1"
	asking := 0
	rows, problems := imageRows(policy, sc, running, func(keys []imagesig.Key, images []imagesig.Image) (found map[imagesig.Image]imagesig.Result) {
		found, asking = si.survey.Look(keys, images, again)
		return found
	})

	page := imagesPage{Problems: problems, Namespaces: []string{}, Asking: asking, PageSize: imagePageSize, Rows: []imageRow{}}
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
func (si *signedImages) found(r *http.Request, policy k8s.ImageSignaturePolicyRecord, running []k8s.RunningImage) *imageCounts {
	rows, _ := imageRows(policy, scopeOf(r), running, si.survey.Peek)
	var c imageCounts
	for _, row := range rows {
		c.add(row.Result)
	}
	if c.Signed+c.NotSigned+c.NotChecked == 0 {
		return nil
	}
	return &c
}
