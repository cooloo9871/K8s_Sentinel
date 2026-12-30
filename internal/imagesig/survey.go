package imagesig

import (
	"context"
	"sync"
	"time"
)

// How long an answer is shown before its registry is asked again when
// someone looks, and how soon "check again" may ask.
const (
	surveySigned     = signedFor
	surveyNotSigned  = time.Hour
	surveyNotChecked = 10 * time.Minute
	surveyAgain      = 30 * time.Second
	surveyWorkers    = 4
)

// Image is an image as a cluster runs it: the name a Pod has, and the digest
// its node reports, "" while there is none.
type Image struct {
	Name   string
	Digest string
}

// Survey is what is known of the images someone looked at. Looking never
// waits for a registry: it answers with what is known and asks about the rest
// behind it.
//
// Nothing is asked unless someone looks. An image that is looked at all day
// costs its registry one check a day while it is signed, one an hour while it
// is not, one every ten minutes while it cannot be checked; and "check
// again", however often it is pressed, one every thirty seconds for an image
// that is not signed or could not be checked, none for one that is signed.
type Survey struct {
	check func(ctx context.Context, image, running string, keys []Key) Result
	now   func() time.Time
	max   int

	mu     sync.Mutex
	kept   map[string]Result
	asking map[string]bool
}

func NewSurvey(c *Checker) *Survey {
	return &Survey{check: c.Check, now: time.Now, max: maxCached, kept: map[string]Result{}, asking: map[string]bool{}}
}

func surveyKey(keys string, im Image) string { return keys + "|" + im.Name + "|" + im.Digest }

// Peek returns what is known of the images for these keys, and asks nothing.
func (s *Survey) Peek(keys []Key, images []Image) map[Image]Result {
	id := keysID(keys)
	found := map[Image]Result{}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, im := range images {
		if r, ok := s.kept[surveyKey(id, im)]; ok {
			found[im] = r
		}
	}
	return found
}

// Look returns what is known of the images for these keys, and how many of
// them are being asked about now. again is "check again".
func (s *Survey) Look(keys []Key, images []Image, again bool) (map[Image]Result, int) {
	id := keysID(keys)
	now := s.now()
	found := map[Image]Result{}
	var todo []Image
	asking := 0

	s.mu.Lock()
	for _, im := range images {
		k := surveyKey(id, im)
		r, known := s.kept[k]
		if known {
			found[im] = r
		}
		if s.asking[k] {
			asking++
			continue
		}
		if known && !due(r, now, again) {
			continue
		}
		s.asking[k] = true
		asking++
		todo = append(todo, im)
	}
	s.mu.Unlock()

	if len(todo) > 0 {
		go s.ask(id, keys, todo)
	}
	return found, asking
}

// AgainAt is when "check again" will next ask a registry about one of the
// images: the zero time when it would now, or when nothing is known of them.
func (s *Survey) AgainAt(keys []Key, images []Image) time.Time {
	id := keysID(keys)
	now := s.now()
	var at time.Time
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, im := range images {
		k := surveyKey(id, im)
		r, known := s.kept[k]
		if s.asking[k] {
			continue
		}
		if !known || due(r, now, true) {
			return time.Time{}
		}
		wait := surveyAgain
		if r.Status == Signed {
			wait = surveySigned
		}
		if next := r.At.Add(wait); at.IsZero() || next.Before(at) {
			at = next
		}
	}
	return at
}

func due(r Result, now time.Time, again bool) bool {
	age := now.Sub(r.At)
	switch {
	case r.Status == Signed:
		return age >= surveySigned
	case again:
		// What cost no registry anything (it was not entered, its name is
		// not known) may be tried again at once: perhaps it is entered now.
		return age >= surveyAgain || r.Status == NotChecked && r.Requests == 0
	case r.Status == NotSigned:
		return age >= surveyNotSigned
	}
	return age >= surveyNotChecked
}

func (s *Survey) ask(id string, keys []Key, todo []Image) {
	next := make(chan Image)
	var wg sync.WaitGroup
	for i := 0; i < surveyWorkers && i < len(todo); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for im := range next {
				// Each check has its own bounds; see Checker.
				r := s.check(context.Background(), im.Name, im.Digest, keys)
				s.mu.Lock()
				k := surveyKey(id, im)
				s.kept[k] = r
				delete(s.asking, k)
				s.trim()
				s.mu.Unlock()
			}
		}()
	}
	for _, im := range todo {
		next <- im
	}
	close(next)
	wg.Wait()
}

// trim drops the oldest answers beyond the bound.
func (s *Survey) trim() {
	for len(s.kept) > s.max {
		oldest := ""
		for k, r := range s.kept {
			if oldest == "" || r.At.Before(s.kept[oldest].At) {
				oldest = k
			}
		}
		delete(s.kept, oldest)
	}
}
