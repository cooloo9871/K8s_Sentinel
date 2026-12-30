package imagesig

import (
	"context"
	"sync"
	"testing"
	"time"
)

// A registry as the survey sees it: how often each image was asked about, and
// what is answered.
type asked struct {
	mu      sync.Mutex
	count   map[string]int
	answers map[string]Status
	clock   *time.Time
	gate    chan struct{}
}

func (a *asked) check(_ context.Context, image, _ string, _ []Key) Result {
	if a.gate != nil {
		<-a.gate
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.count[image]++
	return Result{Status: a.answers[image], At: *a.clock}
}

func (a *asked) times(image string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.count[image]
}

func surveyOf(answers map[string]Status) (*Survey, *asked, *time.Time) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	a := &asked{count: map[string]int{}, answers: answers, clock: &now}
	s := &Survey{check: a.check, max: 100, now: func() time.Time { return now }, kept: map[string]Result{}, asking: map[string]bool{}}
	return s, a, &now
}

func (s *Survey) settle(t *testing.T) {
	t.Helper()
	for i := 0; i < 2000; i++ {
		s.mu.Lock()
		n := len(s.asking)
		s.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the survey did not finish")
}

var surveyKeys = []Key{{Name: "k", Fingerprint: "SHA256:aa"}}

func TestLookingDoesNotWaitForARegistry(t *testing.T) {
	s, a, _ := surveyOf(map[string]Status{"r.example.com/a": Signed})
	a.gate = make(chan struct{})
	images := []Image{{Name: "r.example.com/a"}}

	found, asking := s.Look(surveyKeys, images, false)
	if len(found) != 0 || asking != 1 {
		t.Fatalf("before the registry answered: %v, asking %d", found, asking)
	}
	// Looking again while it is being asked does not ask twice.
	s.Look(surveyKeys, images, false)
	s.Look(surveyKeys, images, true)
	close(a.gate)
	s.settle(t)
	found, asking = s.Look(surveyKeys, images, false)
	if found[images[0]].Status != Signed || asking != 0 || a.times("r.example.com/a") != 1 {
		t.Errorf("after: %v, asking %d, asked %d times", found, asking, a.times("r.example.com/a"))
	}
}

func TestPeekingAsksNothing(t *testing.T) {
	s, a, _ := surveyOf(map[string]Status{"r.example.com/a": NotSigned})
	images := []Image{{Name: "r.example.com/a"}}
	if found := s.Peek(surveyKeys, images); len(found) != 0 {
		t.Errorf("peek: %v", found)
	}
	s.settle(t)
	if a.times("r.example.com/a") != 0 {
		t.Error("a peek asked the registry")
	}
	s.Look(surveyKeys, images, false)
	s.settle(t)
	if found := s.Peek(surveyKeys, images); found[images[0]].Status != NotSigned {
		t.Errorf("peek after a look: %v", found)
	}
}

// How often a registry is asked about an image someone keeps looking at.
func TestHowOftenAnImageIsAskedAbout(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status Status
		after  time.Duration
		again  bool
		want   int
	}{
		{"signed, an hour later", Signed, time.Hour, false, 1},
		{"signed, a day later", Signed, 24 * time.Hour, false, 2},
		{"signed, check again", Signed, time.Hour, true, 1},
		{"not signed, a minute later", NotSigned, time.Minute, false, 1},
		{"not signed, an hour later", NotSigned, time.Hour, false, 2},
		{"not signed, check again", NotSigned, time.Minute, true, 2},
		{"not signed, check again at once", NotSigned, 10 * time.Second, true, 1},
		{"not checked, a minute later", NotChecked, time.Minute, false, 1},
		{"not checked, ten minutes later", NotChecked, 10 * time.Minute, false, 2},
		{"not checked, check again", NotChecked, time.Minute, true, 2},
		{"not checked, check again at once", NotChecked, 10 * time.Second, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, a, now := surveyOf(map[string]Status{"r.example.com/a": tc.status})
			images := []Image{{Name: "r.example.com/a"}}
			s.Look(surveyKeys, images, false)
			s.settle(t)
			*now = now.Add(tc.after)
			// However often the page is opened or the button pressed.
			for i := 0; i < 20; i++ {
				s.Look(surveyKeys, images, tc.again)
				s.settle(t)
			}
			if got := a.times("r.example.com/a"); got != tc.want {
				t.Errorf("asked %d times, want %d", got, tc.want)
			}
		})
	}
}

func TestAnAnswerIsForItsKeys(t *testing.T) {
	s, a, _ := surveyOf(map[string]Status{"r.example.com/a": Signed})
	images := []Image{{Name: "r.example.com/a"}}
	s.Look(surveyKeys, images, false)
	s.settle(t)
	other := []Key{{Name: "k", Fingerprint: "SHA256:bb"}}
	if found := s.Peek(other, images); len(found) != 0 {
		t.Errorf("another policy's keys are answered from this one's: %v", found)
	}
	// And for the digest that runs, not the name alone.
	if found := s.Peek(surveyKeys, []Image{{Name: "r.example.com/a", Digest: "sha256:1"}}); len(found) != 0 {
		t.Errorf("another digest is answered from this one's: %v", found)
	}
	if a.times("r.example.com/a") != 1 {
		t.Error("asked more than once")
	}
}

func TestNoMoreIsKeptThanTheBound(t *testing.T) {
	s, _, now := surveyOf(nil)
	s.max = 3
	for i, name := range []string{"a", "b", "c", "d", "e"} {
		*now = now.Add(time.Duration(i) * time.Second)
		s.Look(surveyKeys, []Image{{Name: "r.example.com/" + name}}, false)
		s.settle(t)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.kept) != 3 {
		t.Errorf("%d kept", len(s.kept))
	}
	if _, ok := s.kept[surveyKey(keysID(surveyKeys), Image{Name: "r.example.com/e"})]; !ok {
		t.Error("the newest answer was the one dropped")
	}
}
