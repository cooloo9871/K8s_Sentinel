package delivery

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"
)

type sent struct {
	mu   sync.Mutex
	got  map[string][]int
	hold map[string]chan struct{} // a destination that does not answer until this closes
}

func (s *sent) send(_ context.Context, dest string, n int) {
	s.mu.Lock()
	hold := s.hold[dest]
	s.mu.Unlock()
	if hold != nil {
		<-hold
	}
	s.mu.Lock()
	s.got[dest] = append(s.got[dest], n)
	s.mu.Unlock()
}

func (s *sent) count(dest string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got[dest])
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited 5s for %s", what)
		}
	}
}

// Each destination is sent its messages one at a time, in the order they were
// put, whatever the others are doing.
func TestEachDestinationIsSentItsMessagesInOrder(t *testing.T) {
	s := &sent{got: map[string][]int{}}
	o := NewOutbox(1<<20, s.send)
	o.Start(context.Background())
	for i := 0; i < 2200; i++ {
		o.Put(fmt.Sprintf("dest-%d", i%3), i, true, 100)
	}
	waitFor(t, "2200 messages", func() bool { return s.count("dest-0")+s.count("dest-1")+s.count("dest-2") == 2200 })
	for dest, got := range s.got {
		for i := 1; i < len(got); i++ {
			if got[i] <= got[i-1] {
				t.Fatalf("%s was sent %d after %d", dest, got[i], got[i-1])
			}
		}
	}
}

// A destination that does not answer holds up its own messages and nobody
// else's, and what waits for it is bounded: warnings are given up first.
func TestADestinationThatDoesNotAnswerHoldsUpOnlyItself(t *testing.T) {
	stuck := make(chan struct{})
	s := &sent{got: map[string][]int{}, hold: map[string]chan struct{}{"stuck": stuck}}
	o := NewOutbox(1000, s.send)
	o.Start(context.Background())

	before := runtime.NumGoroutine()
	var givenUp []int
	for i := 0; i < 500; i++ {
		givenUp = append(givenUp, o.Put("stuck", i, i%2 == 0, 100)...)
		o.Put("fine", i, false, 100)
		waitFor(t, "the destination that answers", func() bool { return s.count("fine") == i+1 })
	}
	if n := runtime.NumGoroutine() - before; n > 3 {
		t.Fatalf("%d goroutines wait on a destination that does not answer", n)
	}
	// One is being sent and 1000 bytes wait: of 500 put, 489 were given up,
	// and what still waits is criticals (the even numbers).
	if len(givenUp) != 489 {
		t.Fatalf("%d given up, want 489", len(givenUp))
	}
	close(stuck)
	waitFor(t, "what waited for the stuck destination", func() bool { return s.count("stuck") == 11 })
	for _, n := range s.got["stuck"][1:] {
		if n%2 != 0 {
			t.Fatalf("a warning (%d) waited while criticals were given up: %v", n, s.got["stuck"])
		}
	}
}

// What is put before Start waits for it, and nothing is sent after the
// context has ended.
func TestNothingIsSentBeforeStartOrAfterTheEnd(t *testing.T) {
	s := &sent{got: map[string][]int{}}
	o := NewOutbox(1<<20, s.send)
	o.Put("d", 1, true, 100)
	time.Sleep(20 * time.Millisecond)
	if s.count("d") != 0 {
		t.Fatal("sent before Start")
	}
	ctx, cancel := context.WithCancel(context.Background())
	o.Start(ctx)
	waitFor(t, "the message put before Start", func() bool { return s.count("d") == 1 })
	cancel()
	o.Put("d", 2, true, 100)
	time.Sleep(20 * time.Millisecond)
	if s.count("d") != 1 {
		t.Fatal("sent after the context ended")
	}
}
