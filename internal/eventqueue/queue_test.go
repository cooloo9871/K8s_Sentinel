package eventqueue

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// testQueue is a queue of names that keeps what it gave up. Each takes 100
// bytes, and one that starts with "c" is a critical.
type testQueue struct {
	*Queue[string]
	lost []string
}

func newTestQueue(max int) *testQueue { return &testQueue{Queue: New[string](max)} }

func (q *testQueue) push(names ...string) {
	for _, n := range names {
		q.lost = append(q.lost, q.Push(n, strings.HasPrefix(n, "c"), 100)...)
	}
}

func (q *testQueue) drain() string {
	var out []string
	for {
		n, ok := q.TryPop()
		if !ok {
			return strings.Join(out, " ")
		}
		out = append(out, n)
	}
}

func TestItemsComeOutInTheOrderTheyWentIn(t *testing.T) {
	q := newTestQueue(1000)
	q.push("w0", "c1", "w2", "c3")
	if got := q.drain(); got != "w0 c1 w2 c3" {
		t.Fatalf("came out as %s", got)
	}
}

// When more waits than there is room for, warnings are given up for criticals:
// a new warning is not taken, and a new critical takes the place of the oldest
// warnings waiting. A critical is lost only when nothing but criticals waits.
func TestWhenFullWarningsAreGivenUpAndCriticalsKept(t *testing.T) {
	q := newTestQueue(1000)
	q.push("w0", "w1", "w2", "w3", "w4", "w5", "c6", "c7", "c8", "c9")

	q.push("w10") // no room, and a warning: not taken
	if got := strings.Join(q.lost, " "); got != "w10" {
		t.Fatalf("lost %q, want the warning that arrived", got)
	}
	q.lost = nil

	q.push("c11", "c12") // no room: the oldest warnings make it
	if got := strings.Join(q.lost, " "); got != "w0 w1" {
		t.Fatalf("lost %q, want the two oldest warnings", got)
	}
	q.lost = nil

	q.push("c13", "c14", "c15", "c16") // the last four warnings go
	q.push("c17")                      // nothing but criticals waits: lost
	if got := strings.Join(q.lost, " "); got != "w2 w3 w4 w5 c17" {
		t.Fatalf("lost %q", got)
	}
	if got := q.drain(); got != "c6 c7 c8 c9 c11 c12 c13 c14 c15 c16" {
		t.Fatalf("what waited: %s", got)
	}
}

// What waits is bounded by its size, not its number.
func TestWhatWaitsIsBoundedInBytes(t *testing.T) {
	q := New[int](1000)
	lost := 0
	for i := 0; i < 500; i++ {
		lost += len(q.Push(i, true, 250))
		if q.Bytes() > 1000 {
			t.Fatalf("%d bytes wait, the bound is 1000", q.Bytes())
		}
	}
	if lost != 496 {
		t.Fatalf("%d were given up, want 496", lost)
	}
	for i := 0; i < 4; i++ {
		q.TryPop()
	}
	if _, ok := q.TryPop(); ok || q.Bytes() != 0 {
		t.Fatalf("an emptied queue still holds something: %d bytes", q.Bytes())
	}
}

// A long run through a queue that is never long does not keep what has left
// it: the slice is cut as it is taken from.
func TestWhatHasLeftIsNotKept(t *testing.T) {
	q := New[int](1 << 30)
	for i := 0; i < 100000; i++ {
		q.Push(i, i%2 == 0, 1)
		if i%10 != 0 {
			q.TryPop()
		}
	}
	if n := len(q.criticals.items) + len(q.warnings.items); n > 30000 {
		t.Fatalf("10000 wait and the slices hold %d", n)
	}
	last := -1
	for {
		i, ok := q.TryPop()
		if !ok {
			break
		}
		if i <= last {
			t.Fatalf("%d came out after %d", i, last)
		}
		last = i
	}
}

func TestPopWaitsForAnItemAndForTheContext(t *testing.T) {
	q := New[string](1000)
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan string, 1)
	go func() {
		n, _ := q.Pop(ctx)
		got <- n
	}()
	select {
	case <-got:
		t.Fatal("Pop returned with nothing waiting")
	case <-time.After(20 * time.Millisecond):
	}
	q.Push("c7", true, 100)
	select {
	case n := <-got:
		if n != "c7" {
			t.Fatalf("got %q", n)
		}
	case <-time.After(time.Second):
		t.Fatal("Pop did not return the item pushed")
	}
	// What waits when the context ends is still handed out, and then nothing.
	q.Push("c8", true, 100)
	cancel()
	if n, ok := q.Pop(ctx); !ok || n != "c8" {
		t.Fatalf("after the context ended Pop returned %q, %v", n, ok)
	}
	if _, ok := q.Pop(ctx); ok {
		t.Fatal("Pop returned an item when none waited")
	}
}

// Several push while one pops: every item comes out once.
func TestNothingIsGivenUpWhileThereIsRoom(t *testing.T) {
	q := New[string](16000 * 100)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seen := map[string]int{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for len(seen) < 16000 {
			n, ok := q.Pop(ctx)
			if !ok {
				return
			}
			seen[n]++
		}
	}()
	var wg sync.WaitGroup
	var mu sync.Mutex
	lost := 0
	for p := 0; p < 8; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				if g := q.Push(fmt.Sprintf("%d-%d", p, i), i%2 == 0, 100); len(g) > 0 {
					mu.Lock()
					lost += len(g)
					mu.Unlock()
				}
			}
		}(p)
	}
	wg.Wait()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%d of 16000 came out", len(seen))
	}
	if lost != 0 || len(seen) != 16000 {
		t.Fatalf("%d came out, %d given up", len(seen), lost)
	}
}
