package admission

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func refusal(i int) Event {
	return Event{
		ID: fmt.Sprintf("a-%d", i), Time: time.Now().UTC().Format(time.RFC3339Nano), Namespace: "ns",
		Resource: "configmaps", Name: fmt.Sprintf("cm-%d", i), Operation: "create", PolicyName: "p",
		Message: "no", Severity: "critical", Source: "audit",
	}
}

// What sends events on (alerts, syslog) is handed every one. A batch from the
// API server is stored in a moment, and the 64 places the pages' streams have
// left most of it out, without a word.
func TestWhoAsksForEveryEventGetsEveryEvent(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "events.json"))
	t.Cleanup(s.WaitForFlush)
	every, leave := s.SubscribeEvery()
	defer leave()
	page, leavePage := s.Subscribe()
	defer leavePage()

	got := make(chan int)
	go func() {
		n := 0
		for range every {
			time.Sleep(50 * time.Microsecond) // slower than the store
			if n++; n == 2000 {
				got <- n
				return
			}
		}
	}()
	for i := 0; i < 2000; i++ {
		s.Add(refusal(i))
	}
	select {
	case <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("not every one of 2000 events was handed on")
	}
	// A page's stream is not waited for: it has what fitted.
	if len(page) > 64 {
		t.Fatalf("a page's stream holds %d events", len(page))
	}
}

// A subscriber that stops reading and leaves does not hold up the store.
func TestASubscriberThatLeavesDoesNotHoldUpTheStore(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "events.json"))
	t.Cleanup(s.WaitForFlush)
	_, leave := s.SubscribeEvery()

	stored := make(chan struct{})
	go func() {
		for i := 0; i < 400; i++ { // more than a subscriber's 256 places
			s.Add(refusal(i))
		}
		close(stored)
	}()
	time.Sleep(50 * time.Millisecond)
	leave()
	select {
	case <-stored:
	case <-time.After(5 * time.Second):
		t.Fatal("the store still waits for a subscriber that has left")
	}
	if got := len(s.List()); got != 400 {
		t.Fatalf("%d of 400 events stored", got)
	}
}
