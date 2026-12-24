package main

import (
	"context"
	"net"
	"net/http"
	"syscall"
	"testing"
	"time"
)

// listening is a listener with so many places, and the connections it
// accepts as they come.
func listening(t *testing.T, places int) (*fewListener, chan *placedConn, func()) {
	t.Helper()
	ln, err := listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	few := ln.(*fewListener)
	few.places = make(chan struct{}, places)
	accepted := make(chan *placedConn, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c.(*placedConn)
		}
	}()
	dial := func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
	}
	return few, accepted, dial
}

func next(t *testing.T, accepted chan *placedConn, what string) *placedConn {
	t.Helper()
	select {
	case c := <-accepted:
		return c
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: not served", what)
		return nil
	}
}

// since puts back the time a connection has been doing what it does.
func (c *placedConn) ago(d time.Duration) {
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	c.since = time.Now().Add(-d)
}

func (l *fewListener) has(c *placedConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, open := l.open[c]
	return open
}

// Connections that are opened and left idle keep nobody out: with every place
// taken, a new connection is given the place of the one idle longest.
func TestANewConnectionTakesThePlaceOfAnIdleOne(t *testing.T) {
	few, accepted, dial := listening(t, 3)
	dial()
	first := next(t, accepted, "the first")
	dial()
	second := next(t, accepted, "the second")
	// The first has since had a request, and both have waited a while.
	few.state(first, http.StateActive)
	few.state(first, http.StateIdle)
	first.ago(time.Minute)
	second.ago(2 * time.Minute)
	// One that has just been opened: its request is on its way.
	dial()
	fresh := next(t, accepted, "the third")
	dial()
	next(t, accepted, "one more than there are places for").ago(time.Hour)
	if few.has(second) || !few.has(first) || !few.has(fresh) {
		t.Errorf("idle longest, still open: %v; idle, still open: %v; just opened, still open: %v", few.has(second), few.has(first), few.has(fresh))
	}
	for i := 0; i < 20; i++ {
		dial()
		c := next(t, accepted, "one more")
		few.state(c, http.StateActive) // a probe, say
		few.state(c, http.StateIdle)
		c.ago(time.Minute)
	}
	if few.has(first) {
		t.Error("the idle connection is still open")
	}
	first.Close() // closed twice, it gives its place back once
	if n := len(few.places); n > 3 {
		t.Errorf("%d places are taken", n)
	}
}

// What a signed-in account has under way is not closed to make room; what
// has been answered is, and so is a request of nobody's.
func TestWhatIsUnderWayIsNotClosedToMakeRoom(t *testing.T) {
	few, accepted, dial := listening(t, 2)
	var held []*placedConn
	for i := 0; i < 2; i++ {
		dial()
		c := next(t, accepted, "a stream")
		few.state(c, http.StateActive)
		if !c.Serve("viewer") {
			t.Fatal("the account may not have two requests under way")
		}
		held = append(held, c)
	}
	dial()
	select {
	case <-accepted:
		t.Fatal("a connection was served in the place of a request under way")
	case <-time.After(300 * time.Millisecond):
	}
	// One of them is answered, and stays open: it is closed for the next.
	held[0].does(answered)
	nobodys := next(t, accepted, "after one was answered")
	if few.has(held[0]) || !few.has(held[1]) {
		t.Errorf("answered and still open: %v; under way and still open: %v", few.has(held[0]), few.has(held[1]))
	}
	// A request that is nobody's, under way: it makes room too.
	few.state(nobodys, http.StateActive)
	dial()
	next(t, accepted, "in the place of a request of nobody's")
	if few.has(nobodys) || !few.has(held[1]) {
		t.Errorf("nobody's request still open: %v; the account's: %v", few.has(nobodys), few.has(held[1]))
	}
}

// One account has so many requests under way at once, streams included.
func TestAnAccountHasSoManyRequestsUnderWay(t *testing.T) {
	few, accepted, dial := listening(t, maxPerAccount+8)
	var conns []*placedConn
	for i := 0; i < maxPerAccount+2; i++ {
		dial()
		c := next(t, accepted, "a connection")
		few.state(c, http.StateActive)
		conns = append(conns, c)
	}
	for i, c := range conns {
		if got, want := c.Serve("viewer"), i < maxPerAccount; got != want {
			t.Fatalf("request %d of the account: under way %v, want %v", i+1, got, want)
		}
	}
	if !conns[maxPerAccount].Serve("another") {
		t.Error("another account is refused for the first one's requests")
	}
	// One is done, and its connection kept: the account may have another.
	few.state(conns[0], http.StateIdle)
	if !conns[maxPerAccount+1].Serve("viewer") {
		t.Error("the account is refused with one fewer under way")
	}
	// One is closed while under way.
	conns[1].Close()
	few.state(conns[0], http.StateActive)
	if !conns[0].Serve("viewer") {
		t.Error("the account is refused after a connection closed")
	}
	if n := few.serving["viewer"]; n != maxPerAccount {
		t.Errorf("%d are counted as under way for the account", n)
	}
}

// Whoever keeps every place just used does not get a sign-in or a page load
// closed for the next connection: the oldest of their own is. A request of
// nobody's that has been under way for long goes before those.
func TestARequestOfNobodyIsClosedLast(t *testing.T) {
	few, accepted, dial := listening(t, 4)
	var used []*placedConn
	for i := 0; i < 2; i++ {
		dial()
		c := next(t, accepted, "a connection that is kept just used")
		few.state(c, http.StateActive)
		few.state(c, http.StateIdle)
		used = append(used, c)
	}
	used[0].ago(500 * time.Millisecond)
	dial()
	signIn := next(t, accepted, "a sign-in")
	few.state(signIn, http.StateActive)
	dial()
	page := next(t, accepted, "a page that is loaded slowly")
	few.state(page, http.StateActive)
	page.ago(time.Minute)
	// The API server's, under way for as long: it is somebody's.
	dial()
	api := next(t, accepted, "the API server's")
	few.state(api, http.StateActive)
	api.Serve("\x00kube-apiserver")
	api.ago(time.Minute)
	if few.has(used[0]) || !few.has(used[1]) || !few.has(signIn) || !few.has(page) {
		t.Fatalf("the older of the just used, still open: %v; the newer: %v; the sign-in: %v; the page: %v", few.has(used[0]), few.has(used[1]), few.has(signIn), few.has(page))
	}
	// With nothing else left to close, the oldest request of nobody goes.
	for i := 0; i < 2; i++ {
		dial()
		mine := next(t, accepted, "one more")
		few.state(mine, http.StateActive)
		mine.Serve("someone")
	}
	if few.has(used[1]) || few.has(page) || !few.has(signIn) || !few.has(api) {
		t.Errorf("just used, still open: %v; the page: %v; the sign-in: %v; the API server's: %v", few.has(used[1]), few.has(page), few.has(signIn), few.has(api))
	}
}

// Event streams have a share of the places and no more.
func TestStreamsLeavePlacesForRequests(t *testing.T) {
	few, accepted, dial := listening(t, 8)
	few.streams = maxStreams - 1
	dial()
	a := next(t, accepted, "a stream")
	few.state(a, http.StateActive)
	dial()
	b := next(t, accepted, "another")
	few.state(b, http.StateActive)
	if !a.Stream() || !a.Stream() || b.Stream() {
		t.Fatalf("%d streams are counted, of %d at most", few.streams, maxStreams)
	}
	// The first ends, and its connection is kept: there may be another.
	few.state(a, http.StateIdle)
	if !b.Stream() {
		t.Error("a stream is refused with one fewer open")
	}
	b.Close()
	if few.streams != maxStreams-1 {
		t.Errorf("%d streams are counted after both ended", few.streams)
	}
	if maxStreams >= maxConnections-100 {
		t.Errorf("streams may have %d of %d places", maxStreams, maxConnections)
	}
}

// The runtime is told to leave the kernel what it keeps of the connections.
func TestTheRuntimeLeavesRoomForTheConnections(t *testing.T) {
	const limit = 256 << 20
	kernel := int64(maxConnections * 2 * (receiveBuffer + sendBuffer))
	if got := runtimeShare(limit); got+kernel > limit || got < limit/2 {
		t.Errorf("of %d the runtime is told %d, with %d kept by the kernel", limit, got, kernel)
	}
	if got := runtimeShare(16 << 20); got <= 0 {
		t.Errorf("of a small limit the runtime is told %d", got)
	}
}

// The eighth review. Sixteen accounts with sixty-four requests under way each
// had every place, and none of those is closed to make room: nobody could
// sign in, the probes were not answered, and an administrator could not get
// in to remove the accounts.
func TestOrdinaryAccountsLeavePlacesForAnAdministrator(t *testing.T) {
	few, accepted, dial := listening(t, 8)
	few.ordinary = maxOrdinary - 1
	dial()
	a := next(t, accepted, "a request")
	few.state(a, http.StateActive)
	dial()
	b := next(t, accepted, "another")
	few.state(b, http.StateActive)
	if !a.Ordinary() || !a.Ordinary() || b.Ordinary() {
		t.Fatalf("%d are counted, of %d at most", few.ordinary, maxOrdinary)
	}
	// The one refused is the first to go when a place is wanted.
	if few.mu.Lock(); b.doing != refused {
		t.Errorf("the refused connection is doing %d", b.doing)
	}
	few.mu.Unlock()
	few.state(b, http.StateActive)
	// An administrator's is not one of them.
	if !b.Serve("root") {
		t.Error("an administrator is refused for what the others have under way")
	}
	// The first is done, and its connection kept: there may be another.
	few.state(a, http.StateIdle)
	if !b.Ordinary() {
		t.Error("a request is refused with one fewer under way")
	}
	b.Close()
	if few.ordinary != maxOrdinary-1 {
		t.Errorf("%d are counted after both ended", few.ordinary)
	}
	if maxOrdinary >= maxConnections-100 || maxOrdinary <= maxStreams {
		t.Errorf("ordinary accounts may have %d of %d places, streams %d", maxOrdinary, maxConnections, maxStreams)
	}
}

// Of two connections that are both in use, the one that has had a request is
// closed before the one that has had none read yet: on a busy server that one
// is somebody who just arrived, a health probe as likely as not.
func TestAConnectionThatJustArrivedOutlastsOneJustUsed(t *testing.T) {
	few, accepted, dial := listening(t, 2)
	dial()
	arrived := next(t, accepted, "a connection that just arrived")
	arrived.ago(500 * time.Millisecond)
	dial()
	used := next(t, accepted, "a connection that is asked on again and again")
	few.state(used, http.StateActive)
	few.state(used, http.StateIdle)
	dial()
	next(t, accepted, "one more")
	if few.has(used) || !few.has(arrived) {
		t.Errorf("just used, still open: %v; just arrived: %v", few.has(used), few.has(arrived))
	}
}

// A follow-up of the eighth review. A few hundred connections that asked for
// the page's script and read nothing were all the memory the Pod may have:
// the kernel kept megabytes of the answer for each.
func TestAnAnswerNobodyReadsIsBoundedAndGivenUp(t *testing.T) {
	old := unread
	unread = 300 * time.Millisecond
	t.Cleanup(func() { unread = old })
	_, accepted, dial := listening(t, 4)
	dial()
	c := next(t, accepted, "the connection")
	raw, err := c.Conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var kept int
	_ = raw.Control(func(fd uintptr) { kept, _ = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF) })
	if kept > 2*sendBuffer {
		t.Errorf("the kernel keeps up to %d bytes of an answer, not %d", kept, 2*sendBuffer)
	}
	// Nobody reads: what fits in the buffers is taken, and then the write
	// waits no longer than it is given.
	began, sent := time.Now(), 0
	for {
		n, err := c.Write(make([]byte, 64<<10))
		if sent += n; err != nil {
			break
		}
		if time.Since(began) > 10*time.Second {
			t.Fatalf("%d bytes written to a connection nobody reads, and still writing", sent)
		}
	}
	// A handler that sets a time of its own keeps it.
	dial()
	c = next(t, accepted, "another connection")
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	began = time.Now()
	for {
		if _, err := c.Write(make([]byte, 64<<10)); err != nil {
			break
		}
	}
	if took := time.Since(began); took < time.Second {
		t.Errorf("a write with a time of its own was given up after %v", took)
	}
}
