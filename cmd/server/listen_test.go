package main

import (
	"context"
	"net"
	"testing"
	"time"
)

// No more connections are served at once than there are places for; the next
// is served when one closes.
func TestConnectionsAreServedAFewAtATime(t *testing.T) {
	ln, err := listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	few := ln.(*fewListener)
	few.places = make(chan struct{}, 2)
	accepted := make(chan net.Conn, 3)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	dial()
	dial()
	first, second := <-accepted, <-accepted
	dial()
	select {
	case <-accepted:
		t.Fatal("a third connection was served while two were open")
	case <-time.After(200 * time.Millisecond):
	}
	first.Close()
	first.Close() // closed twice, it gives its place back once
	select {
	case third := <-accepted:
		third.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the third was not served once one had closed")
	}
	second.Close()
	if len(few.places) > 1 {
		t.Errorf("%d places are taken with no connection open", len(few.places))
	}
}

// The runtime is told to leave the kernel what it keeps of the connections.
func TestTheRuntimeLeavesRoomForTheConnections(t *testing.T) {
	const limit = 256 << 20
	kernel := int64(maxConnections * 2 * receiveBuffer)
	if got := runtimeShare(limit); got+kernel > limit || got < limit/2 {
		t.Errorf("of %d the runtime is told %d, with %d kept by the kernel", limit, got, kernel)
	}
	if got := runtimeShare(16 << 20); got <= 0 {
		t.Errorf("of a small limit the runtime is told %d", got)
	}
}
