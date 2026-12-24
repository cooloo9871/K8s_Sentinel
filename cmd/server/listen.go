package main

import (
	"context"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cooloo9871/K8s_Sentinel/internal/handler"
)

// What Sentinel holds for a connection is counted against the Pod's memory
// whether or not the connection is anybody's: what it has sent and nobody has
// read yet is the kernel's to keep, and the connection itself costs some tens
// of kilobytes here. A request that is refused is not read (see
// handler.auditMiddleware), and its connection stays open half a second more
// so that the answer arrives. So whoever sent long requests on many
// connections, signed in or not, had the kernel's default for each (128 KB,
// growing to megabytes once a body is read) and, with enough of them, all
// the memory the Pod may have. These two bound it: what is in transit at any
// moment is at most receiveBuffer, as the kernel counts it, for each of at
// most maxConnections.
const (
	// The kernel keeps twice this for a connection, and about half of what it
	// keeps is the window a sender sees. Nothing Sentinel is sent in ordinary
	// use is longer than one window; a manifest of two megabytes takes some
	// hundred and thirty round trips, where it took a handful.
	receiveBuffer = 16 << 10
	// The same for what Sentinel has sent and the other side has not read:
	// an answer that nobody reads is the kernel's to keep too, megabytes of
	// it for each connection while the buffer is left to grow, and a few
	// hundred connections that asked for the page's script and read nothing
	// were all the memory the Pod may have. The kernel keeps twice this, so
	// every connection together has at most 64 MiB waiting to be read. Only
	// so much is on its way at a time: the page's script, 340 KB, takes ten
	// round trips, a second on a link of 100 ms.
	sendBuffer = 32 << 10
	// A browser holds a few connections for a signed-in user, the streams of
	// the page it shows among them. When this many are open and another
	// arrives, one that nobody is waiting on is closed for it: see makeRoom.
	maxConnections = 1024
	// How many of them one account may have a request under way on at once,
	// the streams of its pages included. Those are never closed to make room,
	// so this is what one account can keep from everybody else.
	maxPerAccount = 64
	// How long a connection whose request has been answered is left alone
	// before it may be closed to make room: the answer is on its way.
	answering = 100 * time.Millisecond
	// How long a connection that waits for a request counts as in use: just
	// opened, or just done with one.
	inUse = time.Second
	// How many of the places event streams may have. A stream is a request
	// that stays under way, and is never closed to make room: the rest of the
	// places are for requests that end, the health probes among them.
	maxStreams = maxConnections * 3 / 4
	// How many of the places the requests of accounts that do not administer
	// the cluster may have under way, their streams included. Those are never
	// closed to make room either, and sixteen such accounts could have every
	// place between them. The rest stay for the health probes, for signing
	// in and for an administrator, who can remove the accounts. It is above
	// maxStreams, so that with every stream open these accounts still have
	// places for requests that end.
	maxOrdinary = maxConnections * 7 / 8
)

// How long a write may wait for the other side to read. A reader that
// takes nothing for this long is gone, or was never going to read: its
// connection is closed, and its place is free. It is counted for each
// write, so an answer of any length gets through to a slow reader.
var unread = 30 * time.Second

func listen(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var failed error
		if err := c.Control(func(fd uintptr) {
			// Set on the listening socket, it is what every connection
			// accepted from it starts with and stays at.
			failed = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, receiveBuffer)
			if failed == nil {
				failed = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, sendBuffer)
			}
		}); err != nil {
			return err
		}
		return failed
	}}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &fewListener{Listener: ln, places: make(chan struct{}, maxConnections), open: map[*placedConn]struct{}{}, serving: map[string]int{}}, nil
}

// fewListener has so many places for connections. With all of them taken, a
// new connection is given the place of one that can be closed without loss;
// only when there is none does it wait, unread, for one to close. So connections that are opened and left idle, by anyone and however
// many, keep nobody out: each new one takes the place of the oldest of them.
type fewListener struct {
	net.Listener
	places chan struct{}

	mu   sync.Mutex
	open map[*placedConn]struct{}
	// How many connections each account has a request under way on.
	serving map[string]int
	// How many have an event stream under way.
	streams int
	// How many have a request under way of an account that does not
	// administer the cluster.
	ordinary int
}

// What a connection is doing, as far as making room goes.
const (
	waiting  = iota // for a request: new, or kept open between two
	serving         // a request is under way
	answered        // the request's handler is done
	refused         // the request has no place, and is kept waiting for its answer
)

func (l *fewListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	// It is here: now a place is found for it. Until there is one it is not
	// read, and it is the only one kept so.
	for {
		select {
		case l.places <- struct{}{}:
			p := &placedConn{Conn: c, l: l, since: time.Now()}
			l.mu.Lock()
			l.open[p] = struct{}{}
			l.mu.Unlock()
			return p, nil
		default:
		}
		if !l.makeRoom() {
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// makeRoom closes one connection, and says whether it found one to close. It
// takes the one whose loss costs least, and of several such the oldest:
//
//   - one whose request was refused for want of a place (see Ordinary), or
//     was answered a moment ago and is still open: the server is waiting
//     for the rest of a body it will not read, or for the answer to arrive
//     before it closes;
//   - one that has waited for a request for some time: nobody is using it,
//     and whoever holds it can open another;
//   - one that just had a request, and then one that has only just been
//     opened: its owner is about to use it, and the one that has had nothing
//     read yet the more so. Whoever asks again and again on every
//     connection has those closed before a connection that just arrived;
//   - last, one with a request that is nobody's: a sign-in, a page being
//     loaded. Whoever keeps every other place just used, to have these
//     closed, has the oldest of their own closed instead.
//
// What a signed-in account has under way is never closed here, nor what the
// cluster's API server sends with its token: a change is not cut off halfway,
// and an account can have only so many (maxPerAccount), and all the accounts
// that do not administer the cluster only so many together (maxOrdinary).
func (l *fewListener) makeRoom() bool {
	l.mu.Lock()
	var found *placedConn
	now := time.Now()
	rank := func(c *placedConn) int {
		switch {
		case c.doing == refused, c.doing == answered && now.Sub(c.since) >= answering:
			return 5
		case c.doing == waiting && now.Sub(c.since) >= inUse:
			return 4
		case c.doing == waiting && c.used:
			return 3
		case c.doing == waiting:
			return 2
		case c.doing == serving && c.account == "":
			return 1
		}
		return 0
	}
	for c := range l.open {
		if r := rank(c); r > 0 && (found == nil || r > rank(found) || r == rank(found) && c.since.Before(found.since)) {
			found = c
		}
	}
	l.mu.Unlock()
	if found == nil {
		return false
	}
	found.Close()
	return true
}

// state is the server's word on a connection: http.Server.ConnState.
func (l *fewListener) state(c net.Conn, state http.ConnState) {
	p, ok := c.(*placedConn)
	if !ok {
		return
	}
	switch state {
	case http.StateNew, http.StateIdle:
		p.does(waiting)
	case http.StateActive:
		p.does(serving)
	}
}

// served wraps the server's handler, to know when a request's is done.
func (l *fewListener) served(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if p, ok := handler.ConnOf(r.Context()).(*placedConn); ok {
				p.does(answered)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type placedConn struct {
	net.Conn
	l    *fewListener
	once sync.Once
	// A handler has set a deadline for its own writes: see Write.
	timed atomic.Bool
	// These are the listener's, under its lock.
	doing    int
	since    time.Time
	used     bool // it has had a request
	account  string
	stream   bool
	ordinary bool
}

func (c *placedConn) does(what int) {
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	c.doing, c.since = what, time.Now()
	c.used = c.used || what == serving
	c.forget()
}

// forget is called when the request an account had under way here is done.
func (c *placedConn) forget() {
	if c.stream {
		c.stream = false
		c.l.streams--
	}
	if c.ordinary {
		c.ordinary = false
		c.l.ordinary--
	}
	if c.account == "" {
		return
	}
	if c.l.serving[c.account]--; c.l.serving[c.account] <= 0 {
		delete(c.l.serving, c.account)
	}
	c.account = ""
}

// Stream is told that the request under way is an event stream, and says
// whether there may be one more: handler.Conn.
func (c *placedConn) Stream() bool {
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	if c.stream {
		return true
	}
	if c.l.streams >= maxStreams {
		return false
	}
	c.stream = true
	c.l.streams++
	return true
}

// Ordinary is told that the request under way is of an account that does not
// administer the cluster, and says whether there may be one more:
// handler.Conn. One that may not be is the first to be closed to make room.
func (c *placedConn) Ordinary() bool {
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	if c.ordinary {
		return true
	}
	if c.l.ordinary >= maxOrdinary {
		c.doing, c.since = refused, time.Now()
		return false
	}
	c.ordinary = true
	c.l.ordinary++
	return true
}

// Serve is told whose request is under way on the connection, and says
// whether that account may have one more: handler.Conn.
func (c *placedConn) Serve(account string) bool {
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	if c.account != "" {
		return true
	}
	if c.l.serving[account] >= maxPerAccount {
		return false
	}
	c.l.serving[account]++
	c.account = account
	return true
}

// Write gives each write so long to be taken (unread), unless whoever writes
// has set a time of its own.
func (c *placedConn) Write(b []byte) (int, error) {
	if !c.timed.Load() {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(unread))
	}
	return c.Conn.Write(b)
}

func (c *placedConn) SetWriteDeadline(t time.Time) error {
	c.timed.Store(!t.IsZero())
	return c.Conn.SetWriteDeadline(t)
}

func (c *placedConn) SetDeadline(t time.Time) error {
	c.timed.Store(!t.IsZero())
	return c.Conn.SetDeadline(t)
}

func (c *placedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.l.mu.Lock()
		c.forget()
		delete(c.l.open, c)
		c.l.mu.Unlock()
		<-c.l.places
	})
	return err
}

// CloseWrite is the connection's own: the server asks for it when it closes a
// connection whose request it did not read to the end.
func (c *placedConn) CloseWrite() error {
	if tcp, ok := c.Conn.(*net.TCPConn); ok {
		return tcp.CloseWrite()
	}
	return nil
}
