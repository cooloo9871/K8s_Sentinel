package main

import (
	"context"
	"net"
	"sync"
	"syscall"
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
	// A browser holds a few connections for a signed-in user, the streams of
	// the page it shows among them. Past this many, a new connection waits in
	// the kernel's queue until one is closed, and is served then.
	maxConnections = 1024
)

func listen(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var failed error
		if err := c.Control(func(fd uintptr) {
			// Set on the listening socket, it is what every connection
			// accepted from it starts with and stays at.
			failed = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, receiveBuffer)
		}); err != nil {
			return err
		}
		return failed
	}}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &fewListener{Listener: ln, places: make(chan struct{}, maxConnections)}, nil
}

// fewListener accepts a connection when fewer than it has places for are open.
type fewListener struct {
	net.Listener
	places chan struct{}
}

func (l *fewListener) Accept() (net.Conn, error) {
	l.places <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.places
		return nil, err
	}
	return &placedConn{Conn: c, leave: func() { <-l.places }}, nil
}

type placedConn struct {
	net.Conn
	once  sync.Once
	leave func()
}

func (c *placedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.leave)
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
