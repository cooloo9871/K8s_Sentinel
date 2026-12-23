package rsyslog

import (
	"net"
	"syscall"
	"unsafe"
)

// unacknowledged is how many bytes written to a connection the other end has
// not acknowledged, with the error the connection has met, if any.
func unacknowledged(c *net.TCPConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var left int32
	var failed error
	err = raw.Control(func(fd uintptr) {
		// SIOCOUTQ, which is the same number.
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCOUTQ, uintptr(unsafe.Pointer(&left))); errno != 0 {
			failed = errno
			return
		}
		if code, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_ERROR); err != nil {
			failed = err
		} else if code != 0 {
			failed = syscall.Errno(code)
		}
	})
	if err != nil {
		return 0, err
	}
	return int(left), failed
}
