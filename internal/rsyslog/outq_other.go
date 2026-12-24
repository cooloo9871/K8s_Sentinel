//go:build !linux

package rsyslog

import "net"

// Elsewhere than on Linux, where Sentinel runs, the close in answer is all
// there is to go by.
func unacknowledged(*net.TCPConn) (int, error) { return 0, nil }
