package main

import (
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// keepWithinMemoryLimit tells the runtime how much memory the container may
// use. It does not find out by itself: it lets the heap grow to twice what is
// in use before it collects, whatever the limit, and under a burst of events
// that was past the limit and the end of the process. Told the limit, it
// collects sooner instead. GOMEMLIMIT, when set, is the operator's own word.
func keepWithinMemoryLimit() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	// cgroup v2, then v1.
	for _, path := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if limit := containerMemoryLimit(string(data)); limit > 0 {
			debug.SetMemoryLimit(runtimeShare(limit))
			return
		}
	}
}

// runtimeShare is how much of the container's memory the runtime is told it
// may use: nine tenths of what is left once the kernel has what it may keep of
// the connections (see receiveBuffer and sendBuffer), which is counted against the container
// and is not the runtime's to collect.
func runtimeShare(limit int64) int64 {
	if kernel := int64(maxConnections * 2 * (receiveBuffer + sendBuffer)); limit > 2*kernel {
		limit -= kernel
	}
	return limit / 10 * 9
}

// containerMemoryLimit reads a cgroup's memory limit, and is 0 where there is
// none: "max" in v2, and in v1 a number larger than any machine.
func containerMemoryLimit(text string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
	if err != nil || n <= 0 || n >= 1<<50 {
		return 0
	}
	return n
}
