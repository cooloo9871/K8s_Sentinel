package handler

import (
	"fmt"
	"sync"
	"time"
)

// newID is the id of a setting made now: its kind and the millisecond, as in
// "rsyslog-1798656025349". Two made in the same millisecond had the same id,
// so the second was refused, or took the place of the first. One made in a
// millisecond that is taken gets the next, whatever its kind.
func newID(kind string) string {
	lastID.Lock()
	defer lastID.Unlock()
	lastID.ms = max(time.Now().UnixMilli(), lastID.ms+1)
	return fmt.Sprintf("%s-%d", kind, lastID.ms)
}

var lastID struct {
	sync.Mutex
	ms int64
}
