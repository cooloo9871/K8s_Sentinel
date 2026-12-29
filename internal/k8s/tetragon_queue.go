package k8s

import (
	"github.com/cooloo9871/K8s_Sentinel/internal/eventqueue"
)

// maxQueuedBytes bounds the security events waiting to be stored. Storing is
// fast, so what waits is a burst that arrived while the store was held up, and
// this is room for 20,000 ordinary events or 2,500 of the largest.
const maxQueuedBytes = 16 << 20

// securityEventQueue is where the security events wait between the streams
// they arrive on and the Security Events store.
//
// It was a channel of 256 places, and an event that found it full was dropped:
// a burst of 2200 criticals left 284 in the list. Here they wait in the order
// they arrived, warnings given up before criticals when there are more than
// maxQueuedBytes of them (see eventqueue.Queue), and every event given up is
// handed to lost.
type securityEventQueue struct {
	*eventqueue.Queue[TetragonEvent]
	lost func(TetragonEvent)
}

func newSecurityEventQueue(max int, lost func(TetragonEvent)) *securityEventQueue {
	return &securityEventQueue{Queue: eventqueue.New[TetragonEvent](max), lost: lost}
}

// size is about what an event takes while it waits.
func (e TetragonEvent) size() int {
	return 400 + len(e.Type) + len(e.Source) + len(e.Time) + len(e.NodeName) + len(e.Namespace) + len(e.Pod) +
		len(e.Container) + len(e.Binary) + len(e.Arguments) + len(e.ParentBin) + len(e.Action) + len(e.PolicyName) +
		len(e.Function) + len(e.FilePath) + len(e.FileOp) + len(e.NetDest) + len(e.NetSrc) + len(e.DropReason)
}

// push takes an event, or gives up it or others for it. It does not wait.
func (q *securityEventQueue) push(e TetragonEvent) {
	if !e.IsSecurityEvent() {
		return // in no list: the store would only put it aside
	}
	for _, l := range q.Push(e, e.Severity() == "critical", e.size()) {
		q.lost(l)
	}
}
