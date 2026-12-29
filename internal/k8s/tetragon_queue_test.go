package k8s

import (
	"fmt"
	"testing"
)

func queued(severity string, i int) TetragonEvent {
	action := "monitor"
	if severity == "critical" {
		action = "kill"
	}
	return TetragonEvent{
		Type: "kprobe", PolicyName: "file-monitoring", Action: action, Function: "security_file_permission",
		Namespace: "ns", Pod: "pod", Binary: "/usr/bin/cat", FilePath: fmt.Sprintf("/etc/app/%s-%06d.conf", severity, i),
		NodeName: "node-1", Time: "2026-12-29T10:00:00Z",
	}
}

func drainQueue(q *securityEventQueue) []TetragonEvent {
	var out []TetragonEvent
	for {
		e, ok := q.TryPop()
		if !ok {
			return out
		}
		out = append(out, e)
	}
}

// The burst the defect was found with: 2200 criticals arrive faster than the
// store takes any. A queue of 256 places kept 256 of them. All of them wait
// here, and 10000 do too.
func TestABurstOfCriticalsWaitsWhole(t *testing.T) {
	lost := 0
	q := newSecurityEventQueue(maxQueuedBytes, func(TetragonEvent) { lost++ })
	for i := 0; i < 10000; i++ {
		q.push(queued("critical", i))
	}
	if got := drainQueue(q); len(got) != 10000 || lost != 0 {
		t.Fatalf("%d of 10000 criticals waited, %d were lost", len(got), lost)
	}
}

// With more than can wait, the warnings are what is lost, and each event lost
// is handed on to be counted.
func TestWarningsAreLostBeforeCriticals(t *testing.T) {
	var lost []TetragonEvent
	q := newSecurityEventQueue(10*queued("warning", 0).size(), func(e TetragonEvent) { lost = append(lost, e) })
	for i := 0; i < 10; i++ {
		q.push(queued("warning", i))
	}
	for i := 10; i < 20; i++ {
		q.push(queued("critical", i))
	}
	if len(lost) != 10 {
		t.Fatalf("%d lost, want the 10 warnings", len(lost))
	}
	for _, e := range lost {
		if e.Severity() != "warning" {
			t.Fatalf("a critical was lost while warnings waited: %+v", e)
		}
	}
	for _, e := range drainQueue(q) {
		if e.Severity() != "critical" {
			t.Fatalf("a warning waits where a critical was to: %+v", e)
		}
	}
}

// What is no security event (an exec of the base sensor) is in no list, so it
// does not wait and is not counted as lost.
func TestOnlySecurityEventsWait(t *testing.T) {
	lost := 0
	q := newSecurityEventQueue(queued("warning", 0).size(), func(TetragonEvent) { lost++ })
	q.push(queued("warning", 0))
	for i := 0; i < 10; i++ {
		q.push(TetragonEvent{Type: "exec", Namespace: "ns", Pod: "pod", Binary: "/bin/sh"})
	}
	if got := len(drainQueue(q)); got != 1 || lost != 0 {
		t.Fatalf("%d waited and %d were counted lost, want 1 and 0", got, lost)
	}
}
