package k8s

import (
	"testing"
	"time"
)

func connect(node, ns, pod, src, dest string) TetragonEvent {
	return TetragonEvent{Type: "kprobe", PolicyName: hostConnPolicyName, NodeName: node,
		Namespace: ns, Pod: pod, NetSrc: src, NetDest: dest}
}

func TestHostConnectionIsNamedByNodePortAndDestination(t *testing.T) {
	now := time.Now()
	isService := func(string) bool { return false }
	h := newHostConns()
	h.record(connect("worker1", "ingress", "router", "10.128.2.2:45272", "10.128.0.77:8080"), now)
	// The same port on another node, and on this one to somewhere else.
	h.record(connect("worker2", "mon", "exporter", "10.130.0.2:45272", "10.128.0.77:8080"), now)
	h.record(connect("worker1", "dns", "resolver", "10.128.2.2:45272", "10.128.0.9:53"), now)
	// Tetragon could not say which pod.
	h.record(connect("worker1", "", "", "10.128.2.2:50000", "10.128.0.77:8080"), now)

	for _, c := range []struct {
		node string
		port uint32
		dest string
		want string
	}{
		{"worker1", 45272, "10.128.0.77:8080", "ingress/router"},
		{"worker2", 45272, "10.128.0.77:8080", "mon/exporter"},
		{"worker1", 45272, "10.128.0.9:53", "dns/resolver"},
		{"worker1", 45272, "10.128.0.99:8080", ""}, // dialled by nobody we saw
		{"worker1", 50000, "10.128.0.77:8080", ""},
		{"worker3", 45272, "10.128.0.77:8080", ""},
	} {
		ns, pod, ok := h.lookup(c.node, c.port, c.dest, isService, now)
		got := ""
		if ok {
			got = ns + "/" + pod
		}
		if got != c.want {
			t.Errorf("%s:%d -> %s = %q, want %q", c.node, c.port, c.dest, got, c.want)
		}
	}
}

// Dialled to a Service, the connection arrives at a pod behind it. It is the
// pod's only where the flow's destination is behind the Service that was
// dialled: the port alone would hand the pod whatever the node itself sent
// from that port next.
func TestHostConnectionToAServiceNeedsTheDestinationBehindIt(t *testing.T) {
	now := time.Now()
	h := newHostConns()
	h.record(connect("worker1", "ingress", "router", "10.128.2.2:40001", "172.30.0.10:443"), now)

	behind := func(dialled string) bool { return dialled == "172.30.0.10:443" }
	if ns, pod, ok := h.lookup("worker1", 40001, "10.128.0.5:6443", behind, now); !ok || ns+"/"+pod != "ingress/router" {
		t.Errorf("got %s/%s %v, want ingress/router", ns, pod, ok)
	}
	elsewhere := func(string) bool { return false }
	if ns, pod, ok := h.lookup("worker1", 40001, "10.128.0.99:8443", elsewhere, now); ok {
		t.Errorf("got %s/%s for a destination not behind the Service, want none", ns, pod)
	}
}

func TestHostConnectionIsForgottenOnceIdleAndKeptWhileSeen(t *testing.T) {
	start := time.Now()
	none := func(string) bool { return false }
	h := newHostConns()
	h.record(connect("worker1", "ingress", "router", "10.128.2.2:45272", "10.128.0.77:8080"), start)

	// Seen again before it went idle, which renews it.
	later := start.Add(hostConnIdle - time.Second)
	if _, _, ok := h.lookup("worker1", 45272, "10.128.0.77:8080", none, later); !ok {
		t.Fatal("forgotten before it was idle")
	}
	if _, _, ok := h.lookup("worker1", 45272, "10.128.0.77:8080", none, later.Add(hostConnIdle-time.Second)); !ok {
		t.Error("a connection still being seen was forgotten")
	}
	if _, _, ok := h.lookup("worker1", 45272, "10.128.0.77:8080", none, later.Add(3*hostConnIdle)); ok {
		t.Error("an idle connection was not forgotten")
	}
	// And is swept out when something else is recorded.
	h.record(connect("worker1", "ingress", "router", "10.128.2.2:45273", "10.128.0.77:8080"), later.Add(4*hostConnIdle))
	if _, kept := h.byPort[hostConnKey("worker1", 45272)]; kept {
		t.Error("the idle connection is still held")
	}
}
