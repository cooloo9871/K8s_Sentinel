package k8s

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Cilium 1.20 reports a pod's connection to outside the cluster twice: as the
// pod's, and as it leaves the node with the node's address on it.
func TestAPodsConnectionLeavingItsNodeIsNotTheNodes(t *testing.T) {
	const (
		podID  = `"identity":4377,"labels":["k8s:app=agent","k8s:io.kubernetes.pod.namespace=demo"]`
		hostID = `"identity":1,"labels":["reserved:host"]`
	)
	flow := func(verdict, point, srcIP, source string) CiliumFlow {
		t.Helper()
		f, ok := parseCiliumFlow(fmt.Sprintf(`{"flow":{"verdict":%q,"trace_observation_point":%q,`+
			`"IP":{"source":%q,"destination":"192.0.2.9"},"l4":{"TCP":{"source_port":39720,"destination_port":443,"flags":{"ACK":true,"PSH":true}}},`+
			`"source":{%s},"destination":{"identity":2,"labels":["reserved:world"]},"is_reply":false}}`, verdict, point, srcIP, source))
		if !ok {
			t.Fatal("flow not parsed")
		}
		return f
	}
	s := NewStore(nil, nil, nil, "")
	s.nodeIPData = &NodeIPMap{IPToName: map[string]string{"192.0.2.30": "m1"}}
	s.nodeIPExpiry = time.Now().Add(time.Hour)

	for _, c := range []struct {
		name string
		flow CiliumFlow
		want bool
	}{
		{"the pod's own sighting", flow("FORWARDED", "TO_STACK", "10.42.0.43", podID+`,"namespace":"demo","pod_name":"agent"`), false},
		{"the same packet leaving the node", flow("FORWARDED", "TO_NETWORK", "192.0.2.30", podID), true},
		{"a connection the node opened", flow("FORWARDED", "TO_NETWORK", "192.0.2.30", hostID), false},
		{"a pod Cilium could not name, at its own address", flow("FORWARDED", "TO_NETWORK", "10.42.0.43", podID), false},
		{"a refusal", flow("DROPPED", "TO_NETWORK", "192.0.2.30", podID), false},
	} {
		if got := s.isMasqueradedCopy(context.Background(), c.flow); got != c.want {
			t.Errorf("%s: copy = %v, want %v", c.name, got, c.want)
		}
	}
}
