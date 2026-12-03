package k8s

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func hostPod(ns, name, node string, phase corev1.PodPhase, ports ...corev1.ContainerPort) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: corev1.PodSpec{
			HostNetwork: true, NodeName: node,
			Containers: []corev1.Container{{Name: "c", Ports: ports}},
		},
		Status: corev1.PodStatus{Phase: phase, HostIP: "10.0.0.5"},
	}
}

func TestHostListenerIsThePodThatDeclaresThePort(t *testing.T) {
	onPodNetwork := hostPod("shop", "web", "worker1", corev1.PodRunning, corev1.ContainerPort{ContainerPort: 8080})
	onPodNetwork.Spec.HostNetwork = false
	m := NodeIPMap{
		// Every address of the node leads to the same pod.
		IPToName: map[string]string{"10.0.0.5": "worker1", "100.64.0.5": "worker1", "10.0.0.6": "worker2"},
		hostListeners: hostListeners([]corev1.Pod{
			hostPod("ingress", "router", "worker1", corev1.PodRunning,
				corev1.ContainerPort{ContainerPort: 443},
				corev1.ContainerPort{ContainerPort: 53, Protocol: corev1.ProtocolUDP}),
			// Two pods that both declare a port: no saying which answered.
			hostPod("mon", "exporter-a", "worker1", corev1.PodRunning, corev1.ContainerPort{ContainerPort: 9100}),
			hostPod("mon", "exporter-b", "worker1", corev1.PodRunning, corev1.ContainerPort{ContainerPort: 9100}),
			// Finished, so it listens on nothing.
			hostPod("jobs", "done", "worker1", corev1.PodSucceeded, corev1.ContainerPort{ContainerPort: 7000}),
			onPodNetwork,
		}),
	}

	for _, ip := range []string{"10.0.0.5", "100.64.0.5"} {
		got, ok := m.HostListener(ip, "TCP", "443")
		if !ok || got.Namespace != "ingress" || got.Name != "router" {
			t.Errorf("%s:443 = %+v %v, want ingress/router", ip, got, ok)
		}
	}
	if got, ok := m.HostListener("10.0.0.5", "UDP", "53"); !ok || got.Name != "router" {
		t.Errorf("UDP 53 = %+v %v, want router", got, ok)
	}
	for _, c := range []struct{ ip, protocol, port, why string }{
		{"10.0.0.5", "UDP", "443", "declared for TCP only"},
		{"10.0.0.5", "TCP", "22", "no pod declares it"},
		{"10.0.0.5", "TCP", "9100", "two pods declare it"},
		{"10.0.0.5", "TCP", "7000", "the pod has finished"},
		{"10.0.0.5", "TCP", "8080", "the pod is not on the host network"},
		{"10.0.0.6", "TCP", "443", "the router is on another node"},
		{"192.0.2.1", "TCP", "443", "not a node address"},
	} {
		if got, ok := m.HostListener(c.ip, c.protocol, c.port); ok {
			t.Errorf("%s %s/%s = %+v, want none: %s", c.ip, c.protocol, c.port, got, c.why)
		}
	}
}
