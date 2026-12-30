package k8s

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
)

func quarantinedPod(at time.Time) *corev1.Pod {
	p := suspectPod()
	p.Labels = map[string]string{QuarantineLabel: "true"}
	p.Annotations = map[string]string{quarantineAtAnnotation: at.UTC().Format(time.RFC3339)}
	return p
}

// endpoint is the pod's CiliumEndpoint, with the labels Cilium has put in its
// identity so far.
func endpoint(labels ...any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumEndpoint",
		"metadata":   map[string]any{"name": "compromised", "namespace": "demo"},
		"status":     map[string]any{"identity": map[string]any{"labels": labels}},
	}}
}

func stateStore(t *testing.T, pod *corev1.Pod, cep *unstructured.Unstructured, cilium bool) *Store {
	t.Helper()
	typed := k8sfake.NewSimpleClientset(pod)
	if cilium {
		serving(typed, ccnpGVR, ciliumEndpointGVR)
	}
	client := emptyPolicyClient()
	if cep != nil {
		if _, err := client.Resource(ciliumEndpointGVR).Namespace("demo").Create(context.Background(), cep, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return NewStore(client, typed, nil, "")
}

func listedState(t *testing.T, s *Store) string {
	t.Helper()
	pods, err := s.ListQuarantined(context.Background())
	if err != nil || len(pods) != 1 {
		t.Fatalf("ListQuarantined = %v, %v", pods, err)
	}
	return pods[0].State
}

// The label is on the pod at once, but the pod stays on the network until
// Cilium gives its endpoint an identity that carries the label. Measured on
// Cilium 1.20: 9 to 35 seconds, and connections work until that moment.
func TestQuarantineIsIsolatingUntilCiliumAppliesIt(t *testing.T) {
	s := stateStore(t, quarantinedPod(time.Now()), endpoint("k8s:app=web"), true)
	if got := listedState(t, s); got != QuarantineIsolating {
		t.Errorf("state = %q, want %q: the identity does not carry the label yet", got, QuarantineIsolating)
	}
}

func TestQuarantineIsIsolatedOnceTheIdentityCarriesTheLabel(t *testing.T) {
	s := stateStore(t, quarantinedPod(time.Now()), endpoint("k8s:app=web", "k8s:"+QuarantineLabel+"=true"), true)
	if got := listedState(t, s); got != QuarantineIsolated {
		t.Errorf("state = %q, want %q", got, QuarantineIsolated)
	}
}

// Cilium that has not applied it after a minute is not going to by waiting:
// the agent on that node is not working, and the pod is not contained.
func TestQuarantineNotAppliedAfterAMinuteIsStalled(t *testing.T) {
	s := stateStore(t, quarantinedPod(time.Now().Add(-2*time.Minute)), endpoint("k8s:app=web"), true)
	if got := listedState(t, s); got != QuarantineStalled {
		t.Errorf("state = %q, want %q", got, QuarantineStalled)
	}
}

// A pod on the host network has no endpoint, and no policy governs it.
func TestQuarantineOfAPodWithNoEndpointStalls(t *testing.T) {
	if got := listedState(t, stateStore(t, quarantinedPod(time.Now()), nil, true)); got != QuarantineIsolating {
		t.Errorf("fresh: state = %q, want %q", got, QuarantineIsolating)
	}
	if got := listedState(t, stateStore(t, quarantinedPod(time.Now().Add(-2*time.Minute)), nil, true)); got != QuarantineStalled {
		t.Errorf("after a minute: state = %q, want %q", got, QuarantineStalled)
	}
}

// Without Cilium there is nothing to read the state from, and saying
// "isolating" for ever would be as wrong as saying "isolated" too early.
func TestQuarantineStateIsNotClaimedWithoutCilium(t *testing.T) {
	s := stateStore(t, quarantinedPod(time.Now().Add(-2*time.Minute)), nil, false)
	if got := listedState(t, s); got != "" {
		t.Errorf("state = %q, want none", got)
	}
}

// A ClusterRole applied before v0.94.22 may not read endpoints. The list
// still answers, without a state.
func TestQuarantineStateIsNotClaimedWithoutPermission(t *testing.T) {
	s := stateStore(t, quarantinedPod(time.Now()), endpoint("k8s:app=web"), true)
	s.client.(signing).Interface.(interface {
		PrependReactor(verb, resource string, reaction k8stesting.ReactionFunc)
	}).PrependReactor("get", "ciliumendpoints", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, k8serrors.NewForbidden(ciliumEndpointGVR.GroupResource(), "compromised", nil)
	})
	if got := listedState(t, s); got != "" {
		t.Errorf("state = %q, want none", got)
	}
}
