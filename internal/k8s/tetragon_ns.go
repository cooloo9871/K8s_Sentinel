package k8s

import (
	"context"
	"os"
	"sync/atomic"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Where Tetragon was found, when that is not Sentinel's own namespace.
var tetragonFoundIn atomic.Value

// tetragonNamespace returns the namespace Tetragon is installed in.
// TETRAGON_NAMESPACE says so outright. Otherwise it is Sentinel's own
// namespace, where the installers put it, or wherever locateTetragon found a
// Tetragon that was installed before Sentinel or by an earlier version, which
// put it in kube-system.
func tetragonNamespace() string {
	if ns := os.Getenv("TETRAGON_NAMESPACE"); ns != "" {
		return ns
	}
	if ns, _ := tetragonFoundIn.Load().(string); ns != "" {
		return ns
	}
	return OwnNamespace()
}

// locateTetragon looks for the Tetragon DaemonSet in every namespace and
// remembers where it is. Called when the expected namespace has no agents.
func (s *Store) locateTetragon(ctx context.Context) bool {
	if os.Getenv("TETRAGON_NAMESPACE") != "" {
		return false // told where it is; not to be second-guessed
	}
	list, err := s.typed.AppsV1().DaemonSets("").List(ctx, metav1.ListOptions{
		LabelSelector: "app.kubernetes.io/name=tetragon",
	})
	if err != nil || len(list.Items) == 0 {
		return false
	}
	ns := list.Items[0].Namespace
	if ns == tetragonNamespace() {
		return false
	}
	tetragonFoundIn.Store(ns)
	return true
}
