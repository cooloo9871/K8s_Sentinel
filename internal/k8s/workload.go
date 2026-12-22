package k8s

import (
	"context"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// CachedPodWorkloads returns "namespace/pod" → the workload the pod belongs
// to, the object an operator made, which a pod name with two hashes in it only
// hints at. Read at most every thirty seconds. A pod nothing owns is not in it.
//
// Three lists for the whole cluster, each from the API server's cache, and none
// per pod: the graph is read again on every poll, for every pod on it.
func (s *Store) CachedPodWorkloads(ctx context.Context) map[string]Workload {
	if s.typed == nil {
		return nil
	}
	s.workloadMu.Lock()
	defer s.workloadMu.Unlock()
	if time.Now().Before(s.workloadExpiry) {
		return s.workloadData
	}
	// Kept for thirty seconds whether or not the read worked, with what was
	// read before: a failing API is not to be asked on every poll.
	s.workloadExpiry = time.Now().Add(30 * time.Second)
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	pods, err := s.typed.CoreV1().Pods("").List(loadCtx, fromCache)
	if err != nil {
		return s.workloadData
	}
	// Without either of these a pod is named by what owns it directly, the
	// ReplicaSet or the Job, which is still more than its own name says.
	owners := map[string]metav1.OwnerReference{}
	if list, err := s.typed.AppsV1().ReplicaSets("").List(loadCtx, fromCache); err == nil {
		for _, rs := range list.Items {
			if ref := metav1.GetControllerOf(&rs); ref != nil {
				owners["ReplicaSet/"+rs.Namespace+"/"+rs.Name] = *ref
			}
		}
	}
	if list, err := s.typed.BatchV1().Jobs("").List(loadCtx, fromCache); err == nil {
		for _, job := range list.Items {
			if ref := metav1.GetControllerOf(&job); ref != nil {
				owners["Job/"+job.Namespace+"/"+job.Name] = *ref
			}
		}
	}
	s.workloadData = podWorkloads(pods.Items, owners)
	return s.workloadData
}

// podWorkloads follows each pod to the top of what owns it. owners is what
// controls each ReplicaSet and Job, by "Kind/namespace/name": a Deployment or
// an Argo Rollout over a ReplicaSet, a CronJob over a Job. Any other owner, a
// StatefulSet, a DaemonSet or a custom resource, is named as the pod gives it.
func podWorkloads(pods []corev1.Pod, owners map[string]metav1.OwnerReference) map[string]Workload {
	out := make(map[string]Workload, len(pods))
	for _, pod := range pods {
		ref := metav1.GetControllerOf(&pod)
		// A static pod's owner is its Node, which is where it runs and not
		// what it is part of.
		if ref == nil || ref.Kind == "Node" {
			continue
		}
		if top, ok := owners[ref.Kind+"/"+pod.Namespace+"/"+ref.Name]; ok {
			ref = &top
		}
		out[pod.Namespace+"/"+pod.Name] = Workload{Kind: ref.Kind, Name: ref.Name}
	}
	return out
}

// PodServiceNames returns "namespace/pod" → the names of the Services that
// select it, of whatever type, sorted.
func (s *Store) PodServiceNames(ctx context.Context) map[string][]string {
	out := map[string][]string{}
	for svc, pods := range s.cachedServicePods(ctx) {
		_, name, _ := strings.Cut(svc, "/")
		for _, pod := range pods {
			out[pod] = append(out[pod], name)
		}
	}
	for _, names := range out {
		sort.Strings(names)
	}
	return out
}
