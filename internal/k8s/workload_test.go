package k8s

import (
	"context"
	"reflect"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"
)

func controlledBy(kind, name string) []metav1.OwnerReference {
	yes := true
	return []metav1.OwnerReference{{Kind: kind, Name: name, Controller: &yes}}
}

func ownedPod(ns, name string, owners []metav1.OwnerReference) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, OwnerReferences: owners}}
}

// Every pod is named by the object an operator made, however many objects
// stand between the two.
func TestAPodIsFollowedToTheWorkloadItBelongsTo(t *testing.T) {
	objects := []runtime.Object{
		ownedPod("shop", "nginx-7f8fbb96d-sskjp", controlledBy("ReplicaSet", "nginx-7f8fbb96d")),
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "nginx-7f8fbb96d",
			OwnerReferences: controlledBy("Deployment", "nginx")}},
		ownedPod("shop", "db-0", controlledBy("StatefulSet", "db")),
		ownedPod("shop", "agent-x2x9k", controlledBy("DaemonSet", "agent")),
		ownedPod("shop", "report-29012345-abcde", controlledBy("Job", "report-29012345")),
		&batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "report-29012345",
			OwnerReferences: controlledBy("CronJob", "report")}},
		// A Job nobody scheduled is the workload itself.
		ownedPod("shop", "migrate-k8v2p", controlledBy("Job", "migrate")),
		&batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "migrate"}},
		// An Argo Rollout owns ReplicaSets the way a Deployment does.
		ownedPod("shop", "api-5d8c7b9f4-abcde", controlledBy("ReplicaSet", "api-5d8c7b9f4")),
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "api-5d8c7b9f4",
			OwnerReferences: controlledBy("Rollout", "api")}},
		// A ReplicaSet made by hand.
		ownedPod("shop", "lone-abcde", controlledBy("ReplicaSet", "lone")),
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "lone"}},
		// A custom resource that makes its pods itself.
		ownedPod("shop", "pg-1", controlledBy("Cluster", "pg")),
		// The same ReplicaSet name in another namespace is another workload.
		ownedPod("other", "nginx-7f8fbb96d-zzzzz", controlledBy("ReplicaSet", "nginx-7f8fbb96d")),
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "nginx-7f8fbb96d",
			OwnerReferences: controlledBy("Deployment", "front")}},
		ownedPod("shop", "bare", nil),
		ownedPod("kube-system", "etcd-cp1", controlledBy("Node", "cp1")),
	}
	s := &Store{typed: k8sfake.NewSimpleClientset(objects...)}

	want := map[string]Workload{
		"shop/nginx-7f8fbb96d-sskjp":  {Kind: "Deployment", Name: "nginx"},
		"shop/db-0":                   {Kind: "StatefulSet", Name: "db"},
		"shop/agent-x2x9k":            {Kind: "DaemonSet", Name: "agent"},
		"shop/report-29012345-abcde":  {Kind: "CronJob", Name: "report"},
		"shop/migrate-k8v2p":          {Kind: "Job", Name: "migrate"},
		"shop/api-5d8c7b9f4-abcde":    {Kind: "Rollout", Name: "api"},
		"shop/lone-abcde":             {Kind: "ReplicaSet", Name: "lone"},
		"shop/pg-1":                   {Kind: "Cluster", Name: "pg"},
		"other/nginx-7f8fbb96d-zzzzz": {Kind: "Deployment", Name: "front"},
	}
	if got := s.CachedPodWorkloads(context.Background()); !reflect.DeepEqual(got, want) {
		t.Fatalf("workloads = %v, want %v", got, want)
	}
}

// An owner that does not control the pod is not what the pod belongs to.
func TestAnOwnerThatIsNotTheControllerIsNotTheWorkload(t *testing.T) {
	pod := ownedPod("shop", "web", []metav1.OwnerReference{{Kind: "ConfigMap", Name: "settings"}})
	if got := podWorkloads([]corev1.Pod{*pod}, nil); len(got) != 0 {
		t.Fatalf("workloads = %v, want none", got)
	}
}

// A pod behind two Services is found by either name, and one behind none has
// no name to be found by.
func TestPodServiceNamesListsEveryServiceThatSelectsThePod(t *testing.T) {
	s := NewStore(nil, k8sfake.NewSimpleClientset(
		endpointSlice("shop", "web-public", "web-public-abc", "web-1", "web-2"),
		endpointSlice("shop", "web", "web-abc", "web-1"),
	), nil, "")

	want := map[string][]string{
		"shop/web-1": {"web", "web-public"},
		"shop/web-2": {"web-public"},
	}
	if got := s.PodServiceNames(context.Background()); !reflect.DeepEqual(got, want) {
		t.Fatalf("services = %v, want %v", got, want)
	}
}
