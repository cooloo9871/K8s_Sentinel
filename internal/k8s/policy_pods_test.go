package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
)

// covPod is a pod as the API gives one: "name" is a container that runs,
// "name:init" an init container that runs, "name:waiting" and "name:done"
// containers that do not run now.
func covPod(ns, name string, labels map[string]string, containers ...string) corev1.Pod {
	pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(ns + "/" + name), Labels: labels}}
	pod.Spec.NodeName = "w1"
	for _, c := range containers {
		cname, state, _ := strings.Cut(c, ":")
		status := corev1.ContainerStatus{
			Name:    cname,
			ImageID: "registry.example/shop/" + cname + "@sha256:0123",
		}
		switch state {
		case "waiting":
			status.State.Waiting = &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}
		case "done":
			status.State.Terminated = &corev1.ContainerStateTerminated{}
		default:
			status.State.Running = &corev1.ContainerStateRunning{}
		}
		if state == "init" {
			pod.Spec.InitContainers = append(pod.Spec.InitContainers, corev1.Container{Name: cname})
			pod.Status.InitContainerStatuses = append(pod.Status.InitContainerStatuses, status)
			continue
		}
		pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: cname})
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, status)
	}
	return pod
}

func covPods() []corev1.Pod {
	web := map[string]string{"app": "web", "tier": "front"}
	hostNet := covPod("kube-system", "proxy-w1", map[string]string{"k8s-app": "proxy"}, "proxy")
	hostNet.Spec.HostNetwork = true
	otherNode := covPod("shop", "web-3", web, "app", "sidecar")
	otherNode.Spec.NodeName = "w2"
	// Scheduled, and nothing of it has started.
	pending := covPod("shop", "web-pending", web)
	pending.Spec.Containers = []corev1.Container{{Name: "app"}}
	pending.Status.Phase = corev1.PodPending
	finished := covPod("shop", "report-done", map[string]string{"app": "report"}, "report:done")
	finished.Status.Phase = corev1.PodSucceeded
	return []corev1.Pod{
		covPod("shop", "web-1", web, "app", "sidecar"),
		otherNode,
		// Its init container runs, and the others have not started.
		covPod("shop", "web-starting", web, "setup:init", "app:waiting"),
		covPod("shop", "web-crashing", web, "app:waiting"),
		pending,
		finished,
		covPod("shop", "db-1", map[string]string{"app": "db", "tier": ""}, "postgres"),
		covPod("shop", "bare", nil, "sh"),
		covPod("other", "web-9", map[string]string{"app": "web"}, "app"),
		hostNet,
	}
}

func covSnapshot(pods []corev1.Pod) *podSnapshot {
	snap := newPodSnapshot()
	snap.add(pods, nil)
	snap.done()
	snap.nodes = func() (map[string]map[string]string, error) {
		return map[string]map[string]string{
			"w1": {"pool": "general"},
			"w2": {"pool": "gpu", "arch": "arm64"},
		}, nil
	}
	return snap
}

// selectedIn says which pods a policy selects, each with the containers it
// applies to there: "namespace/pod[container,container]".
func selectedIn(t *testing.T, snap *podSnapshot, namespace, spec string) ([]string, error) {
	t.Helper()
	sel, err := podSelectionOf(namespace, []byte(spec))
	if err != nil {
		return nil, err
	}
	got := []string{}
	for _, pod := range snap.selected(sel) {
		var names []string
		for i := range pod.Containers {
			if c := &pod.Containers[i]; c.Running && sel.forContainer(c) {
				names = append(names, c.Name)
			}
		}
		got = append(got, pod.Namespace+"/"+pod.Name+"["+strings.Join(names, ",")+"]")
	}
	return got, nil
}

// Which pods and containers a Tracing Policy applies to, case by case as
// Tetragon 1.7.0, 1.7.1 and 1.8.0 decide it: pkg/sensors/k8s.go for what a
// missing selector means, pkg/policyfilter/state.go for the namespace and the
// containers, pkg/labels/labels.go for the operators, and
// pkg/podhelpers/podhelpers.go for which containers count at all.
func TestPodSelectionAsTetragonDecidesIt(t *testing.T) {
	const (
		web1     = "shop/web-1[app,sidecar]"
		web3     = "shop/web-3[app,sidecar]"
		starting = "shop/web-starting[setup]"
		db       = "shop/db-1[postgres]"
		bare     = "shop/bare[sh]"
		web9     = "other/web-9[app]"
		proxy    = "kube-system/proxy-w1[proxy]"
	)
	shop := []string{bare, db, web1, web3, starting}
	all := append([]string{proxy, web9}, shop...)
	snap := covSnapshot(covPods())

	for _, c := range []struct {
		name      string
		namespace string
		spec      string
		want      []string
	}{
		// What a missing selector means.
		{"namespaced, no selector: every pod of its namespace", "shop", `{}`, shop},
		{"namespaced, empty podSelector", "shop", `{"podSelector":{}}`, shop},
		{"namespaced, null podSelector", "shop", `{"podSelector":null}`, shop},
		{"cluster-wide, no selector: every pod, host network or not", "", `{}`, all},
		{"cluster-wide, empty podSelector", "", `{"podSelector":{}}`, all},
		{"cluster-wide, empty selectors of all three kinds", "", `{"podSelector":{},"containerSelector":{},"hostSelector":{}}`, all},
		{"cluster-wide, only the host: no pod", "", `{"hostSelector":{}}`, nil},
		{"cluster-wide, the host and every pod", "", `{"hostSelector":{},"podSelector":{}}`, all},
		{"cluster-wide, the host and some containers", "", `{"hostSelector":{},"containerSelector":{"matchLabels":{"name":"postgres"}}}`, []string{db}},

		// The namespace.
		{"namespaced, labels", "shop", `{"podSelector":{"matchLabels":{"app":"web"}}}`, []string{web1, web3, starting}},
		{"cluster-wide, labels: every namespace", "", `{"podSelector":{"matchLabels":{"app":"web"}}}`, []string{web9, web1, web3, starting}},
		{"a namespace with no such pod", "empty", `{"podSelector":{"matchLabels":{"app":"web"}}}`, nil},
		{"cluster-wide, the namespace as a label", "", `{"podSelector":{"matchExpressions":[{"key":"k8s:io.kubernetes.pod.namespace","operator":"In","values":["other","kube-system"]}]}}`, []string{proxy, web9}},
		{"namespaced, the namespace as a label, another one", "shop", `{"podSelector":{"matchExpressions":[{"key":"k8s:io.kubernetes.pod.namespace","operator":"NotIn","values":["shop"]}]}}`, nil},

		// Labels and expressions.
		{"two labels, both asked", "shop", `{"podSelector":{"matchLabels":{"app":"web","tier":"back"}}}`, nil},
		{"a label with an empty value", "shop", `{"podSelector":{"matchLabels":{"tier":""}}}`, []string{db}},
		{"a label nothing carries", "shop", `{"podSelector":{"matchLabels":{"app":"wbe"}}}`, nil},
		{"In", "shop", `{"podSelector":{"matchExpressions":[{"key":"app","operator":"In","values":["db","report"]}]}}`, []string{db}},
		{"In, no value", "shop", `{"podSelector":{"matchExpressions":[{"key":"app","operator":"In","values":[]}]}}`, nil},
		{"NotIn: also a pod without the label", "shop", `{"podSelector":{"matchExpressions":[{"key":"app","operator":"NotIn","values":["web"]}]}}`, []string{bare, db}},
		{"Exists", "shop", `{"podSelector":{"matchExpressions":[{"key":"tier","operator":"Exists"}]}}`, []string{db, web1, web3, starting}},
		{"Exists, values are not read", "shop", `{"podSelector":{"matchExpressions":[{"key":"tier","operator":"Exists","values":["back"]}]}}`, []string{db, web1, web3, starting}},
		{"DoesNotExist", "shop", `{"podSelector":{"matchExpressions":[{"key":"app","operator":"DoesNotExist"}]}}`, []string{bare}},
		{"labels and expressions together", "shop", `{"podSelector":{"matchLabels":{"tier":"front"},"matchExpressions":[{"key":"app","operator":"NotIn","values":["db"]}]}}`, []string{web1, web3, starting}},

		// Containers: only those that run now, init containers among them.
		{"a container by name", "shop", `{"podSelector":{"matchLabels":{"app":"web"}},"containerSelector":{"matchExpressions":[{"key":"name","operator":"In","values":["app"]}]}}`,
			[]string{"shop/web-1[app]", "shop/web-3[app]"}},
		{"an init container by name", "shop", `{"containerSelector":{"matchLabels":{"name":"setup"}}}`, []string{starting}},
		{"containers and no podSelector, cluster-wide: every pod that has one", "", `{"containerSelector":{"matchExpressions":[{"key":"name","operator":"In","values":["app","proxy"]}]}}`,
			[]string{proxy, web9, "shop/web-1[app]", "shop/web-3[app]"}},
		{"every container but one", "shop", `{"containerSelector":{"matchExpressions":[{"key":"name","operator":"NotIn","values":["sidecar"]}]}}`,
			[]string{bare, db, "shop/web-1[app]", "shop/web-3[app]", starting}},
		{"a container by where its image is from", "shop", `{"containerSelector":{"matchLabels":{"repo":"registry.example/shop/postgres"}}}`, []string{db}},
		{"a container by something it does not have", "shop", `{"containerSelector":{"matchLabels":{"image":"postgres"}}}`, nil},
		{"empty containerSelector", "shop", `{"podSelector":{"matchLabels":{"app":"db"}},"containerSelector":{}}`, []string{db}},

		// Nodes (Tetragon 1.8.0): the policy is loaded where the node's labels match.
		{"nodes by label", "shop", `{"nodeSelector":{"matchLabels":{"pool":"gpu"}}}`, []string{web3}},
		{"nodes by expression", "", `{"podSelector":{"matchLabels":{"app":"web"}},"nodeSelector":{"matchExpressions":[{"key":"arch","operator":"DoesNotExist"}]}}`, []string{web9, web1, starting}},
		{"empty nodeSelector: every node", "shop", `{"nodeSelector":{}}`, shop},
	} {
		got, err := selectedIn(t, snap, c.namespace, c.spec)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		want := append([]string{}, c.want...)
		sort.Strings(want)
		sort.Strings(got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got  %v\n want %v", c.name, got, want)
		}
	}
}

// A policy Tetragon refuses to load selects nothing, and the reason is said.
func TestPodSelectionOfASelectorTetragonRefuses(t *testing.T) {
	snap := covSnapshot(covPods())
	for _, c := range []struct{ name, namespace, spec, want string }{
		{"an operator it does not know, for pods", "shop", `{"podSelector":{"matchExpressions":[{"key":"app","operator":"Equals","values":["web"]}]}}`, "unknown operator"},
		{"an operator it does not know, for containers", "shop", `{"containerSelector":{"matchExpressions":[{"key":"name","operator":"Gt","values":["a"]}]}}`, "unknown operator"},
		{"the host, from a namespace", "shop", `{"hostSelector":{}}`, "hostSelector"},
		{"hosts by label", "", `{"hostSelector":{"matchLabels":{"pool":"gpu"}}}`, "hostSelector"},
		{"not a selector at all", "shop", `{"podSelector":"app=web"}`, "podSelector"},
	} {
		got, err := selectedIn(t, snap, c.namespace, c.spec)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one naming %q", c.name, err, c.want)
		}
		if len(got) != 0 {
			t.Errorf("%s: selects %v, want nothing", c.name, got)
		}
	}
	// And the selection such a policy is given selects nothing.
	var none podSelection
	if got := snap.selected(none); len(got) != 0 {
		t.Errorf("a policy with no selection selects %d pods", len(got))
	}
}

// A nodeSelector Tetragon cannot read does not keep the policy from a node:
// it loads it on every one.
func TestANodeSelectorThatCannotBeReadIsEveryNode(t *testing.T) {
	snap := covSnapshot(covPods())
	got, err := selectedIn(t, snap, "shop", `{"podSelector":{"matchLabels":{"app":"db"}},"nodeSelector":{"matchExpressions":[{"key":"pool","operator":"Near","values":["gpu"]}]}}`)
	if err != nil || !reflect.DeepEqual(got, []string{"shop/db-1[postgres]"}) {
		t.Errorf("got %v, %v", got, err)
	}
}

// What a pod is part of: the Deployment over its ReplicaSet, the CronJob over
// its Job, the set that owns it, and itself when nothing does.
func TestPodSnapshotNamesTheWorkload(t *testing.T) {
	owned := func(name, kind, owner string) corev1.Pod {
		pod := covPod("shop", name, nil, "app")
		yes := true
		pod.OwnerReferences = []metav1.OwnerReference{{Kind: kind, Name: owner, Controller: &yes}}
		return pod
	}
	snap := newPodSnapshot()
	snap.add([]corev1.Pod{
		owned("web-5d4f-abcde", "ReplicaSet", "web-5d4f"),
		owned("report-2890-xyz", "Job", "report-2890"),
		owned("once-xyz", "Job", "once"),
		owned("db-0", "StatefulSet", "db"),
		owned("agent-x", "DaemonSet", "agent"),
		owned("etcd-cp", "Node", "cp"),
		covPod("shop", "alone", nil, "app"),
	}, map[string]metav1.OwnerReference{
		"ReplicaSet/shop/web-5d4f": {Kind: "Deployment", Name: "web"},
		"Job/shop/report-2890":     {Kind: "CronJob", Name: "report"},
	})
	snap.done()
	got := map[string]Workload{}
	for _, pod := range snap.pods {
		got[pod.Name] = pod.Workload
	}
	want := map[string]Workload{
		"web-5d4f-abcde":  {Kind: "Deployment", Name: "web"},
		"report-2890-xyz": {Kind: "CronJob", Name: "report"},
		"once-xyz":        {Kind: "Job", Name: "once"},
		"db-0":            {Kind: "StatefulSet", Name: "db"},
		"agent-x":         {Kind: "DaemonSet", Name: "agent"},
		"etcd-cp":         {Kind: "Pod", Name: "etcd-cp"},
		"alone":           {Kind: "Pod", Name: "alone"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("workloads:\n got  %v\n want %v", got, want)
	}
}

// Read from the cluster, a pod is given the Deployment over its ReplicaSet and
// the CronJob over its Job; when those cannot be read, what owns it directly.
func TestThePodsReadCarryTheirWorkload(t *testing.T) {
	yes := true
	owned := func(name, kind, owner string) corev1.Pod {
		pod := covPod("shop", name, nil, "app")
		pod.OwnerReferences = []metav1.OwnerReference{{Kind: kind, Name: owner, Controller: &yes}}
		return pod
	}
	pods := []corev1.Pod{owned("web-5d4f-abcde", "ReplicaSet", "web-5d4f"), owned("report-2890-xyz", "Job", "report-2890")}
	workloads := func(stub func(*clusterStub)) map[string]Workload {
		s, c := covStore(t, pods)
		c.add("replicasets", &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-5d4f",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "web", Controller: &yes}}}})
		c.add("jobs", &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "report-2890",
			OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: "report", Controller: &yes}}}})
		stub(c)
		snap, err := s.pods(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]Workload{}
		for _, pod := range snap.pods {
			got[pod.Name] = pod.Workload
		}
		return got
	}
	want := map[string]Workload{"web-5d4f-abcde": {Kind: "Deployment", Name: "web"}, "report-2890-xyz": {Kind: "CronJob", Name: "report"}}
	if got := workloads(func(*clusterStub) {}); !reflect.DeepEqual(got, want) {
		t.Errorf("workloads = %v, want %v", got, want)
	}
	want = map[string]Workload{"web-5d4f-abcde": {Kind: "ReplicaSet", Name: "web-5d4f"}, "report-2890-xyz": {Kind: "Job", Name: "report-2890"}}
	if got := workloads(func(c *clusterStub) { c.fail["replicasets"], c.fail["jobs"] = true, true }); !reflect.DeepEqual(got, want) {
		t.Errorf("owners unread: workloads = %v, want %v", got, want)
	}
}

func covPolicy(namespace, name string, spec map[string]any) *unstructured.Unstructured {
	kind := "TracingPolicy"
	meta := map[string]any{"name": name}
	if namespace != "" {
		kind = "TracingPolicyNamespaced"
		meta["namespace"] = namespace
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v1alpha1", "kind": kind, "metadata": meta, "spec": spec,
	}}
}

// clusterStub answers the lists the pods are read with, over HTTP as the API
// server does, so that what is tested reads them as it does in a cluster.
type clusterStub struct {
	mu    sync.Mutex
	items map[string][]any  // by resource: pods, replicasets, jobs, nodes
	fail  map[string]bool   // resources whose list is refused
	reads map[string]int    // lists answered, by resource
	asked map[string]string // the resourceVersion each was last asked with
}

func (c *clusterStub) add(resource string, objs ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[resource] = append(c.items[resource], objs...)
}

func (c *clusterStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resource := path.Base(r.URL.Path)
	c.reads[resource]++
	c.asked[resource] = r.URL.Query().Get("resourceVersion")
	if c.fail[resource] {
		http.Error(w, "the API server is away", http.StatusInternalServerError)
		return
	}
	items := c.items[resource]
	if items == nil {
		items = []any{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"kind": "List", "apiVersion": "v1", "metadata": map[string]any{"resourceVersion": "7"}, "items": items,
	})
}

func covStore(t *testing.T, pods []corev1.Pod, policies ...*unstructured.Unstructured) (*Store, *clusterStub) {
	t.Helper()
	stub := &clusterStub{items: map[string][]any{}, fail: map[string]bool{}, reads: map[string]int{}, asked: map[string]string{}}
	for i := range pods {
		stub.add("pods", &pods[i])
	}
	srv := httptest.NewServer(stub)
	t.Cleanup(srv.Close)
	typed, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	client := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		tracingPolicyGVR:           "TracingPolicyList",
		tracingPolicyNamespacedGVR: "TracingPolicyNamespacedList",
	})
	// Made through the client: the fake files an object it is handed under a
	// resource name it guesses from the kind, and guesses the namespaced one wrong.
	for _, u := range policies {
		ri := client.Resource(tracingPolicyGVR).Namespace("")
		if u.GetNamespace() != "" {
			ri = client.Resource(tracingPolicyNamespacedGVR).Namespace(u.GetNamespace())
		}
		if _, err := ri.Create(context.Background(), u, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return NewStore(client, typed, nil, ""), stub
}

func podsOf(records []PolicyRecord) map[string]string {
	got := map[string]string{}
	for _, r := range records {
		n := "-"
		if r.Pods != nil {
			n = fmt.Sprint(*r.Pods)
		}
		got[r.Namespace+"/"+r.Name] = n
	}
	return got
}

// The list says of each policy how many pods it selects now, from the policy
// as it is stored.
func TestMarkSelectedCountsThePodsOfEachPolicy(t *testing.T) {
	labels := func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return map[string]any{"matchLabels": m}
	}
	s, stub := covStore(t, covPods(),
		covPolicy("shop", "web-allow", map[string]any{"podSelector": labels("app", "web")}),
		covPolicy("shop", "web-app-only", map[string]any{
			"podSelector": labels("app", "web"),
			"containerSelector": map[string]any{"matchExpressions": []any{
				map[string]any{"key": "name", "operator": "In", "values": []any{"app"}},
			}},
		}),
		covPolicy("shop", "typo", map[string]any{"podSelector": labels("app", "wbe")}),
		covPolicy("shop", "report-allow", map[string]any{"podSelector": labels("app", "report")}),
		covPolicy("shop", "whole-namespace", map[string]any{}),
		covPolicy("other", "web-allow", map[string]any{"podSelector": labels("app", "web")}),
		covPolicy("", "everything", map[string]any{}),
		covPolicy("", "every-web", map[string]any{"podSelector": labels("app", "web")}),
		covPolicy("shop", "refused", map[string]any{"podSelector": map[string]any{"matchExpressions": []any{
			map[string]any{"key": "app", "operator": "Equals", "values": []any{"web"}},
		}}}),
	)
	records, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s.MarkSelected(context.Background(), records)
	want := map[string]string{
		"shop/web-allow":       "3",
		"shop/web-app-only":    "2",
		"shop/typo":            "0",
		"shop/report-allow":    "0", // its only pod has finished
		"shop/whole-namespace": "5",
		"other/web-allow":      "1",
		"/everything":          "7",
		"/every-web":           "4",
		"shop/refused":         "0",
	}
	if got := podsOf(records); !reflect.DeepEqual(got, want) {
		t.Errorf("pods:\n got  %v\n want %v", got, want)
	}
	// From the API server's cache, and the nodes not at all: no policy asked.
	if stub.asked["pods"] != "0" || stub.reads["nodes"] != 0 {
		t.Errorf("pods asked with resourceVersion %q, nodes read %d times", stub.asked["pods"], stub.reads["nodes"])
	}
}

// Nothing is concluded from a failed read: the policies carry no number.
func TestMarkSelectedSaysNothingWhenThePodsCannotBeRead(t *testing.T) {
	s, stub := covStore(t, covPods(), covPolicy("shop", "web-allow", map[string]any{}))
	stub.fail["pods"] = true
	records, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s.MarkSelected(context.Background(), records)
	if got := podsOf(records); got["shop/web-allow"] != "-" {
		t.Errorf("pods = %v, want none said", got)
	}
}

// A policy kept to some nodes needs the nodes read: when they cannot be, it
// alone carries no number.
func TestMarkSelectedOfNodePoliciesWhenNodesCannotBeRead(t *testing.T) {
	policies := []*unstructured.Unstructured{
		covPolicy("shop", "gpu-only", map[string]any{"nodeSelector": map[string]any{"matchLabels": map[string]any{"pool": "gpu"}}}),
		covPolicy("shop", "everywhere", map[string]any{}),
	}
	nodes := []any{
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1", Labels: map[string]string{"pool": "general"}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w2", Labels: map[string]string{"pool": "gpu"}}},
	}
	s, stub := covStore(t, covPods(), policies...)
	stub.add("nodes", nodes...)
	records, _ := s.List(context.Background())
	s.MarkSelected(context.Background(), records)
	if got, want := podsOf(records), map[string]string{"shop/gpu-only": "1", "shop/everywhere": "5"}; !reflect.DeepEqual(got, want) {
		t.Errorf("pods = %v, want %v", got, want)
	}

	s, stub = covStore(t, covPods(), policies...)
	stub.fail["nodes"] = true
	records, _ = s.List(context.Background())
	s.MarkSelected(context.Background(), records)
	if got, want := podsOf(records), map[string]string{"shop/gpu-only": "-", "shop/everywhere": "5"}; !reflect.DeepEqual(got, want) {
		t.Errorf("nodes unread: pods = %v, want %v", got, want)
	}
}

// The pods are read once for every reader within the same quarter of a
// minute, and again after it.
func TestThePodsAreReadOnceForAQuarterOfAMinute(t *testing.T) {
	s, stub := covStore(t, covPods(), covPolicy("shop", "web-allow", map[string]any{}))
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	s.podsNow = func() time.Time { return now }
	for i := 0; i < 5; i++ {
		records, _ := s.List(context.Background())
		s.MarkSelected(context.Background(), records)
	}
	if reads := stub.reads["pods"]; reads != 1 {
		t.Errorf("pods read %d times within the same moment, want 1", reads)
	}
	// A pod that came meanwhile is counted after the next read.
	more := covPod("shop", "web-new", map[string]string{"app": "web"}, "app")
	stub.add("pods", &more)
	now = now.Add(podSnapshotTTL + time.Second)
	records, _ := s.List(context.Background())
	s.MarkSelected(context.Background(), records)
	if got := podsOf(records)["shop/web-allow"]; stub.reads["pods"] != 2 || got != "6" {
		t.Errorf("after the wait: %d reads and %s pods, want 2 and 6", stub.reads["pods"], got)
	}
}

// The form asks before the policy exists: the same answer the list would give
// of it once stored, the first names, and the containers there are to choose.
func TestPodsSelectedBy(t *testing.T) {
	s, _ := covStore(t, covPods())
	ctx := context.Background()

	got, err := s.PodsSelectedBy(ctx, "shop", []byte(`{"podSelector":{"matchLabels":{"app":"web"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 3 || len(got.Pods) != 3 || got.Pods[0] != (SelectedPod{Namespace: "shop", Name: "web-1"}) {
		t.Errorf("labels: %+v", got)
	}
	// Every container of every pod the labels match, started or not: one that
	// runs later is to be chosen now.
	if want := []string{"app", "setup", "sidecar"}; !reflect.DeepEqual(got.Containers, want) {
		t.Errorf("containers = %v, want %v", got.Containers, want)
	}

	// Kept to one container: fewer pods, and the same containers to choose from.
	got, err = s.PodsSelectedBy(ctx, "shop", []byte(`{"podSelector":{"matchLabels":{"app":"web"}},"containerSelector":{"matchExpressions":[{"key":"name","operator":"In","values":["sidecar"]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 2 || !reflect.DeepEqual(got.Containers, []string{"app", "setup", "sidecar"}) {
		t.Errorf("one container: %+v", got)
	}

	got, err = s.PodsSelectedBy(ctx, "shop", []byte(`{"podSelector":{"matchLabels":{"app":"wbe"}}}`))
	if err != nil || got.Total != 0 || got.Pods == nil || got.Containers == nil {
		t.Errorf("nothing selected: %+v, %v", got, err)
	}

	// Cluster-wide, more than the names that are sent, and more than are
	// held at a time while reading.
	var many []corev1.Pod
	for i := 0; i < 2*podsAtATime+50; i++ {
		many = append(many, covPod("ns"+fmt.Sprint(i%4), fmt.Sprintf("p-%03d", i), map[string]string{"app": "many"}, "app"))
	}
	s, _ = covStore(t, many)
	got, err = s.PodsSelectedBy(ctx, "", []byte(`{"podSelector":{"matchLabels":{"app":"many"}}}`))
	if err != nil || got.Total != len(many) || len(got.Pods) != previewCap || got.Pods[0] != (SelectedPod{Namespace: "ns0", Name: "p-000"}) {
		t.Errorf("many: total %d, %d names, first %+v, %v", got.Total, len(got.Pods), got.Pods[0], err)
	}

	// What Tetragon would refuse is the caller's mistake.
	_, err = s.PodsSelectedBy(ctx, "shop", []byte(`{"podSelector":{"matchExpressions":[{"key":"app","operator":"Equals"}]}}`))
	if err == nil || !strings.Contains(err.Error(), ErrInvalidSelector.Error()) {
		t.Errorf("refused selector: err = %v", err)
	}
}

// Two hundred policies over five thousand pods, as the list counts them.
func BenchmarkMarkSelected(b *testing.B) {
	snap, records := benchCluster(5000, 200)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap.mark(records)
	}
}

// benchCluster is pods spread over fifty namespaces and forty workloads each,
// and policies of the kinds there are: most for one workload of a namespace,
// some for a container, a whole namespace or the whole cluster.
func benchCluster(pods, policies int) (*podSnapshot, []PolicyRecord) {
	var list []corev1.Pod
	for i := 0; i < pods; i++ {
		ns := fmt.Sprintf("ns-%02d", i%50)
		app := fmt.Sprintf("app-%02d", (i/50)%40)
		pod := covPod(ns, fmt.Sprintf("%s-7d9f8c6b5-%05d", app, i), map[string]string{
			"app": app, "app.kubernetes.io/name": app, "app.kubernetes.io/instance": app + "-prod",
			"pod-template-hash": "7d9f8c6b5", "tier": []string{"front", "back"}[i%2],
		}, "app", "istio-proxy", "setup:done")
		list = append(list, pod)
	}
	snap := covSnapshot(list)
	var records []PolicyRecord
	for i := 0; i < policies; i++ {
		ns := fmt.Sprintf("ns-%02d", i%50)
		spec := fmt.Sprintf(`{"podSelector":{"matchLabels":{"app":"app-%02d"}}}`, i%40)
		switch i % 10 {
		case 6:
			spec = fmt.Sprintf(`{"podSelector":{"matchLabels":{"app":"app-%02d"}},"containerSelector":{"matchExpressions":[{"key":"name","operator":"In","values":["app"]}]}}`, i%40)
		case 7:
			spec = `{"podSelector":{"matchExpressions":[{"key":"tier","operator":"NotIn","values":["back"]},{"key":"app","operator":"Exists"}]}}`
		case 8:
			spec = `{}`
		case 9:
			ns = ""
			spec = `{"podSelector":{"matchLabels":{"tier":"front"}},"containerSelector":{"matchExpressions":[{"key":"name","operator":"NotIn","values":["istio-proxy"]}]}}`
		}
		sel, err := podSelectionOf(ns, []byte(spec))
		if err != nil {
			panic(err)
		}
		records = append(records, PolicyRecord{Name: fmt.Sprintf("p-%03d", i), Namespace: ns, selection: sel})
	}
	return snap, records
}

// A list left open asks for the numbers alone. They are worked out once for
// each reading of the pods, however many ask, and the policies are read no
// more often than that.
func TestPodCountsAreWorkedOutOnceForEachReadingOfThePods(t *testing.T) {
	s, stub := covStore(t, covPods(),
		covPolicy("shop", "web-allow", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}}}),
		covPolicy("", "everything", map[string]any{}))
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	s.podsNow = func() time.Time { return now }
	lists := 0
	s.client.(*dynfake.FakeDynamicClient).PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		lists++
		return false, nil, nil
	})
	said := func(counts []PodCount) map[string]string {
		got := map[string]string{}
		for _, c := range counts {
			got[c.Scope+" "+c.Namespace+"/"+c.Name] = fmt.Sprint(*c.Pods)
		}
		return got
	}
	var first map[string]string
	for i := 0; i < 20; i++ {
		counts, age, err := s.PodCounts(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if want := time.Duration(i) * 500 * time.Millisecond; age != want {
			t.Errorf("asked %d: the policies are said to be %v old, want %v", i, age, want)
		}
		if first = said(counts); first["cluster /everything"] != "7" || first["namespaced shop/web-allow"] != "3" || len(first) != 2 {
			t.Fatalf("counts = %v", first)
		}
		now = now.Add(500 * time.Millisecond)
	}
	if stub.reads["pods"] != 1 || lists != 2 {
		t.Errorf("asked twenty times in ten seconds: %d readings of the pods and %d lists of policies, want 1 and 2 (one of each kind)", stub.reads["pods"], lists)
	}

	// A pod that came, and a policy that was made: both in the next reading.
	more := covPod("shop", "web-new", map[string]string{"app": "web"}, "app")
	stub.add("pods", &more)
	if _, err := s.client.Resource(tracingPolicyNamespacedGVR).Namespace("shop").Create(context.Background(), covPolicy("shop", "later", map[string]any{}), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(podSnapshotTTL)
	counts, age, err := s.PodCounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := said(counts)
	if got["namespaced shop/web-allow"] != "4" || got["cluster /everything"] != "8" || got["namespaced shop/later"] == "" || age != 0 {
		t.Errorf("after the wait: %v, %v old", got, age)
	}
}

// Nothing is said when the pods cannot be read, and the policies are not
// read for it.
func TestPodCountsWhenThePodsCannotBeRead(t *testing.T) {
	s, stub := covStore(t, covPods(), covPolicy("", "everything", map[string]any{}))
	stub.fail["pods"] = true
	if counts, _, err := s.PodCounts(context.Background()); err == nil {
		t.Errorf("counts = %v, want an error", counts)
	}
}
