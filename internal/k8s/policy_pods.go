package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
)

// Which pods, and which of their containers, a Tracing Policy applies to. It
// is decided here as Tetragon decides it, and nowhere else in Sentinel: the
// list's Pods column and the form's preview both read it from this file.
//
// Read from Tetragon 1.7.0, 1.7.1 and 1.8.0, which agree on all of it but
// nodeSelector, which only 1.8.0 has:
//
//   - pkg/sensors/k8s.go, updatePolicyFilter: what a selector that is not
//     given means;
//   - pkg/policyfilter/state.go, podMatches and containerMatches: the
//     namespace, the namespace as a label, and what a container is matched by;
//   - pkg/labels/labels.go: the operators;
//   - pkg/podhelpers/podhelpers.go: only containers that run now count;
//   - pkg/watcher/crdwatcher/nodeselector.go: the nodes a policy is loaded on.
//
// A pod on the host network is a pod like any other here: Tetragon tells
// processes apart by the cgroup of their container, not by their network.
// Processes of the node itself are no pod, and are not counted.

// podNamespaceLabel is the label Tetragon gives every pod before matching, so
// that a cluster-wide policy can select by namespace.
const podNamespaceLabel = "k8s:io.kubernetes.pod.namespace"

// labelRules is a label selector with something to ask. As a pointer, nil
// selects nothing, and one with no rule selects everything.
type labelRules []labelRule

type labelRule struct {
	key    string
	op     metav1.LabelSelectorOperator
	values []string
}

var everything = &labelRules{}

// rulesOf reads a selector as Tetragon's SelectorFromLabelSelector does: no
// check of what a key or a value may look like, and an operator it does not
// know is an error.
func rulesOf(sel *metav1.LabelSelector) (*labelRules, error) {
	if sel == nil {
		return nil, nil
	}
	rules := make(labelRules, 0, len(sel.MatchLabels)+len(sel.MatchExpressions))
	for k, v := range sel.MatchLabels {
		rules = append(rules, labelRule{key: k, op: metav1.LabelSelectorOpIn, values: []string{v}})
	}
	for _, e := range sel.MatchExpressions {
		switch e.Operator {
		case metav1.LabelSelectorOpIn, metav1.LabelSelectorOpNotIn, metav1.LabelSelectorOpExists, metav1.LabelSelectorOpDoesNotExist:
		default:
			return nil, fmt.Errorf("unknown operator: '%s'", e.Operator)
		}
		rules = append(rules, labelRule{key: e.Key, op: e.Operator, values: e.Values})
	}
	return &rules, nil
}

// match asks every rule of what label gives for its key.
func (r *labelRules) match(label func(key string) (string, bool)) bool {
	if r == nil {
		return false
	}
	for _, rule := range *r {
		val, has := label(rule.key)
		ok := false
		switch rule.op {
		case metav1.LabelSelectorOpExists:
			ok = has
		case metav1.LabelSelectorOpDoesNotExist:
			ok = !has
		case metav1.LabelSelectorOpIn:
			ok = has && slices.Contains(rule.values, val)
		case metav1.LabelSelectorOpNotIn:
			ok = !has || !slices.Contains(rule.values, val)
		}
		if !ok {
			return false
		}
	}
	return true
}

// podSelection is what a Tracing Policy applies to. The zero value, which is
// what a policy Tetragon refuses is given, applies to nothing.
type podSelection struct {
	// "" for a cluster-wide policy.
	namespace  string
	pods       *labelRules
	containers *labelRules
	// nil is every node.
	nodes *labelRules
}

// policySelectors is the part of a Tracing Policy's spec that says where it
// applies.
type policySelectors struct {
	PodSelector       *metav1.LabelSelector `json:"podSelector"`
	ContainerSelector *metav1.LabelSelector `json:"containerSelector"`
	HostSelector      *metav1.LabelSelector `json:"hostSelector"`
	NodeSelector      *metav1.LabelSelector `json:"nodeSelector"`
}

// podSelectionOf reads the spec of a policy, as JSON, in the given namespace
// ("" for a cluster-wide one). An error is a policy Tetragon does not load.
func podSelectionOf(namespace string, spec []byte) (podSelection, error) {
	var s policySelectors
	if len(spec) > 0 {
		if err := json.Unmarshal(spec, &s); err != nil {
			return podSelection{}, err
		}
	}
	if s.HostSelector != nil {
		if namespace != "" {
			return podSelection{}, errors.New("a namespaced policy cannot have a hostSelector")
		}
		if len(s.HostSelector.MatchLabels)+len(s.HostSelector.MatchExpressions) > 0 {
			return podSelection{}, errors.New("hostSelector can only be empty")
		}
	}
	pods, err := rulesOf(s.PodSelector)
	if err != nil {
		return podSelection{}, fmt.Errorf("podSelector: %w", err)
	}
	containers, err := rulesOf(s.ContainerSelector)
	if err != nil {
		return podSelection{}, fmt.Errorf("containerSelector: %w", err)
	}
	// Pods with no word on containers is every container of them, and the
	// other way round. With neither, a policy is for everything it can
	// reach, unless it names the host and so says what it is for.
	switch {
	case pods != nil && containers == nil:
		containers = everything
	case containers != nil && pods == nil:
		pods = everything
	case pods == nil && containers == nil && s.HostSelector == nil:
		pods, containers = everything, everything
	}
	// A nodeSelector the agent cannot read keeps the policy from no node.
	nodes, err := rulesOf(s.NodeSelector)
	if err != nil {
		nodes = nil
	}
	return podSelection{namespace: namespace, pods: pods, containers: containers, nodes: nodes}, nil
}

// selectionOf is that for a policy in the cluster. One Tetragon refuses to
// load selects nothing.
func selectionOf(item *unstructured.Unstructured) podSelection {
	spec, _ := json.Marshal(item.Object["spec"])
	selection, _ := podSelectionOf(item.GetNamespace(), spec)
	return selection
}

// forPod reports whether the policy is for this pod at all: by its namespace,
// its labels, and the node it is on. nodeLabels is asked only by a policy
// kept to some nodes; a node it does not know keeps the policy from nothing.
func (p podSelection) forPod(pod *PodInfo, nodeLabels map[string]map[string]string) bool {
	if p.namespace != "" && pod.Namespace != p.namespace {
		return false
	}
	if p.nodes != nil {
		if labels, known := nodeLabels[pod.Node]; known && !p.nodes.match(func(k string) (string, bool) {
			v, ok := labels[k]
			return v, ok
		}) {
			return false
		}
	}
	return p.pods.match(func(k string) (string, bool) {
		v, ok := pod.Labels[k]
		if !ok && k == podNamespaceLabel {
			return pod.Namespace, true
		}
		return v, ok
	})
}

// forContainer reports whether the policy is for this container of a pod it
// is for.
func (p podSelection) forContainer(c *PodContainer) bool {
	return p.containers.match(func(k string) (string, bool) {
		switch k {
		case "name":
			return c.Name, true
		case "repo":
			return c.Repo, true
		}
		return "", false
	})
}

// selects reports whether the policy is in force in the pod now: it is for
// the pod, and for a container of it that runs.
func (p podSelection) selects(pod *PodInfo, nodeLabels map[string]map[string]string) bool {
	if !p.forPod(pod, nodeLabels) {
		return false
	}
	for i := range pod.Containers {
		if c := &pod.Containers[i]; c.Running && p.forContainer(c) {
			return true
		}
	}
	return false
}

// PodInfo is what is kept of a pod: what a policy selects it by, and what it
// is part of.
type PodInfo struct {
	Namespace string
	Name      string
	UID       string
	// It ran to its end, well or not: nothing of it will run again.
	Over    bool
	Node    string
	Labels  map[string]string
	Created time.Time
	// Since when it is ready; zero while it is not.
	Ready time.Time
	// The Deployment, StatefulSet, DaemonSet, CronJob or Job it belongs to,
	// and the pod itself (Kind "Pod") when nothing owns it.
	Workload Workload
	// Which version of that it is of, where it is rolled out: see rollout.go.
	Version string
	// Every container it is to have: init, ordinary and ephemeral.
	Containers []PodContainer
}

// PodContainer is a container of a pod.
type PodContainer struct {
	Name string
	// Where its image is from, without tag or digest; known once it started.
	Repo string
	// Tetragon applies a policy only to a container that runs.
	Running bool
	// Since when it runs.
	Since time.Time
	// The image it is to run, as the pod names it.
	Image string
	// The last run of it that ended, from when to when. Not that of an init
	// container that did what it was for.
	Began, Ended time.Time
	// That run ended for want of memory.
	OOM bool
}

// podSnapshotTTL is for how long one reading of the pods answers everyone.
const podSnapshotTTL = 15 * time.Second

// podSnapshot is every pod of the cluster at one moment, by namespace and
// name.
type podSnapshot struct {
	pods  []PodInfo
	start map[string]int // namespace → index of its first pod
	// The labels of every node, read when a policy first asks.
	nodes func() (map[string]map[string]string, error)
	// "namespace/Kind/name" of every ReplicaSet and Job, and of what owns
	// one: workloads that are there whether or not they have a pod.
	tops map[string]bool
	// See workloadKeys.
	keys     []string
	keysOnce sync.Once
	// The newest version of each workload that had one before it; nil when
	// that could not be read. See rollout.go.
	newest map[string]string
	// Every image named so far, each kept once.
	images map[string]string
}

func newPodSnapshot() *podSnapshot {
	return &podSnapshot{nodes: func() (map[string]map[string]string, error) { return nil, nil }}
}

// add keeps what is needed of some pods. owners is as podWorkloads takes it.
func (snap *podSnapshot) add(pods []corev1.Pod, owners map[string]metav1.OwnerReference) {
	workloads := podWorkloads(pods, owners)
	for i := range pods {
		pod := &pods[i]
		info := PodInfo{
			Namespace: pod.Namespace,
			Name:      pod.Name,
			UID:       string(pod.UID),
			Over:      pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed,
			Node:      pod.Spec.NodeName,
			Labels:    pod.Labels,
			Created:   pod.CreationTimestamp.Time,
			Workload:  Workload{Kind: "Pod", Name: pod.Name},
		}
		for _, c := range pod.Status.Conditions {
			if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
				info.Ready = c.LastTransitionTime.Time
			}
		}
		if w, ok := workloads[pod.Namespace+"/"+pod.Name]; ok {
			info.Workload = w
			info.Version = pod.Labels[versionLabel[w.Kind]]
		}
		info.Containers = make([]PodContainer, 0, len(pod.Spec.InitContainers)+len(pod.Spec.Containers)+len(pod.Spec.EphemeralContainers))
		for _, c := range pod.Spec.InitContainers {
			info.Containers = append(info.Containers, PodContainer{Name: c.Name, Image: snap.image(c.Image)})
		}
		for _, c := range pod.Spec.Containers {
			info.Containers = append(info.Containers, PodContainer{Name: c.Name, Image: snap.image(c.Image)})
		}
		for _, c := range pod.Spec.EphemeralContainers {
			info.Containers = append(info.Containers, PodContainer{Name: c.Name, Image: snap.image(c.Image)})
		}
		for kind, statuses := range [][]corev1.ContainerStatus{pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses, pod.Status.EphemeralContainerStatuses} {
			for _, st := range statuses {
				for j := range info.Containers {
					c := &info.Containers[j]
					if c.Name != st.Name {
						continue
					}
					end := st.State.Terminated
					if end == nil {
						end = st.LastTerminationState.Terminated
					}
					if end != nil && !(kind == 0 && end.ExitCode == 0) {
						c.Began, c.Ended = end.StartedAt.Time, end.FinishedAt.Time
						c.OOM = end.Reason == "OOMKilled"
						// One that could not be started at all has no start.
						if c.Began.Unix() <= 0 {
							c.Began = c.Ended
						}
					}
					if st.State.Running == nil {
						continue
					}
					c.Running, c.Since = true, st.State.Running.StartedAt.Time
					// "registry/name@sha256:…", and nothing else is a repo.
					if parts := strings.Split(st.ImageID, "@"); len(parts) == 2 {
						c.Repo = parts[0]
					}
				}
			}
		}
		snap.pods = append(snap.pods, info)
	}
}

// image is the name of an image, the same string for every container of it.
func (snap *podSnapshot) image(name string) string {
	if kept, ok := snap.images[name]; ok {
		return kept
	}
	if snap.images == nil {
		snap.images = map[string]string{}
	}
	snap.images[name] = name
	return name
}

// done puts the pods in order, once all are added.
func (snap *podSnapshot) done() {
	snap.images = nil
	sort.Slice(snap.pods, func(i, j int) bool {
		if snap.pods[i].Namespace != snap.pods[j].Namespace {
			return snap.pods[i].Namespace < snap.pods[j].Namespace
		}
		return snap.pods[i].Name < snap.pods[j].Name
	})
	snap.start = map[string]int{}
	for i := len(snap.pods) - 1; i >= 0; i-- {
		snap.start[snap.pods[i].Namespace] = i
	}
}

// within is the pods a policy of the given namespace can reach at all.
func (snap *podSnapshot) within(namespace string) []PodInfo {
	if namespace == "" {
		return snap.pods
	}
	from, ok := snap.start[namespace]
	if !ok {
		return nil
	}
	to := from
	for to < len(snap.pods) && snap.pods[to].Namespace == namespace {
		to++
	}
	return snap.pods[from:to]
}

// nodeLabelsFor reads the nodes for a policy that is kept to some, and for
// no other.
func (snap *podSnapshot) nodeLabelsFor(sel podSelection) (map[string]map[string]string, error) {
	if sel.nodes == nil {
		return nil, nil
	}
	return snap.nodes()
}

// selected is the pods a policy is in force in now, in order. A policy kept
// to some nodes selects none here when the nodes could not be read; mark and
// PodsSelectedBy say so instead.
func (snap *podSnapshot) selected(sel podSelection) []*PodInfo {
	nodeLabels, err := snap.nodeLabelsFor(sel)
	if err != nil {
		return nil
	}
	var out []*PodInfo
	pods := snap.within(sel.namespace)
	for i := range pods {
		if sel.selects(&pods[i], nodeLabels) {
			out = append(out, &pods[i])
		}
	}
	return out
}

// mark gives each policy the number of pods it selects.
func (snap *podSnapshot) mark(records []PolicyRecord) {
	for i := range records {
		sel := records[i].selection
		nodeLabels, err := snap.nodeLabelsFor(sel)
		if err != nil {
			continue
		}
		n := 0
		pods := snap.within(sel.namespace)
		for j := range pods {
			if sel.selects(&pods[j], nodeLabels) {
				n++
			}
		}
		records[i].Pods = &n
	}
}

// podsCache is the last reading of the pods.
type podsCache struct {
	mu     sync.Mutex
	snap   *podSnapshot
	err    error
	expiry time.Time

	counts countsCache
}

// pods is every pod of the cluster, read at most every podSnapshotTTL. A
// reading that failed is the answer for as long: nothing is concluded from
// it, and a failing API is not asked on every request.
func (s *Store) pods(ctx context.Context) (*podSnapshot, error) {
	if s.typed == nil {
		return nil, fmt.Errorf("kubernetes client not initialised")
	}
	now := s.podsClock()
	c := &s.podsRead
	c.mu.Lock()
	defer c.mu.Unlock()
	if now().Before(c.expiry) {
		return c.snap, c.err
	}
	// Not ended with the request that happened to start it: the next one
	// waits for the same reading.
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	c.snap, c.err = s.readPods(loadCtx)
	c.expiry = now().Add(podSnapshotTTL)
	return c.snap, c.err
}

func (s *Store) podsClock() func() time.Time {
	if s.podsNow != nil {
		return s.podsNow
	}
	return time.Now
}

// PodCount is how many pods one policy selects now, and nothing else of the
// policy: what a list that is left open asks for again and again.
type PodCount struct {
	Scope     string `json:"scope"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Pods      *int   `json:"pods,omitempty"`
	// What it no longer selects: see WithLost.
	Lost []LostWorkload `json:"lost,omitempty"`
	// What it blocks the rollout of: see WithBlocked.
	Blocks []BlockedWorkload `json:"blocks,omitempty"`
}

// countsCache is the numbers worked out from one reading of the pods.
type countsCache struct {
	mu     sync.Mutex
	of     *podSnapshot
	counts []PodCount
	read   time.Time
}

// PodCounts is that number for every policy, and how long ago the policies
// were read for it. It is worked out once for each reading of the pods,
// however many ask: an open list costs the cluster nothing of its own. The
// age is for the one who asks to tell an answer from before a change of a
// policy it has since read.
func (s *Store) PodCounts(ctx context.Context) ([]PodCount, time.Duration, error) {
	snap, err := s.pods(ctx)
	if err != nil {
		return nil, 0, err
	}
	now := s.podsClock()
	c := &s.podsRead.counts
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.of != snap {
		read := now()
		records, err := s.List(ctx)
		if err != nil {
			return nil, 0, err
		}
		snap.mark(records)
		counts := make([]PodCount, len(records))
		for i, r := range records {
			counts[i] = PodCount{Scope: r.Scope, Namespace: r.Namespace, Name: r.Name, Pods: r.Pods}
		}
		c.of, c.counts, c.read = snap, counts, read
	}
	return c.counts, now().Sub(c.read), nil
}

// podsAtATime is how many pods are held as the API gives them, before what
// is needed of them is kept and the rest let go.
const podsAtATime = 200

func (s *Store) readPods(ctx context.Context) (*podSnapshot, error) {
	// As CachedPodWorkloads reads them. Without either of these a pod is
	// named by what owns it directly, the ReplicaSet or the Job.
	owners := map[string]metav1.OwnerReference{}
	tops := map[string]bool{}
	newest := versions{}
	owned := func(kind string) func(*metav1.PartialObjectMetadata) {
		return func(o *metav1.PartialObjectMetadata) {
			if kind == "ReplicaSet" {
				newest.replicaSet(o)
			}
			tops[workloadKey(o.Namespace, Workload{Kind: kind, Name: o.Name})] = true
			if ref := metav1.GetControllerOf(o); ref != nil {
				owners[kind+"/"+o.Namespace+"/"+o.Name] = *ref
				tops[workloadKey(o.Namespace, Workload{Kind: ref.Kind, Name: ref.Name})] = true
			}
		}
	}
	versioned := eachListed(ctx, s.typed.AppsV1().RESTClient(), "replicasets", owned("ReplicaSet")) == nil
	_ = eachListed(ctx, s.typed.BatchV1().RESTClient(), "jobs", owned("Job"))
	// Which version of a workload is the new one: see rollout.go.
	versioned = versioned && eachListed(ctx, s.typed.AppsV1().RESTClient(), "statefulsets", newest.statefulSet) == nil
	versioned = versioned && eachListed(ctx, s.typed.AppsV1().RESTClient(), "daemonsets", newest.daemonSet) == nil

	snap := newPodSnapshot()
	snap.tops = tops
	if versioned {
		snap.newest = newest.newest()
	}
	some := make([]corev1.Pod, 0, podsAtATime)
	err := eachListed(ctx, s.typed.CoreV1().RESTClient(), "pods", func(pod *corev1.Pod) {
		if some = append(some, *pod); len(some) == podsAtATime {
			snap.add(some, owners)
			some = some[:0]
		}
	})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	snap.add(some, owners)
	snap.done()
	snap.nodes = sync.OnceValues(func() (map[string]map[string]string, error) {
		nodeCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		labels := map[string]map[string]string{}
		err := eachListed(nodeCtx, s.typed.CoreV1().RESTClient(), "nodes", func(n *metav1.PartialObjectMetadata) {
			labels[n.Name] = n.Labels
		})
		if err != nil {
			return nil, fmt.Errorf("list nodes: %w", err)
		}
		return labels, nil
	})
	return snap, nil
}

// eachListed reads everything of one kind from the API server's cache, as
// fromCache does, and hands over one object at a time as the answer comes in.
//
// A list read whole is held twice, as the answer and as what was made of it.
// For 5000 pods that was 92 MiB at its highest, every time, in a process
// that may have 512; read this way it was 8.
func eachListed[T any](ctx context.Context, api rest.Interface, resource string, each func(*T)) error {
	// The clientset of tests that have no API server gives a client that is
	// none.
	if c, ok := api.(*rest.RESTClient); ok && c == nil {
		return errors.New("no API server to read from")
	}
	body, err := api.Get().Resource(resource).Param("resourceVersion", fromCache.ResourceVersion).SetHeader("Accept", "application/json").Stream(ctx)
	if err != nil {
		return err
	}
	defer body.Close()
	dec := json.NewDecoder(body)
	if _, err := dec.Token(); err != nil { // {
		return err
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		if key != "items" {
			var skipped json.RawMessage
			if err := dec.Decode(&skipped); err != nil {
				return err
			}
			continue
		}
		// "[", or null for a list of nothing.
		if open, err := dec.Token(); err != nil {
			return err
		} else if open != json.Delim('[') {
			continue
		}
		for dec.More() {
			var item T
			if err := dec.Decode(&item); err != nil {
				return err
			}
			each(&item)
		}
		if _, err := dec.Token(); err != nil { // ]
			return err
		}
	}
	return nil
}

// MarkSelected fills in how many pods each policy selects now. Nothing is
// said when the pods could not be read, nor of a policy kept to some nodes
// when the nodes could not.
func (s *Store) MarkSelected(ctx context.Context, records []PolicyRecord) {
	snap, err := s.pods(ctx)
	if err != nil {
		return
	}
	snap.mark(records)
}

// PodsSelected is the answer to "which pods would this policy select".
type PodsSelected struct {
	Total int `json:"total"`
	// The first previewCap of them.
	Pods []SelectedPod `json:"pods"`
	// Every container of every pod the policy is for, whether it runs now
	// and whether the policy names it or not: what there is to choose from.
	Containers []string `json:"containers"`
}

// PodsSelectedBy says which pods a Tracing Policy with this spec (as JSON)
// would select now, in the given namespace or, with "", cluster-wide. A spec
// Tetragon would not load is ErrInvalidSelector.
func (s *Store) PodsSelectedBy(ctx context.Context, namespace string, spec []byte) (PodsSelected, error) {
	sel, err := podSelectionOf(namespace, spec)
	if err != nil {
		return PodsSelected{}, fmt.Errorf("%w: %v", ErrInvalidSelector, err)
	}
	snap, err := s.pods(ctx)
	if err != nil {
		return PodsSelected{}, err
	}
	nodeLabels, err := snap.nodeLabelsFor(sel)
	if err != nil {
		return PodsSelected{}, err
	}
	out := PodsSelected{Pods: []SelectedPod{}, Containers: []string{}}
	seen := map[string]bool{}
	pods := snap.within(namespace)
	for i := range pods {
		pod := &pods[i]
		if !sel.forPod(pod, nodeLabels) {
			continue
		}
		for _, c := range pod.Containers {
			if !seen[c.Name] {
				seen[c.Name] = true
				out.Containers = append(out.Containers, c.Name)
			}
		}
		if !sel.selects(pod, nodeLabels) {
			continue
		}
		out.Total++
		if len(out.Pods) < previewCap {
			out.Pods = append(out.Pods, SelectedPod{Namespace: pod.Namespace, Name: pod.Name})
		}
	}
	sort.Strings(out.Containers)
	return out, nil
}
