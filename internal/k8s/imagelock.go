package k8s

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/cooloo9871/K8s_Sentinel/internal/policy"
)

// An image lock is a policy nobody fills in: a workload may run the files its
// images came with, started by its own processes, and nothing else. A tool
// written into the container after it started is not on the list, and a
// command sent in from outside is not started by the container.
//
// Tetragon matches a path and has no notion of "came with the image", so the
// list is read on the node, from a running container of each image, and kept
// up to date as the workload's images change.

const (
	// annotationImageLock marks the policy and names the workload: "Kind/name".
	annotationImageLock = "sentinel.io/image-lock"
	// annotationImageLockBuilt is what the list was read from, to tell when it
	// has to be read again.
	annotationImageLockBuilt = "sentinel.io/image-lock-built-from"

	imageLockPrefix = "image-lock-"
	// An object has to fit in etcd, which takes about 1.5 MB.
	imageLockMaxBytes = 1_000_000
)

var (
	ErrWorkloadNotFound = errors.New("workload not found")
	ErrNoRunningPod     = errors.New("the workload has no running pod to read its image from")
	ErrImageTooLarge    = errors.New("the images have more executable files than one policy can list")
)

// imageFilesScript reads container IDs, one a line, and for each prints the ID
// alone, then the ID and the path of every executable file its image came
// with, tab-separated.
//
// A container's ID is also in the cgroup of what the runtime keeps beside it
// on the node (conmon, under CRI-O), and that process sees the node's files,
// not the image's. Only a process whose root is not the node's is read from.
//
// "Came with the image" is what is on the container's root filesystem and not
// in the layer the container writes to: a file dropped in before the list was
// read must not be on it. On a root that is not an overlay nothing can be told
// apart, and every file is listed. Volumes are other filesystems and are left
// out. A name with a tab or a newline in it is passed over, those being what
// separates the output.
const imageFilesScript = "# " + procNamesMark + `
P=/procRoot; [ -d $P/1 ] || P=/proc
nl='
'
tab=$(printf '\t')
while read -r cid; do
  case $cid in ''|*[!0-9a-f]*) continue ;; esac
  d=
  for c in $(grep -l -- "$cid" $P/[0-9]*/cgroup 2>/dev/null); do
    x=${c%/cgroup}
    [ -d "$x/root/" ] || continue
    if [ "$x/root/" -ef "$P/1/root/" ]; then continue; fi
    d=$x; break
  done
  [ -n "$d" ] || continue
  up=$(sed -n 's/^[0-9]* [0-9]* [^ ]* \/ \/ .* - overlay .*[ ,]upperdir=\([^, ]*\).*/\1/p' $d/mountinfo 2>/dev/null | head -n1)
  [ -n "$up" ] && up=$P/1/root$up
  printf '%s\t\n' "$cid"
  find "$d/root/" -xdev -type f -perm /111 -print0 2>/dev/null | while IFS= read -r -d '' f; do
    p=/${f#"$d/root/"}
    case $p in *"$nl"*|*"$tab"*) continue ;; esac
    if [ -n "$up" ] && [ -e "$up$p" ]; then continue; fi
    printf '%s\t%s\n' "$cid" "$p"
  done
done
exit 0
`

// parseImageFiles reads the script's output: for each container it found, the
// paths it listed.
func parseImageFiles(out []byte) map[string][]string {
	files := make(map[string][]string)
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 2 || f[0] == "" {
			continue
		}
		if f[1] == "" {
			if _, ok := files[f[0]]; !ok {
				files[f[0]] = nil
			}
			continue
		}
		if strings.HasPrefix(f[1], "/") {
			files[f[0]] = append(files[f[0]], f[1])
		}
	}
	return files
}

// Workload names a Deployment, StatefulSet or DaemonSet.
type Workload struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// ListWorkloads returns the workloads of a namespace an image lock can be put
// on: the kinds that keep pods running under one selector.
func (s *Store) ListWorkloads(ctx context.Context, namespace string) ([]Workload, error) {
	out := []Workload{}
	deps, err := s.typed.AppsV1().Deployments(namespace).List(ctx, fromCache)
	if err != nil {
		return nil, err
	}
	for _, d := range deps.Items {
		out = append(out, Workload{"Deployment", d.Name})
	}
	sets, err := s.typed.AppsV1().StatefulSets(namespace).List(ctx, fromCache)
	if err != nil {
		return nil, err
	}
	for _, d := range sets.Items {
		out = append(out, Workload{"StatefulSet", d.Name})
	}
	dss, err := s.typed.AppsV1().DaemonSets(namespace).List(ctx, fromCache)
	if err != nil {
		return nil, err
	}
	for _, d := range dss.Items {
		out = append(out, Workload{"DaemonSet", d.Name})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Kind < out[j].Kind
	})
	return out, nil
}

// workloadSpec returns a workload's selector and pod template.
func (s *Store) workloadSpec(ctx context.Context, namespace, kind, name string) (*metav1.LabelSelector, *corev1.PodSpec, error) {
	var sel *metav1.LabelSelector
	var spec *corev1.PodSpec
	var err error
	switch kind {
	case "Deployment":
		w, e := s.typed.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err = e; e == nil {
			sel, spec = w.Spec.Selector, &w.Spec.Template.Spec
		}
	case "StatefulSet":
		w, e := s.typed.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err = e; e == nil {
			sel, spec = w.Spec.Selector, &w.Spec.Template.Spec
		}
	case "DaemonSet":
		w, e := s.typed.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err = e; e == nil {
			sel, spec = w.Spec.Selector, &w.Spec.Template.Spec
		}
	default:
		return nil, nil, ErrWorkloadNotFound
	}
	if k8serrors.IsNotFound(err) {
		return nil, nil, ErrWorkloadNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if sel == nil {
		return nil, nil, ErrWorkloadNotFound
	}
	return sel, spec, nil
}

// startedFromOutside reports whether the kubelet itself runs commands in the
// workload's containers, or the containers do not each have a process tree of
// their own. In either case "started by the container's first process" cannot
// be the rule: a probe is started from outside like any kubectl exec, and in a
// shared process namespace the first process is not the container's.
func startedFromOutside(spec *corev1.PodSpec) bool {
	if spec.HostPID || (spec.ShareProcessNamespace != nil && *spec.ShareProcessNamespace) {
		return true
	}
	for _, c := range longRunning(spec) {
		for _, p := range []*corev1.Probe{c.LivenessProbe, c.ReadinessProbe, c.StartupProbe} {
			if p != nil && p.Exec != nil {
				return true
			}
		}
		if l := c.Lifecycle; l != nil {
			if (l.PostStart != nil && l.PostStart.Exec != nil) || (l.PreStop != nil && l.PreStop.Exec != nil) {
				return true
			}
		}
	}
	return false
}

// longRunning is the containers that stay: the pod's own and its sidecars,
// which are written among the init containers and restarted like the others.
func longRunning(spec *corev1.PodSpec) []corev1.Container {
	out := append([]corev1.Container{}, spec.Containers...)
	for _, c := range spec.InitContainers {
		if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			out = append(out, c)
		}
	}
	return out
}

// lockSource is one running container to read an image's files from.
type lockSource struct {
	node, containerID string
}

// stoppedContainer is a container that is not running, with the image it ran.
// again says that it is started again: its pod has not ended.
type stoppedContainer struct {
	name, image string
	again       bool
}

// lockTargets looks at the workload's running pods: the containers the policy
// is to cover, one running container of each image among them, and a string
// that changes when either does. Beside them, the containers that are not
// running, which are returned with ErrNoRunningPod too, and whether any pod
// is one the kubelet runs commands in: a container a webhook put in is in the
// pod and not in the workload it was made from.
func (s *Store) lockTargets(ctx context.Context, namespace string, selector *metav1.LabelSelector) (containers []string, sources map[string]lockSource, built string, stopped []stoppedContainer, outside bool, err error) {
	sel, err := metav1.LabelSelectorAsSelector(selector)
	if err != nil {
		return nil, nil, "", nil, false, err
	}
	pods, err := s.typed.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: sel.String()})
	if err != nil {
		return nil, nil, "", nil, false, err
	}
	names := map[string]bool{}
	sources = map[string]lockSource{}
	for _, p := range pods.Items {
		if p.DeletionTimestamp != nil {
			continue
		}
		outside = outside || startedFromOutside(&p.Spec)
		// A sidecar's status is kept with the init containers'.
		statuses := append([]corev1.ContainerStatus{}, p.Status.ContainerStatuses...)
		for _, c := range longRunning(&p.Spec)[len(p.Spec.Containers):] {
			for _, cs := range p.Status.InitContainerStatuses {
				if cs.Name == c.Name {
					statuses = append(statuses, cs)
				}
			}
		}
		for _, cs := range statuses {
			_, id, ok := strings.Cut(cs.ContainerID, "://")
			if cs.State.Running == nil || !ok || id == "" {
				if cs.ImageID != "" {
					over := p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed
					stopped = append(stopped, stoppedContainer{cs.Name, cs.ImageID, !over})
				}
				continue
			}
			image := cs.ImageID
			if image == "" {
				image = cs.Image
			}
			names[cs.Name] = true
			if _, seen := sources[image]; !seen {
				sources[image] = lockSource{node: p.Spec.NodeName, containerID: id}
			}
		}
	}
	if len(sources) == 0 {
		return nil, nil, "", stopped, outside, ErrNoRunningPod
	}
	images := make([]string, 0, len(sources))
	for image := range sources {
		images = append(images, image)
	}
	for n := range names {
		containers = append(containers, n)
	}
	sort.Strings(containers)
	return containers, sources, targetsBuilt(containers, images), stopped, outside, nil
}

func targetsBuilt(containers, images []string) string {
	sort.Strings(images)
	return strings.Join(containers, ",") + "|" + strings.Join(images, ",")
}

// lockKept stands among the images a list was read from when the list also
// keeps what it had before: see kept.
const lockKept = "+kept"

// builtImages is the images a list was read from.
func builtImages(built string) []string {
	parts := strings.Split(built, "|")
	if len(parts) < 2 {
		return nil
	}
	return strings.Split(parts[1], ",")
}

// kept is the containers that are waiting to be started again and whose
// image the list was read from. Such a container is not gone: its files stay
// on the list, though there is no container to read them from just now.
func kept(stopped []stoppedContainer, built string) (names, images []string) {
	read := builtImages(built)
	for _, c := range stopped {
		if !c.again || !slices.Contains(read, c.image) {
			continue
		}
		if !slices.Contains(names, c.name) {
			names = append(names, c.name)
		}
		if !slices.Contains(images, c.image) {
			images = append(images, c.image)
		}
	}
	return names, images
}

// lockList is the files on an image lock's list.
func lockList(lock *unstructured.Unstructured) []string {
	probes, _, _ := unstructured.NestedSlice(lock.Object, "spec", "kprobes")
	var out []string
	for _, p := range probes {
		sels, _, _ := unstructured.NestedSlice(p.(map[string]any), "selectors")
		for _, sel := range sels {
			args, _, _ := unstructured.NestedSlice(sel.(map[string]any), "matchArgs")
			for _, a := range args {
				values, _, _ := unstructured.NestedStringSlice(a.(map[string]any), "values")
				out = append(out, values...)
			}
		}
	}
	return out
}

// imageFilesOn runs the script on one node. A variable so that a test can
// answer in its place.
var imageFilesOn = func(ctx context.Context, s *Store, node string, containerIDs []string) ([]byte, error) {
	agents, err := s.findAllTetragonPods(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range agents {
		if a.Node != node {
			continue
		}
		var stdin bytes.Buffer
		for _, id := range containerIDs {
			fmt.Fprintln(&stdin, id)
		}
		return s.execInAgent(ctx, a.Name, imageFilesScript, &stdin)
	}
	return nil, fmt.Errorf("no Tetragon agent on node %s", node)
}

// imageFiles reads the executable files of every image, and returns them as
// one sorted list.
func (s *Store) imageFiles(ctx context.Context, sources map[string]lockSource) ([]string, error) {
	byNode := map[string][]string{}
	for _, src := range sources {
		byNode[src.node] = append(byNode[src.node], src.containerID)
	}
	seen := map[string]bool{}
	size := 0
	for node, ids := range byNode {
		out, err := imageFilesOn(ctx, s, node, ids)
		if err != nil {
			return nil, fmt.Errorf("read image files on node %s: %w", node, err)
		}
		files := parseImageFiles(out)
		for _, id := range ids {
			// A list that came back empty would make a policy that stops
			// everything the workload runs.
			if len(files[id]) == 0 {
				return nil, fmt.Errorf("no executable files were read from container %.12s on node %s", id, node)
			}
			for _, p := range files[id] {
				if !seen[p] {
					seen[p] = true
					size += len(p)
				}
			}
		}
	}
	if size > imageLockMaxBytes {
		return nil, ErrImageTooLarge
	}
	paths := make([]string, 0, len(seen))
	for p := range seen {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths, nil
}

// imageLockObject builds the policy. The hook is the one where the kernel has
// already found the file it is about to run: a shell that tries a command in
// each directory of PATH makes an execve for every one of them, and at the
// system call those attempts are indistinguishable from running something that
// is not on the list.
func imageLockObject(namespace string, w Workload, selector *metav1.LabelSelector, containers, paths []string, built, action string, outside bool) (*unstructured.Unstructured, error) {
	podSelector, err := runtime.DefaultUnstructuredConverter.ToUnstructured(selector)
	if err != nil {
		return nil, err
	}
	act := func() []any { return []any{map[string]any{"action": action}} }
	list := func(in []string) []any {
		out := make([]any, len(in))
		for i, v := range in {
			out[i] = v
		}
		return out
	}
	selectors := []any{}
	if !outside {
		selectors = append(selectors, map[string]any{
			"matchPIDs": []any{map[string]any{
				"operator":       "NotIn",
				"followForks":    true,
				"isNamespacePID": true,
				"values":         []any{int64(1)},
			}},
			"matchActions": act(),
		})
	}
	selectors = append(selectors, map[string]any{
		"matchArgs": []any{map[string]any{
			"index":    int64(0),
			"operator": "NotEqual",
			"values":   list(paths),
		}},
		"matchActions": act(),
	})
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v1alpha1",
		"kind":       "TracingPolicyNamespaced",
		"metadata": map[string]any{
			"name":      imageLockPrefix + strings.ToLower(w.Name),
			"namespace": namespace,
			"annotations": map[string]any{
				annotationImageLock:      w.Kind + "/" + w.Name,
				annotationImageLockBuilt: built,
			},
		},
		"spec": map[string]any{
			"podSelector": podSelector,
			// Not the init containers that run once: they have gone, so there
			// is nothing to read their images from.
			"containerSelector": map[string]any{
				"matchExpressions": []any{map[string]any{
					"key":      "name",
					"operator": "In",
					"values":   list(containers),
				}},
			},
			"kprobes": []any{map[string]any{
				"call":    "security_bprm_check",
				"syscall": false,
				"args": []any{map[string]any{
					"index": int64(0),
					"type":  "linux_binprm",
				}},
				"selectors": selectors,
			}},
		},
	}}, nil
}

// ImageLockName is the name the policy for a workload is given.
func ImageLockName(workload string) string { return imageLockPrefix + strings.ToLower(workload) }

// CreateImageLock puts an image lock on a workload. It reports whether
// commands sent in from outside are stopped too, which they are not where the
// kubelet sends its own.
func (s *Store) CreateImageLock(ctx context.Context, namespace string, w Workload, mode, createdBy string) (blocksOutside bool, err error) {
	obj, outside, err := s.buildImageLock(ctx, namespace, w, modeAction(mode))
	if err != nil {
		return false, err
	}
	setCreatedByAnnotation(obj, createdBy)
	if _, err := s.client.Resource(tracingPolicyNamespacedGVR).Namespace(namespace).Create(ctx, obj, metav1.CreateOptions{}); err != nil {
		return false, err
	}
	return !outside, nil
}

func (s *Store) buildImageLock(ctx context.Context, namespace string, w Workload, action string) (*unstructured.Unstructured, bool, error) {
	selector, spec, err := s.workloadSpec(ctx, namespace, w.Kind, w.Name)
	if err != nil {
		return nil, false, err
	}
	containers, sources, built, _, inPods, err := s.lockTargets(ctx, namespace, selector)
	if err != nil {
		return nil, false, err
	}
	paths, err := s.imageFiles(ctx, sources)
	if err != nil {
		return nil, false, err
	}
	outside := startedFromOutside(spec) || inPods
	obj, err := imageLockObject(namespace, w, selector, containers, paths, lockBuilt(built, selector, outside), action, outside)
	return obj, outside, err
}

// lockBuilt is everything a policy was made from. Not only the images: a
// probe added to the workload, or the workload made again under another
// selector, changes the policy with the same images running.
func lockBuilt(targets string, selector *metav1.LabelSelector, outside bool) string {
	return fmt.Sprintf("%s|%s|%t", targets, metav1.FormatLabelSelector(selector), outside)
}

// StartImageLockLoop keeps every image lock's list in step with the images its
// workload runs. A rollout brings an image whose files are not on the list
// yet; they can only be read once a container of it is running, so until the
// next pass what is new in that image is treated as not belonging.
//
// Where that stops the new container from starting at all, there is never a
// running container to read from, and the workload stays down. Sentinel does
// not take a lock out of Protect on its own to mend that: whoever can make a
// pod could then switch a lock off. It says so on the list, and the mode is
// for the administrator to change.
func (s *Store) StartImageLockLoop(ctx context.Context) {
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.syncImageLocks(ctx)
			}
		}
	}()
}

// unreadImage is the image of a container that is not running and that the
// list was not read from, or nothing. A container of an image already read
// that keeps stopping has some other trouble.
func unreadImage(stopped []stoppedContainer, built string) string {
	read := builtImages(built)
	if read == nil {
		return ""
	}
	for _, c := range stopped {
		if !slices.Contains(read, c.image) {
			return c.image
		}
	}
	return ""
}

// MarkImageBlocked sets, on each image lock in Protect whose workload has a
// container of an image not yet read that is not running, that image: the lock
// is what keeps it from starting.
func (s *Store) MarkImageBlocked(records []PolicyRecord) {
	for i := range records {
		// The mode as it is now: one just set to Monitoring stops nothing,
		// whatever the last pass found.
		if records[i].ImageLock == "" || records[i].Mode == "Monitoring" {
			continue
		}
		if image, ok := s.imageBlocked.Load(records[i].Namespace + "/" + records[i].Name); ok {
			records[i].ImageBlocked = image.(string)
		}
	}
}

func (s *Store) syncImageLocks(ctx context.Context) {
	list, err := s.client.Resource(tracingPolicyNamespacedGVR).Namespace("").List(ctx, fromCache)
	if err != nil {
		return
	}
	locks := map[string]bool{}
	for i := range list.Items {
		item := &list.Items[i]
		kind, name, ok := strings.Cut(item.GetAnnotations()[annotationImageLock], "/")
		if !ok {
			continue
		}
		locks[item.GetNamespace()+"/"+item.GetName()] = true
		// Its mode is being switched: writing its list now would end that
		// change as one made by someone else. The next pass does it.
		if _, changing := s.Changing(item.GetNamespace(), item.GetName()); changing {
			continue
		}
		if err := s.syncImageLock(ctx, item, Workload{kind, name}); err != nil {
			log.Printf("image-lock: %s/%s: %v", item.GetNamespace(), item.GetName(), err)
		}
	}
	// A lock that was deleted is not blocking anything, and one made later
	// under its name is not the one that was.
	s.imageBlocked.Range(func(key, _ any) bool {
		if !locks[key.(string)] {
			s.imageBlocked.Delete(key)
		}
		return true
	})
}

func (s *Store) syncImageLock(ctx context.Context, item *unstructured.Unstructured, w Workload) error {
	ns := item.GetNamespace()
	key := ns + "/" + item.GetName()
	selector, spec, err := s.workloadSpec(ctx, ns, w.Kind, w.Name)
	if errors.Is(err, ErrWorkloadNotFound) {
		// The policy outlives its workload until someone deletes it. It has
		// no container left to keep from starting.
		s.imageBlocked.Delete(key)
		return nil
	}
	if err != nil {
		return err
	}
	containers, sources, _, stopped, inPods, err := s.lockTargets(ctx, ns, selector)
	noPod := errors.Is(err, ErrNoRunningPod)
	if err != nil && !noPod {
		return err
	}
	was := item.GetAnnotations()[annotationImageLockBuilt]
	enforcing := detectMode(item.Object) != "Monitoring"
	if image := unreadImage(stopped, was); image != "" && enforcing {
		s.imageBlocked.Store(key, image)
	} else {
		s.imageBlocked.Delete(key)
	}
	if noPod {
		return nil
	}
	// A container that waits to be started again is counted with the ones
	// that run: its stops and starts are not a change of the workload.
	keptNames, keptImages := kept(stopped, was)
	for _, n := range keptNames {
		if !slices.Contains(containers, n) {
			containers = append(containers, n)
		}
	}
	sort.Strings(containers)
	images := keptImages
	for image := range sources {
		if !slices.Contains(images, image) {
			images = append(images, image)
		}
	}
	outside := startedFromOutside(spec) || inPods
	built := func(carried bool) string {
		if carried {
			return lockBuilt(targetsBuilt(containers, append(slices.Clone(images), lockKept)), selector, outside)
		}
		return lockBuilt(targetsBuilt(containers, slices.Clone(images)), selector, outside)
	}
	if built(len(keptImages) > 0 && slices.Contains(builtImages(was), lockKept)) == was {
		s.forgetReread(key)
		return nil
	}
	paths, err := s.imageFiles(ctx, sources)
	if err != nil {
		return err
	}
	// The lock as it is after the reading on the node, which takes seconds,
	// not as the pass listed it: its mode is kept, also one it was switched
	// to meanwhile, and Sentinel never takes one out of Protect by itself.
	ri := s.policies(ns)
	orig, err := ri.Get(ctx, item.GetName(), metav1.GetOptions{})
	if k8serrors.IsNotFound(err) || err == nil && orig.GetUID() != item.GetUID() {
		return nil
	}
	if err != nil {
		return err
	}
	// The files of a container that waits cannot be read: what the list has
	// stays, until every container runs and it is read from them alone.
	if len(keptImages) > 0 {
		for _, p := range lockList(orig) {
			if !slices.Contains(paths, p) {
				paths = append(paths, p)
			}
		}
		sort.Strings(paths)
	}
	action := policy.ActionPost
	if detectMode(orig.Object) != "Monitoring" {
		action = policy.ActionSigkill
	}
	obj, err := imageLockObject(ns, w, selector, containers, paths, built(len(keptImages) > 0), action, outside)
	if err != nil {
		return err
	}
	// The version that was read: a mode switched in the meantime is not
	// written over, and the next pass starts again from what is there.
	obj.SetResourceVersion(orig.GetResourceVersion())
	preserveCreatedBy(obj, orig)
	keepMark(obj, orig)
	out := BridgeOutcome{
		Namespace: ns, Name: item.GetName(), By: "sentinel", What: "image-lock",
		Was: imagesOf(orig), To: imagesOf(obj), Started: time.Now(), Changed: true, Unbridged: true,
	}
	// A lock in Monitoring stops nothing: there is nothing to keep covered
	// while the nodes load its list again. And nodes that did not load the
	// temporary policy of the last change are not waited for again: a list
	// that is not kept stops the rollout it is not kept for.
	why, deaf := "", false
	if action == policy.ActionSigkill {
		why, deaf = s.notLoading(ctx)
	}
	if action == policy.ActionPost || deaf {
		// One change of a policy at a time, with a temporary policy or not:
		// a mode switch that began meanwhile is left to end.
		s.bridges.pass.Lock()
		current, err := s.bridgeOf(ctx, ns, string(orig.GetUID()))
		if err == nil && current == nil {
			_, err = ri.Update(ctx, obj, metav1.UpdateOptions{})
		}
		s.bridges.pass.Unlock()
		if current != nil || k8serrors.IsConflict(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if deaf {
			out.Reason = "Applied without bridge: " + why + "."
		}
		s.said(key, out)
		return nil
	}
	started, err := s.beginChange(ctx, orig, obj, true, "image-lock", out.Was, out.To, "sentinel")
	var changing *ErrChanging
	if errors.As(err, &changing) || k8serrors.IsConflict(err) {
		return nil
	}
	if err == nil && !started {
		s.said(key, out)
	}
	return err
}

// imagesOf is the images an image lock's list was read from.
func imagesOf(lock *unstructured.Unstructured) string {
	images := slices.DeleteFunc(builtImages(lock.GetAnnotations()[annotationImageLockBuilt]), func(i string) bool { return i == lockKept })
	return strings.Join(images, ", ")
}
