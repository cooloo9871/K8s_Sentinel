package k8s

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cooloo9871/K8s_Sentinel/internal/policy"
)

// duringTheRead runs once, while the first list is being read on the node.
func duringTheRead(t *testing.T, do func()) {
	inner, done := imageFilesOn, false
	imageFilesOn = func(ctx context.Context, s *Store, node string, ids []string) ([]byte, error) {
		if !done {
			done = true
			do()
		}
		return inner(ctx, s, node, ids)
	}
	t.Cleanup(func() { imageFilesOn = inner })
}

// A lock that is switched to Monitoring while its images are being read on
// the node is read again in Monitoring: nothing in Protect is made for it.
func TestALockSwitchedToMonitoringDuringTheReadGetsNothingInProtect(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
	c, s := lockedCluster(t, "Protect", files)
	c.pod("web-2", "sha256:two", "c2")
	duringTheRead(t, func() {
		if _, err := s.StopEnforcing(context.Background()); err != nil {
			t.Errorf("Set all to Monitoring: %v", err)
		}
	})
	s.syncImageLocks(context.Background())
	for _, b := range c.bridges() {
		if detectMode(b.Object) != "Monitoring" {
			t.Errorf("lock in %s, temporary policy %s in %s", detectMode(c.lock().Object), b.GetName(), detectMode(b.Object))
		}
	}
	s.until("no temporary policy", func() bool { return len(c.bridges()) == 0 })
	s.syncImageLocks(context.Background())
	s.until("no temporary policy", func() bool { return len(c.bridges()) == 0 })
	lock := c.lock()
	if got := strings.Join(lockPaths(t, lock.Object), ","); got != "/new,/old" || detectMode(lock.Object) != "Monitoring" {
		t.Errorf("the lock: %s in %s", got, detectMode(lock.Object))
	}
}

// A change is not started from a policy as it was read once the policy is
// something else: no temporary policy is made for it.
func TestAChangeIsNotStartedFromAPolicyThatIsNoLongerWhatWasRead(t *testing.T) {
	c, s := lockedCluster(t, "Protect", map[string][]string{"c1": {"/old"}})
	read := c.lock()
	target := read.DeepCopy()
	setLockPaths(target.Object, "/new", "/old")
	theirs := c.lock()
	rewriteActions(theirs.Object, policy.ActionPost)
	c.outside(theirs)

	started, err := s.beginChange(context.Background(), read, target, true, "image-lock", "sha256:one", "sha256:one, sha256:two", "sentinel")
	if started || !k8serrors.IsConflict(err) {
		t.Errorf("started %v, err %v", started, err)
	}
	if n := len(c.bridges()); n != 0 {
		t.Errorf("temporary policies: %d", n)
	}
}

// setLockPaths puts another list on an image lock.
func setLockPaths(obj map[string]any, paths ...string) {
	sels := obj["spec"].(map[string]any)["kprobes"].([]any)[0].(map[string]any)["selectors"].([]any)
	values := make([]any, len(paths))
	for i, p := range paths {
		values[i] = p
	}
	sels[len(sels)-1].(map[string]any)["matchArgs"].([]any)[0].(map[string]any)["values"] = values
}

// A lock in Monitoring stops nothing, so there is nothing to keep covered
// while its list is read again: it is written at once, and a switch to
// Protect is not kept waiting by it.
func TestARereadOfALockInMonitoringNeedsNoTemporaryPolicy(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
	c, s := lockedCluster(t, "Monitoring", files)
	c.pod("web-2", "sha256:two", "c2")
	s.syncImageLocks(context.Background())
	lock := c.lock()
	if got := strings.Join(lockPaths(t, lock.Object), ","); got != "/new,/old" || detectMode(lock.Object) != "Monitoring" || len(c.bridges()) != 0 {
		t.Fatalf("paths %s, mode %s, temporary policies %d", got, detectMode(lock.Object), len(c.bridges()))
	}
	if said := s.said(); len(said) != 1 || !said[0].Changed || !said[0].Unbridged || said[0].To != "sha256:one, sha256:two" {
		t.Errorf("outcomes = %+v", said)
	}
	s.begin("image-lock-web", "Protect", "andy")
}

// A node that did not load the temporary policy of one reading is not waited
// for at the next: the list is written without one, at once. Once that node's
// agent is another one, a temporary policy is tried again.
func TestANodeKnownNotToLoadIsNotWaitedForAgain(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}, "c3": {"/newer"}, "c4": {"/newest"}}
	c, s := lockedCluster(t, "Protect", files)
	c.deafToBridges()
	c.pod("web-2", "sha256:two", "c2")
	s.syncImageLocks(context.Background())
	s.until("given up", func() bool { return len(s.said()) == 1 && len(c.bridges()) == 0 })
	s.syncImageLocks(context.Background())
	if got := strings.Join(lockPaths(t, c.lock().Object), ","); got != "/new,/old" {
		t.Fatalf("after the first reading the lock lists %s", got)
	}

	// The next image: no temporary policy, no wait.
	c.pod("web-3", "sha256:three", "c3")
	s.syncImageLocks(context.Background())
	lock := c.lock()
	if got := strings.Join(lockPaths(t, lock.Object), ","); got != "/new,/newer,/old" || detectMode(lock.Object) != "Protect" || len(c.bridges()) != 0 {
		t.Fatalf("paths %s, mode %s, temporary policies %d", got, detectMode(lock.Object), len(c.bridges()))
	}
	said := s.said()
	if last := said[len(said)-1]; len(said) != 3 || !last.Changed || !last.Unbridged || !strings.Contains(last.Reason, "did not load") {
		t.Fatalf("outcomes = %+v", said)
	}

	// Another agent on those nodes, one that loads.
	ctx := context.Background()
	for old, node := range map[string]string{"tetragon-a": "m1", "tetragon-b": "w1"} {
		if err := c.typed.CoreV1().Pods(tetragonNamespace()).Delete(ctx, old, metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.typed.CoreV1().Pods(tetragonNamespace()).Create(ctx, agentPod(old+"2", node, "10.0.1."+old[len(old)-1:]), metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	c.mu.Lock()
	for _, a := range c.agents {
		a.deaf = nil
	}
	c.mu.Unlock()
	c.pod("web-4", "sha256:four", "c4")
	s.syncImageLocks(context.Background())
	if len(c.bridges()) != 1 {
		t.Fatalf("temporary policies with agents that load: %d", len(c.bridges()))
	}
	s.until("read again", func() bool { return len(c.bridges()) == 0 })
	if got := strings.Join(lockPaths(t, c.lock().Object), ","); got != "/new,/newer,/newest,/old" {
		t.Errorf("the lock lists %s", got)
	}
}

func waiting(p *corev1.Pod, container, image string) {
	p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, corev1.ContainerStatus{
		Name: container, ImageID: image, RestartCount: 3,
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})
}

func running(p *corev1.Pod, container, image, cid string) {
	p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, corev1.ContainerStatus{
		Name: container, ImageID: image, ContainerID: "containerd://" + cid,
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
	})
}

// A container that is waiting to start again is not gone: its image is on the
// Pod, and its files stay on the list. Nothing is read and nothing is said at
// its stops and starts.
func TestAContainerWaitingToRestartIsNotReadAgain(t *testing.T) {
	files := map[string][]string{"c1": {"/web"}, "s1": {"/side"}, "s2": {"/side"}, "c2": {"/web2"}}
	c := newCluster(t)
	answerImageFiles(t, files)
	ctx := context.Background()
	if _, err := c.typed.AppsV1().Deployments("shop").Create(ctx, webDeployment(func(spec *corev1.PodSpec) {
		spec.Containers = append(spec.Containers, corev1.Container{Name: "side"})
	}), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	pods := c.typed.CoreV1().Pods("shop")
	set := func(p *corev1.Pod) {
		t.Helper()
		if _, err := pods.Update(ctx, p, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	p := lockedPod("web-1", "sha256:one", "c1")
	running(p, "side", "sha256:side", "s1")
	if _, err := pods.Create(ctx, p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	s := c.sentinel()
	if _, err := s.CreateImageLock(ctx, "shop", Workload{"Deployment", "web"}, "Protect", "andy"); err != nil {
		t.Fatal(err)
	}
	built := c.lock().GetAnnotations()[annotationImageLockBuilt]

	for i, state := range []string{"waiting", "running", "waiting"} {
		p = lockedPod("web-1", "sha256:one", "c1")
		if state == "waiting" {
			waiting(p, "side", "sha256:side")
		} else {
			running(p, "side", "sha256:side", "s2")
		}
		set(p)
		s.syncImageLocks(ctx)
		lock := c.lock()
		if len(c.bridges()) != 0 || len(s.said()) != 0 || lock.GetAnnotations()[annotationImageLockBuilt] != built {
			t.Fatalf("%d, side %s: %d temporary policies, outcomes %+v, built %q", i, state, len(c.bridges()), s.said(), lock.GetAnnotations()[annotationImageLockBuilt])
		}
		records := []PolicyRecord{{Name: "image-lock-web", Namespace: "shop", ImageLock: "Deployment/web", Mode: "Protect"}}
		s.MarkImageBlocked(records)
		if records[0].ImageBlocked != "" {
			t.Errorf("%d: said to be blocked: %s", i, records[0].ImageBlocked)
		}
	}

	// A new image of the other container while this one waits: the files of
	// the waiting one stay, since there is no container to read them from.
	p = lockedPod("web-1", "sha256:two", "c2")
	waiting(p, "side", "sha256:side")
	set(p)
	s.syncImageLocks(ctx)
	s.until("read again", func() bool { return len(c.bridges()) == 0 && len(s.said()) == 1 })
	if got := strings.Join(lockPaths(t, c.lock().Object), ","); got != "/side,/web,/web2" {
		t.Fatalf("the lock lists %s", got)
	}
	if out := s.said()[0]; out.To != "sha256:side, sha256:two" {
		t.Errorf("outcome = %+v", out)
	}
	s.syncImageLocks(ctx)
	if len(c.bridges()) != 0 || len(s.said()) != 1 {
		t.Fatalf("a pass with nothing new: %d temporary policies, outcomes %+v", len(c.bridges()), s.said())
	}

	// Every container runs again: read once more, from the containers only.
	p = lockedPod("web-1", "sha256:two", "c2")
	running(p, "side", "sha256:side", "s2")
	set(p)
	s.syncImageLocks(ctx)
	s.until("read again", func() bool { return len(c.bridges()) == 0 && len(s.said()) == 2 })
	if got := strings.Join(lockPaths(t, c.lock().Object), ","); got != "/side,/web2" {
		t.Errorf("the lock lists %s", got)
	}
	s.syncImageLocks(ctx)
	if len(c.bridges()) != 0 || len(s.said()) != 2 {
		t.Errorf("a pass with nothing new: %d temporary policies, outcomes %+v", len(c.bridges()), s.said())
	}
}

// A reading the nodes did not load is Sentinel's to finish: the row does not
// offer it to a person, the API does not make it, and the remark goes when
// there is nothing left to read.
func TestAFailedRereadIsNotOfferedAndItsRemarkGoes(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
	c, s := lockedCluster(t, "Protect", files)
	c.deafToBridges()
	c.pod("web-2", "sha256:two", "c2")
	s.syncImageLocks(context.Background())
	s.until("given up", func() bool { return len(s.said()) == 1 && len(c.bridges()) == 0 })
	row := func() PolicyRecord {
		list, _ := s.List(context.Background())
		s.MarkChanging(list)
		return list[0]
	}
	if r := row(); r.NotChanged == "" || r.CanApply || r.Offer != nil {
		t.Errorf("the row: %+v", r)
	}
	if err := s.ApplyWithoutBridge(context.Background(), "image-lock-web", "shop", "andy"); err != ErrNotChanging {
		t.Errorf("Apply without bridge: %v", err)
	}
	if got := strings.Join(lockPaths(t, c.lock().Object), ","); got != "/old" {
		t.Fatalf("the lock lists %s", got)
	}
	// The workload is back on what the lock was read from.
	if err := c.typed.CoreV1().Pods("shop").Delete(context.Background(), "web-2", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	s.syncImageLocks(context.Background())
	if r := row(); r.NotChanged != "" {
		t.Errorf("the row still says: %s", r.NotChanged)
	}
	if len(s.said()) != 1 {
		t.Errorf("outcomes = %+v", s.said())
	}
}

// A reading that gave way to a mode switch after it had written the list is
// not said to be not made.
func TestARereadThatGaveWayAfterItWroteTheListWasMade(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
	c, s := lockedCluster(t, "Protect", files)
	c.pod("web-2", "sha256:two", "c2")
	s.syncImageLocks(context.Background())
	s.until("the lock is written", func() bool { return len(lockPaths(t, c.lock().Object)) == 2 })
	if len(c.bridges()) == 0 {
		t.Skip("the change was over already")
	}
	// The switch is asked of the lock as it is now, and ends the reading.
	if _, err := s.BeginModeSwitch(context.Background(), "image-lock-web", "shop", "Monitoring", "andy"); err != nil {
		t.Fatal(err)
	}
	said := s.said()
	if len(said) == 0 || said[0].What != "image-lock" || !said[0].Changed || !strings.Contains(said[0].Reason, "Gave way") {
		t.Errorf("outcomes = %+v", said)
	}
}

// A list that is written without a temporary policy is still one change at
// a time: a mode switch that began while the images were being read is not
// cut short by it.
func TestAListWrittenAtOnceDoesNotCutAModeSwitchShort(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
	c, s := lockedCluster(t, "Monitoring", files)
	c.pod("web-2", "sha256:two", "c2")
	duringTheRead(t, func() { s.begin("image-lock-web", "Protect", "andy") })
	s.syncImageLocks(context.Background())
	if got := strings.Join(lockPaths(t, c.lock().Object), ","); got != "/old" {
		t.Errorf("written during andy's switch: %s", got)
	}
	if out := s.ended(); !out.Changed || out.Lost || out.By != "andy" {
		t.Errorf("andy's switch: %+v", out)
	}
	s.syncImageLocks(context.Background())
	s.until("read again", func() bool { return len(c.bridges()) == 0 && len(lockPaths(t, c.lock().Object)) == 2 })
	if detectMode(c.lock().Object) != "Protect" {
		t.Errorf("the lock is in %s", detectMode(c.lock().Object))
	}
}
