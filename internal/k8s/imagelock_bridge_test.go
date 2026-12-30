package k8s

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// lockedCluster is a cluster with agents and an image lock on the deployment
// web, made by andy from one pod of the image sha256:one.
func lockedCluster(t *testing.T, mode string, files map[string][]string) (*cluster, *sentinel) {
	t.Helper()
	c := newCluster(t)
	answerImageFiles(t, files)
	ctx := context.Background()
	if _, err := c.typed.AppsV1().Deployments("shop").Create(ctx, webDeployment(nil), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	c.pod("web-1", "sha256:one", "c1")
	s := c.sentinel()
	if _, err := s.CreateImageLock(ctx, "shop", Workload{"Deployment", "web"}, mode, "andy"); err != nil {
		t.Fatal(err)
	}
	return c, s
}

func (c *cluster) pod(name, image, cid string) {
	c.t.Helper()
	if _, err := c.typed.CoreV1().Pods("shop").Create(context.Background(), lockedPod(name, image, cid), metav1.CreateOptions{}); err != nil {
		c.t.Fatal(err)
	}
}

func (c *cluster) lock() *unstructured.Unstructured { return c.get("shop", "image-lock-web") }

func (c *cluster) lockWrites() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, w := range c.writes {
		if w == "update shop/image-lock-web" {
			n++
		}
	}
	return n
}

func (s *sentinel) said() []BridgeOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]BridgeOutcome(nil), s.outcomes...)
}

// The list of an image lock is read again behind a temporary policy, as an
// edit is: the lock is written once, when every node has the new list, and
// what is said of it names the images before and after.
func TestARereadOfAnImageLockIsMadeBehindABridge(t *testing.T) {
	files := map[string][]string{"c1": {"/bin/sh", "/old"}, "c2": {"/bin/sh", "/new"}}
	c, s := lockedCluster(t, "Protect", files)
	c.pod("web-2", "sha256:two", "c2")
	writes := c.lockWrites()

	s.syncImageLocks(context.Background())
	bridges := c.bridges()
	if len(bridges) != 1 {
		t.Fatalf("temporary policies = %d, want 1", len(bridges))
	}
	if got := strings.Join(lockPaths(t, bridges[0].Object), ","); got != "/bin/sh,/new,/old" {
		t.Errorf("the temporary policy lists %s", got)
	}
	if got := strings.Join(lockPaths(t, c.lock().Object), ","); got != "/bin/sh,/old" || c.lockWrites() != writes {
		t.Errorf("the lock was written before the nodes have the new list: %s", got)
	}
	// A pass while that is under way starts nothing more.
	s.syncImageLocks(context.Background())
	if n := len(c.bridges()); n != 1 {
		t.Errorf("temporary policies after a second pass = %d", n)
	}

	out := s.ended()
	lock := c.lock()
	if got := strings.Join(lockPaths(t, lock.Object), ","); got != "/bin/sh,/new,/old" {
		t.Errorf("the lock lists %s", got)
	}
	if detectMode(lock.Object) != "Protect" || lock.GetAnnotations()[annotationCreatedBy] != "andy" {
		t.Errorf("mode %s, created by %q", detectMode(lock.Object), lock.GetAnnotations()[annotationCreatedBy])
	}
	if n := c.lockWrites() - writes; n != 1 {
		t.Errorf("the lock was written %d times, want once", n)
	}
	if !out.Changed || out.By != "sentinel" || out.What != "image-lock" || out.Was != "sha256:one" || out.To != "sha256:one, sha256:two" || len(out.Nodes) != 2 {
		t.Errorf("outcome = %+v", out)
	}
	// Read from what runs now: nothing more to do.
	s.syncImageLocks(context.Background())
	if len(c.bridges()) != 0 || len(s.said()) != 1 {
		t.Errorf("a pass with nothing new: %d temporary policies, %d outcomes", len(c.bridges()), len(s.said()))
	}
}

// A workload of many images is read again as one change.
func TestManyImagesAreReadAgainTogether(t *testing.T) {
	files := map[string][]string{"c1": {"/bin/sh"}}
	c, s := lockedCluster(t, "Protect", files)
	for i := 2; i <= 12; i++ {
		files[fmt.Sprintf("c%d", i)] = []string{fmt.Sprintf("/app/bin-%02d", i)}
		c.pod(fmt.Sprintf("web-%d", i), fmt.Sprintf("sha256:%02d", i), fmt.Sprintf("c%d", i))
	}
	writes := c.lockWrites()
	s.syncImageLocks(context.Background())
	if n := len(c.bridges()); n != 1 {
		t.Fatalf("temporary policies = %d, want 1", n)
	}
	out := s.ended()
	if n := len(lockPaths(t, c.lock().Object)); n != 12 || c.lockWrites()-writes != 1 {
		t.Errorf("paths = %d, writes = %d", n, c.lockWrites()-writes)
	}
	if n := len(strings.Split(out.To, ", ")); !out.Changed || n != 12 {
		t.Errorf("outcome names %d images: %+v", n, out)
	}
}

// The list is not read again while someone switches the lock's mode, and the
// mode that was asked for is the one it is then read again in.
func TestARereadWaitsForAModeSwitch(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
	c, s := lockedCluster(t, "Protect", files)
	s.begin("image-lock-web", "Monitoring", "alice")
	c.pod("web-2", "sha256:two", "c2")
	s.syncImageLocks(context.Background())
	if n := len(c.bridges()); n != 1 {
		t.Fatalf("temporary policies = %d, want alice's alone", n)
	}
	if out := s.ended(); !out.Changed || out.By != "alice" || detectMode(c.lock().Object) != "Monitoring" {
		t.Fatalf("alice's switch: %+v", out)
	}
	s.syncImageLocks(context.Background())
	s.until("read again", func() bool { return len(c.bridges()) == 0 && len(s.said()) == 2 })
	lock := c.lock()
	if got := strings.Join(lockPaths(t, lock.Object), ","); got != "/new,/old" || detectMode(lock.Object) != "Monitoring" {
		t.Errorf("paths %s, mode %s", got, detectMode(lock.Object))
	}
}

// Someone who switches the mode of a lock does not wait for Sentinel's own
// reading: that gives way, and is done again in the mode asked for.
func TestARereadGivesWayToAModeSwitch(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
	c, s := lockedCluster(t, "Protect", files)
	c.pod("web-2", "sha256:two", "c2")
	s.syncImageLocks(context.Background())
	if n := len(c.bridges()); n != 1 {
		t.Fatalf("temporary policies = %d", n)
	}
	// The mode it has: nothing to do, and not "sentinel is changing this policy".
	if started, err := s.BeginModeSwitch(context.Background(), "image-lock-web", "shop", "Protect", "alice"); started || err != nil {
		t.Errorf("Protect asked of a lock in Protect being read again: started %v, err %v", started, err)
	}
	started, err := s.BeginModeSwitch(context.Background(), "image-lock-web", "shop", "Monitoring", "alice")
	if !started || err != nil {
		t.Fatalf("alice's switch during a re-read: started %v, err %v", started, err)
	}
	s.until("alice's switch ended", func() bool { return len(c.bridges()) == 0 })
	said := s.said()
	if len(said) != 2 || said[0].By != "sentinel" || said[0].Changed || !strings.Contains(said[0].Reason, "alice") ||
		said[1].By != "alice" || !said[1].Changed {
		t.Fatalf("outcomes = %+v", said)
	}
	if detectMode(c.lock().Object) != "Monitoring" {
		t.Errorf("mode = %s", detectMode(c.lock().Object))
	}
	// Nothing is offered of what gave way.
	records := []PolicyRecord{{Name: "image-lock-web", Namespace: "shop"}}
	s.MarkChanging(records)
	if records[0].NotChanged != "" || records[0].CanApply {
		t.Errorf("the row after it: %+v", records[0])
	}
	s.syncImageLocks(context.Background())
	s.until("read again", func() bool { return len(c.bridges()) == 0 && len(s.said()) == 3 })
	if got := strings.Join(lockPaths(t, c.lock().Object), ","); got != "/new,/old" || detectMode(c.lock().Object) != "Monitoring" {
		t.Errorf("paths %s, mode %s", got, detectMode(c.lock().Object))
	}
}

// A switch to Protect does wait: made at once it would put the list as it was
// before the reading in force, and stop what the new image runs. A lock in
// Monitoring is read again without a temporary policy, so this is one that
// was left by a Sentinel that made them for such a lock too.
func TestARereadDoesNotGiveWayToASwitchToProtect(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
	c, s := lockedCluster(t, "Monitoring", files)
	read := c.lock()
	target := read.DeepCopy()
	setLockPaths(target.Object, "/new", "/old")
	if started, err := s.beginChange(context.Background(), read, target, true, "image-lock", "sha256:one", "sha256:one, sha256:two", "sentinel"); err != nil || !started {
		t.Fatalf("started %v, err %v", started, err)
	}
	var changing *ErrChanging
	if started, err := s.BeginModeSwitch(context.Background(), "image-lock-web", "shop", "Protect", "alice"); started || !errors.As(err, &changing) || changing.By != "sentinel" {
		t.Fatalf("Protect asked during a re-read: started %v, err %v", started, err)
	}
	if out := s.ended(); !out.Changed || out.By != "sentinel" {
		t.Fatalf("outcome = %+v", out)
	}
	s.begin("image-lock-web", "Protect", "alice")
	s.until("alice's switch ended", func() bool { return len(c.bridges()) == 0 })
	if got := strings.Join(lockPaths(t, c.lock().Object), ","); got != "/new,/old" || detectMode(c.lock().Object) != "Protect" {
		t.Errorf("paths %s, mode %s", got, detectMode(c.lock().Object))
	}
}

// Where the nodes do not load the temporary policy the list is written
// without one at the next pass, as it always was, and stays in its mode: a
// list that is not kept is a rollout that is stopped.
func TestARereadTheAgentsDoNotLoadIsWrittenWithoutABridge(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
	c, s := lockedCluster(t, "Protect", files)
	c.deafToBridges()
	c.pod("web-2", "sha256:two", "c2")
	s.syncImageLocks(context.Background())
	s.until("given up", func() bool { return len(s.said()) == 1 && len(c.bridges()) == 0 })
	if out := s.said()[0]; out.Changed || out.By != "sentinel" {
		t.Fatalf("outcome = %+v", out)
	}
	if got := strings.Join(lockPaths(t, c.lock().Object), ","); got != "/old" {
		t.Fatalf("the lock lists %s", got)
	}
	s.syncImageLocks(context.Background())
	lock := c.lock()
	if got := strings.Join(lockPaths(t, lock.Object), ","); got != "/new,/old" || detectMode(lock.Object) != "Protect" || len(c.bridges()) != 0 {
		t.Errorf("paths %s, mode %s, temporary policies %d", got, detectMode(lock.Object), len(c.bridges()))
	}
	said := s.said()
	if len(said) != 2 || !said[1].Changed || !said[1].Unbridged || said[1].By != "sentinel" || said[1].What != "image-lock" ||
		said[1].To != "sha256:one, sha256:two" || said[1].Reason == "" {
		t.Fatalf("outcomes = %+v", said)
	}
	records := []PolicyRecord{{Name: "image-lock-web", Namespace: "shop"}}
	s.MarkChanging(records)
	if records[0].NotChanged != "" || records[0].CanApply {
		t.Errorf("the row after it: %+v", records[0])
	}
	s.syncImageLocks(context.Background())
	if len(s.said()) != 2 || len(c.bridges()) != 0 {
		t.Errorf("a pass with nothing new: %+v", s.said())
	}
}

// A Sentinel that is killed while it reads a list again leaves the temporary
// policy, and the next one finishes with it: once, and in the lock's mode.
func TestARereadIsFinishedByTheNextSentinel(t *testing.T) {
	for _, when := range []string{"after the temporary policy was made", "after the lock was written"} {
		t.Run(when, func(t *testing.T) {
			files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
			c, s := lockedCluster(t, "Protect", files)
			c.pod("web-2", "sha256:two", "c2")
			s.syncImageLocks(context.Background())
			if when == "after the lock was written" {
				s.until("the lock is written", func() bool { return len(lockPaths(t, c.lock().Object)) == 2 })
				if len(c.bridges()) == 0 {
					t.Skip("the change was over already")
				}
			}
			next := c.sentinel()
			// Its own pass of the locks finds the change under way.
			next.syncImageLocks(context.Background())
			next.until("no temporary policy", func() bool { return len(c.bridges()) == 0 })
			next.syncImageLocks(context.Background())
			lock := c.lock()
			if got := strings.Join(lockPaths(t, lock.Object), ","); got != "/new,/old" || detectMode(lock.Object) != "Protect" {
				t.Errorf("paths %s, mode %s", got, detectMode(lock.Object))
			}
			said := next.said()
			if len(said) != 1 || !said[0].Changed || said[0].By != "sentinel" || said[0].To != "sha256:one, sha256:two" {
				t.Errorf("outcomes = %+v", said)
			}
			if len(c.bridges()) != 0 {
				t.Errorf("temporary policies left: %d", len(c.bridges()))
			}
		})
	}
}

// With no agent there is nothing to wait for: the list is written at once,
// and that is said too.
func TestARereadWithNoAgentIsWrittenAtOnceAndSaid(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
	s := imageLockStore(t, files, webDeployment(nil), lockedPod("web-1", "sha256:one", "c1"))
	var said []BridgeOutcome
	s.bridges.init()
	s.bridges.record = func(o BridgeOutcome) { said = append(said, o) }
	ctx := context.Background()
	if _, err := s.CreateImageLock(ctx, "shop", Workload{"Deployment", "web"}, "Protect", "andy"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.typed.CoreV1().Pods("shop").Create(ctx, lockedPod("web-2", "sha256:two", "c2"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	s.syncImageLocks(ctx)
	s.syncImageLocks(ctx)
	if len(said) != 1 || !said[0].Changed || !said[0].Unbridged || said[0].By != "sentinel" || said[0].Name != "image-lock-web" ||
		said[0].Was != "sha256:one" || said[0].To != "sha256:one, sha256:two" {
		t.Fatalf("outcomes = %+v", said)
	}
}

// What a re-read finds is not written over a mode that was switched meanwhile.
func TestARereadDoesNotWriteOverAModeSwitchedMeanwhile(t *testing.T) {
	files := map[string][]string{"c1": {"/old"}, "c2": {"/new"}}
	c, s := lockedCluster(t, "Protect", files)
	c.pod("web-2", "sha256:two", "c2")
	s.syncImageLocks(context.Background())
	// Set all to Monitoring ends the re-read and switches the lock.
	if _, err := s.StopEnforcing(context.Background()); err != nil {
		t.Fatal(err)
	}
	looks(s, 5, func() {})
	if detectMode(c.lock().Object) != "Monitoring" || len(c.bridges()) != 0 {
		t.Fatalf("mode %s, temporary policies %d", detectMode(c.lock().Object), len(c.bridges()))
	}
	s.syncImageLocks(context.Background())
	s.until("read again", func() bool { return len(c.bridges()) == 0 && len(lockPaths(t, c.lock().Object)) == 2 })
	if detectMode(c.lock().Object) != "Monitoring" {
		t.Errorf("after the re-read the lock is in %s", detectMode(c.lock().Object))
	}
}
