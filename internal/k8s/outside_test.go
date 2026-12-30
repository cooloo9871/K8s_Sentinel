package k8s

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	k8stesting "k8s.io/client-go/testing"
)

// auditLog stands in for the Audit Log: what was said of changes from
// outside, by one Sentinel or by several that share it.
type auditLog struct {
	mu      sync.Mutex
	entries []OutsideChange
	full    bool
	// How often it was searched for a change.
	asked int
	// blind: a Sentinel does not find in it what another one wrote, as two
	// that run side by side do not.
	blind bool
}

func (l *auditLog) said() []OutsideChange {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]OutsideChange(nil), l.entries...)
}

func (l *auditLog) fill(full bool) {
	l.mu.Lock()
	l.full = full
	l.mu.Unlock()
}

// lines is what was said, short: "verb namespace/name" and how often.
func (l *auditLog) lines() string {
	var out []string
	for _, e := range l.said() {
		line := e.Verb + " " + strings.TrimPrefix(e.Namespace+"/"+e.Name, "/")
		if e.Times > 1 {
			line += fmt.Sprintf(" x%d", e.Times)
		}
		if e.Away {
			line += " away"
		}
		out = append(out, line)
	}
	return strings.Join(out, "; ")
}

// watcher is a Sentinel that looks for changes from outside.
type watcher struct {
	*sentinel
	log  *auditLog
	stop func()
}

// watching starts a Sentinel's look for changes from outside, with its
// memory in file and what it finds written to log.
func (s *sentinel) watching(file string, log *auditLog) *watcher {
	s.c.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	dead := false
	w := &watcher{sentinel: s, log: log}
	w.stop = func() {
		log.mu.Lock()
		dead = true
		log.mu.Unlock()
		cancel()
		s.outside.running.Wait()
	}
	s.c.t.Cleanup(w.stop)
	s.StartOutside(ctx, file, func(c OutsideChange) bool {
		log.mu.Lock()
		defer log.mu.Unlock()
		if dead || log.full {
			return false
		}
		log.entries = append(log.entries, c)
		return true
	}, func(id string) bool {
		log.mu.Lock()
		defer log.mu.Unlock()
		log.asked++
		for _, e := range log.entries {
			if e.ID == id && !log.blind {
				return true
			}
		}
		return false
	})
	w.caughtUp()
	return w
}

// caughtUp waits until the Sentinel has seen every policy as it is stored.
func (w *watcher) caughtUp() {
	t := w.c.t
	t.Helper()
	o := &w.outside
	var why string
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		why = ""
		stored := map[string]string{}
		for _, p := range w.c.stored() {
			if !w.isBridge(&p) {
				stored[string(p.GetUID())] = p.GetResourceVersion()
			}
		}
		o.mu.Lock()
		if len(o.listed) < 2 {
			why = "not listed"
		}
		for uid, version := range stored {
			if p := o.seen[uid]; p == nil || p.Version != version {
				why = "not seen: " + uid + " at " + version
			}
		}
		for uid, p := range o.seen {
			if _, ok := stored[uid]; !ok && !p.gone {
				why = fmt.Sprintf("not seen as gone: %s (%s at %s; stored: %v)", p.Name, uid, p.Version, stored)
			}
		}
		o.mu.Unlock()
		if why == "" {
			return
		}
	}
	t.Fatalf("the watch never caught up: %s", why)
}

// nothing checks that nothing was said, once the Sentinel has caught up.
func (w *watcher) nothing(after string) {
	w.c.t.Helper()
	w.caughtUp()
	if got := w.log.lines(); got != "" {
		w.c.t.Fatalf("after %s the log says a change from outside: %s", after, got)
	}
}

// says checks what was said, once the Sentinel has caught up.
func (w *watcher) says(want string) []OutsideChange {
	w.c.t.Helper()
	w.caughtUp()
	if got := w.log.lines(); got != want {
		w.c.t.Fatalf("the log says %q, want %q", got, want)
	}
	return w.log.said()
}

func shortOutside(t *testing.T) {
	tick, window := outsideTick, outsideWindow
	outsideTick = 10 * time.Millisecond
	t.Cleanup(func() { outsideTick, outsideWindow = tick, window })
}

func memory(t *testing.T) string { return filepath.Join(t.TempDir(), "policies-seen.json") }

// rewrite changes a stored policy as someone with kubectl does.
func (c *cluster) rewrite(namespace, name string, change func(p *unstructured.Unstructured)) {
	c.t.Helper()
	p := c.get(namespace, name)
	if p == nil {
		c.t.Fatalf("no policy %s", name)
	}
	change(p)
	if _, err := c.client.Resource(gvrOf(p)).Namespace(namespace).Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		c.t.Fatal(err)
	}
}

func (c *cluster) remove(namespace, name string) {
	c.t.Helper()
	gvr := tracingPolicyGVR
	if namespace != "" {
		gvr = tracingPolicyNamespacedGVR
	}
	if err := c.client.Resource(gvr).Namespace(namespace).Delete(context.Background(), name, metav1.DeleteOptions{}); err != nil {
		c.t.Fatal(err)
	}
}

func programs(p *unstructured.Unstructured, list ...string) {
	p.Object["spec"] = allows(p.GetName(), "Sigkill", list...).Object["spec"]
}

// Nothing Sentinel writes is taken for a change from outside: a policy it
// makes, a switch of its mode, an edit, the temporary policies of both, Set
// all to Monitoring, a deletion. Neither by the Sentinel that wrote it nor by
// another of the same install that only watches. The cluster stores more
// than it is sent, as the definition of a tracing policy has it do: the mark
// is of what is stored.
func TestWhatSentinelWritesIsNotAChangeFromOutside(t *testing.T) {
	shortOutside(t)
	c := newCluster(t)
	c.defaults = true
	log, otherLog := &auditLog{}, &auditLog{}
	s := c.sentinel().watching(memory(t), log)
	other := c.sentinel().watching(memory(t), otherLog)
	ctx := context.Background()
	nothing := func(after string) {
		t.Helper()
		s.nothing(after)
		other.nothing(after + " (the other Sentinel)")
	}

	if _, err := s.apply(ctx, allows("web-allow", "Sigkill", "/bin/sh"), "andy", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.apply(ctx, allows("api-allow", "Sigkill", "/bin/sh"), "andy", ""); err != nil {
		t.Fatal(err)
	}
	nothing("making two policies")

	s.begin("web-allow", "Monitoring", "andy")
	nothing("starting a mode switch")
	s.until("the switch is over", func() bool { return len(c.bridges()) == 0 })
	if modeOf(c.get("shop", "web-allow")) != "Monitoring" {
		t.Fatal("the mode was not switched")
	}
	nothing("a mode switch")

	s.edit(allows("web-allow", "Post", "/bin/sh", "/usr/bin/date"), "andy")
	s.until("the edit is over", func() bool { return len(c.bridges()) == 0 })
	nothing("an edit")

	// An edit of its labels alone.
	labelled := allows("web-allow", "Post", "/bin/sh", "/usr/bin/date")
	labelled.SetLabels(map[string]string{"team": "shop"})
	if _, err := s.apply(ctx, labelled, "andy", ""); err != nil {
		t.Fatal(err)
	}
	s.until("the edit is over", func() bool { return len(c.bridges()) == 0 })
	nothing("an edit of labels")

	// An edit made at once, while its temporary policy waits.
	s.c.deafToBridges()
	s.edit(allows("api-allow", "Sigkill", "/bin/sh", "/usr/bin/id"), "andy")
	if err := s.ApplyNow(ctx, "api-allow", "shop", "andy"); err != nil {
		t.Fatal(err)
	}
	s.until("the edit is over", func() bool { return len(c.bridges()) == 0 })
	nothing("an edit applied at once")

	if left, err := s.StopEnforcing(ctx); err != nil || len(left) != 0 {
		t.Fatalf("set all to Monitoring: left %v, err %v", left, err)
	}
	if modeOf(c.get("shop", "api-allow")) != "Monitoring" {
		t.Fatal("not set to Monitoring")
	}
	nothing("Set all to Monitoring")

	if _, err := s.Delete(ctx, "web-allow", "shop"); err != nil {
		t.Fatal(err)
	}
	if c.get("shop", "web-allow") != nil {
		t.Fatal("not deleted")
	}
	nothing("a deletion")
}

// Where no agent runs, a policy is written at once, with the content that was
// asked for and not one read from the cluster: the cluster fills it in, and
// the mark is of that.
func TestWhatSentinelWritesWithNoAgentIsNotAChangeFromOutside(t *testing.T) {
	shortOutside(t)
	c := newCluster(t)
	c.defaults = true
	ctx := context.Background()
	for _, pod := range []string{"tetragon-a", "tetragon-b"} {
		c.typed.CoreV1().Pods(tetragonNamespace()).Delete(ctx, pod, metav1.DeleteOptions{})
	}
	s := c.sentinel().watching(memory(t), &auditLog{})
	other := c.sentinel().watching(memory(t), &auditLog{})
	for _, list := range [][]string{{"/bin/sh"}, {"/bin/sh", "/usr/bin/date"}, {"/usr/bin/id"}} {
		if _, err := s.apply(ctx, allows("web-allow", "Sigkill", list...), "andy", ""); err != nil {
			t.Fatal(err)
		}
		if got := manifestOf(c.get("shop", "web-allow")); !strings.Contains(got, list[len(list)-1]) || !strings.Contains(got, "return: false") {
			t.Fatalf("stored:\n%s", got)
		}
		s.nothing("a policy written at once")
		other.nothing("a policy written at once (the other Sentinel)")
	}
	if started, err := s.BeginModeSwitch(ctx, "web-allow", "shop", "Monitoring", "andy"); started || err != nil {
		t.Fatalf("mode: %v %v", started, err)
	}
	s.nothing("a mode switched at once")
	other.nothing("a mode switched at once (the other Sentinel)")
}

// A change the Sentinel before this one began, and this one finishes.
func TestAChangeFinishedAfterARestartIsNotAChangeFromOutside(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allowlist("web-allow", "Sigkill"))
	c.defaults = true
	file, log := memory(t), &auditLog{}
	s := c.sentinel().watching(file, log)
	s.c.deafToBridges()
	s.edit(allows("web-allow", "Sigkill", "/bin/sh", "/usr/bin/date"), "andy")
	s.nothing("starting an edit")
	s.stop()

	c.mu.Lock()
	for _, a := range c.agents {
		a.deaf = nil
	}
	c.mu.Unlock()
	next := c.restarted().watching(file, log)
	next.until("the edit is over", func() bool { return len(c.bridges()) == 0 })
	if !strings.Contains(manifestOf(c.get("shop", "web-allow")), "/usr/bin/date") {
		t.Fatal("the edit was not finished")
	}
	next.nothing("an edit finished after a restart")
}

// An Image Lockdown read again writes its policy as Sentinel.
func TestARereadOfAnImageLockIsNotAChangeFromOutside(t *testing.T) {
	shortOutside(t)
	files := map[string][]string{"c1": {"/bin/sh", "/old"}, "c2": {"/bin/sh", "/new"}}
	c, sen := lockedCluster(t, "Protect", files)
	c.defaults = true
	s := sen.watching(memory(t), &auditLog{})
	s.nothing("making an image lock")
	c.pod("web-2", "sha256:two", "c2")
	s.syncImageLocks(context.Background())
	s.until("the re-read is over", func() bool { return len(c.bridges()) == 0 })
	if got := strings.Join(lockPaths(t, c.lock().Object), ","); got != "/bin/sh,/new,/old" {
		t.Fatalf("the lock lists %s", got)
	}
	s.nothing("a re-read")
}

// What is made, changed and deleted past Sentinel is said, once each, with
// the policy as it was and as it is.
func TestAChangeFromOutsideIsSaid(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	s := c.sentinel().watching(memory(t), &auditLog{})
	s.nothing("the start")

	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/curl") })
	said := s.says("update shop/web-allow")
	if e := said[0]; strings.Contains(e.Before, "/usr/bin/curl") || !strings.Contains(e.After, "/usr/bin/curl") ||
		!strings.Contains(e.Before, "/bin/sh") || e.ResourceVersion != c.get("shop", "web-allow").GetResourceVersion() || e.Away {
		t.Errorf("entry = %+v", e)
	}

	c.kubectl(allows("db-allow", "Post", "/bin/sh"))
	said = s.says("update shop/web-allow; create shop/db-allow")
	if e := said[1]; e.Before != "" || !strings.Contains(e.After, "name: db-allow") {
		t.Errorf("entry = %+v", e)
	}

	c.remove("shop", "web-allow")
	said = s.says("update shop/web-allow; create shop/db-allow; delete shop/web-allow")
	if e := said[2]; !strings.Contains(e.Before, "/usr/bin/curl") || e.After != "" {
		t.Errorf("entry = %+v", e)
	}
	// And not again at a later look.
	time.Sleep(5 * outsideTick)
	s.says("update shop/web-allow; create shop/db-allow; delete shop/web-allow")
}

// A policy that applies to the whole cluster, with hooks the form has no
// field for: Sentinel edits none of it, and says who did.
func TestAPolicyOfAKindSentinelDoesNotEditIsWatchedToo(t *testing.T) {
	shortOutside(t)
	wide := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy",
		"metadata": map[string]any{"name": "lsm-hooks"},
		"spec":     map[string]any{"lsmhooks": []any{map[string]any{"hook": "file_open"}}},
	}}
	c := newCluster(t, wide)
	s := c.sentinel().watching(memory(t), &auditLog{})
	c.rewrite("", "lsm-hooks", func(p *unstructured.Unstructured) {
		p.Object["spec"] = map[string]any{"tracepoints": []any{map[string]any{"subsystem": "raw_syscalls", "event": "sys_enter"}}}
	})
	s.says("update lsm-hooks")
	c.remove("", "lsm-hooks")
	s.says("update lsm-hooks; delete lsm-hooks")
}

// Labels, annotations and the status change nothing Tetragon loads.
func TestWhatTetragonDoesNotLoadIsNotAChange(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	s := c.sentinel().watching(memory(t), &auditLog{})
	c.tracked("web-allow")
	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) {
		p.Object["status"] = map[string]any{"state": "loaded"}
		p.SetAnnotations(map[string]string{"argocd.argoproj.io/tracking-id": "shop:cilium.io/TracingPolicyNamespaced:shop/web-allow"})
	})
	s.nothing("changes of labels, annotations and status")
}

// The mark of a write of Sentinel's is good for that write. Put back later
// with the content it was made for, on the same policy or on one made in the
// place of a policy that was deleted, it proves nothing.
func TestAMarkPutBackProvesNothing(t *testing.T) {
	shortOutside(t)
	c := newCluster(t)
	s := c.sentinel().watching(memory(t), &auditLog{})
	ctx := context.Background()
	if _, err := s.apply(ctx, allows("web-allow", "Sigkill", "/bin/sh"), "andy", ""); err != nil {
		t.Fatal(err)
	}
	made := c.get("shop", "web-allow")
	s.edit(allows("web-allow", "Sigkill", "/bin/sh", "/usr/bin/date"), "andy")
	s.until("the edit is over", func() bool { return len(c.bridges()) == 0 })
	edited := c.get("shop", "web-allow")
	s.edit(allows("web-allow", "Sigkill", "/bin/sh", "/usr/bin/id"), "andy")
	s.until("the edit is over", func() bool { return len(c.bridges()) == 0 })
	s.nothing("two edits")

	// The policy as Sentinel once wrote it, mark and all.
	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) {
		p.Object["spec"] = edited.Object["spec"]
		p.SetAnnotations(edited.GetAnnotations())
	})
	s.says("update shop/web-allow")

	// Deleted, and made again from a copy of what Sentinel made, a while later.
	c.remove("shop", "web-allow")
	s.says("update shop/web-allow; delete shop/web-allow")
	c.mu.Lock()
	c.ahead = 2 * ownDeleteFor
	c.mu.Unlock()
	c.kubectl(made)
	s.says("update shop/web-allow; delete shop/web-allow; create shop/web-allow")
	c.remove("shop", "web-allow")
	c.kubectl(edited)
	s.says("update shop/web-allow; delete shop/web-allow; create shop/web-allow; delete shop/web-allow; create shop/web-allow")
}

// What was changed while no Sentinel ran is found by the next one, from what
// the one before kept, and said once.
func TestChangesMadeWhileSentinelWasAwayAreSaid(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"), allows("api-allow", "Sigkill", "/bin/sh"), allows("old-allow", "Sigkill", "/bin/sh"))
	file, log := memory(t), &auditLog{}
	s := c.sentinel().watching(file, log)
	s.nothing("the start")
	s.stop()

	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/curl") })
	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/wget") })
	c.tracked("api-allow")
	c.remove("shop", "old-allow")
	c.kubectl(allows("db-allow", "Post", "/bin/sh"))

	next := c.restarted().watching(file, log)
	said := next.says("create shop/db-allow away; update shop/web-allow away; delete shop/old-allow away")
	if e := said[1]; !strings.Contains(e.After, "wget") || strings.Contains(e.Before, "wget") || !strings.Contains(e.Before, "/bin/sh") {
		t.Errorf("entry = %+v", e)
	}
	if e := said[2]; !strings.Contains(e.Before, "name: old-allow") {
		t.Errorf("entry = %+v", e)
	}
	next.stop()
	c.restarted().watching(file, log).says("create shop/db-allow away; update shop/web-allow away; delete shop/old-allow away")
}

// A Sentinel killed right after it wrote a change to the log, before it kept
// that it had: the next one finds the change again, and finds it in the log.
func TestAChangeTheLogHasIsNotSaidAgainAfterAKill(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	file, log := memory(t), &auditLog{}
	s := c.sentinel().watching(file, log)
	s.until("the policies are kept", func() bool { _, err := os.Stat(file); return err == nil })
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/curl") })
	s.says("update shop/web-allow")
	s.stop()
	// As the data directory was before the change was seen.
	if err := os.WriteFile(file, before, 0o600); err != nil {
		t.Fatal(err)
	}
	os.Remove(file + ".said")
	c.restarted().watching(file, log).says("update shop/web-allow")
}

// The first Sentinel that watches has nothing to compare the policies with:
// it takes them as they are, whoever wrote them, and says nothing. Except of
// one that Sentinel wrote and that has another content now.
func TestTheFirstStartSaysNothingOfThePoliciesThatAreThere(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"), allows("api-allow", "Post", "/bin/sh"))
	file, log := memory(t), &auditLog{}
	before := c.sentinel()
	if _, err := before.apply(context.Background(), allows("own-allow", "Sigkill", "/bin/sh"), "andy", ""); err != nil {
		t.Fatal(err)
	}
	s := c.sentinel().watching(file, log)
	s.nothing("the first start")
	s.until("the policies are kept", func() bool { _, err := os.Stat(file); return err == nil })
	// From here on it knows them.
	c.rewrite("shop", "api-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/curl") })
	s.says("update shop/api-allow")
}

func TestAPolicyOfSentinelsChangedBeforeTheFirstStartIsSaid(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	before := c.sentinel()
	if _, err := before.apply(context.Background(), allows("own-allow", "Sigkill", "/bin/sh"), "andy", ""); err != nil {
		t.Fatal(err)
	}
	c.rewrite("shop", "own-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/curl") })
	s := c.sentinel().watching(memory(t), &auditLog{})
	said := s.says("update shop/own-allow away")
	if e := said[0]; e.Before != "" || !strings.Contains(e.After, "curl") {
		t.Errorf("entry = %+v", e)
	}
}

// Two Sentinels run side by side while one replaces the other. Both see
// every change, and the log has it once.
func TestTwoSentinelsSayAChangeOnce(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	outsideEntries = 100
	t.Cleanup(func() { outsideEntries = 5 })
	file, log := memory(t), &auditLog{blind: true}
	a := c.sentinel().watching(file, log)
	b := c.sentinel().watching(file, log)
	for i := range 20 {
		c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", fmt.Sprint("/usr/bin/", i)) })
		a.caughtUp()
		b.caughtUp()
	}
	c.kubectl(allows("db-allow", "Post", "/bin/sh"))
	c.remove("shop", "web-allow")
	a.caughtUp()
	b.caughtUp()
	seen := map[string]int{}
	for _, e := range log.said() {
		seen[e.ID]++
		if seen[e.ID] > 1 {
			t.Errorf("said twice: %s %s (%s)", e.Verb, e.Name, e.ID)
		}
	}
	if len(seen) != 22 {
		t.Errorf("entries = %d, want 22: %s", len(seen), log.lines())
	}
}

// A controller that writes a policy over and over gets a few entries, and
// then one for all it did since, when the first of those is a while past.
func TestAPolicyWrittenOverAndOverDoesNotFillTheLog(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"), allows("api-allow", "Sigkill", "/bin/sh"))
	s := c.sentinel().watching(memory(t), &auditLog{})
	for i := range 40 {
		c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", fmt.Sprint("/usr/bin/", i%2)) })
		s.caughtUp()
	}
	five := strings.TrimSuffix(strings.Repeat("update shop/web-allow; ", 5), "; ")
	s.says(five)
	// Another policy has its own share.
	c.rewrite("shop", "api-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/curl") })
	s.says(five + "; update shop/api-allow")

	// A while later.
	s.outside.mu.Lock()
	for _, p := range s.outside.seen {
		for i := range p.said {
			p.said[i] = p.said[i].Add(-2 * outsideWindow)
		}
	}
	s.outside.mu.Unlock()
	time.Sleep(5 * outsideTick)
	said := s.says(five + "; update shop/api-allow; update shop/web-allow x35")
	if e := said[6]; e.Since.IsZero() || time.Since(e.Since) > time.Minute || !strings.Contains(e.After, "/usr/bin/1") {
		t.Errorf("entry = %+v", e)
	}
}

// A log that takes nothing: the change is kept, also by the next Sentinel,
// and said when the log takes it.
func TestAChangeTheLogDoesNotTakeIsSaidLater(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	file, log := memory(t), &auditLog{}
	log.fill(true)
	s := c.sentinel().watching(file, log)
	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/curl") })
	// The stand-in cluster does not keep the order of what it tells a watch.
	s.caughtUp()
	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/wget") })
	s.nothing("a change while the log is full")
	time.Sleep(5 * outsideTick)
	s.stop()

	next := c.restarted().watching(file, log)
	next.nothing("a restart while the log is full")
	// The log is searched for the change once, not at every try.
	log.mu.Lock()
	asked := log.asked
	log.mu.Unlock()
	time.Sleep(5 * outsideTick)
	log.mu.Lock()
	if asked == 0 || log.asked != asked {
		t.Errorf("the log was searched %d times, then %d", asked, log.asked)
	}
	log.mu.Unlock()
	log.fill(false)
	time.Sleep(5 * outsideTick)
	said := next.says("update shop/web-allow x2")
	if e := said[0]; strings.Contains(e.Before, "/usr/bin") || !strings.Contains(e.After, "wget") {
		t.Errorf("entry = %+v", e)
	}
}

// Who wrote a policy is what the object says: the name the client that wrote
// its content last gave itself.
func TestWhoWroteAPolicyIsReadFromTheObject(t *testing.T) {
	at := func(s string) *metav1.Time {
		v, _ := time.Parse(time.RFC3339, s)
		return &metav1.Time{Time: v}
	}
	fields := func(raw string) *metav1.FieldsV1 { return &metav1.FieldsV1{Raw: []byte(raw)} }
	p := allows("web-allow", "Sigkill", "/bin/sh")
	if got, own := writerOf(p); got != "" || own {
		t.Errorf("an object that does not say: %q, %v", got, own)
	}
	p.SetManagedFields([]metav1.ManagedFieldsEntry{
		{Manager: "sentinel", Time: at("2026-01-01T10:00:00Z"), FieldsV1: fields(`{"f:spec":{".":{}}}`)},
		{Manager: "kubectl-edit", Time: at("2026-01-02T10:00:00Z"), FieldsV1: fields(`{"f:spec":{"f:kprobes":{}}}`)},
		{Manager: "kube-controller", Time: at("2026-01-03T10:00:00Z"), FieldsV1: fields(`{"f:metadata":{"f:labels":{}}}`)},
	})
	if got, own := writerOf(p); got != "kubectl-edit" || own {
		t.Errorf("writer = %q, %v, want kubectl-edit", got, own)
	}
	// Asked of a policy that was changed from outside: Sentinel's own name
	// is no answer. The times are whole seconds. Sentinel's client alone at
	// the last second is said as that, and not as nothing known.
	for _, tc := range []struct {
		name, want string
		own        bool
		wrote      []string // client and time, in the order the object has them
	}{
		{name: "sentinel after the other", own: true, wrote: []string{"kubectl-replace", "10:00:00", ownClient, "10:00:01"}},
		{name: "sentinel in the same second, listed last", want: "kubectl-replace", wrote: []string{"kubectl-replace", "10:00:00", ownClient, "10:00:00"}},
		{name: "sentinel in the same second, listed first", want: "kubectl-replace", wrote: []string{ownClient, "10:00:00", "kubectl-replace", "10:00:00"}},
		{name: "sentinel alone", own: true, wrote: []string{ownClient, "10:00:00"}},
		{name: "two others in the same second", wrote: []string{"kubectl-replace", "10:00:00", "argocd-controller", "10:00:00"}},
		{name: "the other after sentinel", want: "kubectl-replace", wrote: []string{ownClient, "10:00:00", "kubectl-replace", "10:00:01"}},
	} {
		var entries []metav1.ManagedFieldsEntry
		for i := 0; i < len(tc.wrote); i += 2 {
			entries = append(entries, metav1.ManagedFieldsEntry{Manager: tc.wrote[i], Time: at("2026-01-01T" + tc.wrote[i+1] + "Z"), FieldsV1: fields(`{"f:spec":{}}`)})
		}
		p.SetManagedFields(entries)
		if got, own := writerOf(p); got != tc.want || own != tc.own {
			t.Errorf("%s: writer = %q, %v, want %q, %v", tc.name, got, own, tc.want, tc.own)
		}
	}
}

// The memory is one file with every policy in it. It is not written whole
// for every event of the watch: not at all for what changes nothing in it
// (a label, a status), and at the next tick for what need not be kept at
// once (a change of Sentinel's own, which its mark proves; a change that
// waits to be said). What was said is kept at once.
func TestTheMemoryIsNotWrittenAtEveryEvent(t *testing.T) {
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"), allows("api-allow", "Sigkill", "/bin/sh"))
	file, log := memory(t), &auditLog{}
	// The tick is not shortened: none falls into this test.
	s := c.sentinel().watching(file, log)
	// Each step here changes what would be written, were it written.
	written := func() string {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	at := written()
	unwritten := func(after string) {
		t.Helper()
		s.caughtUp()
		if written() != at {
			t.Errorf("the memory was written after %s", after)
		}
		at = written()
	}
	rewritten := func(after string) {
		t.Helper()
		s.caughtUp()
		if written() == at {
			t.Errorf("the memory was not written after %s", after)
		}
		at = written()
	}

	for i := range 20 {
		c.rewrite("shop", "api-allow", func(p *unstructured.Unstructured) { p.SetLabels(map[string]string{"seen": fmt.Sprint(i)}) })
		s.caughtUp()
	}
	unwritten("a label was changed 20 times")
	s.settleOutside()
	unwritten("a label was changed, and a tick")

	s.begin("web-allow", "Monitoring", "andy")
	s.until("the switch is over", func() bool { return len(c.bridges()) == 0 })
	unwritten("a change of Sentinel's")
	s.settleOutside()
	rewritten("a change of Sentinel's, and a tick")

	for i := range outsideEntries {
		c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", fmt.Sprint("/usr/bin/", i)) })
		rewritten("a change from outside was said")
	}
	for i := range 20 {
		c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", fmt.Sprint("/usr/bin/more", i)) })
		s.caughtUp()
	}
	unwritten("20 changes that wait to be said")
	s.settleOutside()
	rewritten("changes that wait to be said, and a tick")

	// The version a label gave a policy is not in the file. The next Sentinel
	// is none the worse for it: nothing to say, and Sentinel's own changes
	// are still its own. (It says at once what the one before kept back.)
	said := log.lines()
	c.rewrite("shop", "api-allow", func(p *unstructured.Unstructured) { p.SetLabels(map[string]string{"seen": "last"}) })
	unwritten("a label")
	s.stop()
	next := c.restarted().watching(file, log)
	next.begin("api-allow", "Monitoring", "andy")
	next.until("the switch is over", func() bool { return len(c.bridges()) == 0 })
	next.says(said + "; update shop/web-allow x20")
}

// The cluster is asked what it would store before each write. When it does
// not say (a webhook that is down for the one request more), the write is
// made all the same: a policy must come out of Protect whatever else fails.
func TestADryRunThatFailsDoesNotStopAWrite(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	c.refuseDry = k8serrors.NewInternalError(errors.New("failed calling webhook"))
	log := &auditLog{}
	s := c.sentinel().watching(memory(t), log)
	ctx := context.Background()

	s.begin("web-allow", "Monitoring", "andy")
	s.until("the switch is over", func() bool { return len(c.bridges()) == 0 })
	if got := modeOf(c.get("shop", "web-allow")); got != "Monitoring" {
		t.Fatalf("the policy is in %s", got)
	}
	if _, err := s.apply(ctx, allows("api-allow", "Sigkill", "/bin/sh"), "andy", ""); err != nil {
		t.Fatalf("a policy is not made: %v", err)
	}
	s.edit(allows("api-allow", "Sigkill", "/bin/sh", "/usr/bin/date"), "andy")
	s.until("the edit is over", func() bool { return len(c.bridges()) == 0 })
	if !strings.Contains(manifestOf(c.get("shop", "api-allow")), "/usr/bin/date") {
		t.Fatal("the edit was not made")
	}
	if _, err := s.Delete(ctx, "api-allow", "shop"); err != nil || c.get("shop", "api-allow") != nil {
		t.Fatalf("not deleted: %v", err)
	}
	// The cluster stored what it was sent: the mark fits, as with a dry run.
	s.nothing("changes of Sentinel's without a dry run")

	// What is lost: where the cluster fills in what the manifest leaves out,
	// the mark is of another content than the one stored, and Sentinel's own
	// change gets an entry. Without a name: Sentinel's own is not given as
	// what wrote a change from outside.
	c.defaults = true
	if _, err := s.apply(ctx, allows("db-allow", "Sigkill", "/bin/sh"), "andy", ""); err != nil {
		t.Fatal(err)
	}
	if said := s.says("create shop/db-allow"); said[0].By != "" {
		t.Errorf("written by %q", said[0].By)
	}
}

// A write of Sentinel's own client that does not carry the mark (the one
// above, or one of a Sentinel from before the mark) gets an entry, and the
// entry has that the object names Sentinel's client: it is not said to be
// from outside Sentinel, nor that the object names nothing.
func TestAWriteOfSentinelsClientWithoutTheMarkIsSaidAsThat(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	s := c.sentinel().watching(memory(t), &auditLog{})
	s.nothing("the start")
	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) {
		programs(p, "/bin/sh", "/usr/bin/date")
		wroteSpec(p, ownClient, time.Now())
	})
	if said := s.says("update shop/web-allow"); said[0].By != "" || !said[0].Own {
		t.Errorf("written by %q, Sentinel's own client: %v", said[0].By, said[0].Own)
	}
	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) {
		programs(p, "/bin/sh")
		wroteSpec(p, "kubectl-edit", time.Now().Add(time.Second))
	})
	if said := s.says("update shop/web-allow; update shop/web-allow"); said[1].By != "kubectl-edit" || said[1].Own {
		t.Errorf("written by %q, Sentinel's own client: %v", said[1].By, said[1].Own)
	}
}

// slowToSay is a cluster that never answers a dry run.
type slowToSay struct{ dynamic.ResourceInterface }

func (r slowToSay) Update(ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string) (*unstructured.Unstructured, error) {
	if len(opts.DryRun) > 0 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return r.ResourceInterface.Update(ctx, obj, opts, sub...)
}

func (r slowToSay) Create(ctx context.Context, obj *unstructured.Unstructured, opts metav1.CreateOptions, sub ...string) (*unstructured.Unstructured, error) {
	if len(opts.DryRun) > 0 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return r.ResourceInterface.Create(ctx, obj, opts, sub...)
}

func TestADryRunThatTakesLongDoesNotStopAWrite(t *testing.T) {
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	s := c.sentinel()
	wait := dryRunFor
	dryRunFor = 30 * time.Millisecond
	t.Cleanup(func() { dryRunFor = wait })
	resource := tracingPolicyNamespacedGVR.Resource
	ri := slowToSay{c.client.Resource(tracingPolicyNamespacedGVR).Namespace("shop")}
	done := make(chan error, 2)
	go func() {
		p := c.get("shop", "web-allow")
		programs(p, "/bin/sh", "/usr/bin/date")
		_, err := updated(context.Background(), s.Store, resource, ri, p, metav1.UpdateOptions{}, nil)
		done <- err
		_, err = created(context.Background(), s.Store, resource, ri, allows("api-allow", "Sigkill", "/bin/sh"), metav1.CreateOptions{}, nil)
		done <- err
	}()
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("not written: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the write waits for the dry run")
		}
	}
	for _, name := range []string{"web-allow", "api-allow"} {
		p := c.get("shop", name)
		if p == nil {
			t.Fatalf("%s is not there", name)
		}
		if _, mark := s.markOf(resource, p); mark != markOwn || name == "web-allow" && !strings.Contains(manifestOf(p), "/usr/bin/date") {
			t.Errorf("%s: mark %d\n%s", name, mark, manifestOf(p))
		}
	}
}

// wroteSpec says on a policy that a client wrote its content at a time.
func wroteSpec(p *unstructured.Unstructured, client string, at time.Time) {
	fields := p.GetManagedFields()
	for i := range fields {
		if fields[i].Manager == client {
			fields = append(fields[:i], fields[i+1:]...)
			break
		}
	}
	p.SetManagedFields(append(fields, metav1.ManagedFieldsEntry{Manager: client, Time: &metav1.Time{Time: at},
		FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{"f:kprobes":{}}}`)}}))
}

// A change from outside that waits to be said is said as it was made. What
// Sentinel changed after it is not part of it, and Sentinel is not named as
// what made it.
func TestAChangeOfSentinelsIsNotPartOfTheOneFromOutsideSaidLater(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	file, log := memory(t), &auditLog{}
	s := c.sentinel().watching(file, log)
	second := time.Now().Truncate(time.Second)
	for i := range outsideEntries {
		c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", fmt.Sprint("/usr/bin/", i)) })
		s.caughtUp()
	}
	five := strings.TrimSuffix(strings.Repeat("update shop/web-allow; ", outsideEntries), "; ")
	s.says(five)
	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) {
		programs(p, "/bin/sh", "/usr/bin/held")
		wroteSpec(p, "kubectl-replace", second)
	})
	s.caughtUp()
	held := c.get("shop", "web-allow").GetResourceVersion()
	// Sentinel changes the policy, a second later.
	ri := s.policies("shop")
	p, err := ri.Get(context.Background(), "web-allow", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	programs(p, "/bin/sh", "/usr/bin/held", "/usr/bin/sentinels")
	wroteSpec(p, ownClient, second.Add(time.Second))
	if _, err := ri.Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	s.says(five)

	// A while later the one that waited is said.
	s.outside.mu.Lock()
	for _, p := range s.outside.seen {
		for i := range p.said {
			p.said[i] = p.said[i].Add(-2 * outsideWindow)
		}
	}
	s.outside.mu.Unlock()
	time.Sleep(5 * outsideTick)
	e := s.says(five + "; update shop/web-allow")[outsideEntries]
	if e.By != "kubectl-replace" || e.ResourceVersion != held || !strings.Contains(e.After, "/usr/bin/held") || strings.Contains(e.After, "sentinels") {
		t.Errorf("written by %q at %s (held at %s), after:\n%s", e.By, e.ResourceVersion, held, e.After)
	}
	if e.Until.IsZero() || e.Until.Before(e.Since) {
		t.Errorf("from %s until %s", e.Since, e.Until)
	}
	// Sentinel's change is accounted for with it: nothing more, now or after
	// a restart.
	time.Sleep(5 * outsideTick)
	s.says(five + "; update shop/web-allow")
	s.stop()
	c.restarted().watching(file, log).says(five + "; update shop/web-allow")
}

// A watch ends every half hour or so. The next takes up at the version the
// last one told, so that nothing between them is missed or seen as one; the
// policies are listed again only when the cluster says that version is gone.
func TestAWatchThatEndedIsTakenUpWhereItEnded(t *testing.T) {
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	again := outsideAgain
	outsideAgain = time.Millisecond
	t.Cleanup(func() { outsideAgain = again })
	resource := tracingPolicyNamespacedGVR.Resource
	var mu sync.Mutex
	var from []string
	var watches []*watch.RaceFreeFakeWatcher
	lists := 0
	c.client.PrependWatchReactor(resource, func(a k8stesting.Action) (bool, watch.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		w := watch.NewRaceFreeFake()
		from = append(from, a.(k8stesting.WatchAction).GetWatchRestrictions().ResourceVersion)
		watches = append(watches, w)
		return true, w, nil
	})
	c.client.PrependReactor("list", resource, func(k8stesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		lists++
		mu.Unlock()
		return false, nil, nil
	})
	s := c.sentinel()
	log := &auditLog{}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.outside.running.Wait() })
	s.StartOutside(ctx, memory(t), func(c OutsideChange) bool {
		log.mu.Lock()
		defer log.mu.Unlock()
		log.entries = append(log.entries, c)
		return true
	}, func(string) bool { return false })
	// Listed by the time it is started: what Sentinel writes next is not
	// taken for how the policies were.
	s.outside.mu.Lock()
	if len(s.outside.listed) != 2 || len(s.outside.seen) != 1 {
		t.Errorf("started with %d kinds listed and %d policies seen", len(s.outside.listed), len(s.outside.seen))
	}
	s.outside.mu.Unlock()
	watch := func(n int) *watch.RaceFreeFakeWatcher {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			mu.Lock()
			if len(watches) >= n {
				defer mu.Unlock()
				return watches[n-1]
			}
			mu.Unlock()
		}
		t.Fatalf("no watch number %d", n)
		return nil
	}
	state := func() (string, int) {
		mu.Lock()
		defer mu.Unlock()
		return from[len(from)-1], lists
	}

	// Three changes, read here for what the watches tell of them. (The test
	// lists the policies to read one: counted from after that.)
	var told []*unstructured.Unstructured
	for _, program := range []string{"/usr/bin/curl", "/usr/bin/wget", "/usr/bin/nc"} {
		c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", program) })
		told = append(told, c.get("shop", "web-allow"))
	}
	first := watch(1)
	_, listings := state()
	first.Modify(told[0])
	first.Stop()
	second := watch(2)
	if at, n := state(); at != told[0].GetResourceVersion() || n != listings {
		t.Errorf("the second watch is from %q after %d more listings, want from %s after none", at, n-listings, told[0].GetResourceVersion())
	}
	// The two changes between the watches are told by the second, one by one.
	second.Modify(told[1])
	second.Modify(told[2])
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && len(log.said()) < 3; time.Sleep(time.Millisecond) {
	}
	if got := log.lines(); got != "update shop/web-allow; update shop/web-allow; update shop/web-allow" {
		t.Errorf("said: %s", got)
	}
	for _, e := range log.said() {
		if e.Gap || e.Away {
			t.Errorf("a change the watch told is said as found by reading: %+v", e)
		}
	}

	// The version is gone: listed again.
	second.Error(&metav1.Status{Status: metav1.StatusFailure, Code: 410, Reason: metav1.StatusReasonExpired})
	watch(3)
	if _, n := state(); n != listings+1 {
		t.Errorf("%d listings after the cluster said the version is gone, want 1", n-listings)
	}
}

// relisted gives a Sentinel the policies as a listing has them after a watch
// that could not be taken up: only as they are now.
func (s *sentinel) relisted() {
	var items []unstructured.Unstructured
	for _, p := range s.c.stored() {
		if p.GetNamespace() != "" {
			items = append(items, p)
		}
	}
	s.listedOutside(tracingPolicyNamespacedGVR.Resource, items)
	s.listedOutside(tracingPolicyGVR.Resource, nil)
}

// writes changes a policy as Sentinel does for a change of its own: read
// from the cluster, and written back.
func (s *sentinel) writes(name string, list ...string) {
	s.c.t.Helper()
	p, err := s.policies("shop").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		s.c.t.Fatal(err)
	}
	programs(p, list...)
	if _, err := s.policies("shop").Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		s.c.t.Fatal(err)
	}
}

// Between a watch that could not be taken up and the listing after it, the
// watch tells nothing. What Sentinel itself reads and writes in that time
// still shows how a policy was: a change from outside is told from a change
// of Sentinel's before it or after it.
func TestChangesBetweenTwoListingsAreToldApart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps func(c *cluster, s *sentinel)
		// What the one entry has as before and as after, and has not.
		before, after, not string
	}{
		{name: "from outside, then Sentinel's over it", steps: func(c *cluster, s *sentinel) {
			c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/curl") })
			s.writes("web-allow", "/bin/sh", "/usr/bin/curl", "/usr/bin/wget")
		}, before: "/bin/sh", after: "/usr/bin/curl", not: "/usr/bin/wget"},
		{name: "from outside, then Set all to Monitoring over it", steps: func(c *cluster, s *sentinel) {
			c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/curl") })
			if left, err := s.StopEnforcing(context.Background()); err != nil || len(left) != 0 {
				t.Fatalf("set all to Monitoring: left %v, err %v", left, err)
			}
		}, before: "/bin/sh", after: "/usr/bin/curl", not: "action: Post"},
		{name: "Sentinel's, then from outside over it", steps: func(c *cluster, s *sentinel) {
			s.writes("web-allow", "/bin/sh", "/usr/bin/wget")
			c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/wget", "/usr/bin/curl") })
		}, before: "/usr/bin/wget", after: "/usr/bin/curl", not: "nothing"},
		{name: "from outside alone", steps: func(c *cluster, s *sentinel) {
			c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/curl") })
		}, before: "/bin/sh", after: "/usr/bin/curl", not: "nothing"},
		{name: "Sentinel's alone", steps: func(c *cluster, s *sentinel) {
			s.writes("web-allow", "/bin/sh", "/usr/bin/wget")
			s.writes("web-allow", "/bin/sh", "/usr/bin/wget", "/usr/bin/date")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
			s := c.sentinel()
			var said []OutsideChange
			s.outside.record = func(c OutsideChange) bool { said = append(said, c); return true }
			s.relisted()
			tc.steps(c, s)
			s.relisted()
			if tc.after == "" {
				if len(said) != 0 {
					t.Fatalf("said: %+v", said)
				}
				return
			}
			if len(said) != 1 {
				t.Fatalf("%d entries, want 1: %+v", len(said), said)
			}
			e := said[0]
			if !strings.Contains(e.Before, tc.before) || strings.Contains(e.Before, tc.after) || !strings.Contains(e.After, tc.after) || strings.Contains(e.After, tc.not) {
				t.Errorf("before:\n%s\nafter:\n%s", e.Before, e.After)
			}
			// It was not seen happening: one change, or several.
			if !e.Gap || e.Times != 1 {
				t.Errorf("gap %v, times %d", e.Gap, e.Times)
			}
		})
	}
}

// What Sentinel read of a policy can be ahead of the watch. What the watch
// then tells of the time before is not news, and not a change back.
func TestWhatTheWatchTellsLateIsNotNews(t *testing.T) {
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	s := c.sentinel()
	var said []OutsideChange
	s.outside.record = func(c OutsideChange) bool { said = append(said, c); return true }
	s.relisted()
	var told []*unstructured.Unstructured
	for _, program := range []string{"/usr/bin/curl", "/usr/bin/wget"} {
		c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", program) })
		told = append(told, c.get("shop", "web-allow"))
	}
	resource := tracingPolicyNamespacedGVR.Resource
	if _, err := s.policies("shop").Get(context.Background(), "web-allow", metav1.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, p := range told {
		s.sawPolicy(resource, p, watched)
	}
	if len(said) != 1 || !said[0].Gap || !strings.Contains(said[0].After, "wget") || strings.Contains(said[0].Before, "curl") {
		t.Errorf("said: %+v", said)
	}
}

// A Sentinel that is stopped in the ordinary way keeps what it has not yet
// said as it saw it: the next one does not find it as if none had run.
func TestAnOrdinaryStopKeepsWhatWaitsToBeSaid(t *testing.T) {
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	file, log := memory(t), &auditLog{}
	log.fill(true)
	// The tick is not shortened: none falls into this test.
	s := c.sentinel().watching(file, log)
	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) { programs(p, "/bin/sh", "/usr/bin/curl") })
	s.nothing("a change while the log is full")
	s.stop()
	log.fill(false)
	c.restarted().watching(file, log).says("update shop/web-allow")
}

// A change from outside that the next Sentinel says, with a change of
// Sentinel's own after it: the object now names Sentinel's client last, and
// that is no word on what made the change that is said.
func TestAChangeSaidAfterARestartIsNotGivenToSentinelsClient(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	file, log := memory(t), &auditLog{}
	s := c.sentinel().watching(file, log)
	s.nothing("the start")
	log.fill(true)
	second := time.Now().Truncate(time.Second)
	c.rewrite("shop", "web-allow", func(p *unstructured.Unstructured) {
		programs(p, "/bin/sh", "/usr/bin/held")
		wroteSpec(p, "kubectl-replace", second)
	})
	s.caughtUp()
	ri := s.policies("shop")
	p, err := ri.Get(context.Background(), "web-allow", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	programs(p, "/bin/sh", "/usr/bin/held", "/usr/bin/sentinels")
	wroteSpec(p, ownClient, second.Add(time.Second))
	if _, err := ri.Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	s.nothing("a change while the log is full")
	s.stop()
	log.fill(false)
	if e := c.restarted().watching(file, log).says("update shop/web-allow")[0]; e.Own {
		t.Errorf("said to be written by Sentinel's client: %+v", e)
	}
}

// watchesOpen makes the cluster count the watches opened on it, and gives
// what waits for both kinds to be watched: this cluster tells a watch only
// what happens once it is open, so that a deletion right after the start is
// otherwise told to nobody.
func (c *cluster) watchesOpen() func() {
	var open atomic.Int32
	c.client.PrependWatchReactor("*", func(a k8stesting.Action) (bool, watch.Interface, error) {
		w, err := c.client.Tracker().Watch(a.GetResource(), a.GetNamespace())
		open.Add(1)
		return true, w, err
	})
	return func() {
		c.t.Helper()
		for end := time.Now().Add(5 * time.Second); open.Load() < 2; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				c.t.Fatal("the policies are not watched")
			}
		}
	}
}

// A list of the policies is asked for (the page reads it every few seconds),
// the cluster answers with the policies as they are, and before Sentinel has
// taken the answer in, a policy in it is deleted and the watch tells so. The
// answer, taken in after the deletion, does not bring the policy back.
func TestAPolicySentinelDeletedIsNotBroughtBackByAnAnswerThatCameLate(t *testing.T) {
	shortOutside(t)
	c := newCluster(t)
	c.defaults = true
	file, log := memory(t), &auditLog{}
	s := c.sentinel().watching(file, log)
	ctx := context.Background()
	if _, err := s.apply(ctx, allows("web-allow", "Sigkill", "/bin/sh"), "andy", ""); err != nil {
		t.Fatal(err)
	}
	s.nothing("making a policy")
	late, err := s.policies("shop").Get(ctx, "web-allow", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Delete(ctx, "web-allow", "shop"); err != nil {
		t.Fatal(err)
	}
	s.nothing("deleting it in Sentinel")
	s.fetched(tracingPolicyNamespacedGVR.Resource, late)
	s.nothing("the answer that came late")
	s.outside.mu.Lock()
	kept := len(s.outside.seen)
	s.outside.mu.Unlock()
	if kept != 0 {
		t.Errorf("%d policy remembered after the only one was deleted", kept)
	}
	s.stop()
	c.restarted().watching(file, log).nothing("the next start")
}

func TestAPolicyDeletedOutsideIsNotMadeAgainByAnAnswerThatCameLate(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	file, log := memory(t), &auditLog{}
	watched := c.watchesOpen()
	s := c.sentinel().watching(file, log)
	watched()
	s.nothing("the start")
	late, err := s.policies("shop").Get(context.Background(), "web-allow", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c.remove("shop", "web-allow")
	s.says("delete shop/web-allow")
	s.fetched(tracingPolicyNamespacedGVR.Resource, late)
	s.says("delete shop/web-allow")
	s.stop()
	c.restarted().watching(file, log).says("delete shop/web-allow")
}

// The answer can be of a version the watch never told of: one change, then
// the deletion, both after the read was answered and before it was taken in.
// A deletion has a version of its own, above every one the policy had.
func TestAnAnswerOfAVersionNeverSeenDoesNotBringADeletedPolicyBack(t *testing.T) {
	shortOutside(t)
	c := newCluster(t, allows("web-allow", "Sigkill", "/bin/sh"))
	open := c.watchesOpen()
	s := c.sentinel().watching(memory(t), &auditLog{})
	open()
	s.nothing("the start")
	p := c.get("shop", "web-allow")
	v, err := strconv.ParseUint(p.GetResourceVersion(), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	late, last := p.DeepCopy(), p.DeepCopy()
	late.SetResourceVersion(strconv.FormatUint(v+1, 10))
	last.SetResourceVersion(strconv.FormatUint(v+2, 10))
	s.policyGone(tracingPolicyNamespacedGVR.Resource, string(p.GetUID()), last, watched)
	c.remove("shop", "web-allow")
	s.says("delete shop/web-allow")
	s.fetched(tracingPolicyNamespacedGVR.Resource, late)
	s.says("delete shop/web-allow")
	// One made after it is taken from a read as before.
	next := allows("api-allow", "Sigkill", "/bin/sh")
	next.SetUID("made-later")
	next.SetResourceVersion(strconv.FormatUint(v+3, 10))
	s.fetched(tracingPolicyNamespacedGVR.Resource, next)
	s.outside.mu.Lock()
	taken := s.outside.seen["made-later"] != nil
	s.outside.mu.Unlock()
	if !taken {
		t.Error("a policy made since is not taken from a read")
	}
}
