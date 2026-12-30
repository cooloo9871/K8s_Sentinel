package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	k8stesting "k8s.io/client-go/testing"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
)

// asCluster is a cluster client that, like the real one and unlike the fake,
// carries out nothing for a caller that is gone.
type asCluster struct{ dynamic.Interface }

func (c asCluster) Resource(gvr schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return asClusterOf{c.Interface.Resource(gvr)}
}

type asClusterOf struct {
	dynamic.NamespaceableResourceInterface
}

func (r asClusterOf) Namespace(ns string) dynamic.ResourceInterface {
	return asClusterIn{r.NamespaceableResourceInterface.Namespace(ns)}
}

func (r asClusterOf) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.NamespaceableResourceInterface.List(ctx, opts)
}

type asClusterIn struct{ dynamic.ResourceInterface }

func (r asClusterIn) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.ResourceInterface.List(ctx, opts)
}

func (r asClusterIn) Get(ctx context.Context, name string, opts metav1.GetOptions, sub ...string) (*unstructured.Unstructured, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.ResourceInterface.Get(ctx, name, opts, sub...)
}

func (r asClusterIn) Update(ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string) (*unstructured.Unstructured, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.ResourceInterface.Update(ctx, obj, opts, sub...)
}

// enforcing is a server with so many policies in Protect.
func enforcing(t *testing.T, n int) *auditServer {
	t.Helper()
	clientOver = func(c dynamic.Interface) dynamic.Interface { return asCluster{c} }
	t.Cleanup(func() { clientOver = func(c dynamic.Interface) dynamic.Interface { return c } })
	s := newAuditServer(t)
	for i := range n {
		kills := strings.Replace(strings.Replace(tracingYAML, "watch-shells", fmt.Sprintf("kills-%d", i), 1), "action: Post", "action: Sigkill", 1)
		s.do(http.MethodPost, "/api/policies", map[string]string{"source": "yaml", "rawYaml": kills})
	}
	return s
}

func (s *auditServer) inProtect() []string {
	s.t.Helper()
	var out []string
	for _, p := range s.policies("root") {
		if p.Mode != "Monitoring" {
			out = append(out, p.Name)
		}
	}
	return out
}

// onWrite is told of each write of a policy before it is made.
func (s *auditServer) onWrite(f func(n int)) {
	var mu sync.Mutex
	n := 0
	s.dyn.PrependReactor("update", "tracingpoliciesnamespaced", func(k8stesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		n++
		at := n
		mu.Unlock()
		f(at)
		return false, nil, nil
	})
}

// Set all to Monitoring is carried out to its end when whoever asked is gone
// before the answer: a browser closed, a proxy that cuts the request. How it
// ended is in the Audit Log.
func TestSetAllRunsToItsEndWhenTheCallerIsGone(t *testing.T) {
	s := enforcing(t, 6)
	ctx, gone := context.WithCancel(context.Background())
	s.ctx = ctx
	s.onWrite(func(n int) {
		if n == 1 {
			gone()
		}
	})
	_, e := s.as("root", http.MethodPut, "/api/mode", map[string]string{"mode": "Monitoring"})
	s.ctx = nil
	if left := s.inProtect(); len(left) > 0 {
		t.Errorf("still in Protect: %v", left)
	}
	if e == nil || e.Status != http.StatusOK || len(e.Changes) != 6 {
		t.Errorf("entry: %+v", e)
	}
}

// Asked for again while it is under way, it is not begun a second time: the
// second caller is answered as the first, when the first is done.
func TestSetAllAskedAgainJoinsTheOneUnderWay(t *testing.T) {
	s := enforcing(t, 3)
	before := len(s.dyn.Actions())
	reached, on := make(chan struct{}), make(chan struct{})
	s.onWrite(func(n int) {
		if n == 1 {
			close(reached)
			<-on
		}
	})
	type answer struct {
		w *httptest.ResponseRecorder
		e *audit.Entry
	}
	first := make(chan answer, 1)
	go func() {
		w, e := s.as("root", http.MethodPut, "/api/mode", map[string]string{"mode": "Monitoring"})
		first <- answer{w, e}
	}()
	<-reached
	second := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w, _ := s.as("root", http.MethodPut, "/api/mode", map[string]string{"mode": "Monitoring"})
		second <- w
	}()
	select {
	case w := <-second:
		t.Fatalf("the second was answered before the first was done: %d %s", w.Code, w.Body)
	case <-time.After(200 * time.Millisecond):
	}
	close(on)
	a, w := <-first, <-second
	if a.w.Code != http.StatusOK || w.Code != http.StatusOK || w.Body.String() != a.w.Body.String() {
		t.Errorf("answers: %d %s, and %d %s", a.w.Code, a.w.Body, w.Code, w.Body)
	}
	// One run reads both kinds of policy three times: for the entry, to
	// switch them, and to see that none is left.
	lists := 0
	for _, act := range s.dyn.Actions()[before:] {
		if act.GetVerb() == "list" {
			lists++
		}
	}
	if lists > 6 {
		t.Errorf("the policies were listed %d times: it was begun again", lists)
	}
	if left := s.inProtect(); len(left) > 0 {
		t.Errorf("still in Protect: %v", left)
	}
}

// While it is under way a file in the data directory says so, and who asked.
func TestSetAllUnderWayIsMarked(t *testing.T) {
	s := enforcing(t, 2)
	mark := filepath.Join(s.dir, "set-all-monitoring.json")
	var during []byte
	s.onWrite(func(n int) {
		if n == 1 {
			during, _ = os.ReadFile(mark)
		}
	})
	s.do(http.MethodPut, "/api/mode", map[string]string{"mode": "Monitoring"})
	var m setAllMark
	if json.Unmarshal(during, &m) != nil || m.By != "root" || time.Since(m.At) > time.Minute {
		t.Errorf("the mark while under way: %q", during)
	}
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Errorf("the mark is still there when it is done: %v", err)
	}
}

// A Sentinel killed in the middle leaves the mark. The next Sentinel carries
// the switch out, and writes that it did, in the name of who asked.
func TestSetAllOfAKilledSentinelIsFinishedByTheNext(t *testing.T) {
	s := enforcing(t, 3)
	mark := filepath.Join(s.dir, "set-all-monitoring.json")
	by, _ := json.Marshal(setAllMark{By: "root", At: time.Now().Add(-time.Minute)})
	if err := os.WriteFile(mark, by, 0o600); err != nil {
		t.Fatal(err)
	}
	FinishSetAll(context.Background(), s.cluster, s.log, mark)
	if left := s.inProtect(); len(left) > 0 {
		t.Errorf("still in Protect: %v", left)
	}
	p := s.log.Page(context.Background(), audit.Query{Limit: 1})
	if len(p.Entries) != 1 {
		t.Fatal("no entry")
	}
	e, _ := s.log.Get(p.Entries[0].ID)
	if e.User != "root" || e.Action != "Set all tracing policies to Monitoring" || e.Status != http.StatusOK ||
		!strings.Contains(e.Reason, "restarted") || strings.Join(changes(&e), ";") != "shop/kills-0: Protect → Monitoring;shop/kills-1: Protect → Monitoring;shop/kills-2: Protect → Monitoring" {
		t.Errorf("entry: %+v, changes %v", e, changes(&e))
	}
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Errorf("the mark is still there: %v", err)
	}
}

// One left long ago is not carried out by a Sentinel that starts now: the
// policies may have been set to Protect on purpose since. The Audit Log says
// it was not finished.
func TestAnOldUnfinishedSetAllIsSaidAndNotCarriedOut(t *testing.T) {
	s := enforcing(t, 2)
	mark := filepath.Join(s.dir, "set-all-monitoring.json")
	by, _ := json.Marshal(setAllMark{By: "root", At: time.Now().Add(-time.Hour)})
	if err := os.WriteFile(mark, by, 0o600); err != nil {
		t.Fatal(err)
	}
	FinishSetAll(context.Background(), s.cluster, s.log, mark)
	if left := s.inProtect(); len(left) != 2 {
		t.Errorf("in Protect: %v, want both", left)
	}
	p := s.log.Page(context.Background(), audit.Query{Limit: 1})
	if len(p.Entries) != 1 {
		t.Fatal("no entry")
	}
	e, _ := s.log.Get(p.Entries[0].ID)
	if e.User != "root" || e.Status != statusNotChanged || !strings.Contains(e.Reason, "Not finished") || len(e.Changes) != 0 {
		t.Errorf("entry: %+v", e)
	}
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Errorf("the mark is still there: %v", err)
	}
}

// The Sentinel that finishes a Set all to Monitoring after a kill is itself
// stopped in the ordinary way, as a rollout or a drain stops it: the switch
// is not cut short by that. It runs to its end, and the mark is there until
// it has ended, so that a Sentinel killed before then leaves it to the next.
func TestSetAllBeingFinishedIsNotDroppedWhenSentinelIsStopped(t *testing.T) {
	s := enforcing(t, 6)
	mark := filepath.Join(s.dir, "set-all-monitoring.json")
	by, _ := json.Marshal(setAllMark{By: "root", At: time.Now().Add(-time.Minute)})
	if err := os.WriteFile(mark, by, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	marked := map[int]bool{}
	var mu sync.Mutex
	s.onWrite(func(n int) {
		if n == 2 {
			stop()
		}
		_, err := os.Stat(mark)
		mu.Lock()
		marked[n] = err == nil
		mu.Unlock()
	})
	FinishSetAll(ctx, s.cluster, s.log, mark)
	if left := s.inProtect(); len(left) > 0 {
		t.Errorf("still in Protect after the stop: %v", left)
	}
	for n, there := range marked {
		if !there {
			t.Errorf("the mark was gone at write %d, before the run had ended", n)
		}
	}
	if len(marked) < 6 {
		t.Errorf("writes: %d, want one for each policy", len(marked))
	}
	p := s.log.Page(context.Background(), audit.Query{Limit: 1})
	if len(p.Entries) != 1 {
		t.Fatal("no entry")
	}
	if e, _ := s.log.Get(p.Entries[0].ID); e.User != "root" || e.Status != http.StatusOK || len(e.Changes) != 6 {
		t.Errorf("entry: %+v", e)
	}
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Errorf("the mark is still there when it has ended: %v", err)
	}
}

// A mark dated ahead of the clock was written by a clock that was wrong, or
// not by Sentinel. How long ago it was asked cannot be told from it, so it is
// not carried out, however long it lies there; a clock that differs by
// seconds from one Sentinel to the next is not that.
func TestASetAllMarkedAheadOfTheClockIsNotCarriedOut(t *testing.T) {
	for ahead, carried := range map[time.Duration]bool{20 * time.Second: true, 3 * time.Minute: false, 3 * time.Hour: false} {
		s := enforcing(t, 2)
		mark := filepath.Join(s.dir, "set-all-monitoring.json")
		by, _ := json.Marshal(setAllMark{By: "root", At: time.Now().Add(ahead)})
		if err := os.WriteFile(mark, by, 0o600); err != nil {
			t.Fatal(err)
		}
		FinishSetAll(context.Background(), s.cluster, s.log, mark)
		if left := s.inProtect(); (len(left) == 0) != carried {
			t.Errorf("a mark %s ahead: in Protect %v, carried out should be %v", ahead, left, carried)
		}
		p := s.log.Page(context.Background(), audit.Query{Limit: 1})
		if len(p.Entries) != 1 {
			t.Fatalf("a mark %s ahead: no entry", ahead)
		}
		e, _ := s.log.Get(p.Entries[0].ID)
		if want := map[bool]int{true: http.StatusOK, false: statusNotChanged}[carried]; e.User != "root" || e.Status != want {
			t.Errorf("a mark %s ahead: entry %+v", ahead, e)
		}
		if _, err := os.Stat(mark); !os.IsNotExist(err) {
			t.Errorf("a mark %s ahead is still there: %v", ahead, err)
		}
	}
}
