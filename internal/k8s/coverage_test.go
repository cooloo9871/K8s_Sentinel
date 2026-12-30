package k8s

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// lostScene is a cluster looked at every quarter of a minute: its pods, its
// policies, and what else says a workload is there.
type lostScene struct {
	t        *testing.T
	c        *coverage
	now      time.Time
	pods     map[string]corev1.Pod
	policies map[string]PolicyRecord
	// Workloads the reading of the pods shows without a pod, and workloads
	// that are in the cluster when looked up.
	tops, there map[string]bool
	lookedUp    []string
	// The cluster does not answer a lookup.
	silent bool
	// The labels of the nodes, for a policy kept to some.
	nodes map[string]map[string]string
}

func newLostScene(t *testing.T) *lostScene {
	return &lostScene{t: t, c: &coverage{}, now: time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC),
		pods: map[string]corev1.Pod{}, policies: map[string]PolicyRecord{}, tops: map[string]bool{}, there: map[string]bool{}}
}

// pod puts a running pod of a workload ("Deployment/web") in a namespace,
// with the labels "k=v,k=v" and the containers covPod takes. Under a name
// that is there it is the same pod, changed. A Deployment's pod "web-a-1" is
// of its version "a"; a pod whose containers are all done is over.
func (s *lostScene) pod(namespace, workload, name, labels string, containers ...string) {
	set := map[string]string{}
	for _, kv := range strings.Split(labels, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			set[k] = v
		}
	}
	if len(containers) == 0 {
		containers = []string{"app"}
	}
	pod := covPod(namespace, name, set, containers...)
	pod.Status.Phase = corev1.PodSucceeded
	for _, c := range containers {
		if !strings.HasSuffix(c, ":done") {
			pod.Status.Phase = corev1.PodRunning
		}
	}
	if kind, owner, ok := strings.Cut(workload, "/"); ok && kind != "Pod" {
		yes := true
		pod.OwnerReferences = []metav1.OwnerReference{{Kind: kind, Name: owner, Controller: &yes}}
		if parts := strings.Split(strings.TrimPrefix(name, owner+"-"), "-"); kind == "Deployment" && len(parts) == 2 && set["pod-template-hash"] == "" {
			pod.Labels["pod-template-hash"] = parts[0]
		}
	}
	s.pods[namespace+"/"+name] = pod
}

// write is a change of a policy made in Sentinel, at the moment it is
// written to the cluster.
func (s *lostScene) write(namespace, name, mode, spec string) {
	was := s.policies[covKey(namespace, name)]
	s.policy(namespace, name, mode, spec)
	is := s.policies[covKey(namespace, name)]
	is.Generation = was.Generation + 1
	s.policies[covKey(namespace, name)] = is
	s.c.wrote(covKey(namespace, name), is.UID, is.Generation, s.snapshot(), was.selection, is.selection, nil, nil)
}

func (s *lostScene) policy(namespace, name, mode, spec string) {
	sel, err := podSelectionOf(namespace, []byte(spec))
	if err != nil {
		s.t.Fatal(err)
	}
	was := s.policies[covKey(namespace, name)]
	s.policies[covKey(namespace, name)] = PolicyRecord{Namespace: namespace, Name: name, Mode: mode, selection: sel, UID: was.UID, Generation: was.Generation}
}

func (s *lostScene) snapshot() *podSnapshot {
	var pods []corev1.Pod
	for _, p := range s.pods {
		pods = append(pods, p)
	}
	snap := covSnapshot(pods)
	snap.tops = s.tops
	if s.nodes != nil {
		snap.nodes = func() (map[string]map[string]string, error) { return s.nodes, nil }
	}
	return snap
}

// look is the look after a quarter of a minute, and says what was reported:
// "critical shop/web-allow: Deployment shop/web 1 of 4".
func (s *lostScene) look() []string {
	s.t.Helper()
	s.now = s.now.Add(15 * time.Second)
	var records []PolicyRecord
	for _, r := range s.policies {
		records = append(records, r)
	}
	events := s.c.look(s.now, s.snapshot(), records, func(w string) (bool, bool) {
		s.lookedUp = append(s.lookedUp, w)
		return s.there[w], !s.silent
	})
	out := []string{}
	for _, e := range events {
		if !e.IsSecurityEvent() || e.Lost == nil {
			s.t.Fatalf("not a Protection lost event: %+v", e)
		}
		if e.Lost.Count > 0 {
			// "critical /all: 2 workloads in shop 3 of 3: Deployment shop/api 1 of 1, Deployment shop/web 2 of 2"
			var names []string
			for _, w := range e.Lost.Workloads {
				names = append(names, fmt.Sprintf("%s %d of %d", w, w.NotSelected, w.Of))
			}
			if e.Pod != fmt.Sprintf("%d workloads", e.Lost.Count) || e.Lost.Kind != "" || e.Lost.Name != "" {
				s.t.Fatalf("an event of several workloads: %+v %+v", e, *e.Lost)
			}
			out = append(out, fmt.Sprintf("%s %s/%s: %d workloads in %q %d of %d: %s", e.Severity(), e.Lost.PolicyNamespace, e.PolicyName,
				e.Lost.Count, e.Namespace, e.Lost.NotSelected, e.Lost.Of, strings.Join(names, ", ")))
			continue
		}
		out = append(out, fmt.Sprintf("%s %s/%s: %s %s/%s %d of %d", e.Severity(), e.Lost.PolicyNamespace, e.PolicyName,
			e.Lost.Kind, e.Namespace, e.Lost.Name, e.Lost.NotSelected, e.Lost.Of))
	}
	return out
}

// quiet looks n times and fails when anything is reported.
func (s *lostScene) quiet(n int, why string) {
	s.t.Helper()
	for i := 0; i < n; i++ {
		if got := s.look(); len(got) > 0 {
			s.t.Fatalf("%s: reported %v at look %d", why, got, i+1)
		}
	}
}

// standing is the losses that stand: "shop/web-allow: Deployment shop/web 1 of 4".
func (s *lostScene) standing() []string {
	out := []string{}
	for _, l := range s.c.lost() {
		out = append(out, fmt.Sprintf("%s/%s: %s %s/%s %d of %d", l.PolicyNamespace, l.Policy, l.Kind, l.Namespace, l.Name, l.NotSelected, l.Of))
	}
	sort.Strings(out)
	return out
}

func (s *lostScene) remembers(policy string) []string {
	out := []string{}
	if p := s.c.policies[policy]; p != nil {
		for w := range p.Workloads {
			out = append(out, w)
		}
	}
	sort.Strings(out)
	return out
}

// webShop is a Deployment of three pods and the policy that selects them.
func webShop(t *testing.T) *lostScene {
	s := newLostScene(t)
	for i := 1; i <= 3; i++ {
		s.pod("shop", "Deployment/web", fmt.Sprintf("web-a-%d", i), "app=web,tier=web")
	}
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
	s.tops["shop/Deployment/web"] = true
	s.quiet(2, "a workload that is selected")
	return s
}

func want(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s:\n got  %q\n want %q", what, got, want)
	}
}

// A new version whose pods carry other labels: reported once, half a minute
// after the first of them was seen, and counted up from there.
func TestProtectionLostByANewVersionWithOtherLabels(t *testing.T) {
	s := webShop(t)
	s.pod("shop", "Deployment/web", "web-b-1", "app=web,tier=frontend")
	want(t, "first seen", s.look())
	want(t, "a quarter of a minute", s.look())
	want(t, "half a minute", s.look(), "critical shop/web-allow: Deployment shop/web 1 of 4")
	want(t, "stands", s.standing(), "shop/web-allow: Deployment shop/web 1 of 4")

	// The rollout goes on: no second event, and the number follows.
	delete(s.pods, "shop/web-a-1")
	s.pod("shop", "Deployment/web", "web-b-2", "app=web,tier=frontend")
	s.quiet(3, "a loss that was reported")
	want(t, "counted up", s.standing(), "shop/web-allow: Deployment shop/web 2 of 4")

	// Rolled back: it ends by itself, and a later loss is a new one.
	delete(s.pods, "shop/web-b-1")
	delete(s.pods, "shop/web-b-2")
	s.quiet(1, "rolled back")
	want(t, "ended", s.standing())
	s.pod("shop", "Deployment/web", "web-c-1", "app=web")
	s.quiet(2, "the next loss, not yet half a minute")
	want(t, "the next loss", s.look(), "critical shop/web-allow: Deployment shop/web 1 of 3")
}

// What the event says: the workload, the policy and its mode, how many pods,
// what the selector asks for and what the pods carry.
func TestProtectionLostEventSaysWhatWasLost(t *testing.T) {
	s := webShop(t)
	s.policy("shop", "web-allow", "Monitoring", `{"podSelector":{"matchLabels":{"tier":"web"},"matchExpressions":[{"key":"app","operator":"In","values":["web","api"]}]},"containerSelector":{"matchExpressions":[{"key":"name","operator":"In","values":["app"]}]}}`)
	// What the ReplicaSet gave the pod is not what somebody would look for.
	s.pod("shop", "Deployment/web", "web-b-1", "app=web,tier=frontend,pod-template-hash=5d4f8c7b9", "app", "sidecar")
	s.look()
	s.look()
	s.now = s.now.Add(15 * time.Second)
	events := s.c.look(s.now, s.snapshot(), []PolicyRecord{s.policies["shop/web-allow"]}, nil)
	if len(events) != 1 {
		t.Fatalf("events = %+v", events)
	}
	e := events[0]
	wantDetail := LostDetail{Kind: "Deployment", Name: "web", PolicyNamespace: "shop", Mode: "Monitoring", NotSelected: 1, Of: 4,
		Selector: "app in (web, api), tier=web; container name=app", PodLabels: "app=web, tier=frontend",
		Containers: []string{"app", "sidecar"}, Since: "2026-12-30T10:00:45Z"}
	if !reflect.DeepEqual(*e.Lost, wantDetail) {
		t.Errorf("detail = %+v\n      want %+v", *e.Lost, wantDetail)
	}
	if e.Type != EventProtectionLost || e.Function != EventProtectionLost || e.Namespace != "shop" || e.Pod != "Deployment/web" || e.PolicyName != "web-allow" || e.Time != "2026-12-30T10:01:15Z" {
		t.Errorf("event = %+v", e)
	}
	// Losing the record is a warning; losing the blocking is critical.
	if e.Severity() != "warning" || e.Blocked() {
		t.Errorf("of a Monitoring policy: %s, blocked %v", e.Severity(), e.Blocked())
	}
	for mode, severity := range map[string]string{"Protect": "critical", "Mixed": "critical", "Monitoring": "warning"} {
		e.Lost.Mode = mode
		if e.Severity() != severity {
			t.Errorf("of a %s policy: %s, want %s", mode, e.Severity(), severity)
		}
	}
}

// A label that is changed and changed back within half a minute, as Helm and
// GitOps do in two steps, is nothing.
func TestNoProtectionLostForLabelsChangedBack(t *testing.T) {
	s := webShop(t)
	s.pod("shop", "Deployment/web", "web-a-1", "app=web")
	s.quiet(2, "relabelled")
	s.pod("shop", "Deployment/web", "web-a-1", "app=web,tier=web")
	s.quiet(4, "relabelled back")
	// And it starts again from nothing the next time.
	s.pod("shop", "Deployment/web", "web-a-1", "app=web")
	s.quiet(2, "relabelled once more")
	want(t, "left that way", s.look(), "critical shop/web-allow: Deployment shop/web 1 of 3")
}

// Scaled to nothing, nothing runs unprotected. The workload is remembered:
// scaled up again with other labels, it is reported.
func TestScaledToZeroIsNoLossAndIsRemembered(t *testing.T) {
	s := webShop(t)
	for name := range s.pods {
		delete(s.pods, name)
	}
	s.quiet(8, "scaled to nothing")
	want(t, "remembered", s.remembers("shop/web-allow"), "shop/Deployment/web")
	if len(s.lookedUp) != 0 {
		t.Errorf("looked up %v, though its ReplicaSet shows it is there", s.lookedUp)
	}
	s.pod("shop", "Deployment/web", "web-b-1", "app=web")
	s.quiet(2, "scaled up, not yet half a minute")
	want(t, "scaled up with other labels", s.look(), "critical shop/web-allow: Deployment shop/web 1 of 1")
}

// A CronJob between its runs has no pod and has lost nothing. A run with
// other labels is reported once its pods have been seen outside the policy
// half a minute apart, in one run or in two, and reported once: not again at
// each run.
func TestCronJobBetweenRuns(t *testing.T) {
	s := newLostScene(t)
	s.policy("shop", "report-allow", "Protect", `{"podSelector":{"matchLabels":{"job":"report"}}}`)
	s.tops["shop/CronJob/report"] = true
	for run := 0; run < 5; run++ {
		s.pod("shop", "CronJob/report", fmt.Sprintf("report-%d", run), "job=report")
		s.quiet(1, "a run")
		delete(s.pods, fmt.Sprintf("shop/report-%d", run))
		s.quiet(3, "between runs")
	}
	want(t, "remembered", s.remembers("shop/report-allow"), "shop/CronJob/report")
	// A run of the new version, over in under half a minute.
	s.pod("shop", "CronJob/report", "report-x", "job=report2")
	s.quiet(2, "a short run")
	delete(s.pods, "shop/report-x")
	s.quiet(3, "after the short run")
	// The next one: seen outside the policy a second time.
	s.pod("shop", "CronJob/report", "report-y", "job=report2")
	want(t, "the next run", s.look(), "critical shop/report-allow: CronJob shop/report 1 of 1")
	// Over: nothing runs, and nothing is shown as lost.
	delete(s.pods, "shop/report-y")
	s.quiet(1, "the run is over")
	want(t, "between runs", s.standing())
	// The runs after it are the same loss: shown while they run, and not
	// reported again.
	for run := 0; run < 3; run++ {
		s.pod("shop", "CronJob/report", fmt.Sprintf("report-z%d", run), "job=report2")
		s.quiet(3, "a later run")
		want(t, "a later run", s.standing(), "shop/report-allow: CronJob shop/report 1 of 1")
		// The pod of a run that is over stays with its Job for a while.
		s.pod("shop", "CronJob/report", fmt.Sprintf("report-z%d", run), "job=report2", "app:done")
		s.quiet(2, "between later runs")
		want(t, "between later runs", s.standing())
	}
	// A run the policy selects again ends it, and the next loss is a new one.
	s.pod("shop", "CronJob/report", "report-ok", "job=report")
	s.quiet(1, "selected again")
	delete(s.pods, "shop/report-ok")
	s.quiet(1, "over")
	s.pod("shop", "CronJob/report", "report-again", "job=report2")
	s.quiet(2, "lost again, not yet half a minute")
	want(t, "lost again", s.look(), "critical shop/report-allow: CronJob shop/report 1 of 1")
}

// A workload that was deleted, or whose namespace was, is forgotten without a
// word: made again under the same name with other labels, it was never this
// policy's.
func TestDeletedWorkloadIsForgotten(t *testing.T) {
	for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet", "CronJob", "Job", "Pod", "Rollout"} {
		s := newLostScene(t)
		s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
		s.pod("shop", kind+"/web", "web", "tier=web")
		s.quiet(2, "selected")
		w := "shop/" + kind + "/web"
		want(t, kind+" remembered", s.remembers("shop/web-allow"), w)
		s.there[w] = true
		delete(s.pods, "shop/web")
		s.quiet(2, "no pod")
		// Kinds Sentinel can look up are kept while they are there.
		if kind != "Pod" {
			want(t, kind+" with no pod, still there", s.remembers("shop/web-allow"), w)
		}
		s.there[w] = false
		// Not looked up again at every look.
		before := len(s.lookedUp)
		s.quiet(10, "no pod")
		if n := len(s.lookedUp) - before; n > 1 {
			t.Errorf("%s: looked up %d times in two and a half minutes", kind, n)
		}
		s.quiet(40, "deleted")
		want(t, kind+" deleted", s.remembers("shop/web-allow"))
		s.pod("shop", kind+"/web", "web", "tier=other")
		s.quiet(5, kind+" made again with other labels")
	}
}

// What was never selected is not a loss: pods that ran outside the policy
// when Sentinel first looked, and a container the policy never named.
func TestNeverSelectedIsNoLoss(t *testing.T) {
	s := newLostScene(t)
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"web"}},"containerSelector":{"matchExpressions":[{"key":"name","operator":"In","values":["app"]}]}}`)
	s.pod("shop", "Deployment/api", "api-1", "tier=api")
	s.pod("shop", "Deployment/web", "web-1", "tier=web", "app")
	s.quiet(4, "at the start")
	// A sidecar is added: the policy is for the pod's app container as before.
	s.pod("shop", "Deployment/web", "web-2", "tier=web", "app", "mesh")
	delete(s.pods, "shop/web-1")
	s.quiet(4, "a sidecar the policy does not name")
}

// A container the policy names is renamed by a new version: the policy is for
// no container of the new pods.
func TestProtectionLostByARenamedContainer(t *testing.T) {
	s := newLostScene(t)
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"web"}},"containerSelector":{"matchExpressions":[{"key":"name","operator":"In","values":["app"]}]}}`)
	s.pod("shop", "Deployment/web", "web-a-1", "tier=web", "app")
	s.quiet(2, "selected")
	s.pod("shop", "Deployment/web", "web-b-1", "tier=web", "server")
	s.quiet(2, "renamed, not yet half a minute")
	want(t, "renamed", s.look(), "critical shop/web-allow: Deployment shop/web 1 of 2")
}

// A pod whose container keeps stopping, or has not started, is still the
// policy's: Tetragon applies the policy the moment the container runs.
func TestNoProtectionLostForContainersThatDoNotRunNow(t *testing.T) {
	s := newLostScene(t)
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"web"}},"containerSelector":{"matchExpressions":[{"key":"name","operator":"In","values":["app"]}]}}`)
	s.policy("shop", "web-image", "Protect", `{"containerSelector":{"matchExpressions":[{"key":"repo","operator":"In","values":["registry.example/shop/app"]}]}}`)
	s.pod("shop", "Deployment/web", "web-1", "tier=web", "app", "mesh")
	s.quiet(2, "selected")
	s.pod("shop", "Deployment/web", "web-1", "tier=web", "app:waiting", "mesh")
	s.pod("shop", "Deployment/web", "web-2", "tier=web", "setup:init", "app:waiting")
	s.quiet(6, "the named container is not running")
	// And a pod outside the policy of which nothing runs is no loss either.
	s.pod("shop", "Deployment/web", "web-3", "tier=other", "app:waiting")
	s.quiet(6, "nothing of it runs")
}

// A policy changed from outside Sentinel, where nobody was asked, is reported
// like any other loss: Critical for Protect, Warning for Monitoring.
func TestProtectionLostByAPolicyChangedOutside(t *testing.T) {
	s := webShop(t)
	s.policy("shop", "web-log", "Monitoring", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
	s.quiet(1, "both select")
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"wbe"}}}`)
	s.policy("shop", "web-log", "Monitoring", `{"podSelector":{"matchLabels":{"tier":"wbe"}}}`)
	s.quiet(2, "not yet half a minute")
	want(t, "changed outside", s.look(),
		"critical shop/web-allow: Deployment shop/web 3 of 3", "warning shop/web-log: Deployment shop/web 3 of 3")
}

// Another policy that selects the workload does not make up for it.
func TestProtectionLostThoughAnotherPolicySelects(t *testing.T) {
	s := webShop(t)
	s.policy("shop", "everything", "Protect", `{}`)
	for name := range s.pods {
		delete(s.pods, name)
	}
	s.pod("shop", "Deployment/web", "web-b-1", "tier=frontend")
	s.quiet(2, "not yet half a minute")
	want(t, "the other still selects", s.look(), "critical shop/web-allow: Deployment shop/web 1 of 1")
}

// A change made in Sentinel was asked about first, and is not reported:
// neither while a temporary policy still holds the old content in the
// cluster, for however long, nor when it is written, nor while the old pods
// of a rollout that follows are there.
func TestNoProtectionLostForAChangeMadeInSentinel(t *testing.T) {
	s := webShop(t)
	// Through a temporary policy: the policy itself changes a while later.
	s.quiet(50, "the change is not in the cluster yet")
	s.write("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"frontend"}}}`)
	s.quiet(4, "the change is in the cluster")
	want(t, "forgotten", s.remembers("shop/web-allow"))
	// The rollout the change was made for: new pods are selected, old ones run on.
	s.pod("shop", "Deployment/web", "web-b-1", "tier=frontend")
	s.quiet(60, "old pods beside new ones")
	delete(s.pods, "shop/web-a-1")
	delete(s.pods, "shop/web-a-2")
	delete(s.pods, "shop/web-a-3")
	s.quiet(2, "rolled out")
	want(t, "remembered again", s.remembers("shop/web-allow"), "shop/Deployment/web")
	// From here on it is watched as before.
	s.quiet(60, "selected")
	s.pod("shop", "Deployment/web", "web-c-1", "tier=other")
	s.quiet(2, "not yet half a minute")
	want(t, "a later loss", s.look(), "critical shop/web-allow: Deployment shop/web 1 of 2")
}

// A change that was asked for and never written excuses nothing: the same
// change made from outside is a loss.
func TestAChangeThatWasNotWrittenExcusesNothing(t *testing.T) {
	s := webShop(t)
	s.quiet(45, "the change did not arrive")
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"frontend"}}}`)
	s.quiet(2, "not yet half a minute")
	want(t, "changed outside", s.look(), "critical shop/web-allow: Deployment shop/web 3 of 3")
}

// A policy deleted in Sentinel is not reported. One deleted from outside is,
// once, with the workloads of it that run, unless it is back within half a
// minute.
func TestProtectionLostByADeletedPolicy(t *testing.T) {
	s := webShop(t)
	s.policy("shop", "web-log", "Monitoring", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
	s.policy("", "all-web", "Protect", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
	s.pod("data", "StatefulSet/db", "db-0", "tier=web")
	s.quiet(1, "selected")

	s.c.deletedInSentinel("shop/web-allow", "")
	delete(s.policies, "shop/web-allow")
	s.quiet(5, "deleted in Sentinel")

	// Deleted and made again, as a GitOps sync replaces it.
	log := s.policies["shop/web-log"]
	delete(s.policies, "shop/web-log")
	s.quiet(2, "deleted outside, not yet half a minute")
	s.policies["shop/web-log"] = log
	s.quiet(5, "made again")

	delete(s.policies, "shop/web-log")
	delete(s.policies, "/all-web")
	s.quiet(2, "deleted outside, not yet half a minute")
	got := s.look()
	want(t, "deleted outside", got,
		`critical /all-web: StatefulSet data/db 1 of 1`, `critical /all-web: Deployment shop/web 3 of 3`,
		"warning shop/web-log: Deployment shop/web 3 of 3")
	s.quiet(5, "reported once")
	if len(s.c.policies) != 0 {
		t.Errorf("still remembered: %v", s.c.policies)
	}
}

// Dismiss is the answer that the part the policy lost was meant to go: the
// warning is gone and does not come back while things stay as they are.
func TestDismissForgetsTheWorkload(t *testing.T) {
	s := webShop(t)
	s.pod("shop", "Deployment/web", "web-b-1", "tier=frontend")
	s.look()
	s.look()
	want(t, "reported", s.look(), "critical shop/web-allow: Deployment shop/web 1 of 4")
	if s.c.dismiss("shop/web-allow", "shop/Deployment/api") || s.c.dismiss("shop/other", "shop/Deployment/web") {
		t.Error("dismissed what was not lost")
	}
	if !s.c.dismiss("shop/web-allow", "shop/Deployment/web") {
		t.Fatal("not dismissed")
	}
	want(t, "dismissed", s.standing())
	s.quiet(60, "after Dismiss, some pods still selected")
	// Once every pod of it is selected again, it is watched again.
	delete(s.pods, "shop/web-b-1")
	s.quiet(45, "all selected")
	s.pod("shop", "Deployment/web", "web-c-1", "tier=frontend")
	s.quiet(2, "not yet half a minute")
	want(t, "watched again", s.look(), "critical shop/web-allow: Deployment shop/web 1 of 4")
}

// The memory is a file: read back after a restart, a loss that happened while
// Sentinel was away is found, and one already reported is not reported again.
func TestTheMemoryIsKeptAcrossARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coverage.json")
	s := newLostScene(t)
	s.c.load(path, nil)
	if !s.c.fresh {
		t.Error("a file that is not there is not a memory")
	}
	for i := 1; i <= 3; i++ {
		s.pod("shop", "Deployment/web", fmt.Sprintf("web-a-%d", i), "tier=web")
	}
	s.pod("shop", "Deployment/api", "api-1", "tier=api")
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
	s.policy("shop", "api-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"api"}}}`)
	s.quiet(2, "selected")
	s.pod("shop", "Deployment/api", "api-1", "tier=other")
	s.look()
	s.look()
	want(t, "reported before the restart", s.look(), "critical shop/api-allow: Deployment shop/api 1 of 1")
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("the file: %v %v", info, err)
	}

	// Away: the web pods are replaced by ones with other labels.
	restarted := &coverage{}
	restarted.load(path, nil)
	if restarted.fresh {
		t.Error("the file was not read")
	}
	s.c = restarted
	want(t, "read back", s.remembers("shop/web-allow"), "shop/Deployment/web")
	want(t, "still stands", s.standing(), "shop/api-allow: Deployment shop/api 1 of 1")
	for i := 1; i <= 3; i++ {
		delete(s.pods, fmt.Sprintf("shop/web-a-%d", i))
	}
	s.pod("shop", "Deployment/web", "web-b-1", "tier=frontend")
	s.quiet(2, "after the restart, not yet half a minute")
	want(t, "found after the restart", s.look(), "critical shop/web-allow: Deployment shop/web 1 of 1")
	want(t, "both stand", s.standing(), "shop/api-allow: Deployment shop/api 1 of 1", "shop/web-allow: Deployment shop/web 1 of 1")

	// A file nobody can read is started again, and says nothing.
	if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	broken := &coverage{}
	broken.load(path, nil)
	if !broken.fresh || len(broken.policies) != 0 {
		t.Errorf("a broken file: fresh %v, %v", broken.fresh, broken.policies)
	}
}

// What is remembered has an end: past it a workload is not remembered, and
// what is remembered stays so.
func TestTheMemoryHasALimit(t *testing.T) {
	ofPolicy, inAll := maxWorkloadsOfPolicy, maxWorkloadsInAll
	maxWorkloadsOfPolicy, maxWorkloadsInAll = 3, 5
	defer func() { maxWorkloadsOfPolicy, maxWorkloadsInAll = ofPolicy, inAll }()
	s := newLostScene(t)
	for i := 0; i < 10; i++ {
		s.pod("shop", fmt.Sprintf("Deployment/web-%d", i), fmt.Sprintf("web-%d", i), "tier=web")
	}
	for _, name := range []string{"a", "b", "c"} {
		s.policy("shop", name, "Protect", `{}`)
	}
	s.quiet(3, "more than is remembered")
	total := 0
	for key, p := range s.c.policies {
		if len(p.Workloads) > 3 {
			t.Errorf("%s remembers %d workloads", key, len(p.Workloads))
		}
		total += len(p.Workloads)
	}
	if total != 5 || s.c.held != 5 {
		t.Errorf("%d workloads remembered in all (counted %d), want 5", total, s.c.held)
	}
	// Room comes back when a policy goes.
	s.c.deletedInSentinel("shop/a", "")
	delete(s.policies, "shop/a")
	s.quiet(2, "a policy deleted")
	if s.c.held > 5 || s.c.held < 3 {
		t.Errorf("%d remembered after a policy went", s.c.held)
	}
}

// Nothing is concluded from what could not be read: nodes for a policy kept
// to some, here; pods and policies in TestNoLookWithoutPodsOrPolicies.
func TestNoProtectionLostFromNodesThatCannotBeRead(t *testing.T) {
	s := newLostScene(t)
	s.policy("shop", "gpu", "Protect", `{"nodeSelector":{"matchLabels":{"pool":"general"}}}`)
	s.pod("shop", "Deployment/web", "web-1", "tier=web")
	s.quiet(2, "selected")
	records := []PolicyRecord{s.policies["shop/gpu"]}
	// The pod moves to a node the policy is not for, and the nodes cannot be read.
	moved := s.pods["shop/web-1"]
	moved.Spec.NodeName = "w2"
	s.pods["shop/web-1"] = moved
	for i := 0; i < 5; i++ {
		snap := s.snapshot()
		snap.nodes = func() (map[string]map[string]string, error) { return nil, fmt.Errorf("away") }
		s.now = s.now.Add(15 * time.Second)
		if events := s.c.look(s.now, snap, records, nil); len(events) > 0 {
			t.Fatalf("reported %v without the nodes", events)
		}
	}
	// A node that is gone keeps the policy from nothing.
	moved.Spec.NodeName = "w9"
	s.pods["shop/web-1"] = moved
	s.quiet(4, "a pod on a node that is not known")
	// Read again: the pod is on a node the policy is not for.
	moved.Spec.NodeName = "w2"
	s.pods["shop/web-1"] = moved
	s.quiet(2, "not yet half a minute")
	want(t, "moved to another node", s.look(), "critical shop/gpu: Deployment shop/web 1 of 1")
}

// A cluster-wide policy loses a workload in a namespace: the event is that
// namespace's.
func TestProtectionLostOfAClusterWidePolicy(t *testing.T) {
	s := newLostScene(t)
	s.policy("", "all-web", "Monitoring", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
	s.pod("shop", "Deployment/web", "web-1", "tier=web")
	s.pod("data", "Deployment/web", "web-1", "tier=web")
	s.quiet(2, "selected")
	s.pod("data", "Deployment/web", "web-1", "tier=frontend")
	s.look()
	s.look()
	want(t, "in data", s.look(), "warning /all-web: Deployment data/web 1 of 1")
}

// A cluster that does not say whether a workload is there: nothing is
// forgotten, and no second workload is asked about in that look, which the
// list of policies waits for.
func TestALookupThatIsNotAnsweredForgetsNothing(t *testing.T) {
	s := newLostScene(t)
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"tier":"web"}}}`)
	for _, w := range []string{"web", "api", "cart"} {
		s.pod("shop", "StatefulSet/"+w, w+"-0", "tier=web")
	}
	s.quiet(2, "selected")
	s.pods = map[string]corev1.Pod{}
	s.silent = true
	s.quiet(1, "no pod")
	if len(s.lookedUp) != 1 {
		t.Errorf("looked up %v, want one and then no more", s.lookedUp)
	}
	if got := s.remembers("shop/web-allow"); len(got) != 3 {
		t.Errorf("remembers %v, want all three", got)
	}
}

// A label a controller gives its pods is among what the pods carry when the
// policy asks for it.
func TestTheEventNamesAControllersLabelThePolicyAsksFor(t *testing.T) {
	s := newLostScene(t)
	s.policy("shop", "web-allow", "Protect", `{"podSelector":{"matchLabels":{"pod-template-hash":"5d4f8c7b9"}}}`)
	s.pod("shop", "Deployment/web", "web-1", "app=web,pod-template-hash=5d4f8c7b9")
	s.quiet(2, "selected")
	s.pod("shop", "Deployment/web", "web-1", "app=web,pod-template-hash=77f9d6c5b4")
	s.look()
	s.look()
	s.now = s.now.Add(15 * time.Second)
	events := s.c.look(s.now, s.snapshot(), []PolicyRecord{s.policies["shop/web-allow"]}, nil)
	if len(events) != 1 || events[0].Lost.PodLabels != "app=web, pod-template-hash=77f9d6c5b4" {
		t.Fatalf("events = %+v", events)
	}
}

// ── With a cluster to read ──────────────────────────────────────────────────

// Pods or policies that could not be read: the look is left out, nothing is
// reported and nothing is forgotten.
func TestNoLookWithoutPodsOrPolicies(t *testing.T) {
	pods := []corev1.Pod{covPod("shop", "web-1", map[string]string{"tier": "web"}, "app")}
	s, stub := covStore(t, pods, covPolicy("shop", "web-allow", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"tier": "web"}}}))
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	s.podsNow = func() time.Time { return now }
	s.coverage.load(filepath.Join(t.TempDir(), "coverage.json"), nil)
	look := func() {
		now = now.Add(podSnapshotTTL)
		s.lookAtCoverage(context.Background())
	}
	look()
	look()
	if got := len(s.coverage.policies["shop/web-allow"].Workloads); got != 1 {
		t.Fatalf("remembered %d workloads, want 1", got)
	}
	// The pod now carries other labels, and the pods cannot be read.
	stub.mu.Lock()
	stub.items["pods"] = []any{ptr(covPod("shop", "web-1", map[string]string{"tier": "other"}, "app"))}
	stub.fail["pods"] = true
	stub.mu.Unlock()
	for i := 0; i < 5; i++ {
		look()
	}
	if e, ok := s.tetragonQueue.TryPop(); ok {
		t.Fatalf("reported without the pods: %+v", e)
	}
	if got := len(s.coverage.policies["shop/web-allow"].Workloads); got != 1 {
		t.Fatalf("forgot without the pods: %d workloads", got)
	}
	// Read again: reported half a minute after it is first seen.
	stub.mu.Lock()
	stub.fail["pods"] = false
	stub.mu.Unlock()
	look()
	look()
	if e, ok := s.tetragonQueue.TryPop(); ok {
		t.Fatalf("reported before half a minute: %+v", e)
	}
	look()
	e, ok := s.tetragonQueue.TryPop()
	if !ok || e.Lost == nil || e.Lost.Name != "web-1" || e.Lost.Kind != "Pod" || e.PolicyName != "web-allow" {
		t.Fatalf("event = %+v, %v", e, ok)
	}
	if got := s.LostOf("shop", "web-allow"); len(got) != 1 || got[0].Name != "web-1" || got[0].NotSelected != 1 {
		t.Errorf("LostOf = %+v", got)
	}
	records, _ := s.List(context.Background())
	s.MarkLost(records)
	if len(records) != 1 || len(records[0].Lost) != 1 {
		t.Errorf("the list does not mark it: %+v", records)
	}
	if !s.DismissProtectionLost("shop", "web-allow", LostWorkload{Kind: "Pod", Name: "web-1", Namespace: "shop"}) || len(s.ProtectionLost()) != 0 {
		t.Errorf("not dismissed: %+v", s.ProtectionLost())
	}
}

func ptr[T any](v T) *T { return &v }

// With no memory, at a first start or when the data folder was lost: nothing
// is reported of what runs outside every policy, but a Deployment whose
// version before the present one a policy was for is found.
func TestAFirstStartFindsTheVersionBefore(t *testing.T) {
	yes := true
	rs := func(name, deployment, revision string, labels map[string]string, containers ...string) *appsv1.ReplicaSet {
		r := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name,
			Annotations: map[string]string{"deployment.kubernetes.io/revision": revision},
			// Each version an hour after the one before, the first at 01:00.
			CreationTimestamp: metav1.NewTime(time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC).Add(time.Duration(revision[0]-'0') * time.Hour)),
			OwnerReferences:   []metav1.OwnerReference{{Kind: "Deployment", Name: deployment, Controller: &yes}}}}
		r.Spec.Template.Labels = labels
		for _, c := range containers {
			r.Spec.Template.Spec.Containers = append(r.Spec.Template.Spec.Containers, corev1.Container{Name: c})
		}
		return r
	}
	owned := func(pod corev1.Pod, replicaSet string) *corev1.Pod {
		pod.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: replicaSet, Controller: &yes}}
		return &pod
	}
	made := func(policy *unstructured.Unstructured, hour float64) *unstructured.Unstructured {
		policy.SetCreationTimestamp(metav1.NewTime(time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC).Add(time.Duration(hour * float64(time.Hour)))))
		return policy
	}
	s, stub := covStore(t, nil,
		covPolicy("shop", "web-allow", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"tier": "web"}}}),
		covPolicy("shop", "named", map[string]any{"containerSelector": map[string]any{"matchExpressions": []any{map[string]any{"key": "name", "operator": "In", "values": []any{"app"}}}}}),
		// Made at 09:00, long after web went from tier=web to tier=frontend
		// at 03:00: it never selected web.
		made(covPolicy("shop", "late-web", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"tier": "web"}}}), 9),
		// Made at 02:30, while web's version before ran: it did.
		made(covPolicy("shop", "early-web", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"tier": "web"}}}), 2.5))
	stub.add("replicasets",
		// web: the version before carried tier=web, the present one does not.
		rs("web-1", "web", "1", map[string]string{"tier": "web"}, "app"),
		rs("web-2", "web", "2", map[string]string{"tier": "web"}, "app"),
		rs("web-3", "web", "3", map[string]string{"tier": "frontend"}, "app"),
		// old: it was tier=web long ago, and two versions have passed.
		rs("old-1", "old", "1", map[string]string{"tier": "web"}, "server"),
		rs("old-2", "old", "2", map[string]string{"tier": "x"}, "server"),
		rs("old-3", "old", "3", map[string]string{"tier": "y"}, "server"),
		// api: its container was renamed by the present version.
		rs("api-1", "api", "7", map[string]string{"tier": "api"}, "app"),
		rs("api-2", "api", "8", map[string]string{"tier": "api"}, "server"),
		// one: only ever one version, never selected.
		rs("one-1", "one", "1", map[string]string{"tier": "z"}, "server"),
	)
	stub.add("pods",
		owned(covPod("shop", "web-3-a", map[string]string{"tier": "frontend"}, "app"), "web-3"),
		owned(covPod("shop", "old-3-a", map[string]string{"tier": "y"}, "server"), "old-3"),
		owned(covPod("shop", "api-2-a", map[string]string{"tier": "api"}, "server"), "api-2"),
		owned(covPod("shop", "one-1-a", map[string]string{"tier": "z"}, "server"), "one-1"),
	)
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	s.podsNow = func() time.Time { return now }
	s.coverage.load(filepath.Join(t.TempDir(), "coverage.json"), nil)
	var got []string
	for i := 0; i < 6; i++ {
		now = now.Add(podSnapshotTTL)
		s.lookAtCoverage(context.Background())
		for {
			e, ok := s.tetragonQueue.TryPop()
			if !ok {
				break
			}
			got = append(got, fmt.Sprintf("look %d: %s: %s %s since %s", i+1, e.PolicyName, e.Lost.Kind, e.Lost.Name, e.Lost.Since[11:16]))
		}
	}
	// The named policy was for web's app container before and still is.
	// Since the present version was made, not since Sentinel started.
	want(t, "found at a first start", got, "look 3: named: Deployment api since 08:00", "look 3: early-web: Deployment web since 03:00", "look 3: web-allow: Deployment web since 03:00")
	if n := stub.reads["replicasets"]; n > 7 {
		t.Errorf("the ReplicaSets were read %d times in six looks: once whole at the start, and once with each reading of the pods", n)
	}
}

// What a save would stop selecting: the workloads the policy selects now of
// which the new content leaves running pods out.
func TestStopsSelecting(t *testing.T) {
	yes := true
	owned := func(pod corev1.Pod, kind, name string) corev1.Pod {
		pod.OwnerReferences = []metav1.OwnerReference{{Kind: kind, Name: name, Controller: &yes}}
		return pod
	}
	pods := []corev1.Pod{
		owned(covPod("shop", "web-1", map[string]string{"app": "web", "tier": "web"}, "app"), "StatefulSet", "web"),
		owned(covPod("shop", "web-2", map[string]string{"app": "web", "tier": "web"}, "app"), "StatefulSet", "web"),
		owned(covPod("shop", "web-3", map[string]string{"app": "web", "tier": "web"}, "app:waiting"), "StatefulSet", "web"),
		owned(covPod("shop", "api-1", map[string]string{"app": "api", "tier": "web"}, "app"), "StatefulSet", "api"),
		covPod("shop", "db-1", map[string]string{"app": "db"}, "postgres"),
		covPod("other", "web-9", map[string]string{"app": "web", "tier": "web"}, "app"),
	}
	s, _ := covStore(t, pods,
		covPolicy("shop", "web-allow", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"tier": "web"}}}),
		covPolicy("", "all-web", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"tier": "web"}}}))
	ask := func(namespace, name, spec string) []string {
		t.Helper()
		got, err := s.StopsSelecting(context.Background(), namespace, name, []byte(spec))
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, w := range got {
			out = append(out, fmt.Sprintf("%s %d of %d", w, w.NotSelected, w.Of))
		}
		return out
	}
	want(t, "the same selector", ask("shop", "web-allow", `{"podSelector":{"matchLabels":{"tier":"web"}}}`))
	want(t, "a wider one", ask("shop", "web-allow", `{}`))
	// Pods of which nothing runs are not counted: nothing of them is protected now.
	want(t, "a narrower one", ask("shop", "web-allow", `{"podSelector":{"matchLabels":{"app":"api"}}}`), "StatefulSet shop/web 2 of 2")
	want(t, "another label", ask("shop", "web-allow", `{"podSelector":{"matchLabels":{"tier":"frontend"}}}`),
		"StatefulSet shop/api 1 of 1", "StatefulSet shop/web 2 of 2")
	want(t, "a container nobody has", ask("shop", "web-allow", `{"podSelector":{"matchLabels":{"tier":"web"}},"containerSelector":{"matchExpressions":[{"key":"name","operator":"In","values":["server"]}]}}`),
		"StatefulSet shop/api 1 of 1", "StatefulSet shop/web 2 of 2")
	want(t, "cluster-wide", ask("", "all-web", `{"podSelector":{"matchLabels":{"app":"api"}}}`),
		"Pod other/web-9 1 of 1", "StatefulSet shop/web 2 of 2")
	want(t, "a policy that is not there", ask("shop", "new", `{"podSelector":{"matchLabels":{"app":"api"}}}`))
	want(t, "what Tetragon would refuse", ask("shop", "web-allow", `{"podSelector":{"matchExpressions":[{"key":"a","operator":"Near"}]}}`))
}
