package k8s

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// rolloutScene is a namespace "shop" looked at every quarter of a minute:
// its pods, which version of each workload is the newest, and its policies.
type rolloutScene struct {
	t        *testing.T
	r        *rollouts
	now      time.Time
	pods     map[string]*corev1.Pod
	newest   map[string]string
	policies map[string]PolicyRecord
	// The versions could not be read.
	blind bool
}

func newRolloutScene(t *testing.T) *rolloutScene {
	s := &rolloutScene{t: t, r: &rollouts{}, now: time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC),
		pods: map[string]*corev1.Pod{}, newest: map[string]string{}, policies: map[string]PolicyRecord{}}
	s.policy("shop", "web-allow", "Protect")
	return s
}

func (s *rolloutScene) policy(namespace, name, mode string) {
	s.policies[covKey(namespace, name)] = PolicyRecord{Namespace: namespace, Name: name, Mode: mode}
}

// pod puts a pod of a version of a workload ("Deployment/web") in shop: its
// container "app" has run for an hour, on the image "web:<version>".
func (s *rolloutScene) pod(workload, version, name string) *corev1.Pod {
	kind, owner, _ := strings.Cut(workload, "/")
	label := map[string]string{"Deployment": "pod-template-hash", "StatefulSet": "controller-revision-hash", "DaemonSet": "pod-template-generation"}[kind]
	yes := true
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name, UID: types.UID(name), Labels: map[string]string{"app": owner},
			OwnerReferences: []metav1.OwnerReference{{Kind: kind, Name: owner, Controller: &yes}}},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "registry.example/shop/" + owner + ":" + version}}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "app",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(s.now.Add(-time.Hour))}}}},
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(s.now.Add(-time.Hour))}}},
	}
	if label != "" {
		pod.Labels[label] = version
	}
	s.pods["shop/"+name] = pod
	return pod
}

// web is a Deployment whose version v1 serves from three pods, and whose
// version v2 is being rolled out with one.
func (s *rolloutScene) web() {
	for _, name := range []string{"web-v1-a", "web-v1-b", "web-v1-c"} {
		s.pod("Deployment/web", "v1", name)
	}
	s.fresh("Deployment/web", "v2", "web-v2-a")
	s.newest["shop/Deployment/web"] = "v2"
}

// fresh is a pod made three seconds ago and started now.
func (s *rolloutScene) fresh(workload, version, name string) *corev1.Pod {
	pod := s.pod(workload, version, name)
	pod.CreationTimestamp = metav1.NewTime(s.now.Add(-3 * time.Second))
	s.start(name, "app")
	return pod
}

// ready sets whether the pod is ready, from now.
func (s *rolloutScene) ready(pod string, is bool) {
	status := corev1.ConditionFalse
	if is {
		status = corev1.ConditionTrue
	}
	s.pods["shop/"+pod].Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: status, LastTransitionTime: metav1.NewTime(s.now)}}
}

func (s *rolloutScene) status(pod, container string) *corev1.ContainerStatus {
	s.t.Helper()
	p := s.pods["shop/"+pod]
	for _, list := range []*[]corev1.ContainerStatus{&p.Status.InitContainerStatuses, &p.Status.ContainerStatuses} {
		for i := range *list {
			if (*list)[i].Name == container {
				return &(*list)[i]
			}
		}
	}
	s.t.Fatalf("no container %s in %s", container, pod)
	return nil
}

// stop is the container having stopped now, after running for so long, and
// waiting to be started again.
func (s *rolloutScene) stop(pod, container string, ran time.Duration) {
	st := s.status(pod, container)
	st.RestartCount++
	st.State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	st.LastTerminationState = corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 137,
		StartedAt: metav1.NewTime(s.now.Add(-ran)), FinishedAt: metav1.NewTime(s.now)}}
	s.ready(pod, false)
}

// start is the container running again from now.
func (s *rolloutScene) start(pod, container string) {
	s.status(pod, container).State = corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(s.now)}}
	s.ready(pod, true)
}

// kill is a policy killing a program in a container now.
func (s *rolloutScene) kill(pod, container, policy, program string) {
	s.r.note(TetragonEvent{Type: "kprobe", Function: "security_bprm_check", Action: "kill", Time: s.now.Format(time.RFC3339Nano),
		Namespace: "shop", Pod: pod, Container: container, Binary: program, PolicyName: policy})
}

// blocked is a new pod doing what the old ones did not: a program of it is
// killed and its container stops, two seconds after it started.
func (s *rolloutScene) blocked(pod, program string) {
	s.kill(pod, "app", "web-allow", program)
	s.stop(pod, "app", 2*time.Second)
}

func (s *rolloutScene) snapshot() *podSnapshot {
	var pods []corev1.Pod
	for _, p := range s.pods {
		pods = append(pods, *p)
	}
	snap := covSnapshot(pods)
	if !s.blind {
		snap.newest = s.newest
	}
	return snap
}

// look is the look after a quarter of a minute, and says what was reported:
// "shop/web-allow blocks Deployment shop/web v2: /bin/date ×1; 1 restarting, 3 running".
func (s *rolloutScene) look() []string {
	s.t.Helper()
	s.now = s.now.Add(15 * time.Second)
	var records []PolicyRecord
	for _, r := range s.policies {
		records = append(records, r)
	}
	out := []string{}
	for _, e := range s.r.look(s.now, s.snapshot(), records) {
		if !e.IsSecurityEvent() || e.Rollout == nil || e.Severity() != "critical" {
			s.t.Fatalf("not a Rollout blocked event: %+v", e)
		}
		d := e.Rollout
		out = append(out, fmt.Sprintf("%s/%s blocks %s %s/%s %s: %s; %d restarting, %d running", d.PolicyNamespace, e.PolicyName,
			d.Kind, e.Namespace, d.Name, d.Version, stoppedText(d.Stopped), d.Restarting, d.Serving))
	}
	sort.Strings(out)
	return out
}

func stoppedText(stopped []StoppedProgram) string {
	var parts []string
	for _, p := range stopped {
		parts = append(parts, fmt.Sprintf("%s ×%d", p.Name, p.Count))
	}
	return strings.Join(parts, ", ")
}

func (s *rolloutScene) quiet(n int, why string) {
	s.t.Helper()
	for i := 0; i < n; i++ {
		if got := s.look(); len(got) > 0 {
			s.t.Fatalf("%s: reported %v at look %d", why, got, i+1)
		}
	}
}

// marks is what stands now: "shop/web-allow: Deployment shop/web".
func (s *rolloutScene) marks() []string {
	out := []string{}
	for _, b := range s.r.standing() {
		out = append(out, fmt.Sprintf("%s/%s: %s %s/%s", b.PolicyNamespace, b.Policy, b.Kind, b.Namespace, b.Name))
	}
	sort.Strings(out)
	return out
}

func (s *rolloutScene) want(got, want []string, why string) {
	s.t.Helper()
	if want == nil {
		want = []string{}
	}
	if !reflect.DeepEqual(got, want) {
		s.t.Fatalf("%s:\n got  %q\n want %q", why, got, want)
	}
}

const webBlocked = "shop/web-allow blocks Deployment shop/web v2: /bin/date ×1; 1 restarting, 3 running"

var webMark = []string{"shop/web-allow: Deployment shop/web"}

func TestABlockedRolloutIsReportedOnce(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.quiet(2, "a rollout nothing is killed in")
	s.blocked("web-v2-a", "/bin/date")
	s.want(s.look(), []string{webBlocked}, "the look after the container stopped")
	s.want(s.marks(), webMark, "the mark")
	// It goes on being killed at every start.
	for i := 0; i < 8; i++ {
		s.start("web-v2-a", "app")
		s.blocked("web-v2-a", "/bin/date")
		s.quiet(1, "a rollout already reported")
	}
	s.want(s.marks(), webMark, "the mark, while it goes on")
	if got := s.r.standing()[0]; got.Stopped[0].Count != 9 || got.OldImage != "registry.example/shop/web:v1" || got.NewImage != "registry.example/shop/web:v2" {
		t.Errorf("what stands = %+v", got)
	}
}

func TestWhatIsNoBlockedRollout(t *testing.T) {
	for name, happens := range map[string]func(s *rolloutScene){
		"a program is killed and the container keeps running": func(s *rolloutScene) {
			s.kill("web-v2-a", "app", "web-allow", "/bin/date")
		},
		"the new version stops for reasons of its own": func(s *rolloutScene) {
			s.stop("web-v2-a", "app", 2*time.Second)
		},
		"the new version stops long after a program of it was killed": func(s *rolloutScene) {
			s.kill("web-v2-a", "app", "web-allow", "/bin/date")
			s.now = s.now.Add(45 * time.Second)
			s.stop("web-v2-a", "app", 50*time.Second)
		},
		"a pod of the old version is stopped while the new one is rolled out": func(s *rolloutScene) {
			s.kill("web-v1-a", "app", "web-allow", "/bin/nc")
			s.stop("web-v1-a", "app", 2*time.Second)
		},
		"the old version is killed for the same program": func(s *rolloutScene) {
			s.kill("web-v1-b", "app", "web-allow", "/bin/date")
			s.blocked("web-v2-a", "/bin/date")
		},
		"a container that has served for days is stopped": func(s *rolloutScene) {
			s.kill("web-v2-a", "app", "web-allow", "/bin/nc")
			s.stop("web-v2-a", "app", 72*time.Hour)
		},
		"an image that cannot be pulled, with a kill in another container": func(s *rolloutScene) {
			p := s.pods["shop/web-v2-a"]
			p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: "proxy", Image: "registry.example/none"})
			p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, corev1.ContainerStatus{Name: "proxy",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}})
			s.kill("web-v2-a", "app", "web-allow", "/bin/date")
		},
		"a policy that only records": func(s *rolloutScene) {
			s.r.note(TetragonEvent{Type: "kprobe", Function: "security_bprm_check", Action: "monitor", Time: s.now.Format(time.RFC3339Nano),
				Namespace: "shop", Pod: "web-v2-a", Container: "app", Binary: "/bin/date", PolicyName: "web-allow"})
			s.stop("web-v2-a", "app", 2*time.Second)
		},
		"a policy set to Monitoring just after its last kill": func(s *rolloutScene) {
			s.blocked("web-v2-a", "/bin/date")
			s.policy("shop", "web-allow", "Monitoring")
		},
		"a kill in another container of the pod": func(s *rolloutScene) {
			s.kill("web-v2-a", "proxy", "web-allow", "/bin/date")
			s.stop("web-v2-a", "app", 2*time.Second)
		},
		"a workload that has had no version before": func(s *rolloutScene) {
			delete(s.newest, "shop/Deployment/web")
			s.blocked("web-v2-a", "/bin/date")
		},
		"a Job": func(s *rolloutScene) {
			s.pod("Job/report", "", "report-x")
			s.kill("report-x", "app", "web-allow", "/bin/date")
			s.stop("report-x", "app", 2*time.Second)
		},
		"the versions could not be read": func(s *rolloutScene) {
			s.blind = true
			s.blocked("web-v2-a", "/bin/date")
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newRolloutScene(t)
			s.web()
			s.quiet(1, "before")
			happens(s)
			s.quiet(4, name)
			s.want(s.marks(), nil, "the marks")
		})
	}
}

// A policy set to Monitoring just after its last kill blocks nothing; back in
// Protect it does, and that is said then.
func TestAPolicyInMonitoringIsNotTakenAsReported(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.blocked("web-v2-a", "/bin/date")
	s.policy("shop", "web-allow", "Monitoring")
	s.quiet(2, "in Monitoring")
	s.policy("shop", "web-allow", "Protect")
	s.start("web-v2-a", "app")
	s.blocked("web-v2-a", "/bin/date")
	if got := s.look(); len(got) != 1 {
		t.Fatalf("back in Protect and killed again: reported %q", got)
	}
	s.want(s.marks(), webMark, "the mark")
}

func TestAnotherProgramKilledInTheOldVersionDoesNotHideIt(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.kill("web-v1-b", "app", "web-allow", "/bin/nc")
	s.kill("web-v2-a", "app", "web-allow", "/bin/nc")
	s.blocked("web-v2-a", "/bin/date")
	s.want(s.look(), []string{webBlocked}, "only what the new version alone is killed for")
}

func TestABlockedRolloutEnds(t *testing.T) {
	for name, c := range map[string]struct {
		happens func(s *rolloutScene)
		// How many looks it still stands for.
		after int
	}{
		"the new pods run for a minute": {func(s *rolloutScene) { s.start("web-v2-a", "app") }, 3},
		"it is taken back": {func(s *rolloutScene) {
			delete(s.pods, "shop/web-v2-a")
			s.newest["shop/Deployment/web"] = "v1"
		}, 0},
		"the new pods are gone": {func(s *rolloutScene) { delete(s.pods, "shop/web-v2-a") }, 0},
		"the workload is deleted": {func(s *rolloutScene) {
			s.pods = map[string]*corev1.Pod{}
			delete(s.newest, "shop/Deployment/web")
		}, 0},
		"the policy is set to Monitoring": {func(s *rolloutScene) { s.policy("shop", "web-allow", "Monitoring") }, 0},
		"the policy is deleted":           {func(s *rolloutScene) { delete(s.policies, "shop/web-allow") }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			s := newRolloutScene(t)
			s.web()
			s.blocked("web-v2-a", "/bin/date")
			s.want(s.look(), []string{webBlocked}, "reported")
			c.happens(s)
			for i := 0; i < c.after; i++ {
				s.quiet(1, name)
				s.want(s.marks(), webMark, fmt.Sprintf("the mark at look %d after", i+1))
			}
			s.quiet(2, name)
			s.want(s.marks(), nil, "the mark at the end")
		})
	}
}

func TestOneEventForAVersionAndOneForTheNext(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.blocked("web-v2-a", "/bin/date")
	s.want(s.look(), []string{webBlocked}, "reported")
	// It starts and is stopped again: the mark, and no second event.
	s.start("web-v2-a", "app")
	s.quiet(2, "running for half a minute")
	s.blocked("web-v2-a", "/bin/date")
	s.quiet(2, "the version that was reported")
	s.want(s.marks(), webMark, "the mark still")

	s.start("web-v2-a", "app")
	s.quiet(6, "running")
	s.want(s.marks(), nil, "ended")

	// The next version is another rollout.
	s.fresh("Deployment/web", "v3", "web-v3-a")
	s.newest["shop/Deployment/web"] = "v3"
	// The pod of v2 is still there and has only just started again: its
	// mark goes when it has run for a minute, or is gone.
	s.quiet(4, "a new version that runs")
	s.want(s.marks(), nil, "v2 is not the rollout any more")
	// For the same program: what v2 was killed for was not the doing of a
	// version that served.
	s.fresh("Deployment/web", "v3", "web-v3-b")
	s.blocked("web-v3-b", "/bin/date")
	s.want(s.look(), []string{"shop/web-allow blocks Deployment shop/web v3: /bin/date ×1; 1 restarting, 4 running"}, "the next version")
}

// Taken back and rolled out again, it is another rollout, of the same
// version.
func TestARolloutTakenBackAndMadeAgain(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.blocked("web-v2-a", "/bin/date")
	s.want(s.look(), []string{webBlocked}, "reported")
	delete(s.pods, "shop/web-v2-a")
	s.newest["shop/Deployment/web"] = "v1"
	s.quiet(2, "taken back")
	s.fresh("Deployment/web", "v2", "web-v2-b")
	s.newest["shop/Deployment/web"] = "v2"
	s.blocked("web-v2-b", "/bin/date")
	// What it was killed for the first time is counted with it.
	s.want(s.look(), []string{strings.Replace(webBlocked, "×1", "×2", 1)}, "made again")
}

// A StatefulSet whose rollout is taken back keeps the pods that do not come
// up until somebody deletes them: the workload is as blocked as it was, and
// the mark stays until those pods are gone.
func TestTakenBackWhileItsPodsStay(t *testing.T) {
	s := newRolloutScene(t)
	s.pod("StatefulSet/db", "1", "db-0")
	s.pod("StatefulSet/db", "2", "db-1")
	s.newest["shop/StatefulSet/db"] = "2"
	s.blocked("db-1", "/bin/date")
	if got := s.look(); len(got) != 1 {
		t.Fatalf("reported %q", got)
	}
	mark := []string{"shop/web-allow: StatefulSet shop/db"}
	s.newest["shop/StatefulSet/db"] = "1"
	for i := 0; i < 6; i++ {
		s.start("db-1", "app")
		s.blocked("db-1", "/bin/date")
		s.quiet(1, "taken back, its pod still killed")
		s.want(s.marks(), mark, "the mark while the pod stays")
	}
	// The same version rolled out again is the same blocked rollout.
	s.newest["shop/StatefulSet/db"] = "2"
	s.quiet(2, "made again with its pods still there")
	s.want(s.marks(), mark, "the mark")
	s.newest["shop/StatefulSet/db"] = "1"
	delete(s.pods, "shop/db-1")
	s.quiet(2, "its pod deleted")
	s.want(s.marks(), nil, "the mark when the pod is gone")
}

// After a restart the kills of a version that was reported are still those
// of a blocked version: they do not hide the next version being blocked for
// the same program.
func TestAfterARestartABlockedVersionIsNotOneThatServed(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.blocked("web-v2-a", "/bin/date")
	stored := s.r.look(s.now.Add(15*time.Second), s.snapshot(), []PolicyRecord{s.policies["shop/web-allow"]})
	if len(stored) != 1 {
		t.Fatalf("stored = %+v", stored)
	}
	s.now = s.now.Add(15 * time.Second)
	s.r = &rollouts{}
	s.r.recall(stored[0], 1)
	s.r.recall(TetragonEvent{Type: "kprobe", Action: "kill", Time: s.now.Add(-10 * time.Second).Format(time.RFC3339Nano),
		Namespace: "shop", Pod: "web-v2-a", Container: "app", Binary: "/bin/date", PolicyName: "web-allow"}, 3)
	// The next version, while the pod of the one before is still there.
	s.pod("Deployment/web", "v3", "web-v3-a")
	s.newest["shop/Deployment/web"] = "v3"
	s.blocked("web-v3-a", "/bin/date")
	if got := s.look(); len(got) != 1 || !strings.Contains(got[0], "v3") {
		t.Fatalf("the next version: reported %q", got)
	}
}

// A look that cannot tell the versions concludes nothing: what stood stands,
// and is not reported again when they can be read.
func TestALookWithoutTheVersionsForgetsNothing(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.blocked("web-v2-a", "/bin/date")
	s.want(s.look(), []string{webBlocked}, "reported")
	s.blind = true
	s.quiet(3, "the versions cannot be read")
	s.want(s.marks(), webMark, "the mark meanwhile")
	s.blind = false
	s.quiet(3, "the versions can be read again")
	s.want(s.marks(), webMark, "the mark after")
}

func TestKilledOnceAndThenACrashLoop(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.blocked("web-v2-a", "/bin/date")
	s.want(s.look(), []string{webBlocked}, "reported")
	// It never comes up again, and nothing more is killed in it.
	for i := 0; i < 60; i++ {
		if i%8 == 0 {
			s.start("web-v2-a", "app")
			s.stop("web-v2-a", "app", time.Second)
		}
		s.quiet(1, "a crash loop")
		s.want(s.marks(), webMark, "the mark")
	}
}

func TestStatefulSetsAndDaemonSets(t *testing.T) {
	for _, workload := range []string{"StatefulSet/db", "DaemonSet/agent"} {
		t.Run(workload, func(t *testing.T) {
			s := newRolloutScene(t)
			kind, name, _ := strings.Cut(workload, "/")
			s.pod(workload, "1", name+"-0")
			s.pod(workload, "2", name+"-1")
			s.newest["shop/"+workload] = "2"
			s.kill(name+"-0", "app", "web-allow", "/bin/nc")
			s.blocked(name+"-1", "/bin/date")
			s.want(s.look(), []string{"shop/web-allow blocks " + kind + " shop/" + name + " 2: /bin/date ×1; 1 restarting, 1 running"}, workload)
		})
	}
}

func TestAnInitContainerThatIsKilled(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	p := s.pods["shop/web-v2-a"]
	p.Spec.InitContainers = []corev1.Container{{Name: "migrate", Image: "registry.example/shop/migrate:2"}}
	p.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "migrate"}}
	p.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "PodInitializing"}}
	s.kill("web-v2-a", "migrate", "web-allow", "/bin/psql")
	s.status("web-v2-a", "migrate").State = corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1,
		StartedAt: metav1.NewTime(s.now.Add(-time.Second)), FinishedAt: metav1.NewTime(s.now)}}
	s.want(s.look(), []string{"shop/web-allow blocks Deployment shop/web v2: /bin/psql ×1; 1 restarting, 3 running"}, "an init container")
	if got := s.r.standing()[0].NewImage; got != "registry.example/shop/migrate:2" {
		t.Errorf("image = %q", got)
	}
}

// A container whose first program is killed has never run: it is given no
// start at all.
func TestAContainerKilledBeforeItRan(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.kill("web-v2-a", "app", "web-allow", "/app/web")
	st := s.status("web-v2-a", "app")
	st.State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	st.LastTerminationState = corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 128, Reason: "StartError",
		StartedAt: metav1.Unix(0, 0), FinishedAt: metav1.NewTime(s.now)}}
	s.want(s.look(), []string{"shop/web-allow blocks Deployment shop/web v2: /app/web ×1; 1 restarting, 3 running"}, "never started")
}

// An init container that ended well is no trouble: the rollout it was part
// of ends when the rest runs.
func TestAnInitContainerThatFinishedHoldsNothing(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	p := s.pods["shop/web-v2-a"]
	p.Spec.InitContainers = []corev1.Container{{Name: "migrate"}}
	p.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "migrate", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
		ExitCode: 0, StartedAt: metav1.NewTime(s.now.Add(-time.Hour)), FinishedAt: metav1.NewTime(s.now.Add(-time.Hour))}}}}
	s.blocked("web-v2-a", "/bin/date")
	s.want(s.look(), []string{webBlocked}, "reported")
	s.start("web-v2-a", "app")
	s.quiet(6, "running")
	s.want(s.marks(), nil, "ended")
}

func TestTwoPoliciesOnOneWorkload(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.policy("", "no-shells", "Protect")
	s.kill("web-v2-a", "app", "no-shells", "/bin/ash")
	s.blocked("web-v2-a", "/bin/date")
	s.want(s.look(), []string{
		"/no-shells blocks Deployment shop/web v2: /bin/ash ×1; 1 restarting, 3 running",
		webBlocked,
	}, "each policy says what it stopped")
	s.want(s.marks(), []string{"/no-shells: Deployment shop/web", "shop/web-allow: Deployment shop/web"}, "the marks")
}

// A policy of the pod's namespace is the one meant, before a cluster-wide one
// of the same name; one of another namespace is not.
func TestWhichPolicyAnEventNames(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.policy("", "web-allow", "Protect")
	s.policy("data", "web-allow", "Protect")
	s.blocked("web-v2-a", "/bin/date")
	s.want(s.look(), []string{webBlocked}, "the policy of the namespace")
}

func TestAFileThatWasStoppedIsNamedByItsPath(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.r.note(TetragonEvent{Type: "kprobe", Function: "security_file_permission", Action: "kill", Time: s.now.Format(time.RFC3339Nano),
		Namespace: "shop", Pod: "web-v2-a", Container: "app", Binary: "/usr/bin/web", FilePath: "/etc/shadow", PolicyName: "web-allow"})
	s.stop("web-v2-a", "app", time.Second)
	s.want(s.look(), []string{"shop/web-allow blocks Deployment shop/web v2: /etc/shadow ×1; 1 restarting, 3 running"}, "a file")
}

// After a restart of Sentinel: what was reported is not reported again, and
// what was killed in the last minutes is known.
func TestRolloutsRecalledFromStoredEvents(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.blocked("web-v2-a", "/bin/date")
	var stored []TetragonEvent
	for _, e := range s.r.look(s.now.Add(15*time.Second), s.snapshot(), []PolicyRecord{s.policies["shop/web-allow"]}) {
		stored = append(stored, e)
	}
	if len(stored) != 1 {
		t.Fatalf("stored = %+v", stored)
	}
	s.now = s.now.Add(15 * time.Second)

	s.r = &rollouts{}
	s.r.recall(stored[0], 1)
	s.r.recall(TetragonEvent{Type: "kprobe", Action: "kill", Time: s.now.Add(-10 * time.Second).Format(time.RFC3339Nano),
		Namespace: "shop", Pod: "web-v2-a", Container: "app", Binary: "/bin/date", PolicyName: "web-allow"}, 7)
	s.quiet(3, "a rollout reported before the restart")
	s.want(s.marks(), webMark, "the mark after the restart")
	if got := s.r.standing()[0]; got.Stopped[0].Count != 7 || got.Since != stored[0].Rollout.Since {
		t.Errorf("what stands = %+v", got)
	}

	// One that was reported and is over leaves no mark.
	s.r = &rollouts{}
	s.r.recall(stored[0], 1)
	s.start("web-v2-a", "app")
	s.now = s.now.Add(5 * time.Minute)
	s.quiet(2, "a rollout that is over")
	s.want(s.marks(), nil, "no mark")
}

// A Sentinel of before these events that ran on the data for a while (a
// downgrade) writes them back without what they said of the rollout. The
// event still says that the workload was reported for the policy: a version
// whose pods were there by then is not reported a second time.
func TestAnEventThatLostItsDetailStillCountsAsReported(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.blocked("web-v2-a", "/bin/date")
	stored := s.r.look(s.now.Add(15*time.Second), s.snapshot(), []PolicyRecord{s.policies["shop/web-allow"]})
	if len(stored) != 1 {
		t.Fatalf("stored = %+v", stored)
	}
	said := stored[0]
	said.Rollout = nil
	s.now = s.now.Add(15 * time.Second)

	s.r = &rollouts{}
	s.r.recall(said, 1)
	s.r.recall(TetragonEvent{Type: "kprobe", Action: "kill", Time: s.now.Add(-10 * time.Second).Format(time.RFC3339Nano),
		Namespace: "shop", Pod: "web-v2-a", Container: "app", Binary: "/bin/date", PolicyName: "web-allow"}, 7)
	s.quiet(3, "a rollout reported before the downgrade")
	s.want(s.marks(), webMark, "the mark is back")

	// A version made after that event is another rollout.
	s.start("web-v2-a", "app")
	s.pod("Deployment/web", "v3", "web-v3-a").CreationTimestamp = metav1.NewTime(s.now)
	s.newest["shop/Deployment/web"] = "v3"
	s.r = &rollouts{}
	s.r.recall(said, 1)
	s.now = s.now.Add(5 * time.Second)
	s.blocked("web-v3-a", "/bin/zap")
	s.want(s.look(), []string{"shop/web-allow blocks Deployment shop/web v3: /bin/zap ×1; 1 restarting, 4 running"}, "the next version")
}

func TestKillsRememberedAreBounded(t *testing.T) {
	defer func(n int) { maxKillsRemembered = n }(maxKillsRemembered)
	maxKillsRemembered = 50
	s := newRolloutScene(t)
	s.web()
	for i := 0; i < 500; i++ {
		s.kill("web-v2-a", "app", "web-allow", fmt.Sprintf("/tmp/x%d", i))
	}
	if n := len(s.r.kills); n != 50 {
		t.Errorf("%d kills remembered", n)
	}
	// And forgotten after ten minutes.
	s.now = s.now.Add(11 * time.Minute)
	s.quiet(1, "later")
	if n := len(s.r.kills); n != 0 {
		t.Errorf("%d kills remembered after ten minutes", n)
	}
}

func TestNewestVersions(t *testing.T) {
	yes := true
	rs := func(name, owner, revision, hash string) *metav1.PartialObjectMetadata {
		o := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name,
			Labels: map[string]string{"pod-template-hash": hash}, Annotations: map[string]string{"deployment.kubernetes.io/revision": revision}}}
		if owner != "" {
			o.OwnerReferences = []metav1.OwnerReference{{Kind: "Deployment", Name: owner, Controller: &yes}}
		}
		return o
	}
	v := versions{}
	v.replicaSet(rs("web-a", "web", "1", "a"))
	v.replicaSet(rs("web-c", "web", "3", "c"))
	v.replicaSet(rs("web-b", "web", "2", "b"))
	v.replicaSet(rs("api-a", "api", "1", "a")) // its first version
	v.replicaSet(rs("lone", "", "5", "x"))     // nobody's
	v.statefulSet(&statefulSetVersion{Metadata: metav1.ObjectMeta{Namespace: "shop", Name: "db", Generation: 4}, Status: struct {
		UpdateRevision string `json:"updateRevision"`
	}{"db-7f"}})
	v.statefulSet(&statefulSetVersion{Metadata: metav1.ObjectMeta{Namespace: "shop", Name: "queue", Generation: 1}, Status: struct {
		UpdateRevision string `json:"updateRevision"`
	}{"queue-1a"}})
	ds := func(name, generation string) *metav1.PartialObjectMetadata {
		return &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name,
			Annotations: map[string]string{"deprecated.daemonset.template.generation": generation}}}
	}
	v.daemonSet(ds("agent", "3"))
	v.daemonSet(ds("first", "1"))
	want := map[string]string{"shop/Deployment/web": "c", "shop/StatefulSet/db": "db-7f", "shop/DaemonSet/agent": "3"}
	if got := v.newest(); !reflect.DeepEqual(got, want) {
		t.Errorf("newest = %v, want %v", got, want)
	}
}

// An attack looks like a version that does not come up: a policy kills the
// intruder's program and the container stops. It is a blocked rollout only
// while a rollout is under way, and only in a pod that has not yet served.
func TestAnAttackIsNoBlockedRollout(t *testing.T) {
	attack := func(s *rolloutScene, pod string, ran time.Duration) {
		s.kill(pod, "app", "web-allow", "/usr/bin/nc")
		s.stop(pod, "app", ran)
	}
	rolledOut := func(t *testing.T) *rolloutScene {
		s := newRolloutScene(t)
		for _, name := range []string{"web-v2-a", "web-v2-b"} {
			s.pod("Deployment/web", "v2", name)
		}
		s.newest["shop/Deployment/web"] = "v2"
		return s
	}
	t.Run("rolled out long ago, in a pod that was stopped once already", func(t *testing.T) {
		s := rolledOut(t)
		s.quiet(1, "nothing")
		attack(s, "web-v2-a", time.Hour)
		s.quiet(1, "a container that served")
		s.start("web-v2-a", "app")
		s.quiet(2, "running again")
		attack(s, "web-v2-a", 30*time.Second)
		s.quiet(3, "a container that only just started again")
		s.want(s.marks(), nil, "no mark")
	})
	t.Run("a Sentinel that only just started, and pods three minutes old", func(t *testing.T) {
		s := rolledOut(t)
		for _, name := range []string{"web-v2-a", "web-v2-b"} {
			s.pods["shop/"+name].CreationTimestamp = metav1.NewTime(s.now.Add(-3 * time.Minute))
		}
		attack(s, "web-v2-a", 3*time.Minute)
		s.quiet(3, "no rollout is under way")
		s.want(s.marks(), nil, "no mark")
	})
	t.Run("a pod made a moment ago with no rollout under way (scaled up, moved)", func(t *testing.T) {
		s := rolledOut(t)
		s.quiet(1, "nothing")
		s.fresh("Deployment/web", "v2", "web-v2-c")
		attack(s, "web-v2-c", 2*time.Second)
		s.quiet(3, "no rollout is under way")
		s.want(s.marks(), nil, "no mark")
	})
	t.Run("a rollout is under way, in a new pod that was ready for a minute", func(t *testing.T) {
		s := newRolloutScene(t)
		s.web()
		s.quiet(5, "the new pod runs")
		attack(s, "web-v2-a", 75*time.Second)
		s.quiet(3, "a pod that served")
		s.start("web-v2-a", "app")
		s.quiet(1, "running again")
		attack(s, "web-v2-a", 15*time.Second)
		s.quiet(3, "a pod that served, stopped again")
		s.want(s.marks(), nil, "no mark")
	})
	t.Run("a version that was blocked and then ran is not new again", func(t *testing.T) {
		s := newRolloutScene(t)
		s.web()
		s.blocked("web-v2-a", "/bin/date")
		s.want(s.look(), []string{webBlocked}, "reported")
		s.start("web-v2-a", "app")
		for _, name := range []string{"web-v1-a", "web-v1-b", "web-v1-c"} {
			delete(s.pods, "shop/"+name)
		}
		s.quiet(6, "rolled out")
		attack(s, "web-v2-a", 90*time.Second)
		s.quiet(3, "a version that served")
		s.want(s.marks(), nil, "no mark")
	})
}

// The rollout was seen to start, and the old pods were gone before the next
// look (no minReadySeconds): it is under way until the new pods have served.
func TestARolloutWhoseOldPodsWentAtOnce(t *testing.T) {
	s := newRolloutScene(t)
	for _, name := range []string{"web-v1-a", "web-v1-b"} {
		s.pod("Deployment/web", "v1", name)
	}
	s.newest["shop/Deployment/web"] = "v1"
	s.quiet(1, "the old version serves")
	for _, name := range []string{"web-v1-a", "web-v1-b"} {
		delete(s.pods, "shop/"+name)
	}
	s.fresh("Deployment/web", "v2", "web-v2-a")
	s.newest["shop/Deployment/web"] = "v2"
	s.blocked("web-v2-a", "/bin/date")
	s.want(s.look(), []string{"shop/web-allow blocks Deployment shop/web v2: /bin/date ×1; 1 restarting, 0 running"}, "reported")
}

// A StatefulSet's pods keep their names over versions: what was killed in the
// pod of that name before is not what the new one was killed for.
func TestKillsOfAnEarlierPodOfThatName(t *testing.T) {
	s := newRolloutScene(t)
	s.policy("shop", "db-allow", "Protect")
	for _, name := range []string{"db-0", "db-1"} {
		s.pod("StatefulSet/db", "r1", name).UID = types.UID(name + "-first")
	}
	s.newest["shop/StatefulSet/db"] = "r1"
	for i := 0; i < 40; i++ {
		s.kill("db-1", "app", "db-allow", "/usr/bin/pg_old")
	}
	s.quiet(1, "the old version, killed in and running")
	// Killed once more, and replaced within the second: a pod's time of
	// making is given in whole seconds.
	at := s.now
	s.now = at.Add(300 * time.Millisecond)
	s.kill("db-1", "app", "db-allow", "/usr/bin/pg_old")
	s.kill("db-1", "app", "db-allow", "/usr/bin/pg_late")
	delete(s.pods, "shop/db-1")
	s.now = at
	again := s.fresh("StatefulSet/db", "r2", "db-1")
	again.UID, again.CreationTimestamp = "db-1-second", metav1.NewTime(at)
	s.newest["shop/StatefulSet/db"] = "r2"
	s.now = at.Add(2 * time.Second)
	s.kill("db-1", "app", "db-allow", "/usr/bin/pg_new")
	s.stop("db-1", "app", 2*time.Second)
	s.want(s.look(), []string{"shop/db-allow blocks StatefulSet shop/db r2: /usr/bin/pg_new ×1; 1 restarting, 1 running"}, "only what the new pod was killed for")
}

// A container that ran out of memory stopped for that, whatever was killed
// in it shortly before.
func TestOutOfMemoryIsNotBlocked(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.blocked("web-v2-a", "/bin/date")
	s.status("web-v2-a", "app").LastTerminationState.Terminated.Reason = "OOMKilled"
	s.quiet(3, "out of memory")
	s.want(s.marks(), nil, "no mark")
}

// A Rollout blocked event that lost its detail counts however old it is: the
// ten minutes are for kills.
func TestAnOldEventWithoutDetailIsRecalled(t *testing.T) {
	store := NewStore(nil, nil, nil, "")
	store.RecallSecurityEvent(TetragonEvent{Type: EventRolloutBlocked, Function: EventRolloutBlocked, Time: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano),
		Namespace: "shop", Pod: "Deployment/web", PolicyName: "web-allow"}, 1)
	store.RecallSecurityEvent(TetragonEvent{Type: "kprobe", Action: "kill", Time: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano),
		Namespace: "shop", Pod: "web-1", Binary: "/bin/date", PolicyName: "web-allow"}, 1)
	if len(store.rollouts.said) != 1 || len(store.rollouts.kills) != 0 {
		t.Errorf("said %v, kills %v", store.rollouts.said, store.rollouts.kills)
	}
}

// A rollout that changes the command and not the image names one image.
func TestTheSameImageIsNamedOnce(t *testing.T) {
	s := newRolloutScene(t)
	s.web()
	s.pods["shop/web-v2-a"].Spec.Containers[0].Image = "registry.example/shop/web:v1"
	s.blocked("web-v2-a", "/bin/date")
	events := s.r.look(s.now.Add(15*time.Second), s.snapshot(), []PolicyRecord{s.policies["shop/web-allow"]})
	if len(events) != 1 || events[0].Rollout.OldImage != "" || events[0].Rollout.NewImage != "registry.example/shop/web:v1" {
		t.Fatalf("events = %+v", events)
	}
}

// A Deployment that is recreated, or was scaled to zero, has no pod of the
// old version beside the new one, nor at the look before: the newest version
// having changed since the last look is the rollout.
func TestARolloutWithNoOldPodLeft(t *testing.T) {
	for _, first := range []bool{false, true} {
		s := newRolloutScene(t)
		s.pod("Deployment/web", "v1", "web-v1-a")
		if !first {
			s.newest["shop/Deployment/web"] = "v1"
		}
		s.quiet(1, "the old version serves")
		delete(s.pods, "shop/web-v1-a")
		s.quiet(2, "no pod")
		s.fresh("Deployment/web", "v2", "web-v2-a")
		s.newest["shop/Deployment/web"] = "v2"
		s.blocked("web-v2-a", "/bin/date")
		s.want(s.look(), []string{"shop/web-allow blocks Deployment shop/web v2: /bin/date ×1; 1 restarting, 0 running"}, fmt.Sprintf("reported (its first change: %v)", first))
	}
	// A StatefulSet that is only scaled has a new generation and no new version.
	s := newRolloutScene(t)
	s.policy("shop", "db-allow", "Protect")
	s.pod("StatefulSet/db", "r1", "db-0")
	s.quiet(1, "one version")
	s.newest["shop/StatefulSet/db"] = "r1"
	s.fresh("StatefulSet/db", "r1", "db-1")
	s.kill("db-1", "app", "db-allow", "/usr/bin/nc")
	s.stop("db-1", "app", 2*time.Second)
	s.quiet(3, "scaled, and a pod of it attacked")
}
