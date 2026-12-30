package k8s

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func controllerRef(kind, name string) []metav1.OwnerReference {
	yes := true
	return []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, Controller: &yes}}
}

// A pod as a Deployment makes it: owned by the ReplicaSet, which selects it
// by the hash of its template.
func deploymentPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "web-7c9d8f6b5-x2kqp", Namespace: "shop", ResourceVersion: "41",
			Labels:          map[string]string{"app": "web", podTemplateHashLabel: "7c9d8f6b5"},
			OwnerReferences: controllerRef("ReplicaSet", "web-7c9d8f6b5"),
		},
		Spec: corev1.PodSpec{NodeName: "w1"},
	}
}

func keepTestPod(name, kind, owner string, labels map[string]string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: "shop", Labels: labels, OwnerReferences: controllerRef(kind, owner),
	}}
}

// keepStore is a cluster with the Deployment web, its ReplicaSet, and pods.
func keepStore(t *testing.T, pods ...*corev1.Pod) *Store {
	t.Helper()
	s := quarantineStore(pods...)
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Name: "web-7c9d8f6b5", Namespace: "shop", OwnerReferences: controllerRef("Deployment", "web")},
		Spec: appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"app": "web", podTemplateHashLabel: "7c9d8f6b5"},
		}},
	}
	if _, err := s.typed.AppsV1().ReplicaSets("shop").Create(context.Background(), rs, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	return s
}

func podNow(t *testing.T, s *Store, name string) *corev1.Pod {
	t.Helper()
	p, err := s.typed.CoreV1().Pods("shop").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Keep is the hash label changed, so the ReplicaSet no longer counts the pod.
// Every other label stays: they are what the Tracing Policies and the
// quarantine policy select it by.
func TestQuarantineWithKeepTakesThePodOutOfItsReplicaSet(t *testing.T) {
	s := keepStore(t, deploymentPod())

	was, now, err := s.Quarantine(context.Background(), "shop", "web-7c9d8f6b5-x2kqp", "alice", true)
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	p := podNow(t, s, "web-7c9d8f6b5-x2kqp")
	if p.Labels[podTemplateHashLabel] != KeptHash {
		t.Errorf("pod-template-hash = %q, want %q: a rollout would delete the pod", p.Labels[podTemplateHashLabel], KeptHash)
	}
	if p.Labels["app"] != "web" || p.Labels[QuarantineLabel] != "true" {
		t.Errorf("labels = %v: the policies no longer select the pod", p.Labels)
	}
	if got := p.Annotations[keptFromAnnotation]; got != "web/7c9d8f6b5" {
		t.Errorf("kept-from = %q, want the Deployment and the hash it had", got)
	}
	// For the Audit Log.
	if was.TemplateHash != "7c9d8f6b5" || was.Kept != "" {
		t.Errorf("before: %+v", was)
	}
	if now.TemplateHash != KeptHash || now.Kept != "yes" || now.KeptFrom != "web/7c9d8f6b5" {
		t.Errorf("after: %+v", now)
	}
}

// Isolation comes first. The first change of the pod is the one v0.99.0 made,
// to the letter: no resourceVersion, no pod-template-hash, and nothing read
// about its ReplicaSet beforehand that could hold it up. Keeping is a second
// change, of the pod as the first left it.
func TestQuarantineComesBeforeKeep(t *testing.T) {
	s := keepStore(t, deploymentPod())
	typed := s.typed.(*k8sfake.Clientset)
	typed.ClearActions()

	if _, _, err := s.Quarantine(context.Background(), "shop", "web-7c9d8f6b5-x2kqp", "alice", true); err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	var did []string
	for _, a := range typed.Actions() {
		switch {
		case a.Matches("patch", "pods"):
			did = append(did, "patch "+string(a.(k8stesting.PatchAction).GetPatch()))
		case a.Matches("get", "replicasets"):
			did = append(did, "read the ReplicaSet")
		}
	}
	if len(did) != 3 || did[1] != "read the ReplicaSet" {
		t.Fatalf("did: %q, want the quarantine, then the ReplicaSet read, then the keep", did)
	}
	if first := did[0]; !strings.Contains(first, `"sentinel.io/quarantine":"true"`) || strings.Contains(first, "resourceVersion") || strings.Contains(first, "pod-template-hash") {
		t.Errorf("the first patch is not v0.99.0's: %s", first)
	}
	if second := did[2]; !strings.Contains(second, `"pod-template-hash":"quarantined"`) || !strings.Contains(second, `"resourceVersion"`) || strings.Contains(second, "sentinel.io/quarantine\"") {
		t.Errorf("the keep: %s", second)
	}
}

// whileKeepFails has every change of a pod that depends on its
// resourceVersion refused, as for a pod that keeps changing itself.
func whileKeepFails(s *Store) {
	s.typed.(*k8sfake.Clientset).PrependReactor("patch", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if strings.Contains(string(a.(k8stesting.PatchAction).GetPatch()), "resourceVersion") {
			return true, nil, k8serrors.NewConflict(schema.GroupResource{Resource: "pods"}, a.(k8stesting.PatchAction).GetName(), nil)
		}
		return false, nil, nil
	})
}

// The review of pull request 27, must-fix 1. Whatever keeps the pod from
// being kept, it is quarantined as it always was, and the answer says that it
// was not kept and why.
func TestAPodThatCannotBeKeptIsQuarantinedAllTheSame(t *testing.T) {
	gone := metav1.Now()
	dying := deploymentPod()
	dying.Name, dying.DeletionTimestamp, dying.Finalizers = "web-7c9d8f6b5-dying", &gone, []string{"test/hold"}
	busy := deploymentPod()
	busy.Name = "web-7c9d8f6b5-busy"
	unread := deploymentPod()
	unread.Name, unread.OwnerReferences = "web-7c9d8f6b5-unread", controllerRef("ReplicaSet", "nobody-may-read")
	s := keepStore(t,
		keepTestPod("db-0", "StatefulSet", "db", map[string]string{"app": "db", "controller-revision-hash": "db-5d8"}),
		keepTestPod("agent-k9x2p", "DaemonSet", "agent", map[string]string{"app": "agent", "controller-revision-hash": "7f9"}),
		keepTestPod("backup-28-zz", "Job", "backup-28", map[string]string{"job-name": "backup-28"}),
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "bare", Namespace: "shop"}},
		keepTestPod("lone-rs-abcde", "ReplicaSet", "lone-rs", map[string]string{"app": "lone", podTemplateHashLabel: "abc"}),
		dying, busy, unread,
	)
	lone := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Name: "lone-rs", Namespace: "shop"},
		Spec:       appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "lone"}}},
	}
	if _, err := s.typed.AppsV1().ReplicaSets("shop").Create(context.Background(), lone, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	for name, why := range map[string]string{
		"db-0": NotADeployments, "agent-k9x2p": NotADeployments, "backup-28-zz": NotADeployments,
		"bare": NotADeployments, "lone-rs-abcde": NotADeployments,
		"web-7c9d8f6b5-dying":  "it is already being deleted",
		"web-7c9d8f6b5-busy":   "it kept changing while Sentinel tried",
		"web-7c9d8f6b5-unread": "its ReplicaSet could not be read",
	} {
		if name == "web-7c9d8f6b5-busy" {
			whileKeepFails(s)
		}
		before := podNow(t, s, name)
		_, now, err := s.Quarantine(context.Background(), "shop", name, "alice", true)
		if err != nil {
			t.Errorf("%s: %v: a pod that cannot be kept is left on the network", name, err)
			continue
		}
		after := podNow(t, s, name)
		if after.Labels[QuarantineLabel] != "true" || after.Annotations[quarantineByAnnotation] != "alice" {
			t.Errorf("%s: not quarantined: %v", name, after.Labels)
		}
		if after.Labels[podTemplateHashLabel] != before.Labels[podTemplateHashLabel] || after.Annotations[keptFromAnnotation] != "" {
			t.Errorf("%s: half kept: %v %v", name, after.Labels, after.Annotations)
		}
		if now.Kept != "no" || now.NotKept != why || now.Label == "" {
			t.Errorf("%s: answer %+v, want not kept because %q", name, now, why)
		}
		if s.Keepable(context.Background(), "shop", name) && name != "web-7c9d8f6b5-busy" {
			t.Errorf("%s: keep is offered", name)
		}
	}
}

// A change of the pod by someone else between the read and the keep is not
// the end of it.
func TestKeepReadsAgainWhenThePodChanged(t *testing.T) {
	s := keepStore(t, deploymentPod())
	refused := 0
	s.typed.(*k8sfake.Clientset).PrependReactor("patch", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if strings.Contains(string(a.(k8stesting.PatchAction).GetPatch()), "resourceVersion") {
			if refused++; refused <= 2 {
				return true, nil, k8serrors.NewConflict(schema.GroupResource{Resource: "pods"}, "web-7c9d8f6b5-x2kqp", nil)
			}
		}
		return false, nil, nil
	})
	_, now, err := s.Quarantine(context.Background(), "shop", "web-7c9d8f6b5-x2kqp", "alice", true)
	if err != nil || now.Kept != "yes" {
		t.Fatalf("Quarantine: %v, %+v", err, now)
	}
	if p := podNow(t, s, "web-7c9d8f6b5-x2kqp"); p.Labels[podTemplateHashLabel] != KeptHash || p.Labels[QuarantineLabel] != "true" {
		t.Errorf("labels after two conflicts: %v", p.Labels)
	}
}

// An API call from before the field existed, or a script: what it always did.
func TestQuarantineWithoutKeepLeavesThePodInItsReplicaSet(t *testing.T) {
	s := keepStore(t, deploymentPod())
	_, now, err := s.Quarantine(context.Background(), "shop", "web-7c9d8f6b5-x2kqp", "alice", false)
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	p := podNow(t, s, "web-7c9d8f6b5-x2kqp")
	if p.Labels[podTemplateHashLabel] != "7c9d8f6b5" || p.Annotations[keptFromAnnotation] != "" {
		t.Errorf("the pod was taken out of its ReplicaSet unasked: %v %v", p.Labels, p.Annotations)
	}
	if now.Kept != "" || now.TemplateHash != "7c9d8f6b5" {
		t.Errorf("after: %+v", now)
	}
}

func TestKeepIsOfferedForADeploymentsPod(t *testing.T) {
	s := keepStore(t, deploymentPod())
	if !s.Keepable(context.Background(), "shop", "web-7c9d8f6b5-x2kqp") {
		t.Error("keep is not offered for a Deployment's pod")
	}
	if s.Keepable(context.Background(), "shop", "no-such-pod") {
		t.Error("keep is offered for a pod that is not there")
	}
}

// Keep, later: for a pod quarantined without keep, by v0.99 or with the box
// unticked. It is not a second quarantine: who quarantined the pod and when
// stay as they were.
func TestKeepAQuarantinedPodLater(t *testing.T) {
	s := keepStore(t, deploymentPod())
	ctx := context.Background()
	if _, _, err := s.Quarantine(ctx, "shop", "web-7c9d8f6b5-x2kqp", "bob", false); err != nil {
		t.Fatal(err)
	}
	quarantined := podNow(t, s, "web-7c9d8f6b5-x2kqp")
	quarantined.Annotations[quarantineAtAnnotation] = "2026-12-28T14:17:40Z"
	if _, err := s.typed.CoreV1().Pods("shop").Update(ctx, quarantined, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	typed := s.typed.(*k8sfake.Clientset)
	typed.ClearActions()
	was, now, not, err := s.Keep(ctx, "shop", "web-7c9d8f6b5-x2kqp")
	if err != nil || not != "" {
		t.Fatalf("keep, later: %v %q", err, not)
	}
	p := podNow(t, s, "web-7c9d8f6b5-x2kqp")
	if p.Labels[podTemplateHashLabel] != KeptHash || p.Annotations[keptFromAnnotation] != "web/7c9d8f6b5" {
		t.Errorf("after: %v %v", p.Labels, p.Annotations)
	}
	if p.Annotations[quarantineByAnnotation] != "bob" || p.Annotations[quarantineAtAnnotation] != "2026-12-28T14:17:40Z" {
		t.Errorf("quarantined by %q at %q: keeping is not a second quarantine", p.Annotations[quarantineByAnnotation], p.Annotations[quarantineAtAnnotation])
	}
	if was.Label == "" || was.Kept != "" || now.Kept != "yes" || was.TemplateHash != "7c9d8f6b5" || now.TemplateHash != KeptHash {
		t.Errorf("was %+v, now %+v", was, now)
	}
	if n := podPatches(typed); n != 1 {
		t.Errorf("%d patches of a pod that was quarantined already, want the keep alone", n)
	}
	// Twice is once.
	if _, now, not, err := s.Keep(ctx, "shop", "web-7c9d8f6b5-x2kqp"); err != nil || not != "" || now.Kept != "yes" {
		t.Errorf("keep of a kept pod: %v %q %+v", err, not, now)
	}
	if got := podNow(t, s, "web-7c9d8f6b5-x2kqp").Annotations; got[keptFromAnnotation] != "web/7c9d8f6b5" || got[quarantineByAnnotation] != "bob" {
		t.Errorf("after a second keep: %v", got)
	}
}

func podPatches(typed *k8sfake.Clientset) int {
	n := 0
	for _, a := range typed.Actions() {
		if a.Matches("patch", "pods") {
			n++
		}
	}
	return n
}

// The second review of pull request 27, must-fix 1. Keep never quarantines:
// asked from a list older than somebody's release, it changes nothing and
// says the pod is no longer quarantined.
func TestKeepNeverQuarantines(t *testing.T) {
	ctx := context.Background()
	untouched := func(t *testing.T, s *Store, not string, err error) {
		t.Helper()
		if err != nil || not != notKeptReleased {
			t.Errorf("keep of a pod that is not quarantined: %v %q", err, not)
		}
		p := podNow(t, s, "web-7c9d8f6b5-x2kqp")
		if p.Labels[QuarantineLabel] == "true" || p.Labels[podTemplateHashLabel] != "7c9d8f6b5" || p.Annotations[keptFromAnnotation] != "" || p.Annotations[quarantineByAnnotation] != "" {
			t.Errorf("the pod was changed: %v %v", p.Labels, p.Annotations)
		}
	}
	for name, label := range map[string]string{"released": "", "label false": "false"} {
		t.Run(name, func(t *testing.T) {
			p := deploymentPod()
			if label != "" {
				p.Labels[QuarantineLabel] = label
			}
			s := keepStore(t, p)
			typed := s.typed.(*k8sfake.Clientset)
			typed.ClearActions()
			_, _, not, err := s.Keep(ctx, "shop", "web-7c9d8f6b5-x2kqp")
			if n := podPatches(typed); n != 0 {
				t.Errorf("%d patches", n)
			}
			if label == "" {
				untouched(t, s, not, err)
			} else if not != notKeptReleased {
				t.Errorf("not = %q", not)
			}
		})
	}

	// Released between the read and the change: the change is on the version
	// that was read, the cluster refuses it, and the pod read again is not
	// quarantined.
	t.Run("released in between", func(t *testing.T) {
		s := keepStore(t, deploymentPod())
		if _, _, err := s.Quarantine(ctx, "shop", "web-7c9d8f6b5-x2kqp", "bob", false); err != nil {
			t.Fatal(err)
		}
		typed := s.typed.(*k8sfake.Clientset)
		released := false
		typed.PrependReactor("patch", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
			patch := string(a.(k8stesting.PatchAction).GetPatch())
			if released || !strings.Contains(patch, KeptHash) {
				return false, nil, nil
			}
			if !strings.Contains(patch, `"resourceVersion"`) {
				t.Errorf("the keep is not on the version that was read: %s", patch)
			}
			released = true
			// Somebody's release, as the cluster would hold it.
			pods := corev1.SchemeGroupVersion.WithResource("pods")
			obj, err := typed.Tracker().Get(pods, "shop", "web-7c9d8f6b5-x2kqp")
			if err != nil {
				t.Error(err)
				return true, nil, err
			}
			p := obj.(*corev1.Pod).DeepCopy()
			delete(p.Labels, QuarantineLabel)
			p.Annotations = nil
			if err := typed.Tracker().Update(pods, p, "shop"); err != nil {
				t.Error(err)
			}
			return true, nil, k8serrors.NewConflict(schema.GroupResource{Resource: "pods"}, "web-7c9d8f6b5-x2kqp", nil)
		})
		_, _, not, err := s.Keep(ctx, "shop", "web-7c9d8f6b5-x2kqp")
		if !released {
			t.Fatal("the keep was never sent")
		}
		untouched(t, s, not, err)
	})
}

// A quarantine is a quarantine whatever the pod carried: with keep, of a pod
// that is quarantined already or whose label says anything else, it sets who
// and when as it always did.
func TestQuarantineWithKeepAlwaysQuarantines(t *testing.T) {
	ctx := context.Background()
	p := deploymentPod()
	p.Labels[QuarantineLabel] = "false"
	s := keepStore(t, p)
	was, now, err := s.Quarantine(ctx, "shop", "web-7c9d8f6b5-x2kqp", "alice", true)
	if err != nil || was.Label != QuarantineLabel+"=false" || now.Label != QuarantineLabel+"=true" || now.By != "alice" || now.Kept != "yes" {
		t.Errorf("%v: was %+v, now %+v", err, was, now)
	}
	if _, now, err := s.Quarantine(ctx, "shop", "web-7c9d8f6b5-x2kqp", "carol", true); err != nil || now.By != "carol" || now.Kept != "yes" {
		t.Errorf("again: %v %+v", err, now)
	}
}

// Decision 10. Release lifts the quarantine and nothing else: the pod is not
// put back, where its ReplicaSet would delete a pod at once, and not deleted.
func TestReleaseLeavesAKeptPodOutsideItsDeployment(t *testing.T) {
	s := keepStore(t, deploymentPod())
	ctx := context.Background()
	if _, _, err := s.Quarantine(ctx, "shop", "web-7c9d8f6b5-x2kqp", "alice", true); err != nil {
		t.Fatal(err)
	}
	was, now, err := s.Release(ctx, "shop", "web-7c9d8f6b5-x2kqp")
	if err != nil {
		t.Fatalf("Release: %v", err)
	}
	p := podNow(t, s, "web-7c9d8f6b5-x2kqp")
	if _, still := p.Labels[QuarantineLabel]; still {
		t.Error("still quarantined")
	}
	if p.Labels[podTemplateHashLabel] != KeptHash || p.Annotations[keptFromAnnotation] != "web/7c9d8f6b5" {
		t.Errorf("after release: %v %v, want it left outside its Deployment", p.Labels, p.Annotations)
	}
	// The Audit Log does not say it went back.
	if was.Kept != "yes" || now.Kept != "yes" || now.TemplateHash != KeptHash || now.Label != "" {
		t.Errorf("was %+v, now %+v", was, now)
	}
}

// The list says which pods are kept, which could be, and for which there is
// no such question. A pod whose hash was changed by hand, as the docs advised
// before this, is kept too.
func TestListSaysWhatIsKept(t *testing.T) {
	second := deploymentPod()
	second.Name = "web-7c9d8f6b5-8hjrt"
	byHand := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "web-7c9d8f6b5-hand", Namespace: "shop",
		Labels: map[string]string{"app": "web", podTemplateHashLabel: KeptHash, QuarantineLabel: "true"},
	}}
	s := keepStore(t, deploymentPod(), second, byHand,
		keepTestPod("db-0", "StatefulSet", "db", map[string]string{"app": "db"}))
	ctx := context.Background()
	if _, _, err := s.Quarantine(ctx, "shop", "web-7c9d8f6b5-x2kqp", "alice", true); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"web-7c9d8f6b5-8hjrt", "db-0"} {
		if _, _, err := s.Quarantine(ctx, "shop", name, "bob", false); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.ListQuarantined(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range list {
		kept := "none"
		if p.Kept != nil {
			kept = map[bool]string{true: "yes", false: "no"}[*p.Kept]
		}
		got[p.Pod] = kept + " " + p.Deployment
	}
	// Review, 4: a pod that is being deleted cannot be kept, so the list does
	// not offer to.
	doomed := podNow(t, s, "web-7c9d8f6b5-8hjrt").DeepCopy()
	gone := metav1.Now()
	doomed.Name, doomed.ResourceVersion, doomed.DeletionTimestamp, doomed.Finalizers = "web-7c9d8f6b5-doomed", "", &gone, []string{"test/hold"}
	if _, err := s.typed.CoreV1().Pods("shop").Create(ctx, doomed, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	list, err = s.ListQuarantined(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got = map[string]string{}
	for _, p := range list {
		kept := "none"
		if p.Kept != nil {
			kept = map[bool]string{true: "yes", false: "no"}[*p.Kept]
		}
		got[p.Pod] = kept + " " + p.Deployment
	}
	for name, want := range map[string]string{
		"web-7c9d8f6b5-doomed": "none ",
		"web-7c9d8f6b5-x2kqp":  "yes web",
		"web-7c9d8f6b5-8hjrt":  "no web",
		"web-7c9d8f6b5-hand":   "yes ",
		"db-0":                 "none ",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
}
