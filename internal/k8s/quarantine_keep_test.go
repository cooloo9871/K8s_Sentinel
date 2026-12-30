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

// One request, so there is no half-way state: a pod that is quarantined and
// not kept, or kept and not quarantined. And only if the pod is still what
// was looked at: a rollout may have begun to delete it in between.
func TestQuarantineWithKeepIsOnePatchOfThePodThatWasRead(t *testing.T) {
	s := keepStore(t, deploymentPod())
	typed := s.typed.(*k8sfake.Clientset)
	typed.ClearActions()

	if _, _, err := s.Quarantine(context.Background(), "shop", "web-7c9d8f6b5-x2kqp", "alice", true); err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	var patches []string
	for _, a := range typed.Actions() {
		if p, ok := a.(k8stesting.PatchAction); ok {
			patches = append(patches, string(p.GetPatch()))
		}
	}
	if len(patches) != 1 {
		t.Fatalf("%d patches, want 1: %v", len(patches), patches)
	}
	for _, want := range []string{`"sentinel.io/quarantine":"true"`, `"pod-template-hash":"quarantined"`, `"resourceVersion":"41"`} {
		if !strings.Contains(patches[0], want) {
			t.Errorf("the patch has no %s: %s", want, patches[0])
		}
	}
}

// The pod changed between the read and the patch, as its status does all the
// time: read again and decide again.
func TestQuarantineWithKeepReadsAgainWhenThePodChanged(t *testing.T) {
	s := keepStore(t, deploymentPod())
	typed := s.typed.(*k8sfake.Clientset)
	refused := 0
	typed.PrependReactor("patch", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		if refused++; refused == 1 {
			return true, nil, k8serrors.NewConflict(schema.GroupResource{Resource: "pods"}, "web-7c9d8f6b5-x2kqp", nil)
		}
		return false, nil, nil
	})
	if _, _, err := s.Quarantine(context.Background(), "shop", "web-7c9d8f6b5-x2kqp", "alice", true); err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if p := podNow(t, s, "web-7c9d8f6b5-x2kqp"); p.Labels[podTemplateHashLabel] != KeptHash || p.Labels[QuarantineLabel] != "true" {
		t.Errorf("labels after a conflict: %v", p.Labels)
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

// Decision 9. A StatefulSet would never replace the member; for a DaemonSet
// or a Job the label to change is often the one the Tracing Policy selects.
// A bare pod has nothing to be kept from, and a ReplicaSet that is nobody's
// does not select by the hash.
func TestKeepIsForADeploymentsPodOnly(t *testing.T) {
	gone := metav1.Now()
	dying := deploymentPod()
	dying.Name, dying.DeletionTimestamp, dying.Finalizers = "web-7c9d8f6b5-dying", &gone, []string{"test/hold"}
	orphan := keepTestPod("lone-rs-abcde", "ReplicaSet", "lone-rs", map[string]string{"app": "lone", podTemplateHashLabel: "abc"})
	s := keepStore(t,
		keepTestPod("db-0", "StatefulSet", "db", map[string]string{"app": "db", "controller-revision-hash": "db-5d8"}),
		keepTestPod("agent-k9x2p", "DaemonSet", "agent", map[string]string{"app": "agent", "controller-revision-hash": "7f9"}),
		keepTestPod("backup-28-zz", "Job", "backup-28", map[string]string{"job-name": "backup-28"}),
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "bare", Namespace: "shop"}},
		orphan, dying,
	)
	lone := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Name: "lone-rs", Namespace: "shop"},
		Spec:       appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "lone"}}},
	}
	if _, err := s.typed.AppsV1().ReplicaSets("shop").Create(context.Background(), lone, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	for name, why := range map[string]string{
		"db-0": "not a Deployment's", "agent-k9x2p": "not a Deployment's", "backup-28-zz": "not a Deployment's",
		"bare": "not a Deployment's", "lone-rs-abcde": "not a Deployment's",
		"web-7c9d8f6b5-dying": "already being deleted",
	} {
		if s.Keepable(context.Background(), "shop", name) {
			t.Errorf("%s: keep is offered", name)
		}
		before := podNow(t, s, name)
		_, _, err := s.Quarantine(context.Background(), "shop", name, "alice", true)
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: err = %v, want one saying %q", name, err, why)
		}
		// Refused whole: nothing changed.
		after := podNow(t, s, name)
		if after.Labels[QuarantineLabel] != "" || after.Labels[podTemplateHashLabel] != before.Labels[podTemplateHashLabel] {
			t.Errorf("%s: refused, and labelled all the same: %v", name, after.Labels)
		}
		// Without keep it is quarantined as it always was.
		if name == "web-7c9d8f6b5-dying" {
			continue
		}
		if _, _, err := s.Quarantine(context.Background(), "shop", name, "alice", false); err != nil {
			t.Errorf("%s without keep: %v", name, err)
		}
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

// Keep, later: a pod quarantined without it, by v0.99 or with the box
// unticked.
func TestKeepAQuarantinedPodLater(t *testing.T) {
	s := keepStore(t, deploymentPod())
	ctx := context.Background()
	if _, _, err := s.Keep(ctx, "shop", "web-7c9d8f6b5-x2kqp"); err == nil || !strings.Contains(err.Error(), "not quarantined") {
		t.Fatalf("keep of a pod that is not quarantined: %v", err)
	}
	if p := podNow(t, s, "web-7c9d8f6b5-x2kqp"); p.Labels[podTemplateHashLabel] != "7c9d8f6b5" {
		t.Fatalf("a pod that is not quarantined was taken out of its Deployment: %v", p.Labels)
	}
	if _, _, err := s.Quarantine(ctx, "shop", "web-7c9d8f6b5-x2kqp", "bob", false); err != nil {
		t.Fatal(err)
	}
	was, now, err := s.Keep(ctx, "shop", "web-7c9d8f6b5-x2kqp")
	if err != nil {
		t.Fatalf("Keep: %v", err)
	}
	p := podNow(t, s, "web-7c9d8f6b5-x2kqp")
	if p.Labels[podTemplateHashLabel] != KeptHash || p.Annotations[keptFromAnnotation] != "web/7c9d8f6b5" {
		t.Errorf("after Keep: %v %v", p.Labels, p.Annotations)
	}
	if p.Annotations[quarantineByAnnotation] != "bob" {
		t.Errorf("who quarantined it = %q: Keep is not a second quarantine", p.Annotations[quarantineByAnnotation])
	}
	if was.Kept != "" || now.Kept != "yes" || was.TemplateHash != "7c9d8f6b5" || now.TemplateHash != KeptHash {
		t.Errorf("was %+v, now %+v", was, now)
	}
	// Twice is once.
	if _, _, err := s.Keep(ctx, "shop", "web-7c9d8f6b5-x2kqp"); err != nil {
		t.Errorf("Keep of a kept pod: %v", err)
	}
	if got := podNow(t, s, "web-7c9d8f6b5-x2kqp").Annotations[keptFromAnnotation]; got != "web/7c9d8f6b5" {
		t.Errorf("kept-from after a second Keep = %q", got)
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
	for name, want := range map[string]string{
		"web-7c9d8f6b5-x2kqp": "yes web",
		"web-7c9d8f6b5-8hjrt": "no web",
		"web-7c9d8f6b5-hand":  "yes ",
		"db-0":                "none ",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
}
