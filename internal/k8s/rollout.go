package k8s

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// A new version of a workload that a policy keeps from starting.
//
// A Deployment, StatefulSet or DaemonSet is rolled out, the new version does
// something the old one did not, a policy in Protect kills it, and its
// container stops: the new pods restart for ever, and nothing says why. Here
// it is said, once for a workload and version: on the policy, and as a
// security event.
//
// An attack looks the same in one pod: a program is killed and the container
// stops. So it is said only while a rollout is under way, which is from when
// pods of another version are there or were at the last look, or the newest
// version is another than at the last look, until the new pods have served; and only of a pod that has not served, which is one
// that was not yet ready for a minute. Where that cannot be known, after a
// start of Sentinel with no pod of another version left, nothing is said:
// the kill is a security event of its own anyway.
//
// It is told from what is already known: the pods as they are read every
// quarter of a minute, and the kills among the security events. Nothing is
// written to the cluster, and what is kept is in memory: after a restart it
// comes back from the pods and from the events that were stored.

const (
	// killedBefore is how long before a container stopped a kill in it may
	// have been to be why. killedAfter is for the time of a stop, which is
	// given in whole seconds.
	killedBefore = 30 * time.Second
	killedAfter  = 5 * time.Second
	// atStart is how long a container may have run before it stopped for
	// that to be a version that does not come up, and not something done to
	// one that served.
	atStart = 10 * time.Minute
	// killsKeptFor is for how long a kill is remembered: a program the old
	// version was killed for in that time is not the new version's doing.
	killsKeptFor = 10 * time.Minute
	// runsFor is for how long the new pods must run, and nothing be killed
	// in them, for the rollout to be blocked no more.
	runsFor = 60 * time.Second
	// The times kept of one program killed in one container, and the
	// programs an event lists.
	killTimesKept = 16
	stoppedListed = 20
)

// maxKillsRemembered is how many programs killed in a container are
// remembered at most. One past it is not, and so explains no stop.
var maxKillsRemembered = 20000

// EventRolloutBlocked is the type, and the function, of the security event.
const EventRolloutBlocked = "rollout-blocked"

// StoppedProgram is a program, or a file, a policy killed for, and how often.
type StoppedProgram struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// RolloutDetail is what a Rollout blocked event says beyond the fields every
// security event has. The event's namespace is the workload's, its pod is
// "Kind/name" of the workload, and its policy the policy.
type RolloutDetail struct {
	Kind            string `json:"kind"`
	Name            string `json:"name"`
	PolicyNamespace string `json:"policyNamespace,omitempty"`
	Mode            string `json:"mode"`
	// Which version: the pods' pod-template-hash, controller-revision-hash
	// or pod-template-generation.
	Version string `json:"version"`
	// The image of the container that was stopped, and of the same container
	// in the version before, where a pod of that is left.
	OldImage string           `json:"oldImage,omitempty"`
	NewImage string           `json:"newImage,omitempty"`
	Stopped  []StoppedProgram `json:"stopped"`
	// Pods of the new version that do not stay up, and pods of the others
	// that run.
	Restarting int    `json:"restarting"`
	Serving    int    `json:"serving"`
	Since      string `json:"since"`
}

// RolloutBlocked is a rollout that is blocked now, with the policy: what the
// list of them answers with.
type RolloutBlocked struct {
	Policy    string `json:"policy"`
	Namespace string `json:"namespace"`
	RolloutDetail
}

// BlockedWorkload is a workload a policy blocks the rollout of.
type BlockedWorkload struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// ── Which version is the new one ────────────────────────────────────────────

// versionLabel is the label a pod carries its version in, by the kind of its
// workload.
var versionLabel = map[string]string{
	"Deployment":  "pod-template-hash",
	"StatefulSet": "controller-revision-hash",
	"DaemonSet":   "pod-template-generation",
}

// versions is, for each workload that is rolled out, how many versions it has
// had and the newest of them, as its pods carry it.
type versions map[string]struct {
	count   int
	version string
}

func (v versions) set(namespace, kind, name string, count int, version string) {
	key := workloadKey(namespace, Workload{Kind: kind, Name: name})
	if count > v[key].count {
		v[key] = struct {
			count   int
			version string
		}{count, version}
	}
}

// replicaSet takes a ReplicaSet: the one of the highest revision is its
// Deployment's newest, also after a rollback, which gives the old one a new
// number.
func (v versions) replicaSet(o *metav1.PartialObjectMetadata) {
	ref := metav1.GetControllerOf(o)
	if ref == nil || ref.Kind != "Deployment" {
		return
	}
	revision, _ := strconv.Atoi(o.Annotations["deployment.kubernetes.io/revision"])
	v.set(o.Namespace, "Deployment", ref.Name, revision, o.Labels["pod-template-hash"])
}

// statefulSetVersion is what is read of a StatefulSet.
type statefulSetVersion struct {
	Metadata metav1.ObjectMeta `json:"metadata"`
	Status   struct {
		UpdateRevision string `json:"updateRevision"`
	} `json:"status"`
}

// A StatefulSet does not say how many versions it has had: one that was
// changed at all is taken to have had one before.
func (v versions) statefulSet(o *statefulSetVersion) {
	v.set(o.Metadata.Namespace, "StatefulSet", o.Metadata.Name, int(o.Metadata.Generation), o.Status.UpdateRevision)
}

func (v versions) daemonSet(o *metav1.PartialObjectMetadata) {
	generation := o.Annotations["deprecated.daemonset.template.generation"]
	n, _ := strconv.Atoi(generation)
	v.set(o.Namespace, "DaemonSet", o.Name, n, generation)
}

// newest is the newest version of every workload that had one before it. A
// workload's first version is no rollout: nothing was serving.
func (v versions) newest() map[string]string {
	out := map[string]string{}
	for key, x := range v {
		if x.count > 1 && x.version != "" {
			out[key] = x.version
		}
	}
	return out
}

// pod finds a pod of the snapshot.
func (snap *podSnapshot) pod(namespace, name string) *PodInfo {
	pods := snap.within(namespace)
	i := sort.Search(len(pods), func(i int) bool { return pods[i].Name >= name })
	if i < len(pods) && pods[i].Name == name {
		return &pods[i]
	}
	return nil
}

// unsettled reports whether a container of the pod has stopped and is not
// running again for long enough.
func (pod *PodInfo) unsettled(now time.Time) bool {
	for i := range pod.Containers {
		c := &pod.Containers[i]
		if !c.Ended.IsZero() && !(c.Running && now.Sub(c.Since) >= runsFor) {
			return true
		}
	}
	return false
}

// ── What is remembered ──────────────────────────────────────────────────────

// killKey is one program, or file, a policy killed for in one container.
type killKey struct {
	namespace, pod, container, policy, what string
}

type killed struct {
	count int
	// The last few times, and the last.
	times []time.Time
	last  time.Time
	// The pod, and its workload and version, from when it was last seen.
	uid, workload, version string
	// In a version whose rollout was reported as blocked by this.
	blocked bool
}

// rolloutKey is a version of a workload and a policy (covKey).
type rolloutKey struct {
	workload, version, policy string
}

// blockedRollout is a rollout that was reported. It is kept for as long as
// its version is the newest, standing or not: it is reported once.
type blockedRollout struct {
	standing bool
	detail   RolloutDetail
}

type rollouts struct {
	mu sync.Mutex
	// The pods as last looked at: where a pod that is killed in belongs.
	snap  *podSnapshot
	kills map[killKey]*killed
	known map[rolloutKey]*blockedRollout
	// When a workload was last reported for a policy (by its name) in an
	// event that no longer says of which version: a Sentinel of before these
	// events, run on the data for a while, writes them back without it.
	said map[[2]string]time.Time
	// The version of a workload that is being rolled out: pods of another
	// were seen beside it, and its own have not all served yet.
	rolling map[string]string
	// The newest version of each workload at the last look.
	newest map[string]string
	// The pods, by UID, that were ready for a minute: what is killed in one
	// of them is done to a pod that served, not a version that does not
	// come up.
	served map[string]bool
}

// note takes a security event as it arrives.
func (r *rollouts) note(e TetragonEvent) { r.recall(e, 1) }

// recall takes a security event, which may be one that stands for count of
// them: a kill, or a rollout reported earlier.
func (r *rollouts) recall(e TetragonEvent, count int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if d := e.Rollout; d != nil {
		if r.known == nil {
			r.known = map[rolloutKey]*blockedRollout{}
		}
		key := rolloutKey{workloadKey(e.Namespace, Workload{Kind: d.Kind, Name: d.Name}), d.Version, covKey(d.PolicyNamespace, e.PolicyName)}
		// Standing until a look finds its pods running.
		r.known[key] = &blockedRollout{standing: true, detail: *d}
		// It was under way when it was reported.
		if r.rolling == nil {
			r.rolling = map[string]string{}
		}
		r.rolling[key.workload] = d.Version
		return
	}
	if e.Function == EventRolloutBlocked {
		kind, name, _ := strings.Cut(e.Pod, "/")
		if at, err := time.Parse(time.RFC3339Nano, e.Time); err == nil {
			if r.said == nil {
				r.said = map[[2]string]time.Time{}
			}
			if key := [2]string{workloadKey(e.Namespace, Workload{Kind: kind, Name: name}), e.PolicyName}; at.After(r.said[key]) {
				r.said[key] = at
			}
		}
		return
	}
	what := e.FilePath
	if what == "" {
		what = e.Binary
	}
	if e.Action != "kill" || e.PolicyName == "" || e.Pod == "" || what == "" {
		return
	}
	at, err := time.Parse(time.RFC3339Nano, e.Time)
	if err != nil {
		return
	}
	key := killKey{e.Namespace, e.Pod, e.Container, e.PolicyName, what}
	k := r.kills[key]
	if k == nil {
		if len(r.kills) >= maxKillsRemembered {
			return
		}
		if r.kills == nil {
			r.kills = map[killKey]*killed{}
		}
		k = &killed{}
		r.kills[key] = k
		// A pod that is gone at the next look was in the last one.
		if r.snap != nil {
			k.seenIn(r.snap.pod(e.Namespace, e.Pod))
		}
	}
	k.count += count
	if len(k.times) == killTimesKept {
		k.times = append(k.times[:0], k.times[1:]...)
	}
	k.times = append(k.times, at)
	if at.After(k.last) {
		k.last = at
	}
}

// seenIn takes the pod that has the name now. A StatefulSet's pods keep
// their names: what was killed before this one was made was killed in
// another, and stays that one's.
func (k *killed) seenIn(pod *PodInfo) {
	if pod == nil {
		return
	}
	if pod.UID != k.uid {
		n := 0
		for _, t := range k.times {
			// A pod's time of making is in whole seconds, and nothing runs
			// in it in its first.
			if t.Unix() > pod.Created.Unix() {
				k.times[n] = t
				n++
			}
		}
		if n == 0 {
			return
		}
		if n < len(k.times) {
			k.times, k.count = k.times[:n], n
		}
		k.uid = pod.UID
	}
	k.workload, k.version = workloadKey(pod.Namespace, pod.Workload), pod.Version
}

// explains reports whether the program was killed in the half minute before
// the container stopped, a container that had not run for long.
func (k *killed) explains(c *PodContainer) bool {
	if c.Ended.IsZero() || c.OOM || c.Ended.Sub(c.Began) >= atStart {
		return false
	}
	for _, t := range k.times {
		if !t.Before(c.Ended.Add(-killedBefore)) && !t.After(c.Ended.Add(killedAfter)) {
			return true
		}
	}
	return false
}

// policyNamed is the policy an event of a pod in a namespace names: the one
// of that namespace, or else the cluster-wide one.
func policyNamed(records []PolicyRecord, name, namespace string) *PolicyRecord {
	var found *PolicyRecord
	for i := range records {
		r := &records[i]
		if r.Name != name {
			continue
		}
		if r.Namespace == namespace {
			return r
		}
		if r.Namespace == "" {
			found = r
		}
	}
	return found
}

// under keeps which rollouts are under way and which pods have served.
func (r *rollouts) under(now time.Time, before, snap *podSnapshot) {
	served := map[string]bool{}
	left := map[string]bool{}
	if r.rolling == nil {
		r.rolling = map[string]string{}
	}
	for _, s := range []*podSnapshot{before, snap} {
		if s == nil {
			continue
		}
		for i, workload := range s.workloadKeys() {
			pod := &s.pods[i]
			version, rolled := snap.newest[workload]
			if !rolled || pod.Version == "" {
				continue
			}
			if pod.Version != version {
				r.rolling[workload] = version
				continue
			}
			if s != snap {
				continue
			}
			if r.served[pod.UID] || !pod.Ready.IsZero() && now.Sub(pod.Ready) >= runsFor {
				served[pod.UID] = true
			} else {
				left[workload] = true
			}
		}
	}
	r.served = served
	// The newest version is another than at the last look: recreated, or
	// scaled up from nothing, no pod of the old one is ever beside it. A
	// StatefulSet that had one version is taken to have a second when it is
	// only scaled.
	if r.newest != nil {
		for workload, version := range snap.newest {
			if was, had := r.newest[workload]; had && was != version || !had && !strings.Contains(workload, "/StatefulSet/") {
				r.rolling[workload] = version
			}
		}
	}
	r.newest = make(map[string]string, len(snap.newest))
	for workload, version := range snap.newest {
		r.newest[workload] = version
	}
	// Over when the newest is another, and when only pods of it are there
	// and each has served.
	others := map[string]bool{}
	has := map[string]bool{}
	for i, workload := range snap.workloadKeys() {
		if version, rolling := r.rolling[workload]; rolling {
			others[workload] = others[workload] || snap.pods[i].Version != version
			has[workload] = true
		}
	}
	for workload, version := range r.rolling {
		if snap.newest[workload] != version || has[workload] && !others[workload] && !left[workload] {
			delete(r.rolling, workload)
		}
	}
}

// look is one look at the cluster. It returns the events of the rollouts
// that are found blocked now and were not reported.
func (r *rollouts) look(now time.Time, snap *podSnapshot, records []PolicyRecord) []TetragonEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Nothing is concluded where the versions could not be read.
	if snap.newest == nil {
		return nil
	}
	before := r.snap
	r.snap = snap
	r.under(now, before, snap)

	// What was killed, by workload, and the rollouts known of each.
	type kill struct {
		killKey
		*killed
	}
	killsOf := map[string][]kill{}
	for key, k := range r.kills {
		if now.Sub(k.last) > killsKeptFor {
			delete(r.kills, key)
			continue
		}
		k.seenIn(snap.pod(key.namespace, key.pod))
		if _, rolled := snap.newest[k.workload]; rolled {
			killsOf[k.workload] = append(killsOf[k.workload], kill{key, k})
		}
	}
	// A kill in a version whose rollout was reported is of a version that
	// was blocked, also after a restart, when both come from stored events.
	for workload, kills := range killsOf {
		namespace, _, _ := splitWorkloadKey(workload)
		for _, k := range kills {
			if rec := policyNamed(records, k.policy, namespace); rec != nil && r.known[rolloutKey{workload, k.version, covKey(rec.Namespace, rec.Name)}] != nil {
				k.blocked = true
			}
		}
	}
	// The versions of which a pod does not stay up.
	down := map[[2]string]bool{}
	if len(r.known) > 0 {
		for i, workload := range snap.workloadKeys() {
			if pod := &snap.pods[i]; pod.unsettled(now) {
				down[[2]string{workload, pod.Version}] = true
			}
		}
	}
	knownOf := map[string][]rolloutKey{}
	for key, b := range r.known {
		// Taken back, rolled on, or deleted: that rollout is over, when its
		// pods are gone or stay up. A StatefulSet that is taken back keeps
		// the pods that do not come up until somebody deletes them, and is
		// as blocked as it was.
		if snap.newest[key.workload] != key.version {
			held := false
			if b.standing && down[[2]string{key.workload, key.version}] {
				for i := range records {
					held = held || covKey(records[i].Namespace, records[i].Name) == key.policy && records[i].Mode != "Monitoring"
				}
			}
			if !held {
				delete(r.known, key)
			}
			continue
		}
		knownOf[key.workload] = append(knownOf[key.workload], key)
		if _, has := killsOf[key.workload]; !has {
			killsOf[key.workload] = nil
		}
	}
	if len(killsOf) == 0 {
		return nil
	}
	podsOf := map[string][]*PodInfo{}
	for i, key := range snap.workloadKeys() {
		if _, asked := killsOf[key]; asked {
			podsOf[key] = append(podsOf[key], &snap.pods[i])
		}
	}

	var events []TetragonEvent
	for workload, kills := range killsOf {
		namespace, kind, name := splitWorkloadKey(workload)
		version := snap.newest[workload]
		fresh := map[string]*PodInfo{}
		var old []*PodInfo
		restarting, serving := 0, 0
		for _, pod := range podsOf[workload] {
			if pod.Version != version {
				old = append(old, pod)
				if pod.running() {
					serving++
				}
				continue
			}
			fresh[pod.Name] = pod
			if pod.unsettled(now) {
				restarting++
			}
		}

		// What the old version was killed for is not the new one's doing.
		inOld := map[[2]string]bool{}
		for _, k := range kills {
			// Nor is a version that was blocked itself one that served.
			if k.version != version && !k.blocked {
				inOld[[2]string{k.policy, k.what}] = true
			}
		}
		// What each policy stopped in the new version, and whether a
		// container stopped of it.
		type found struct {
			stopped   map[string]int
			last      time.Time
			container *PodContainer
		}
		byPolicy := map[string]*found{}
		for _, k := range kills {
			if k.version != version || inOld[[2]string{k.policy, k.what}] {
				continue
			}
			pod := fresh[k.pod]
			// Done to a pod that served, or to one that is gone.
			if pod != nil && (pod.UID != k.uid || r.served[pod.UID]) {
				continue
			}
			f := byPolicy[k.policy]
			if f == nil {
				f = &found{stopped: map[string]int{}}
				byPolicy[k.policy] = f
			}
			f.stopped[k.what] += k.count
			if k.last.After(f.last) {
				f.last = k.last
			}
			if pod == nil || f.container != nil {
				continue
			}
			for i := range pod.Containers {
				c := &pod.Containers[i]
				if (k.container == "" || k.container == c.Name) && k.explains(c) {
					f.container = c
					break
				}
			}
		}

		reported := map[rolloutKey]bool{}
		for policy, f := range byPolicy {
			rec := policyNamed(records, policy, namespace)
			if f.container == nil || rec == nil || rec.Mode == "Monitoring" || r.rolling[workload] != version {
				continue
			}
			key := rolloutKey{workload, version, covKey(rec.Namespace, rec.Name)}
			b := r.known[key]
			if b == nil {
				b = &blockedRollout{detail: RolloutDetail{
					Kind: kind, Name: name, PolicyNamespace: rec.Namespace, Version: version,
					NewImage: f.container.Image,
					Since:    now.UTC().Format(time.RFC3339),
				}}
				for _, pod := range old {
					for i := range pod.Containers {
						if c := &pod.Containers[i]; c.Name == f.container.Name && c.Image != f.container.Image {
							b.detail.OldImage = c.Image
						}
					}
				}
				if r.known == nil {
					r.known = map[rolloutKey]*blockedRollout{}
				}
				r.known[key] = b
				knownOf[workload] = append(knownOf[workload], key)
				reported[key] = true
				// Said already, of a version whose pods were there by then.
				if at, said := r.said[[2]string{workload, rec.Name}]; said {
					for _, pod := range fresh {
						if !pod.Created.After(at) {
							reported[key] = false
						}
					}
				}
			}
			b.standing = true
		}

		for _, k := range kills {
			if rec := policyNamed(records, k.policy, namespace); k.version == version && rec != nil {
				k.blocked = k.blocked || r.known[rolloutKey{workload, version, covKey(rec.Namespace, rec.Name)}] != nil
			}
		}
		for _, key := range knownOf[workload] {
			b := r.known[key]
			var rec *PolicyRecord
			for i := range records {
				if covKey(records[i].Namespace, records[i].Name) == key.policy {
					rec = &records[i]
				}
			}
			// A policy that is gone, or only records now, blocks nothing.
			if rec == nil || rec.Mode == "Monitoring" {
				b.standing = false
			}
			if !b.standing {
				continue
			}
			f := byPolicy[rec.Name]
			// No pod of the new version is left, or they run and nothing was
			// killed in them for a while.
			if len(fresh) == 0 || restarting == 0 && (f == nil || now.Sub(f.last) >= runsFor) {
				b.standing = false
				continue
			}
			b.detail.Mode, b.detail.Restarting, b.detail.Serving = rec.Mode, restarting, serving
			if f != nil {
				b.detail.Stopped = stoppedList(f.stopped)
			}
			if reported[key] {
				d := b.detail
				events = append(events, TetragonEvent{
					Type:       EventRolloutBlocked,
					Function:   EventRolloutBlocked,
					Time:       now.UTC().Format(time.RFC3339Nano),
					Namespace:  namespace,
					Pod:        kind + "/" + name,
					PolicyName: rec.Name,
					Rollout:    &d,
				})
			}
		}
	}
	return events
}

// stoppedList is the programs in the order to show them: the most often
// killed first.
func stoppedList(stopped map[string]int) []StoppedProgram {
	out := make([]StoppedProgram, 0, len(stopped))
	for name, count := range stopped {
		out = append(out, StoppedProgram{name, count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > stoppedListed {
		out = out[:stoppedListed]
	}
	return out
}

// standing is every rollout that is blocked now.
func (r *rollouts) standing() []RolloutBlocked {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []RolloutBlocked{}
	for key, b := range r.known {
		if !b.standing {
			continue
		}
		namespace, _, _ := splitWorkloadKey(key.workload)
		_, policy, _ := strings.Cut(key.policy, "/")
		out = append(out, RolloutBlocked{Policy: policy, Namespace: namespace, RolloutDetail: b.detail})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.PolicyNamespace+"/"+a.Policy < b.PolicyNamespace+"/"+b.Policy
	})
	return out
}

// ── The store's side of it ──────────────────────────────────────────────────

// RecallSecurityEvent takes an event that was stored before Sentinel
// started, which stands for count of them: what was killed in the last
// minutes, and which rollouts were reported.
func (s *Store) RecallSecurityEvent(e TetragonEvent, count int) {
	if e.Rollout == nil && e.Function != EventRolloutBlocked {
		at, err := time.Parse(time.RFC3339Nano, e.Time)
		if err != nil || s.podsClock()().Sub(at) > killsKeptFor {
			return
		}
	}
	s.rollouts.recall(e, count)
}

// RolloutsBlocked is every rollout that is blocked now.
func (s *Store) RolloutsBlocked() []RolloutBlocked { return s.rollouts.standing() }

func (s *Store) blockedByPolicy() map[string][]BlockedWorkload {
	by := map[string][]BlockedWorkload{}
	for _, b := range s.rollouts.standing() {
		key := covKey(b.PolicyNamespace, b.Policy)
		by[key] = append(by[key], BlockedWorkload{Kind: b.Kind, Name: b.Name, Namespace: b.Namespace})
	}
	return by
}

// MarkBlocked gives each policy the workloads it blocks the rollout of.
func (s *Store) MarkBlocked(records []PolicyRecord) {
	by := s.blockedByPolicy()
	for i := range records {
		// The mode as it is now: one just set to Monitoring stops nothing,
		// whatever the last look found.
		if records[i].Mode != "Monitoring" {
			records[i].Blocks = by[covKey(records[i].Namespace, records[i].Name)]
		}
	}
}

// WithBlocked is the counts, each with the workloads its policy blocks the
// rollout of, as a list of its own: the counts are everybody's.
func (s *Store) WithBlocked(counts []PodCount) []PodCount {
	by := s.blockedByPolicy()
	out := make([]PodCount, len(counts))
	for i, c := range counts {
		c.Blocks = by[covKey(c.Namespace, c.Name)]
		out[i] = c
	}
	return out
}
