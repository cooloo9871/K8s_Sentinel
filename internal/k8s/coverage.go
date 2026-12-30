package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// A workload that loses its protection: a policy selected its pods, and now
// pods of it run that the policy is not for. A new version with other labels,
// a renamed container, a relabelled pod, a policy changed from outside
// Sentinel. Nothing else in the cluster says so: the pods run, the policy is
// loaded, and nothing is blocked or recorded any more.
//
// Sentinel remembers which workloads each policy has selected (coverage.json
// in the data folder) and looks every time the pods are read. It goes by what
// is seen running outside the policy, never by a number going to zero: a
// workload with no pod has lost nothing.

const (
	// lossAfter is for how long pods must be seen outside a policy before
	// that is said. Labels changed in two steps, and a policy deleted and
	// made again, are over before it.
	lossAfter = 30 * time.Second
	// meantFor is for how long at least a change somebody made on purpose
	// keeps a policy and a workload from being reported: a change made
	// through a temporary policy is in the cluster only after a while.
	meantFor = 10 * time.Minute
	// meantAtMost is when that ends whatever the pods look like.
	meantAtMost = 24 * time.Hour
	// existsEvery is how often a workload with no pod, and nothing else in
	// the reading of the pods to show it is there, is looked up.
	existsEvery = 10 * time.Minute
	// existsAtATime is how many such are looked up after one reading.
	existsAtATime = 20
)

// What is remembered at most: for one policy, and in all. A workload past
// either is not remembered, and so never reported.
var (
	maxWorkloadsOfPolicy = 5000
	maxWorkloadsInAll    = 30000
)

// LostWorkload is a workload a policy no longer selects all the running pods
// of.
type LostWorkload struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	// The running pods of it the policy is not for, and all that run.
	NotSelected int `json:"notSelected"`
	Of          int `json:"of"`
	// When that was first seen.
	Since string `json:"since,omitempty"`
}

// ProtectionLost is one such, with the policy: what the list of them answers
// with.
type ProtectionLost struct {
	Policy          string `json:"policy"`
	PolicyNamespace string `json:"policyNamespace,omitempty"`
	LostWorkload
}

// LostDetail is what a Protection lost event says beyond the fields every
// security event has. The event's namespace is the workload's, its pod is
// "Kind/name" of the workload, and its policy the policy.
type LostDetail struct {
	Kind            string `json:"kind"`
	Name            string `json:"name"`
	PolicyNamespace string `json:"policyNamespace,omitempty"`
	// The policy's mode: what was lost is blocking, or the record.
	Mode        string `json:"mode"`
	NotSelected int    `json:"notSelected"`
	Of          int    `json:"of"`
	// What the policy asks for, and what one of the pods carries.
	Selector  string `json:"selector,omitempty"`
	PodLabels string `json:"podLabels,omitempty"`
	// The containers of that pod. A policy that names containers is not for
	// the others, and never was: that is no loss, and is only listed.
	Containers []string `json:"containers,omitempty"`
	Since      string   `json:"since"`
	// The policy is not in the cluster any more, and nobody deleted it in
	// Sentinel.
	PolicyGone bool `json:"policyGone,omitempty"`
}

// EventProtectionLost is the type, and the function, of the security event.
const EventProtectionLost = "protection-lost"

// covLoss is a loss that was reported and still stands.
type covLoss struct {
	Since    time.Time `json:"since"`
	Reported time.Time `json:"reported"`
	// As last seen: written with the rest, and not a reason to write.
	NotSelected int `json:"notSelected"`
	Of          int `json:"of"`
}

// covOfPolicy is what is remembered of one policy.
type covOfPolicy struct {
	// "Protect", "Monitoring" or "Mixed", as last seen: what to say of a
	// policy that is gone.
	Mode string `json:"mode,omitempty"`
	// "namespace/Kind/name" of every workload it has selected.
	Workloads map[string]struct{} `json:"-"`
	Lost      map[string]*covLoss `json:"lost,omitempty"`
	// Changes somebody made on purpose: a workload the policy was to stop
	// selecting, or was dismissed for, and when.
	Meant map[string]time.Time `json:"meant,omitempty"`
	// Somebody deleted it in Sentinel, and when.
	Deleted *time.Time `json:"deleted,omitempty"`

	// Seen since: pods of a workload outside the policy, and the policy not
	// in the cluster. Not kept across a restart: seen again, it starts again.
	seen map[string]time.Time
	gone time.Time
}

type covFile struct {
	Policies map[string]*covFilePolicy `json:"policies"`
}

type covFilePolicy struct {
	covOfPolicy
	Workloads []string `json:"workloads,omitempty"`
}

// coverage is that memory. The zero value remembers nothing yet and is
// written nowhere.
type coverage struct {
	mu       sync.Mutex
	path     string
	policies map[string]*covOfPolicy
	// How many workloads are remembered in all.
	held int
	// The file was not there: what Deployments ran before is read once.
	fresh bool
	// When a workload with no pod was last looked up.
	looked  map[string]time.Time
	dirty   bool
	saveErr string
	full    bool
}

func covKey(namespace, name string) string { return namespace + "/" + name }

func workloadKey(namespace string, w Workload) string {
	return namespace + "/" + w.Kind + "/" + w.Name
}

func splitWorkloadKey(key string) (namespace, kind, name string) {
	parts := strings.SplitN(key, "/", 3)
	if len(parts) != 3 {
		return "", "", key
	}
	return parts[0], parts[1], parts[2]
}

// load reads the file. One that is not there, or cannot be read, leaves the
// memory to be filled by what is selected now.
func (c *coverage) load(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.path = path
	c.policies = map[string]*covOfPolicy{}
	c.held = 0
	c.fresh = true
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var f covFile
	if err := json.Unmarshal(data, &f); err != nil {
		log.Printf("coverage: %s cannot be read and is started again: %v", path, err)
		return
	}
	c.fresh = false
	for key, fp := range f.Policies {
		if fp == nil {
			continue
		}
		p := fp.covOfPolicy
		p.Workloads = make(map[string]struct{}, len(fp.Workloads))
		for _, w := range fp.Workloads {
			if c.held >= maxWorkloadsInAll || len(p.Workloads) >= maxWorkloadsOfPolicy {
				break
			}
			p.Workloads[w] = struct{}{}
			c.held++
		}
		for w := range p.Lost {
			if _, ok := p.Workloads[w]; !ok || p.Lost[w] == nil {
				delete(p.Lost, w)
			}
		}
		c.policies[key] = &p
	}
}

// save writes the file when what it holds changed. The caller holds c.mu.
func (c *coverage) save() {
	if c.path == "" || !c.dirty {
		return
	}
	f := covFile{Policies: make(map[string]*covFilePolicy, len(c.policies))}
	for key, p := range c.policies {
		fp := &covFilePolicy{covOfPolicy: *p, Workloads: make([]string, 0, len(p.Workloads))}
		for w := range p.Workloads {
			fp.Workloads = append(fp.Workloads, w)
		}
		sort.Strings(fp.Workloads)
		f.Policies[key] = fp
	}
	data, err := json.Marshal(f)
	if err == nil {
		tmp := c.path + ".tmp"
		if err = os.WriteFile(tmp, data, 0600); err == nil {
			err = os.Rename(tmp, c.path)
		}
	}
	if err != nil {
		if err.Error() != c.saveErr {
			c.saveErr = err.Error()
			log.Printf("coverage: what the policies selected is not written, and will be when this is over: %v", err)
		}
		return
	}
	c.saveErr = ""
	c.dirty = false
}

func (c *coverage) policy(key string) *covOfPolicy {
	if c.policies == nil {
		c.policies = map[string]*covOfPolicy{}
	}
	p := c.policies[key]
	if p == nil {
		p = &covOfPolicy{Workloads: map[string]struct{}{}}
		c.policies[key] = p
		c.dirty = true
	}
	return p
}

// remember keeps a workload for a policy, while there is room.
func (c *coverage) remember(p *covOfPolicy, w string) bool {
	if _, ok := p.Workloads[w]; ok {
		return true
	}
	if c.held >= maxWorkloadsInAll || len(p.Workloads) >= maxWorkloadsOfPolicy {
		if !c.full {
			c.full = true
			log.Printf("coverage: more workloads are selected than are remembered (%d for one policy, %d in all); a loss of the others is not reported", maxWorkloadsOfPolicy, maxWorkloadsInAll)
		}
		return false
	}
	p.Workloads[w] = struct{}{}
	c.held++
	c.dirty = true
	return true
}

func (c *coverage) forget(p *covOfPolicy, w string) {
	if _, ok := p.Workloads[w]; ok {
		delete(p.Workloads, w)
		c.held--
		c.dirty = true
	}
	if _, ok := p.Lost[w]; ok {
		delete(p.Lost, w)
		c.dirty = true
	}
	delete(p.seen, w)
}

func (c *coverage) drop(key string) {
	if p := c.policies[key]; p != nil {
		c.held -= len(p.Workloads)
		delete(c.policies, key)
		c.dirty = true
	}
}

// covers reports whether the policy is for the pod as the pod is made: by
// its namespace, labels and node, and for a container it has, running or
// not. A pod whose container keeps stopping has lost nothing.
func (p podSelection) covers(pod *PodInfo, nodeLabels map[string]map[string]string) bool {
	if !p.forPod(pod, nodeLabels) {
		return false
	}
	byRepo := false
	if p.containers != nil {
		for _, rule := range *p.containers {
			byRepo = byRepo || rule.key == "repo"
		}
	}
	for i := range pod.Containers {
		c := &pod.Containers[i]
		// Where an image is from is known once its container has started.
		if p.forContainer(c) || byRepo && !c.Running {
			return true
		}
	}
	return false
}

func (pod *PodInfo) running() bool {
	for i := range pod.Containers {
		if pod.Containers[i].Running {
			return true
		}
	}
	return false
}

// workloadKeys is workloadKey of every pod, in the order of the pods.
func (snap *podSnapshot) workloadKeys() []string {
	snap.keysOnce.Do(func() {
		snap.keys = make([]string, len(snap.pods))
		for i := range snap.pods {
			snap.keys[i] = workloadKey(snap.pods[i].Namespace, snap.pods[i].Workload)
		}
	})
	return snap.keys
}

// keysWithin is workloadKeys of the pods within gives.
func (snap *podSnapshot) keysWithin(namespace string) []string {
	keys := snap.workloadKeys()
	if namespace == "" {
		return keys
	}
	from, ok := snap.start[namespace]
	if !ok {
		return nil
	}
	return keys[from : from+len(snap.within(namespace))]
}

// covTally is the pods of one workload, as one policy sees them.
type covTally struct {
	// Pods the policy is for, and the running ones among all and among
	// those it is not for.
	covered, running, uncovered int
	// One of the latter.
	outside *PodInfo
}

// tally counts the pods of the workloads a policy is for or remembers.
func (snap *podSnapshot) tally(sel podSelection, nodeLabels map[string]map[string]string, remembered map[string]struct{}) map[string]*covTally {
	out := map[string]*covTally{}
	pods, keys := snap.within(sel.namespace), snap.keysWithin(sel.namespace)
	count := func(only map[string]*covTally) {
		for i := range pods {
			pod := &pods[i]
			covered := sel.covers(pod, nodeLabels)
			t := out[keys[i]]
			if only != nil {
				// The second time round: the pods the policy is not for, of
				// workloads it turned out to be for.
				if covered || t == nil {
					continue
				}
				if _, was := remembered[keys[i]]; was {
					continue
				}
			} else if !covered {
				if _, was := remembered[keys[i]]; !was {
					continue
				}
			}
			if t == nil {
				t = &covTally{}
				out[keys[i]] = t
			}
			if covered {
				t.covered++
			}
			if pod.running() {
				t.running++
				if !covered {
					t.uncovered++
					if t.outside == nil {
						t.outside = pod
					}
				}
			}
		}
	}
	count(nil)
	for w := range out {
		if _, was := remembered[w]; !was {
			count(out)
			break
		}
	}
	return out
}

// look is one look at the cluster: what each policy selects is remembered,
// and what a policy remembers and is no longer for, while it runs, is a loss.
// It returns the events of the losses that are reported now. exists says of a
// workload with no pod whether it is there, and whether that could be told.
func (c *coverage) look(now time.Time, snap *podSnapshot, records []PolicyRecord, exists func(workload string) (found, known bool)) []TetragonEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.save()
	var events []TetragonEvent
	here := make(map[string]bool, len(records))
	asked := 0
	for i := range records {
		r := &records[i]
		key := covKey(r.Namespace, r.Name)
		here[key] = true
		p := c.policy(key)
		if p.Mode != r.Mode {
			p.Mode, c.dirty = r.Mode, true
		}
		p.gone = time.Time{}
		if p.Deleted != nil && now.Sub(*p.Deleted) > meantAtMost {
			p.Deleted, c.dirty = nil, true
		}
		sel := r.selection
		nodeLabels, err := snap.nodeLabelsFor(sel)
		if err != nil {
			// Nothing is concluded from nodes that could not be read.
			continue
		}
		tallies := snap.tally(sel, nodeLabels, p.Workloads)
		for w, t := range tallies {
			if t.covered > 0 {
				c.remember(p, w)
			}
		}
		for w := range p.Workloads {
			t := tallies[w]
			meant, isMeant := p.Meant[w]
			if t == nil {
				// No pod of it: nothing runs unprotected. Scaled to nothing
				// it is still remembered; deleted, it is not. A loss of it
				// is not shown while nothing runs, and is the same loss when
				// its pods are back outside the policy: a CronJob is not
				// reported at each of its runs.
				if loss := p.Lost[w]; loss != nil {
					loss.NotSelected, loss.Of = 0, 0
				}
				if c.isThere(now, snap, w, exists, &asked) {
					continue
				}
				c.forget(p, w)
				continue
			}
			partly := t.uncovered > 0 && t.covered > 0
			if isMeant && (now.Sub(meant) > meantAtMost || now.Sub(meant) > meantFor && !partly) {
				delete(p.Meant, w)
				isMeant, c.dirty = false, true
			}
			if t.running == 0 {
				// Pods of it, and none running: a Job that is over, pods
				// that are starting. As with no pod.
				if loss := p.Lost[w]; loss != nil {
					loss.NotSelected, loss.Of = 0, 0
				}
				continue
			}
			if t.uncovered == 0 {
				delete(p.seen, w)
				if _, ok := p.Lost[w]; ok {
					delete(p.Lost, w)
					c.dirty = true
				}
				continue
			}
			if isMeant {
				// As somebody meant it to be, or on its way there.
				if t.covered == 0 {
					c.forget(p, w)
				}
				continue
			}
			if loss := p.Lost[w]; loss != nil {
				loss.NotSelected, loss.Of = t.uncovered, t.running
				continue
			}
			if p.seen == nil {
				p.seen = map[string]time.Time{}
			}
			since, was := p.seen[w]
			if !was {
				p.seen[w] = now
				continue
			}
			if now.Sub(since) < lossAfter {
				continue
			}
			delete(p.seen, w)
			if p.Lost == nil {
				p.Lost = map[string]*covLoss{}
			}
			p.Lost[w] = &covLoss{Since: since, Reported: now, NotSelected: t.uncovered, Of: t.running}
			c.dirty = true
			events = append(events, lostEvent(now, r, w, t, since))
		}
	}
	// Policies that are not there any more.
	var running map[string]int
	for key, p := range c.policies {
		if here[key] {
			continue
		}
		if p.Deleted != nil || len(p.Workloads) == 0 {
			c.drop(key)
			continue
		}
		if p.gone.IsZero() {
			p.gone = now
			continue
		}
		if now.Sub(p.gone) < lossAfter {
			continue
		}
		if running == nil {
			running = map[string]int{}
			keys := snap.workloadKeys()
			for i := range snap.pods {
				if snap.pods[i].running() {
					running[keys[i]]++
				}
			}
		}
		namespace, name, _ := strings.Cut(key, "/")
		gone := PolicyRecord{Namespace: namespace, Name: name, Mode: p.Mode}
		for w := range p.Workloads {
			if n := running[w]; n > 0 {
				e := lostEvent(now, &gone, w, &covTally{running: n, uncovered: n}, p.gone)
				e.Lost.PolicyGone = true
				events = append(events, e)
			}
		}
		c.drop(key)
	}
	for w, at := range c.looked {
		if now.Sub(at) > 2*existsEvery {
			delete(c.looked, w)
		}
	}
	sort.Slice(events, func(i, j int) bool { return events[i].Pod+events[i].PolicyName < events[j].Pod+events[j].PolicyName })
	return events
}

// isThere reports whether a workload with no pod is still in the cluster.
// What cannot be told is taken as there.
func (c *coverage) isThere(now time.Time, snap *podSnapshot, w string, exists func(string) (bool, bool), asked *int) bool {
	_, kind, _ := splitWorkloadKey(w)
	if kind == "Pod" {
		return false
	}
	if snap.tops[w] {
		return true
	}
	if at, ok := c.looked[w]; ok && now.Sub(at) < existsEvery {
		return true
	}
	if exists == nil || *asked >= existsAtATime {
		return true
	}
	*asked++
	if c.looked == nil {
		c.looked = map[string]time.Time{}
	}
	c.looked[w] = now
	found, known := exists(w)
	if !known {
		// The cluster is not answering: no more is asked in this look, which
		// the list of policies waits for.
		*asked = existsAtATime
		return true
	}
	if !found {
		delete(c.looked, w)
		return false
	}
	return true
}

// controllerLabels are the labels a controller gives each of its pods.
var controllerLabels = map[string]bool{
	"pod-template-hash": true, "controller-revision-hash": true, "pod-template-generation": true,
	"statefulset.kubernetes.io/pod-name": true, "apps.kubernetes.io/pod-index": true,
	"batch.kubernetes.io/controller-uid": true, "batch.kubernetes.io/job-name": true,
	"controller-uid": true, "job-name": true,
}

// lostEvent is the security event of a loss.
func lostEvent(now time.Time, r *PolicyRecord, workload string, t *covTally, since time.Time) TetragonEvent {
	namespace, kind, name := splitWorkloadKey(workload)
	d := &LostDetail{
		Kind: kind, Name: name, PolicyNamespace: r.Namespace, Mode: r.Mode,
		NotSelected: t.uncovered, Of: t.running,
		Selector: r.selection.String(),
		Since:    since.UTC().Format(time.RFC3339),
	}
	if pod := t.outside; pod != nil {
		labels := make([]string, 0, len(pod.Labels))
		for k, v := range pod.Labels {
			// What its controller gave it says nothing of why, unless the
			// policy asks for it.
			if controllerLabels[k] && !strings.Contains(d.Selector, k) {
				continue
			}
			labels = append(labels, k+"="+v)
		}
		sort.Strings(labels)
		d.PodLabels = strings.Join(labels, ", ")
		if r.selection.containers != nil && len(*r.selection.containers) > 0 {
			for i := range pod.Containers {
				d.Containers = append(d.Containers, pod.Containers[i].Name)
			}
		}
	}
	return TetragonEvent{
		Type:       EventProtectionLost,
		Function:   EventProtectionLost,
		Time:       now.UTC().Format(time.RFC3339Nano),
		Namespace:  namespace,
		Pod:        kind + "/" + name,
		PolicyName: r.Name,
		Lost:       d,
	}
}

// String is the selection as somebody would write it: "app=web, tier in (a,
// b); container name=app".
func (p podSelection) String() string {
	write := func(rules *labelRules) string {
		if rules == nil {
			return ""
		}
		parts := make([]string, 0, len(*rules))
		for _, r := range *rules {
			switch r.op {
			case metav1.LabelSelectorOpIn:
				if len(r.values) == 1 {
					parts = append(parts, r.key+"="+r.values[0])
				} else {
					parts = append(parts, r.key+" in ("+strings.Join(r.values, ", ")+")")
				}
			case metav1.LabelSelectorOpNotIn:
				parts = append(parts, r.key+" not in ("+strings.Join(r.values, ", ")+")")
			case metav1.LabelSelectorOpExists:
				parts = append(parts, r.key)
			case metav1.LabelSelectorOpDoesNotExist:
				parts = append(parts, "!"+r.key)
			}
		}
		sort.Strings(parts)
		return strings.Join(parts, ", ")
	}
	out := write(p.pods)
	if c := write(p.containers); c != "" {
		if out != "" {
			out += "; "
		}
		out += "container " + c
	}
	if n := write(p.nodes); n != "" {
		if out != "" {
			out += "; "
		}
		out += "node " + n
	}
	return out
}

// lost is the losses that stand, of every policy.
func (c *coverage) lost() []ProtectionLost {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []ProtectionLost
	for key, p := range c.policies {
		policyNamespace, policy, _ := strings.Cut(key, "/")
		for w, loss := range p.Lost {
			if loss.Of == 0 {
				// Nothing of it runs now.
				continue
			}
			namespace, kind, name := splitWorkloadKey(w)
			out = append(out, ProtectionLost{Policy: policy, PolicyNamespace: policyNamespace, LostWorkload: LostWorkload{
				Kind: kind, Name: name, Namespace: namespace,
				NotSelected: loss.NotSelected, Of: loss.Of, Since: loss.Since.UTC().Format(time.RFC3339),
			}})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Since != b.Since {
			return a.Since > b.Since
		}
		return a.PolicyNamespace+"/"+a.Policy+"/"+a.Namespace+a.Kind+a.Name < b.PolicyNamespace+"/"+b.Policy+"/"+b.Namespace+b.Kind+b.Name
	})
	return out
}

// dismiss forgets that a policy selected a workload, and says whether a loss
// of it stood. A policy that still selects some of its pods is not reported
// for it again while that lasts.
func (c *coverage) dismiss(now time.Time, policy, workload string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.save()
	p := c.policies[policy]
	if p == nil || p.Lost[workload] == nil {
		return false
	}
	c.forget(p, workload)
	c.mean(p, workload, now)
	return true
}

func (c *coverage) mean(p *covOfPolicy, workload string, now time.Time) {
	if p.Meant == nil {
		p.Meant = map[string]time.Time{}
	}
	p.Meant[workload] = now
	delete(p.seen, workload)
	if _, ok := p.Lost[workload]; ok {
		delete(p.Lost, workload)
	}
	c.dirty = true
}

// meantToStop is told that somebody changed a policy in Sentinel so that it
// stops selecting these workloads: that is not reported.
func (c *coverage) meantToStop(now time.Time, policy string, workloads []string) {
	if len(workloads) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.save()
	p := c.policy(policy)
	for _, w := range workloads {
		c.mean(p, w, now)
	}
}

// meantToDelete is told that somebody deletes a policy in Sentinel.
func (c *coverage) meantToDelete(now time.Time, policy string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.save()
	if p := c.policies[policy]; p != nil {
		p.Deleted, p.Lost, p.seen = &now, nil, nil
		c.dirty = true
	}
}

// ── The store's side of it ──────────────────────────────────────────────────

// StartCoverage reads what the policies selected from path, and from then on
// looks at every reading of the pods, until ctx ends. What it finds lost is
// queued as a security event.
func (s *Store) StartCoverage(ctx context.Context, path string) {
	s.coverage.load(path)
	go func() {
		for {
			// With the next reading of the pods, which this asks for when
			// nobody else has.
			wait := time.Until(s.podsExpire()) + 100*time.Millisecond
			if wait < time.Second {
				wait = time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			s.lookAtCoverage(ctx)
		}
	}()
}

// LookAtCoverageForTest is one look at the given time, with the pods read
// again. Test-only: the loop of StartCoverage goes by the clock.
func (s *Store) LookAtCoverageForTest(ctx context.Context, now time.Time) {
	s.podsNow = func() time.Time { return now }
	s.lookAtCoverage(ctx)
}

func (s *Store) podsExpire() time.Time {
	c := &s.podsRead
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.expiry
}

// lookAtCoverage is one look. Nothing is concluded from pods or policies that
// could not be read: the look is left out.
func (s *Store) lookAtCoverage(ctx context.Context) {
	snap, err := s.pods(ctx)
	if err != nil {
		return
	}
	records, err := s.List(ctx)
	if err != nil {
		return
	}
	c := &s.coverage
	c.mu.Lock()
	fresh := c.fresh
	c.mu.Unlock()
	if fresh {
		// No memory: a Deployment whose version before this one a policy
		// was for is remembered for it. Its pods of now are then looked at
		// like any others.
		before, err := s.versionsBefore(ctx)
		if err != nil {
			return
		}
		c.mu.Lock()
		for i := range records {
			r := &records[i]
			p := c.policy(covKey(r.Namespace, r.Name))
			for w, pod := range before {
				if r.selection.covers(pod, nil) {
					c.remember(p, w)
				}
			}
		}
		c.fresh = false
		c.mu.Unlock()
	}
	// All the lookups of one look have five seconds between them.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, e := range c.look(s.podsClock()(), snap, records, func(w string) (bool, bool) { return s.workloadExists(ctx, w) }) {
		s.QueueSecurityEvent(e)
	}
}

// versionsBefore is, for each Deployment that has had more than one version,
// a pod as the version before the present one made them: its labels and the
// names of its containers.
func (s *Store) versionsBefore(ctx context.Context) (map[string]*PodInfo, error) {
	type version struct {
		revision int
		pod      *PodInfo
	}
	last := map[string][2]version{} // the present one, and the one before
	err := eachListed(ctx, s.typed.AppsV1().RESTClient(), "replicasets", func(rs *appsv1.ReplicaSet) {
		ref := metav1.GetControllerOf(rs)
		if ref == nil || ref.Kind != "Deployment" {
			return
		}
		revision, err := strconv.Atoi(rs.Annotations["deployment.kubernetes.io/revision"])
		if err != nil {
			return
		}
		pod := &PodInfo{Namespace: rs.Namespace, Labels: rs.Spec.Template.Labels}
		for _, c := range rs.Spec.Template.Spec.InitContainers {
			pod.Containers = append(pod.Containers, PodContainer{Name: c.Name})
		}
		for _, c := range rs.Spec.Template.Spec.Containers {
			pod.Containers = append(pod.Containers, PodContainer{Name: c.Name})
		}
		key := workloadKey(rs.Namespace, Workload{Kind: "Deployment", Name: ref.Name})
		two := last[key]
		switch v := (version{revision, pod}); {
		case two[0].pod == nil || revision > two[0].revision:
			two[0], two[1] = v, two[0]
		case two[1].pod == nil || revision > two[1].revision:
			two[1] = v
		}
		last[key] = two
	})
	if err != nil {
		return nil, err
	}
	out := map[string]*PodInfo{}
	for key, two := range last {
		if two[1].pod != nil {
			out[key] = two[1].pod
		}
	}
	return out, nil
}

// workloadExists looks a workload up. known is false for a kind that is not
// looked up, and when the cluster did not say.
func (s *Store) workloadExists(ctx context.Context, workload string) (found, known bool) {
	if s.typed == nil {
		return false, false
	}
	namespace, kind, name := splitWorkloadKey(workload)
	var err error
	switch kind {
	case "Deployment":
		_, err = s.typed.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{ResourceVersion: fromCache.ResourceVersion})
	case "StatefulSet":
		_, err = s.typed.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{ResourceVersion: fromCache.ResourceVersion})
	case "DaemonSet":
		_, err = s.typed.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{ResourceVersion: fromCache.ResourceVersion})
	case "ReplicaSet":
		_, err = s.typed.AppsV1().ReplicaSets(namespace).Get(ctx, name, metav1.GetOptions{ResourceVersion: fromCache.ResourceVersion})
	case "CronJob":
		// Sentinel may read Jobs and not CronJobs: one that has no Job now
		// is taken as gone.
		return false, true
	case "Job":
		_, err = s.typed.BatchV1().Jobs(namespace).Get(ctx, name, metav1.GetOptions{ResourceVersion: fromCache.ResourceVersion})
	default:
		// What Sentinel cannot look up is forgotten once it has no pod.
		return false, true
	}
	if err == nil {
		return true, true
	}
	return false, apierrors.IsNotFound(err)
}

// MarkLost gives each policy the workloads it no longer selects.
func (s *Store) MarkLost(records []PolicyRecord) {
	by := s.lostByPolicy()
	for i := range records {
		records[i].Lost = by[covKey(records[i].Namespace, records[i].Name)]
	}
}

// WithLost is the counts, each with the workloads its policy no longer
// selects, as a list of its own: the counts are everybody's.
func (s *Store) WithLost(counts []PodCount) []PodCount {
	by := s.lostByPolicy()
	out := make([]PodCount, len(counts))
	for i, c := range counts {
		c.Lost = by[covKey(c.Namespace, c.Name)]
		out[i] = c
	}
	return out
}

// LostOf is the workloads the policy no longer selects.
func (s *Store) LostOf(namespace, name string) []LostWorkload {
	return s.lostByPolicy()[covKey(namespace, name)]
}

func (s *Store) lostByPolicy() map[string][]LostWorkload {
	by := map[string][]LostWorkload{}
	for _, l := range s.coverage.lost() {
		key := covKey(l.PolicyNamespace, l.Policy)
		by[key] = append(by[key], l.LostWorkload)
	}
	return by
}

// ProtectionLost is every loss that stands.
func (s *Store) ProtectionLost() []ProtectionLost {
	if lost := s.coverage.lost(); lost != nil {
		return lost
	}
	return []ProtectionLost{}
}

// DismissProtectionLost makes Sentinel forget that the policy selected the
// workload. It reports whether a loss of it stood.
func (s *Store) DismissProtectionLost(policyNamespace, policy string, workload LostWorkload) bool {
	return s.coverage.dismiss(s.podsClock()(), covKey(policyNamespace, policy),
		workloadKey(workload.Namespace, Workload{Kind: workload.Kind, Name: workload.Name}))
}

// StopsSelecting is the workloads a policy selects now and would not select
// all the running pods of with this spec (as JSON): what somebody saving it
// is asked about first. NotSelected is how many pods it would stop selecting.
func (s *Store) StopsSelecting(ctx context.Context, namespace, name string, spec []byte) ([]LostWorkload, error) {
	after, err := podSelectionOf(namespace, spec)
	if err != nil {
		// Tetragon will not load it: the save says so itself.
		return nil, nil
	}
	ri := s.client.Resource(tracingPolicyGVR).Namespace("")
	if namespace != "" {
		ri = s.client.Resource(tracingPolicyNamespacedGVR).Namespace(namespace)
	}
	item, err := ri.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	before := selectionOf(item)
	snap, err := s.pods(ctx)
	if err != nil {
		return nil, err
	}
	nodesBefore, err := snap.nodeLabelsFor(before)
	if err != nil {
		return nil, err
	}
	nodesAfter, err := snap.nodeLabelsFor(after)
	if err != nil {
		return nil, err
	}
	at := map[string]*LostWorkload{}
	pods, keys := snap.within(namespace), snap.keysWithin(namespace)
	for i := range pods {
		pod := &pods[i]
		if !pod.running() || !before.covers(pod, nodesBefore) {
			continue
		}
		l := at[keys[i]]
		if l == nil {
			l = &LostWorkload{Kind: pod.Workload.Kind, Name: pod.Workload.Name, Namespace: pod.Namespace}
			at[keys[i]] = l
		}
		l.Of++
		if !after.covers(pod, nodesAfter) {
			l.NotSelected++
		}
	}
	out := []LostWorkload{}
	for _, l := range at {
		if l.NotSelected > 0 {
			out = append(out, *l)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Namespace+"/"+out[i].Kind+"/"+out[i].Name < out[j].Namespace+"/"+out[j].Kind+"/"+out[j].Name
	})
	return out, nil
}

// MeantToStopSelecting is told that the policy is being changed in Sentinel
// and stops selecting these workloads.
func (s *Store) MeantToStopSelecting(namespace, name string, workloads []LostWorkload) {
	keys := make([]string, len(workloads))
	for i, w := range workloads {
		keys[i] = workloadKey(w.Namespace, Workload{Kind: w.Kind, Name: w.Name})
	}
	s.coverage.meantToStop(s.podsClock()(), covKey(namespace, name), keys)
}

// MeantToDelete is told that the policy is being deleted in Sentinel.
func (s *Store) MeantToDelete(namespace, name string) {
	s.coverage.meantToDelete(s.podsClock()(), covKey(namespace, name))
}

// SpecOf is the spec of a Tracing Policy manifest, as JSON.
func SpecOf(manifest map[string]any) []byte {
	spec, _ := json.Marshal(manifest["spec"])
	return spec
}

func (w LostWorkload) String() string {
	return fmt.Sprintf("%s %s/%s", w.Kind, w.Namespace, w.Name)
}
