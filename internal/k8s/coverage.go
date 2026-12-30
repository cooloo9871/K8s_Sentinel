package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// A workload that loses its protection: a policy selected pods of it, and now
// they run, or what took their place runs, and the policy is not for them. A
// new version with other labels, a renamed container, a relabelled pod, a
// policy changed from outside Sentinel. Nothing else in the cluster says so:
// the pods run, the policy is loaded, and nothing is blocked or recorded any
// more.
//
// A loss is that something which was selected no longer is. It is not that
// something of the workload is not selected: a policy for the pods with one
// role, on one node or of one track selects part of a workload as it was
// written to, and that is never reported. So there are two ways to lose:
//
//   - a pod the policy selected is still there and no longer selected;
//   - a version of a workload the policy selected has no pod the policy is
//     for, as the pods are made (wherever they run). Not of a workload in
//     which the policy tells pods of one version apart: there it goes by
//     something no version carries.
//
// Sentinel remembers which workloads each policy has selected, and which of
// them in part (coverage.json in the data folder), and looks every time the
// pods are read. It goes by what is seen outside the policy, never by a
// number going to zero: a workload with no pod has lost nothing.

const (
	// lossAfter is for how long pods must be seen outside a policy before
	// that is said. Labels changed in two steps, and a policy deleted and
	// made again, are over before it.
	lossAfter = 30 * time.Second
	// existsEvery is how often a workload with no pod, and nothing else in
	// the reading of the pods to show it is there, is looked up.
	existsEvery = 10 * time.Minute
	// existsAtATime is how many such are looked up after one reading.
	existsAtATime = 20
	// lostListed is how many workloads one event names.
	lostListed = 100
)

// What is remembered at most: for one policy, and in all. A workload past
// either is not remembered, and so never reported.
var (
	maxWorkloadsOfPolicy = 5000
	maxWorkloadsInAll    = 30000
)

// LostWorkload is a workload a policy no longer selects pods of.
type LostWorkload struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	// The pods of it the policy lost, and all there are.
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
	Kind            string `json:"kind,omitempty"`
	Name            string `json:"name,omitempty"`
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
	// A policy that lost several workloads of one namespace at once says so
	// in one event: how many, and which (the first lostListed). The event's
	// pod is then "N workloads".
	Count     int            `json:"count,omitempty"`
	Workloads []LostWorkload `json:"workloads,omitempty"`
	// "namespace/Kind/name" of those somebody dismissed since.
	Dismissed []string `json:"dismissed,omitempty"`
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
	// The pods (UID) the policy selected and no longer does.
	Pods []string `json:"pods,omitempty"`

	// Taken from a stored event after the memory was lost: which pods is not
	// known, and those found outside the policy are taken for them.
	recalled bool
}

// covOfPolicy is what is remembered of one policy.
type covOfPolicy struct {
	// "Protect", "Monitoring" or "Mixed", as last seen: what to say of a
	// policy that is gone.
	Mode string `json:"mode,omitempty"`
	// "namespace/Kind/name" of every workload it has selected, and of those
	// of them it selects in part: it told pods of one version apart, or
	// somebody answered that the part it lost was meant to go.
	Workloads map[string]struct{} `json:"-"`
	Partly    map[string]struct{} `json:"-"`
	// By workload, as it is now: a pod that left its workload is one itself.
	Lost map[string]*covLoss `json:"lost,omitempty"`

	// Not kept across a restart, and started again after one: since when
	// pods of a workload are seen lost, since when the policy is not in the
	// cluster, the pods (UID) it selected at the last look with those it lost
	// since, since when it is for every pod of a workload it selected in
	// part, and which object Sentinel last wrote it as, at which generation.
	seen map[string]time.Time
	// When a loss of a workload began that was found at a start without
	// memory: when its present version was made.
	from  map[string]time.Time
	whole map[string]time.Time
	gone  time.Time
	sel   map[string]struct{}
	genOf string
	gen   int64
}

type covFile struct {
	Policies map[string]*covFilePolicy `json:"policies"`
}

type covFilePolicy struct {
	covOfPolicy
	Workloads []string `json:"workloads,omitempty"`
	Partly    []string `json:"partly,omitempty"`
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
	// A look was made since the start.
	started bool
	// Policies deleted in Sentinel (their UID), until a look no longer lists
	// them: one that read the policies just before is not taken in by it.
	deleted map[string]string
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
// memory to be filled by what is selected now, and by the losses the stored
// events tell of (recalled, the latest first): those stand without being
// reported again, as far as they are still found.
func (c *coverage) load(path string, recalled []ProtectionLost) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.path = path
	c.policies = map[string]*covOfPolicy{}
	c.held = 0
	c.fresh = true
	data, err := os.ReadFile(path)
	var f covFile
	if err == nil {
		if err = json.Unmarshal(data, &f); err != nil {
			log.Printf("coverage: %s cannot be read and is started again: %v", path, err)
		}
	}
	if err != nil {
		for _, l := range recalled {
			p := c.policy(covKey(l.PolicyNamespace, l.Policy))
			w := workloadKey(l.Namespace, Workload{Kind: l.Kind, Name: l.Name})
			if p.Lost[w] != nil || !c.remember(p, w) {
				continue
			}
			since, _ := time.Parse(time.RFC3339, l.Since)
			if p.Lost == nil {
				p.Lost = map[string]*covLoss{}
			}
			p.Lost[w] = &covLoss{Since: since, Reported: since, recalled: true}
		}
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
		p.Partly = map[string]struct{}{}
		for _, w := range fp.Partly {
			if _, ok := p.Workloads[w]; ok {
				p.Partly[w] = struct{}{}
			}
		}
		p.sel = map[string]struct{}{}
		for w, loss := range p.Lost {
			if loss == nil {
				delete(p.Lost, w)
				continue
			}
			for _, uid := range loss.Pods {
				p.sel[uid] = struct{}{}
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
		for w := range p.Partly {
			fp.Partly = append(fp.Partly, w)
		}
		sort.Strings(fp.Workloads)
		sort.Strings(fp.Partly)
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
		p = &covOfPolicy{Workloads: map[string]struct{}{}, Partly: map[string]struct{}{}, sel: map[string]struct{}{}}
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
		delete(p.Partly, w)
		c.held--
		c.dirty = true
	}
	if _, ok := p.Lost[w]; ok {
		delete(p.Lost, w)
		c.dirty = true
	}
	delete(p.seen, w)
	delete(p.whole, w)
}

// partly says that the policy selects the workload in part, or no longer so.
func (c *coverage) partly(p *covOfPolicy, w string, is bool) {
	if _, was := p.Partly[w]; was == is {
		return
	}
	if is {
		p.Partly[w] = struct{}{}
	} else {
		delete(p.Partly, w)
	}
	c.dirty = true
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

// versionLabels are the labels that say which version of its workload a pod
// is of: of a Deployment, a Rollout, a StatefulSet or DaemonSet, and which
// run of a CronJob.
var versionLabels = []string{"pod-template-hash", "rollouts-pod-template-hash", "controller-revision-hash", "batch.kubernetes.io/job-name", "job-name"}

func (pod *PodInfo) version() string {
	for _, l := range versionLabels {
		if v, ok := pod.Labels[l]; ok {
			return v
		}
	}
	return ""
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

// covPodOf is a pod as one policy sees it: selected, and for it as the pod
// is made, on whatever node.
type covPodOf struct {
	pod            *PodInfo
	selected, made bool
}

// tally is the pods that are not over of the workloads a policy selects
// pods of, remembers, or lost pods of, by workload.
func (snap *podSnapshot) tally(sel podSelection, nodeLabels map[string]map[string]string, p *covOfPolicy) map[string][]covPodOf {
	const selected, made, over = 1, 2, 4
	pods, keys := snap.within(sel.namespace), snap.keysWithin(sel.namespace)
	anyNode := sel
	anyNode.nodes = nil
	out := map[string][]covPodOf{}
	is := make([]uint8, len(pods))
	for i := range pods {
		pod := &pods[i]
		switch {
		case pod.Over:
			is[i] = over
			continue
		case sel.covers(pod, nodeLabels):
			is[i] = selected | made
		case sel.nodes != nil && anyNode.covers(pod, nil):
			is[i] = made
		}
		if _, was := p.sel[pod.UID]; was || is[i]&selected != 0 {
			out[keys[i]] = nil
		}
	}
	for i := range pods {
		if is[i] == over {
			continue
		}
		of, ok := out[keys[i]]
		if !ok {
			_, ok = p.Workloads[keys[i]]
			if _, lost := p.Lost[keys[i]]; !ok && !lost {
				continue
			}
		}
		out[keys[i]] = append(of, covPodOf{&pods[i], is[i]&selected != 0, is[i]&made != 0})
	}
	return out
}

// covReport is one workload of a loss that is reported.
type covReport struct {
	workload        string
	notSelected, of int
	since           time.Time
	// One of the pods outside the policy.
	outside *PodInfo
}

// look is one look at the cluster: what each policy selects is remembered,
// and what it selected and no longer does is a loss. It returns the events
// of the losses that are reported now, one for each policy and namespace.
// exists says of a
// workload with no pod whether it is there, and whether that could be told.
func (c *coverage) look(now time.Time, snap *podSnapshot, records []PolicyRecord, exists func(workload string) (found, known bool)) []TetragonEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.save()
	var events []TetragonEvent
	here := make(map[string]bool, len(records))
	asked := 0
	stale := false
	for i := range records {
		r := &records[i]
		key := covKey(r.Namespace, r.Name)
		if uid, ok := c.deleted[key]; ok && uid == r.UID {
			// Read before it was deleted in Sentinel.
			stale = true
			continue
		}
		here[key] = true
		p := c.policy(key)
		if r.UID == p.genOf && r.Generation < p.gen {
			// Read before Sentinel last wrote it.
			continue
		}
		if p.Mode != r.Mode {
			p.Mode, c.dirty = r.Mode, true
		}
		p.gone = time.Time{}
		nodeLabels, err := snap.nodeLabelsFor(r.selection)
		if err != nil {
			// Nothing is concluded from nodes that could not be read.
			continue
		}
		if reports := c.lookAt(now, snap, r, p, nodeLabels, exists, &asked); len(reports) > 0 {
			events = append(events, lostEvents(now, r, reports)...)
		}
	}
	if !stale {
		c.deleted = nil
	}
	// Policies that are not there any more. One that went while Sentinel was
	// not looking is only forgotten: an older Sentinel may have deleted it.
	first := !c.started
	c.started = true
	for key, p := range c.policies {
		if here[key] {
			continue
		}
		if first || len(p.Workloads) == 0 {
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
		// The pods it selected that still run, by workload.
		at := map[string]*covReport{}
		keys := snap.workloadKeys()
		for i := range snap.pods {
			pod := &snap.pods[i]
			if _, was := p.sel[pod.UID]; !was || pod.Over || !pod.running() {
				continue
			}
			r := at[keys[i]]
			if r == nil {
				r = &covReport{workload: keys[i], since: p.gone}
				at[keys[i]] = r
			}
			r.notSelected++
			r.of++
		}
		if len(at) > 0 {
			namespace, name, _ := strings.Cut(key, "/")
			reports := make([]covReport, 0, len(at))
			for _, r := range at {
				reports = append(reports, *r)
			}
			for _, e := range lostEvents(now, &PolicyRecord{Namespace: namespace, Name: name, Mode: p.Mode}, reports) {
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
	sort.Slice(events, func(i, j int) bool {
		a, b := &events[i], &events[j]
		return a.Namespace+"/"+a.Pod+a.PolicyName < b.Namespace+"/"+b.Pod+b.PolicyName
	})
	return events
}

// lookAt is the look at one policy that is in the cluster.
func (c *coverage) lookAt(now time.Time, snap *podSnapshot, r *PolicyRecord, p *covOfPolicy, nodeLabels map[string]map[string]string, exists func(string) (bool, bool), asked *int) []covReport {
	tallies := snap.tally(r.selection, nodeLabels, p)
	sel := map[string]struct{}{}
	var reports []covReport
	// A version of the workload: how many of its pods the policy is for as
	// they are made, and how many it is not for and never selected.
	type version struct {
		name        string
		made, never int
	}
	var versions []version
	for w, pods := range tallies {
		loss := p.Lost[w]
		_, remembered := p.Workloads[w]
		if len(pods) == 0 {
			continue
		}
		if loss != nil && loss.recalled {
			loss.recalled = false
			for _, pod := range pods {
				if !pod.selected {
					p.sel[pod.pod.UID] = struct{}{}
				}
			}
		}
		versions = versions[:0]
		of := func(pod *PodInfo) *version {
			name := pod.version()
			for i := range versions {
				if versions[i].name == name {
					return &versions[i]
				}
			}
			versions = append(versions, version{name: name})
			return &versions[len(versions)-1]
		}
		selected, made, never, mixed := 0, 0, 0, false
		for _, pod := range pods {
			v := of(pod.pod)
			if pod.selected {
				selected++
				sel[pod.pod.UID] = struct{}{}
			}
			if _, was := p.sel[pod.pod.UID]; pod.made {
				v.made++
				made++
			} else if !was {
				v.never++
				never++
			}
		}
		whole := made == len(pods)
		for _, v := range versions {
			mixed = mixed || v.made > 0 && v.never > 0
		}
		switch {
		case !remembered && selected > 0:
			// As it is found: what it does not select of it now was never
			// selected.
			if remembered = c.remember(p, w); remembered {
				c.partly(p, w, never > 0)
			}
		case remembered && mixed:
			c.partly(p, w, true)
		case remembered && whole:
			// Not at once: a role that passes on is for a moment on two.
			if _, partly := p.Partly[w]; !partly {
				break
			}
			if since, ok := p.whole[w]; !ok {
				if p.whole == nil {
					p.whole = map[string]time.Time{}
				}
				p.whole[w] = now
			} else if now.Sub(since) >= lossAfter {
				c.partly(p, w, false)
			}
		}
		if _, partly := p.Partly[w]; !partly || !whole {
			delete(p.whole, w)
		}
		_, partly := p.Partly[w]
		lost, runs := 0, false
		var uids []string
		var outside *PodInfo
		for _, pod := range pods {
			if pod.selected {
				continue
			}
			// In a workload the policy selects in part, a pod that is no
			// longer selected may have passed its role to another: only when
			// none is selected any more is that a loss.
			_, was := p.sel[pod.pod.UID]
			was = was && (!partly || selected == 0)
			if !was && !(remembered && !partly && !pod.made && of(pod.pod).made == 0) {
				continue
			}
			lost++
			runs = runs || pod.pod.running()
			if was {
				// Still there: it stays one the policy selected.
				sel[pod.pod.UID] = struct{}{}
				uids = append(uids, pod.pod.UID)
			}
			if outside == nil {
				outside = pod.pod
			}
		}
		switch since, seen := p.seen[w]; {
		case lost == 0:
			delete(p.seen, w)
			delete(p.from, w)
			if loss != nil {
				delete(p.Lost, w)
				c.dirty = true
			}
		case loss != nil:
			loss.NotSelected, loss.Of = lost, len(pods)
			if !slices.Equal(loss.Pods, uids) {
				loss.Pods, c.dirty = uids, true
			}
		case !seen:
			if runs {
				if p.seen == nil {
					p.seen = map[string]time.Time{}
				}
				p.seen[w] = now
			}
		case now.Sub(since) >= lossAfter:
			delete(p.seen, w)
			if from, ok := p.from[w]; ok {
				since = from
			}
			if p.Lost == nil {
				p.Lost = map[string]*covLoss{}
			}
			p.Lost[w] = &covLoss{Since: since, Reported: now, NotSelected: lost, Of: len(pods), Pods: uids}
			c.dirty = true
			reports = append(reports, covReport{workload: w, notSelected: lost, of: len(pods), since: since, outside: outside})
		}
	}
	// What has no pod that is not over: nothing of it runs unprotected.
	// Scaled to nothing it is still remembered; deleted, it is not. A loss
	// of it is not shown meanwhile, and is the same loss when its pods are
	// back outside the policy: a CronJob is not reported at each of its runs.
	none := func(w string) {
		if len(tallies[w]) > 0 {
			return
		}
		if loss := p.Lost[w]; loss != nil {
			loss.NotSelected, loss.Of = 0, 0
		}
		if !c.isThere(now, snap, w, exists, asked) {
			c.forget(p, w)
		}
	}
	for w := range p.Workloads {
		none(w)
	}
	for w := range p.Lost {
		none(w)
	}
	p.sel = sel
	return reports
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

// lostEvents is the security events of what one policy lost at one look: one
// for each namespace, so that whoever is told of a namespace, an alert rule
// or an account, is told of this and of nothing of another.
func lostEvents(now time.Time, r *PolicyRecord, reports []covReport) []TetragonEvent {
	by := map[string][]covReport{}
	for _, report := range reports {
		namespace, _, _ := splitWorkloadKey(report.workload)
		by[namespace] = append(by[namespace], report)
	}
	events := make([]TetragonEvent, 0, len(by))
	for _, of := range by {
		events = append(events, lostEvent(now, r, of))
	}
	return events
}

// lostEvent is the security event of what one policy lost in one namespace:
// a workload, or several.
func lostEvent(now time.Time, r *PolicyRecord, reports []covReport) TetragonEvent {
	sort.Slice(reports, func(i, j int) bool { return reports[i].workload < reports[j].workload })
	d := &LostDetail{PolicyNamespace: r.Namespace, Mode: r.Mode, Selector: r.selection.String()}
	e := TetragonEvent{
		Type:       EventProtectionLost,
		Function:   EventProtectionLost,
		Time:       now.UTC().Format(time.RFC3339Nano),
		PolicyName: r.Name,
		Lost:       d,
	}
	since := reports[0].since
	for i, report := range reports {
		namespace, kind, name := splitWorkloadKey(report.workload)
		d.NotSelected += report.notSelected
		d.Of += report.of
		if report.since.Before(since) {
			since = report.since
		}
		e.Namespace = namespace
		if len(reports) == 1 {
			d.Kind, d.Name, e.Pod = kind, name, kind+"/"+name
		} else if i < lostListed {
			d.Workloads = append(d.Workloads, LostWorkload{Kind: kind, Name: name, Namespace: namespace, NotSelected: report.notSelected, Of: report.of,
				Since: report.since.UTC().Format(time.RFC3339)})
		}
	}
	d.Since = since.UTC().Format(time.RFC3339)
	if len(reports) > 1 {
		d.Count = len(reports)
		e.Pod = fmt.Sprintf("%d workloads", len(reports))
		return e
	}
	if pod := reports[0].outside; pod != nil {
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
	return e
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
				// Nothing of it is there now.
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

// dismiss is the answer that what a policy lost of a workload was meant to
// go, and says whether a loss of it stood. The policy then selects the
// workload in part, or not at all, and nothing of that is reported until it
// has selected all of it again.
func (c *coverage) dismiss(policy, workload string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.save()
	p := c.policies[policy]
	if p == nil || p.Lost[workload] == nil {
		return false
	}
	loss := p.Lost[workload]
	for _, uid := range loss.Pods {
		delete(p.sel, uid)
	}
	if _, ok := p.Workloads[workload]; ok && loss.NotSelected < loss.Of {
		delete(p.Lost, workload)
		delete(p.seen, workload)
		c.partly(p, workload, true)
		c.dirty = true
		return true
	}
	c.forget(p, workload)
	return true
}

// wrote is told that Sentinel wrote a policy, so that it selects is and no
// longer was: what it stops selecting by that, somebody meant. uid and gen
// are the object and the generation it was written as. Without the pods
// (snap is nil) nothing of the policy is taken as selected before.
func (c *coverage) wrote(policy, uid string, gen int64, snap *podSnapshot, was, is podSelection, nodesWas, nodesIs map[string]map[string]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.save()
	p := c.policy(policy)
	p.genOf, p.gen = uid, gen
	if snap == nil {
		p.sel = map[string]struct{}{}
		for w := range p.Workloads {
			c.partly(p, w, true)
		}
		return
	}
	anyNode := is
	anyNode.nodes = nil
	stops, still := map[string]bool{}, map[string]bool{}
	pods, keys := snap.within(is.namespace), snap.keysWithin(is.namespace)
	for i := range pods {
		pod := &pods[i]
		if pod.Over {
			continue
		}
		if anyNode.covers(pod, nil) {
			still[keys[i]] = true
		}
		if was.covers(pod, nodesWas) && !is.covers(pod, nodesIs) {
			stops[keys[i]] = true
			delete(p.sel, pod.UID)
		}
	}
	for w := range stops {
		if _, ok := p.Lost[w]; ok {
			delete(p.Lost, w)
			c.dirty = true
		}
		delete(p.seen, w)
		if _, ok := p.Workloads[w]; !ok {
			continue
		}
		if still[w] {
			c.partly(p, w, true)
		} else {
			c.forget(p, w)
		}
	}
}

// deletedInSentinel is told that somebody deleted a policy in Sentinel.
func (c *coverage) deletedInSentinel(policy, uid string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.save()
	c.drop(policy)
	if uid != "" {
		if c.deleted == nil {
			c.deleted = map[string]string{}
		}
		c.deleted[policy] = uid
	}
}

// ── The store's side of it ──────────────────────────────────────────────────

// StartCoverage reads what the policies selected from path, and from then on
// looks at every reading of the pods, until ctx ends. What it finds lost is
// queued as a security event. recalled is the losses the stored events tell
// of, the latest first: what is gone by without the file.
func (s *Store) StartCoverage(ctx context.Context, path string, recalled []ProtectionLost) {
	s.coverage.load(path, recalled)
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
	for _, e := range s.rollouts.look(s.podsClock()(), snap, records) {
		s.QueueSecurityEvent(e)
	}
	c := &s.coverage
	c.mu.Lock()
	fresh := c.fresh
	c.mu.Unlock()
	if fresh {
		// No memory: a Deployment whose version before this one a policy
		// was for is remembered for it, when the policy is older than the
		// present version: one made since never selected the Deployment. Its
		// pods of now are then looked at like any others, and what they lost
		// they lost when the present version was made.
		before, err := s.versionsBefore(ctx)
		if err != nil {
			return
		}
		c.mu.Lock()
		for i := range records {
			r := &records[i]
			p := c.policy(covKey(r.Namespace, r.Name))
			for w, v := range before {
				if r.CreatedAt > v.made.UTC().Format("2006-01-02T15:04:05Z") || !r.selection.covers(v.pod, nil) || !c.remember(p, w) {
					continue
				}
				if p.from == nil {
					p.from = map[string]time.Time{}
				}
				p.from[w] = v.made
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

// versionBefore is a pod as the version before the present one of a
// Deployment made them, its labels and the names of its containers, and when
// the present version was made.
type versionBefore struct {
	pod  *PodInfo
	made time.Time
}

// versionsBefore is that for each Deployment that has had more than one
// version.
func (s *Store) versionsBefore(ctx context.Context) (map[string]versionBefore, error) {
	type version struct {
		revision int
		pod      *PodInfo
		made     time.Time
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
		switch v := (version{revision, pod, rs.CreationTimestamp.Time}); {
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
	out := map[string]versionBefore{}
	for key, two := range last {
		if two[1].pod != nil {
			out[key] = versionBefore{two[1].pod, two[0].made}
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
		// An install from before Sentinel asked to read CronJobs may not: it
		// is then taken as there.
		if _, err = s.typed.BatchV1().CronJobs(namespace).Get(ctx, name, metav1.GetOptions{ResourceVersion: fromCache.ResourceVersion}); apierrors.IsForbidden(err) {
			return true, true
		}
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

// DismissProtectionLost is the answer that what the policy lost of the
// workload was meant to go. It reports whether a loss of it stood.
func (s *Store) DismissProtectionLost(policyNamespace, policy string, workload LostWorkload) bool {
	return s.coverage.dismiss(covKey(policyNamespace, policy),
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

// wrote is told of every write Sentinel makes of a policy's content, when it
// is made: at once, or at the end of a change behind a temporary policy.
// What the policy stops selecting by it is no loss.
func (s *Store) wrote(ctx context.Context, before, after *unstructured.Unstructured) {
	was, is := selectionOf(before), selectionOf(after)
	if was.String() == is.String() {
		return
	}
	key := covKey(after.GetNamespace(), after.GetName())
	var nodesWas, nodesIs map[string]map[string]string
	snap, err := s.pods(ctx)
	if err == nil {
		nodesWas, err = snap.nodeLabelsFor(was)
	}
	if err == nil {
		nodesIs, err = snap.nodeLabelsFor(is)
	}
	if err != nil {
		snap = nil
	}
	s.coverage.wrote(key, string(after.GetUID()), after.GetGeneration(), snap, was, is, nodesWas, nodesIs)
}

// SpecOf is the spec of a Tracing Policy manifest, as JSON.
func SpecOf(manifest map[string]any) []byte {
	spec, _ := json.Marshal(manifest["spec"])
	return spec
}

func (w LostWorkload) String() string {
	return fmt.Sprintf("%s %s/%s", w.Kind, w.Namespace, w.Name)
}
