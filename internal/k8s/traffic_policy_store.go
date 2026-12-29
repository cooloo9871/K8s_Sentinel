package k8s

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

var (
	// ErrHostNetworkWorkload refuses a workload no network policy applies to.
	ErrHostNetworkWorkload = errors.New("this workload's pods are on the host network, where a network policy does not apply")
	// ErrNoStableSelector refuses a workload a policy cannot select as the
	// workload itself does.
	ErrNoStableSelector = errors.New("this workload selects its pods by expressions, which a network policy from traffic does not repeat")
	// ErrFlowsNotFromHubble refuses a cluster whose flows are not Cilium's:
	// the flow agents do not record every connection, nor what a policy
	// dropped, and a policy proposed from them would block what they missed.
	ErrFlowsNotFromHubble = errors.New("a network policy from traffic needs Cilium with Hubble: this cluster's flows come from the flow agents, which do not record every connection")
	// ErrProposalTooSlow gives up on a period that cannot be read in time.
	ErrProposalTooSlow = errors.New("This period took too long to read. Choose a shorter period.")
	// ErrTooManyPeers refuses a workload with more rows than anyone reads.
	ErrTooManyPeers = errors.New("this workload has more than 5,000 peers and ports in the period, too many to propose rules for: choose a shorter period")
)

// The labels a pod has for itself alone, or for one rollout or one run: no
// selector that is to last is written from them.
var perPodLabels = map[string]bool{
	"pod-template-hash":                        true,
	"controller-revision-hash":                 true,
	"pod-template-generation":                  true,
	"statefulset.kubernetes.io/pod-name":       true,
	"apps.kubernetes.io/pod-index":             true,
	"job-name":                                 true,
	"controller-uid":                           true,
	"batch.kubernetes.io/job-name":             true,
	"batch.kubernetes.io/controller-uid":       true,
	"batch.kubernetes.io/job-completion-index": true,
}

// TrafficPolicyOn is a policy already on the workload, as the page lists it.
type TrafficPolicyOn struct {
	Kind         string `json:"kind"`
	Name         string `json:"name"`
	Scope        string `json:"scope"`
	Selector     string `json:"selector"`
	IngressRules int    `json:"ingressRules"`
	EgressRules  int    `json:"egressRules"`
	DefaultDeny  string `json:"defaultDeny"`
	CreatedBy    string `json:"createdBy"`
	// Its selector goes by something that is not worked out here: it may
	// apply.
	Maybe bool `json:"maybe,omitempty"`
	// What Cilium said when it rejected the policy as it is written now.
	Rejected string `json:"rejected,omitempty"`
}

// rejection is the message of a policy's Valid condition where that is False.
func rejection(item *unstructured.Unstructured) string {
	conditions, _, _ := unstructured.NestedSlice(item.Object, "status", "conditions")
	for _, c := range conditions {
		if m, _ := c.(map[string]interface{}); m["type"] == "Valid" && m["status"] == "False" {
			if message, _ := m["message"].(string); message != "" {
				return message
			}
			return "no reason given"
		}
	}
	return ""
}

// TrafficWorkload names a workload, or a pod that has none.
type TrafficWorkload struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// TrafficProposalResult is a proposal with what the page says around it.
type TrafficProposalResult struct {
	Namespace string            `json:"namespace"`
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Selector  map[string]string `json:"selector"`
	// What else in the namespace the selector selects pods of. The policy
	// would govern them too, so their traffic is among the rows.
	AlsoSelects []TrafficWorkload `json:"alsoSelects"`
	From        time.Time         `json:"from"`
	To          time.Time         `json:"to"`
	// "hubble" | "agent" | "none"
	Source string `json:"source"`
	// Cilium enforces here, so its kind of policy is the one proposed.
	Cilium   bool              `json:"cilium"`
	Policies []TrafficPolicyOn `json:"policies"`
	TrafficProposal
}

// trafficPolicies is every network policy of the cluster, of both kinds, read
// once for a proposal.
type trafficPolicies struct {
	all        []clusterPolicy
	namespaces map[string]map[string]string // a namespace's labels
	// The specs on a pod, by what the pod is, so each is worked out once.
	onEnd  map[int][]policySpec
	endIDs map[string]int
	// Each selector, read once.
	selectors map[selectorAt]*readSelector
	// The labels a selector of some policy asks about.
	keys map[string]bool
	// Policies of the nodes' own firewall, which are not read.
	hosts []*clusterPolicy
	// Whether the request is over.
	stop func() bool
}

type clusterPolicy struct {
	item        unstructured.Unstructured
	kind, scope string
	namespace   string // none for a cluster-wide one
	Name        string
	Created     time.Time
	// Not the account's to see: it counts, and is not named.
	Hidden bool
	// Whether Cilium enforces it as written, and why that is not known.
	loaded int
	unread string
	// Its spec, or its several: read out of the object once, so that a rule
	// is the same rule whichever pod it is asked about.
	specs []*readSpec
	read  bool
}

func (p *clusterPolicy) eachSpec() []*readSpec {
	if !p.read {
		p.read = true
		for _, spec := range collectSpecs(p.item.Object) {
			r := &readSpec{spec: spec}
			r.rules[0].allow, r.rules[0].deny, r.rules[0].defaultDeny = specDirection(p.kind, spec, false)
			r.rules[1].allow, r.rules[1].deny, r.rules[1].defaultDeny = specDirection(p.kind, spec, true)
			p.specs = append(p.specs, r)
		}
	}
	return p.specs
}

// trafficPolicies reads every network policy and every namespace's labels.
func (s *Store) trafficPolicies(ctx context.Context, visible func(string) bool) *trafficPolicies {
	t := &trafficPolicies{namespaces: map[string]map[string]string{}, keys: map[string]bool{}, stop: func() bool { return ctx.Err() != nil }}
	if nss, err := s.typed.CoreV1().Namespaces().List(ctx, fromCache); err == nil {
		for _, ns := range nss.Items {
			t.namespaces[ns.Name] = ns.Labels
		}
	}
	if s.client == nil {
		return t
	}
	take := func(items []unstructured.Unstructured, kind, scope string) {
		for _, item := range items {
			p := clusterPolicy{item: item, kind: kind, scope: scope}
			if scope != "cluster" {
				p.namespace = item.GetNamespace()
			}
			p.Name, p.Created = item.GetName(), item.GetCreationTimestamp().Time
			p.Hidden = visible != nil && !visible(p.namespace)
			if kind == KindCilium {
				p.loaded, p.unread = policyLoaded(&item, time.Now())
			}
			t.all = append(t.all, p)
		}
	}
	if list, err := s.client.Resource(npGVR).List(ctx, metav1.ListOptions{}); err == nil {
		take(list.Items, KindKubernetes, "namespace")
	}
	if list, err := s.client.Resource(cnpGVR).List(ctx, metav1.ListOptions{}); err == nil {
		take(list.Items, KindCilium, "namespace")
	}
	if list, err := s.client.Resource(ccnpGVR).List(ctx, metav1.ListOptions{}); err == nil {
		take(list.Items, KindCilium, "cluster")
	}
	for i := range t.all {
		p := &t.all[i]
		host := false
		for _, spec := range p.eachSpec() {
			selectorKeys(spec.spec, t.keys)
			if _, has := spec.spec["nodeSelector"]; has && p.kind == KindCilium {
				host = true
			}
		}
		if host {
			t.hosts = append(t.hosts, p)
		}
	}
	return t
}

// distinctEnds leaves one of each kind of pod: a hundred replicas are one
// question.
func distinctEnds(ends []policyEnd) []policyEnd {
	seen := map[string]bool{}
	out := ends[:0:0]
	for _, e := range ends {
		if key := e.key(); !seen[key] {
			seen[key] = true
			out = append(out, e)
		}
	}
	return out
}

func subset(want, of map[string]string) bool {
	for k, v := range want {
		if of[k] != v {
			return false
		}
	}
	return true
}

// ProposeNetworkPolicy reads what the workload was seen to do over span and
// proposes the rules that allow it. visible says which namespaces the account
// may see, nil for all of them; what is outside them is counted and not named.
// It stops when ctx ends.
func (s *Store) ProposeNetworkPolicy(ctx context.Context, namespace, kind, name string, span time.Duration, visible func(string) bool) (TrafficProposalResult, error) {
	now := time.Now()
	res := TrafficProposalResult{
		Namespace: namespace, Kind: kind, Name: name,
		From: now.Truncate(time.Hour).Add(time.Hour - span).UTC(), To: now.UTC(),
		Source: s.FlowSource(), Cilium: s.DetectCilium(ctx),
		Policies: []TrafficPolicyOn{}, AlsoSelects: []TrafficWorkload{},
	}
	if !res.Cilium {
		return res, ErrFlowsNotFromHubble
	}
	in := TrafficInput{
		Namespace: namespace, Kind: kind, Name: name, Now: now,
		Selectors:  map[string]map[string]string{},
		LiveOwners: s.CachedPodWorkloads(ctx),
		APIServers: map[string]bool{},
		Network:    s.InternalNetworkOf,
		Visible:    visible,
		Limited:    visible != nil && !visible(""),
		Also:       map[string]bool{},
		Pods:       map[string]bool{},
	}

	// Every workload's selector and the labels its pods are made with, the
	// one asked for among them.
	type workload struct {
		kind, name string
		podLabels  map[string]string
	}
	// What a policy sees of a pod, and of the pods a workload's template
	// makes, by "namespace/Kind/name".
	policies := s.trafficPolicies(ctx, visible)
	asPod := func(ns string, l map[string]string, account string) policyEnd {
		if account == "" {
			account = "default"
		}
		return policyEnd{pod: true, namespace: ns, labels: policies.asked(l), account: account}
	}
	ends := map[string][]policyEnd{}
	podLabels := map[string]map[string]string{} // by "namespace/Kind/name"
	inNamespace := map[string][]workload{}
	var template *corev1.PodTemplateSpec
	found := false
	add := func(k, ns, n string, sel *metav1.LabelSelector, tpl *corev1.PodTemplateSpec) {
		if sel != nil {
			in.Selectors[ns+"/"+k+"/"+n] = sel.MatchLabels
		}
		podLabels[ns+"/"+k+"/"+n] = tpl.Labels
		ends[ns+"/"+k+"/"+n] = []policyEnd{asPod(ns, tpl.Labels, tpl.Spec.ServiceAccountName)}
		inNamespace[ns] = append(inNamespace[ns], workload{k, n, tpl.Labels})
		if k == kind && ns == namespace && n == name && sel != nil {
			found, template = true, tpl
			if len(sel.MatchExpressions) == 0 {
				res.Selector = sel.MatchLabels
			}
		}
	}
	deps, err := s.typed.AppsV1().Deployments("").List(ctx, fromCache)
	if err != nil {
		return res, err
	}
	for i := range deps.Items {
		w := &deps.Items[i]
		add("Deployment", w.Namespace, w.Name, w.Spec.Selector, &w.Spec.Template)
	}
	sets, err := s.typed.AppsV1().StatefulSets("").List(ctx, fromCache)
	if err != nil {
		return res, err
	}
	for i := range sets.Items {
		w := &sets.Items[i]
		add("StatefulSet", w.Namespace, w.Name, w.Spec.Selector, &w.Spec.Template)
	}
	daemons, err := s.typed.AppsV1().DaemonSets("").List(ctx, fromCache)
	if err != nil {
		return res, err
	}
	for i := range daemons.Items {
		w := &daemons.Items[i]
		add("DaemonSet", w.Namespace, w.Name, w.Spec.Selector, &w.Spec.Template)
	}
	switch {
	case !found:
		return res, ErrWorkloadNotFound
	case template.Spec.HostNetwork:
		return res, ErrHostNetworkWorkload
	case len(res.Selector) == 0:
		return res, ErrNoStableSelector
	}

	// The policy is written with the workload's own selector, and that may
	// select more than the workload: another workload whose pods carry the
	// same labels and more, or a pod nothing owns.
	for _, w := range inNamespace[namespace] {
		if (w.kind != kind || w.name != name) && subset(res.Selector, w.podLabels) {
			in.Also[w.kind+"/"+w.name] = true
		}
	}

	// What owns pods and is none of those three, a Job mostly, has no
	// selector to read: the labels its pods share, less the per-pod ones.
	pods, err := s.typed.CoreV1().Pods("").List(ctx, fromCache)
	if err != nil {
		return res, err
	}
	var own []string
	// The pods the new policy selects as they are now, which is not always as
	// their template makes them: a label can be put on a running pod.
	chosen := []policyEnd{asPod(namespace, template.Labels, template.Spec.ServiceAccountName)}
	bare := map[string]policyEnd{}
	for _, p := range pods.Items {
		id := p.Namespace + "/" + p.Name
		w, ok := in.LiveOwners[id]
		selected := p.Namespace == namespace && subset(res.Selector, p.Labels)
		if p.Spec.HostNetwork || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			selected = false
		} else {
			end := asPod(p.Namespace, p.Labels, p.Spec.ServiceAccountName)
			if selected {
				chosen = append(chosen, end)
			}
			if ok {
				ends[p.Namespace+"/"+w.Kind+"/"+w.Name] = append(ends[p.Namespace+"/"+w.Kind+"/"+w.Name], end)
			} else {
				bare[id] = end
			}
		}
		if !ok {
			if selected {
				in.Pods[id] = true
				res.AlsoSelects = append(res.AlsoSelects, TrafficWorkload{Kind: "Pod", Name: p.Name})
			}
			continue
		}
		key := p.Namespace + "/" + w.Kind + "/" + w.Name
		if w.Kind == kind && w.Name == name && p.Namespace == namespace {
			own = append(own, id)
		} else if selected {
			in.Also[w.Kind+"/"+w.Name] = true
		}
		if w.Kind == "Deployment" || w.Kind == "StatefulSet" || w.Kind == "DaemonSet" {
			continue
		}
		stable := map[string]string{}
		for k, v := range p.Labels {
			if !perPodLabels[k] {
				stable[k] = v
			}
		}
		if had, seen := in.Selectors[key]; seen {
			for k, v := range had {
				if stable[k] != v {
					delete(had, k)
				}
			}
		} else {
			in.Selectors[key] = stable
			podLabels[key] = stable
			inNamespace[p.Namespace] = append(inNamespace[p.Namespace], workload{w.Kind, w.Name, stable})
		}
	}
	for owner := range in.Also {
		k, n, _ := strings.Cut(owner, "/")
		res.AlsoSelects = append(res.AlsoSelects, TrafficWorkload{Kind: k, Name: n})
	}
	sort.Slice(res.AlsoSelects, func(i, j int) bool {
		a, b := res.AlsoSelects[i], res.AlsoSelects[j]
		return a.Kind+"/"+a.Name < b.Kind+"/"+b.Name
	})
	// A rule that names a workload by its selector lets through every other
	// workload whose pods carry those labels.
	in.AlsoMatched = func(key string) []string {
		ns, owner, _ := strings.Cut(key, "/")
		var names []string
		for _, w := range inNamespace[ns] {
			if w.kind+"/"+w.name != owner && subset(in.Selectors[key], w.podLabels) {
				names = append(names, w.name)
			}
		}
		sort.Strings(names)
		return names
	}

	// How the workload is reached from outside, read from its Services and
	// not from the traffic: it says why a node is among the sources.
	exposed := map[string]bool{}
	if len(own) > 0 {
		exposures := s.CachedPodExposures(ctx)
		for _, id := range own {
			for _, e := range exposures[id] {
				switch e.Type {
				case "nodeport":
					exposed["NodePort "+strings.TrimPrefix(e.Address, "any node :")] = true
				case "loadbalancer":
					exposed["LoadBalancer"] = true
				}
			}
		}
	}
	exposures := make([]string, 0, len(exposed))
	for label := range exposed {
		exposures = append(exposures, label)
	}
	sort.Strings(exposures)
	in.Exposed = strings.Join(exposures, ", ")

	nodes := s.CachedNodeIPMap(ctx)
	in.Nodes, in.PodCIDRs = nodes.IPToName, nodes.PodCIDRs
	if slices, err := s.typed.DiscoveryV1().EndpointSlices("default").List(ctx, metav1.ListOptions{
		LabelSelector: discoveryv1.LabelServiceName + "=kubernetes", ResourceVersion: fromCache.ResourceVersion,
	}); err == nil {
		for _, slice := range slices.Items {
			for _, ep := range slice.Endpoints {
				for _, addr := range ep.Addresses {
					for _, p := range slice.Ports {
						if p.Port != nil {
							in.APIServers[net.JoinHostPort(addr, strconv.Itoa(int(*p.Port)))] = true
						}
					}
				}
			}
		}
	}

	// The policies on the pods the new one selects, and whether what there is
	// now lets a connection through at both of its ends.
	for owner := range in.Also {
		chosen = append(chosen, ends[namespace+"/"+owner]...)
	}
	chosen = policies.known(distinctEnds(chosen))
	listed := map[*clusterPolicy]int{}
	for _, end := range chosen {
		for _, spec := range policies.on(end) {
			i, seen := listed[spec.policy]
			if !seen {
				i = len(res.Policies)
				if spec.policy.Hidden {
					i = -1
				} else {
					rec := toCNPRecord(spec.policy.item, spec.policy.kind, spec.policy.scope)
					res.Policies = append(res.Policies, TrafficPolicyOn{
						Kind: rec.Kind, Name: rec.Name, Scope: rec.Scope, Selector: rec.Selector,
						IngressRules: rec.IngressRules, EgressRules: rec.EgressRules,
						DefaultDeny: rec.DefaultDeny, CreatedBy: rec.CreatedBy, Maybe: true,
						Rejected: rejection(&spec.policy.item),
					})
				}
				listed[spec.policy] = i
			}
			if i >= 0 && spec.sel == yes {
				res.Policies[i].Maybe = false
			}
		}
	}
	sort.Slice(res.Policies, func(i, j int) bool {
		a, b := res.Policies[i], res.Policies[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Kind < b.Kind
	})
	for key := range ends {
		ends[key] = policies.known(distinctEnds(ends[key]))
	}
	// Every address a node or the API server can have, for an address rule
	// asked about one of them that was seen without its address.
	var nodeAddresses []string
	for ip := range nodes.IPToName {
		nodeAddresses = append(nodeAddresses, ip)
	}
	for hostPort := range in.APIServers {
		if host, _, err := net.SplitHostPort(hostPort); err == nil {
			nodeAddresses = append(nodeAddresses, host)
		}
	}
	nodeAddresses = append(nodeAddresses, nodes.PodCIDRs...)
	sort.Strings(nodeAddresses)
	in.Verdict = func(direction string, peer TrafficPeerRef, port, protocol string) TrafficVerdict {
		var others []policyEnd
		switch {
		case peer.Workload != "":
			others = ends[peer.Workload]
		case peer.Pod != "":
			if end, ok := bare[peer.Pod]; ok {
				others = []policyEnd{end}
			}
		default:
			end := policyEnd{ip: peer.IP}
			if peer.Entity != "" {
				end.entities = strings.Split(peer.Entity, ",")
			}
			if end.ip == "" && len(end.entities) > 0 && !hasEntity(end, "world") {
				end.among = nodeAddresses
			}
			others = []policyEnd{end}
		}
		return policies.verdict(chosen, others, direction, port, protocol)
	}

	// The period, gathered into rows as it is read.
	in.HistoryFrom = s.TopologyHistoryStart()
	hour := res.From.Truncate(time.Hour)
	p := newTrafficProposer(in, hour, int(now.UTC().Truncate(time.Hour).Sub(hour)/time.Hour)+1)
	hours := s.EachTopologyHour(ctx, res.From, now, namespace, func(hour time.Time, e *CiliumTopoEntry) {
		// The hour that is not written yet has not had its probes marked.
		if !e.HealthProbe && e.SrcPod == "" && e.DstPod != "" && s.IsHealthProbe(ctx, nodes.IPToName[e.SrcIP], e.DstNs, e.DstPod, e.Port) {
			probe := *e
			probe.HealthProbe = true
			e = &probe
		}
		p.add(hour, e)
	})
	switch {
	case ctx.Err() != nil:
		return res, ErrProposalTooSlow
	case p.over:
		return res, ErrTooManyPeers
	}
	// Whether a connection of the last day is new is asked of everything
	// kept before the period, and that is in one small file. An hour the file
	// has not taken in yet is read itself, for a short while; past that, and
	// where the file is not whole, a row not found stays marked as new.
	if !in.HistoryFrom.IsZero() && now.Sub(in.HistoryFrom) > 48*time.Hour && p.unsettled() > 0 {
		covered, _ := s.TopologySeenBefore(ctx, namespace, hour, p.earlier)
		rest, cancel := context.WithTimeout(ctx, 10*time.Second)
		for hour = hour.Add(-time.Hour); !hour.Before(in.HistoryFrom) && rest.Err() == nil && p.unsettled() > 0; hour = hour.Add(-time.Hour) {
			if !covered[hour] {
				s.EachTopologyHour(rest, hour, hour, namespace, func(_ time.Time, e *CiliumTopoEntry) { p.earlier(e) })
			}
		}
		cancel()
	}
	res.TrafficProposal = p.finish(hours)
	if ctx.Err() != nil {
		return res, ErrProposalTooSlow
	}
	if res.Hours == nil {
		res.Hours = []TrafficHour{}
	}
	return res, nil
}
