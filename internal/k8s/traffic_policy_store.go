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
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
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
	ErrProposalTooSlow = errors.New("reading the history of this period took too long: choose a shorter period")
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
	visible    func(string) bool
}

type clusterPolicy struct {
	item        unstructured.Unstructured
	kind, scope string
	namespace   string // none for a cluster-wide one
	TrafficPolicy
}

// The labels Cilium gives every pod besides its own.
const (
	ciliumNamespaceLabel  = "io.kubernetes.pod.namespace"
	ciliumNamespaceLabels = "io.cilium.k8s.namespace.labels."
)

// selects reports whether a policy's selector selects pods with these labels
// in this namespace, and whether it may: it goes by something not known here,
// and nothing known rules the pods out.
//
// Cilium writes a label's key with where the label comes from, "k8s:app" or
// "any:app", and selects by the namespace and by the namespace's own labels as
// if they were the pod's.
func (t *trafficPolicies) selects(kind string, spec map[string]interface{}, namespace string, podLabels map[string]string) (yes, maybe bool) {
	field := "endpointSelector"
	if kind == KindKubernetes {
		field = "podSelector"
	}
	raw, has, _ := unstructured.NestedMap(spec, field)
	if !has && kind != KindKubernetes {
		return false, false // a host policy: it selects nodes
	}
	var sel metav1.LabelSelector
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &sel); err != nil {
		return false, true
	}
	set := labels.Set{}
	for k, v := range podLabels {
		set[k] = v
	}
	unknown := false
	// key gives a selector's key as the pod has it, or says it is one the pod
	// is not known to have or lack.
	key := func(k string) (string, bool) {
		if kind == KindKubernetes {
			return k, true
		}
		k = strings.TrimPrefix(strings.TrimPrefix(k, "k8s:"), "any:")
		if strings.Contains(k, ":") || strings.HasPrefix(k, "io.cilium.k8s.policy.") {
			return k, false
		}
		return k, true
	}
	if kind != KindKubernetes {
		set[ciliumNamespaceLabel] = namespace
		for k, v := range t.namespaces[namespace] {
			set[ciliumNamespaceLabels+k] = v
		}
	}
	known := metav1.LabelSelector{MatchLabels: map[string]string{}}
	for k, v := range sel.MatchLabels {
		if name, ok := key(k); ok {
			known.MatchLabels[name] = v
		} else {
			unknown = true
		}
	}
	for _, e := range sel.MatchExpressions {
		if name, ok := key(e.Key); ok {
			e.Key = name
			known.MatchExpressions = append(known.MatchExpressions, e)
		} else {
			unknown = true
		}
	}
	matcher, err := metav1.LabelSelectorAsSelector(&known)
	if err != nil {
		return false, true
	}
	if !matcher.Matches(set) {
		return false, false
	}
	return !unknown, unknown
}

// on finds the policies that select pods with these labels in the namespace:
// those that do, then whether each only may.
func (t *trafficPolicies) on(namespace string, podLabels map[string]string) ([]clusterPolicy, []bool) {
	var found []clusterPolicy
	var maybes []bool
	for _, p := range t.all {
		if p.namespace != "" && p.namespace != namespace {
			continue
		}
		applies, may := false, false
		q := p
		for _, spec := range collectSpecs(p.item.Object) {
			yes, maybe := t.selects(p.kind, spec, namespace, podLabels)
			if !yes && !maybe {
				continue
			}
			applies, may = applies || yes, may || maybe
			if p.kind == KindKubernetes {
				_, _, in, eg := nativeRules([]map[string]interface{}{spec})
				q.Ingress, q.Egress = q.Ingress || in, q.Egress || eg
				continue
			}
			rules := func(name string) bool {
				v, ok, _ := unstructured.NestedSlice(spec, name)
				return ok && len(v) > 0
			}
			q.IngressDeny = q.IngressDeny || rules("ingressDeny")
			q.EgressDeny = q.EgressDeny || rules("egressDeny")
			q.Ingress = q.Ingress || rules("ingress") || rules("ingressDeny")
			q.Egress = q.Egress || rules("egress") || rules("egressDeny")
		}
		if applies || may {
			found, maybes = append(found, q), append(maybes, !applies)
		}
	}
	return found, maybes
}

// trafficPolicies reads every network policy and every namespace's labels.
func (s *Store) trafficPolicies(ctx context.Context, visible func(string) bool) *trafficPolicies {
	t := &trafficPolicies{namespaces: map[string]map[string]string{}, visible: visible}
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
			p.Changed = p.Created
			for _, f := range item.GetManagedFields() {
				if f.Time != nil && f.Time.After(p.Changed) {
					p.Changed = f.Time.Time
				}
			}
			p.Hidden = visible != nil && !visible(p.namespace)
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
	return t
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
	podLabels := map[string]map[string]string{} // by "namespace/Kind/name"
	inNamespace := map[string][]workload{}
	var template *corev1.PodTemplateSpec
	found := false
	add := func(k, ns, n string, sel *metav1.LabelSelector, tpl *corev1.PodTemplateSpec) {
		if sel != nil {
			in.Selectors[ns+"/"+k+"/"+n] = sel.MatchLabels
		}
		podLabels[ns+"/"+k+"/"+n] = tpl.Labels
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
	for _, p := range pods.Items {
		id := p.Namespace + "/" + p.Name
		w, ok := in.LiveOwners[id]
		selected := p.Namespace == namespace && subset(res.Selector, p.Labels)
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

	// The policies on the pods the new one selects, the workload's and any
	// other's, and on demand those on a workload at the other end.
	policies := s.trafficPolicies(ctx, visible)
	listed := map[string]bool{}
	selected := []map[string]string{template.Labels}
	for owner := range in.Also {
		selected = append(selected, podLabels[namespace+"/"+owner])
	}
	for _, l := range selected {
		found, maybes := policies.on(namespace, l)
		for i, p := range found {
			id := p.kind + "/" + p.namespace + "/" + p.Name
			if listed[id] {
				continue
			}
			listed[id] = true
			in.Policies = append(in.Policies, p.TrafficPolicy)
			if p.Hidden {
				continue
			}
			rec := toCNPRecord(p.item, p.kind, p.scope)
			res.Policies = append(res.Policies, TrafficPolicyOn{
				Kind: rec.Kind, Name: rec.Name, Scope: rec.Scope, Selector: rec.Selector,
				IngressRules: rec.IngressRules, EgressRules: rec.EgressRules,
				DefaultDeny: rec.DefaultDeny, CreatedBy: rec.CreatedBy, Maybe: maybes[i],
			})
		}
	}
	sort.Slice(res.Policies, func(i, j int) bool {
		a, b := res.Policies[i], res.Policies[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Kind < b.Kind
	})
	peerPolicies := map[string][]TrafficPolicy{}
	in.PeerPolicies = func(key string) []TrafficPolicy {
		if got, ok := peerPolicies[key]; ok {
			return got
		}
		var got []TrafficPolicy
		if l, known := podLabels[key]; known {
			ns, _, _ := strings.Cut(key, "/")
			found, _ := policies.on(ns, l)
			for _, p := range found {
				got = append(got, p.TrafficPolicy)
			}
		}
		peerPolicies[key] = got
		return got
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
	// What was kept before the period is read only to tell a connection that
	// is new from one the period is too short to show as old, backwards and
	// for as long as any row is still in question. Out of time, those rows
	// stay marked as new.
	if !in.HistoryFrom.IsZero() && now.Sub(in.HistoryFrom) > 48*time.Hour {
		for hour = hour.Add(-time.Hour); !hour.Before(in.HistoryFrom) && ctx.Err() == nil && p.unsettled() > 0; hour = hour.Add(-time.Hour) {
			s.EachTopologyHour(ctx, hour, hour, namespace, func(_ time.Time, e *CiliumTopoEntry) { p.earlier(e) })
		}
	}
	res.TrafficProposal = p.finish(hours)
	if res.Hours == nil {
		res.Hours = []TrafficHour{}
	}
	return res, nil
}
