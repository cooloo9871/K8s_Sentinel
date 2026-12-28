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
	// Its selector has expressions, which are not worked out: it may apply.
	Maybe bool `json:"maybe,omitempty"`
}

// TrafficProposalResult is a proposal with what the page says around it.
type TrafficProposalResult struct {
	Namespace string            `json:"namespace"`
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Selector  map[string]string `json:"selector"`
	From      time.Time         `json:"from"`
	To        time.Time         `json:"to"`
	// "hubble" | "agent" | "none"
	Source string `json:"source"`
	// Cilium enforces here, so its kind of policy is the one proposed.
	Cilium   bool              `json:"cilium"`
	Policies []TrafficPolicyOn `json:"policies"`
	TrafficProposal
}

// ProposeNetworkPolicy reads what the workload was seen to do over span and
// proposes the rules that allow it. visible says which namespaces the account
// may see; what is outside them is counted and not named.
func (s *Store) ProposeNetworkPolicy(ctx context.Context, namespace, kind, name string, span time.Duration, visible func(string) bool) (TrafficProposalResult, error) {
	now := time.Now()
	res := TrafficProposalResult{
		Namespace: namespace, Kind: kind, Name: name,
		From: now.Truncate(time.Hour).Add(time.Hour - span).UTC(), To: now.UTC(),
		Source: s.FlowSource(), Cilium: s.DetectCilium(ctx),
		Policies: []TrafficPolicyOn{},
	}
	in := TrafficInput{
		Namespace: namespace, Kind: kind, Name: name, Now: now, Cilium: res.Cilium,
		Selectors:  map[string]map[string]string{},
		LiveOwners: s.CachedPodWorkloads(ctx),
		APIServers: map[string]bool{},
		Network:    s.InternalNetworkOf,
		Visible:    visible,
	}

	// Without Cilium a flow says a connection was tried, and not on every CNI
	// whether a policy dropped it: the native policies that govern what
	// reaches each workload are what may have.
	type guard struct {
		name string
		sel  policySelector
	}
	var guards []guard
	if !res.Cilium && s.client != nil {
		in.Guards = map[string]string{}
		if list, err := s.client.Resource(npGVR).List(ctx, metav1.ListOptions{}); err == nil {
			for _, item := range list.Items {
				specs := collectSpecs(item.Object)
				if _, _, ingress, _ := nativeRules(specs); !ingress || len(specs) == 0 {
					continue
				}
				g := guard{name: item.GetName(), sel: policySelector{Namespace: item.GetNamespace()}}
				g.sel.MatchLabels, _, _ = unstructured.NestedStringMap(specs[0], "podSelector", "matchLabels")
				guards = append(guards, g)
			}
		}
	}

	// Every workload's selector, the one asked for among them.
	var template *corev1.PodTemplateSpec
	found := false
	add := func(k, ns, n string, sel *metav1.LabelSelector, tpl *corev1.PodTemplateSpec) {
		if sel != nil {
			in.Selectors[ns+"/"+k+"/"+n] = sel.MatchLabels
		}
		for _, g := range guards {
			// Expressions are not worked out: with them it may apply.
			if tpl != nil && g.sel.matches(ns, tpl.Labels) {
				in.Guards[ns+"/"+k+"/"+n] = g.name
				break
			}
		}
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
		if !ok {
			continue
		}
		key := p.Namespace + "/" + w.Kind + "/" + w.Name
		if w.Kind == kind && w.Name == name && p.Namespace == namespace {
			own = append(own, id)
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
		}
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
	labels := make([]string, 0, len(exposed))
	for label := range exposed {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	in.Exposed = strings.Join(labels, ", ")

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

	in.Policies, res.Policies = s.policiesOn(ctx, namespace, template.Labels, visible)

	subject := TrafficSubject{Namespace: namespace, Kind: kind, Name: name, LiveOwners: in.LiveOwners}
	in.Hours = s.EachTopologyHour(res.From, func(hour time.Time, e *CiliumTopoEntry) {
		if subject.Owns(e.SrcNs, e.SrcPod, e.SrcOwner) || subject.Owns(e.DstNs, e.DstPod, e.DstOwner) {
			in.Seen = append(in.Seen, TrafficSeen{Hour: hour, Entry: *e})
		}
	})
	res.TrafficProposal = ProposeFromTraffic(in)
	if res.Hours == nil {
		res.Hours = []TrafficHour{}
	}
	return res, nil
}

// policiesOn finds the policies that select pods with these labels in the
// namespace, of both kinds, and what the preview has to know of each. One the
// account may not see is counted and not listed.
func (s *Store) policiesOn(ctx context.Context, namespace string, podLabels map[string]string, visible func(string) bool) ([]TrafficPolicy, []TrafficPolicyOn) {
	var counted []TrafficPolicy
	listed := []TrafficPolicyOn{}
	if s.client == nil {
		return counted, listed
	}
	take := func(items []unstructured.Unstructured, kind, scope string) {
		for _, item := range items {
			ns := ""
			if scope != "cluster" {
				ns = item.GetNamespace()
			}
			p := TrafficPolicy{Name: item.GetName(), Changed: item.GetCreationTimestamp().Time}
			for _, f := range item.GetManagedFields() {
				if f.Time != nil && f.Time.After(p.Changed) {
					p.Changed = f.Time.Time
				}
			}
			applies, maybe := false, false
			for _, spec := range collectSpecs(item.Object) {
				field := "endpointSelector"
				if kind == KindKubernetes {
					field = "podSelector"
				}
				selector, has, _ := unstructured.NestedMap(spec, field)
				if !has && kind != KindKubernetes {
					continue // a host policy: it selects nodes
				}
				sel := policySelector{Namespace: ns}
				sel.MatchLabels, _, _ = unstructured.NestedStringMap(selector, "matchLabels")
				if !sel.matches(namespace, podLabels) {
					continue
				}
				// Expressions are not worked out: with them it may apply.
				if expr, ok, _ := unstructured.NestedSlice(selector, "matchExpressions"); ok && len(expr) > 0 {
					maybe = true
				} else {
					applies = true
				}
				if kind == KindKubernetes {
					_, _, in, eg := nativeRules([]map[string]interface{}{spec})
					p.Ingress, p.Egress = p.Ingress || in, p.Egress || eg
					continue
				}
				rules := func(name string) bool {
					v, ok, _ := unstructured.NestedSlice(spec, name)
					return ok && len(v) > 0
				}
				p.IngressDeny = p.IngressDeny || rules("ingressDeny")
				p.EgressDeny = p.EgressDeny || rules("egressDeny")
				p.Ingress = p.Ingress || rules("ingress") || rules("ingressDeny")
				p.Egress = p.Egress || rules("egress") || rules("egressDeny")
			}
			if !applies && !maybe {
				continue
			}
			p.Hidden = visible != nil && !visible(ns)
			counted = append(counted, p)
			if p.Hidden {
				continue
			}
			rec := toCNPRecord(item, kind, scope)
			listed = append(listed, TrafficPolicyOn{
				Kind: rec.Kind, Name: rec.Name, Scope: rec.Scope, Selector: rec.Selector,
				IngressRules: rec.IngressRules, EgressRules: rec.EgressRules,
				DefaultDeny: rec.DefaultDeny, CreatedBy: rec.CreatedBy, Maybe: !applies,
			})
		}
	}
	if list, err := s.client.Resource(npGVR).Namespace(namespace).List(ctx, metav1.ListOptions{}); err == nil {
		take(list.Items, KindKubernetes, "namespace")
	}
	if list, err := s.client.Resource(cnpGVR).Namespace(namespace).List(ctx, metav1.ListOptions{}); err == nil {
		take(list.Items, KindCilium, "namespace")
	}
	if list, err := s.client.Resource(ccnpGVR).List(ctx, metav1.ListOptions{}); err == nil {
		take(list.Items, KindCilium, "cluster")
	}
	sort.Slice(listed, func(i, j int) bool {
		if listed[i].Name != listed[j].Name {
			return listed[i].Name < listed[j].Name
		}
		return listed[i].Kind < listed[j].Kind
	})
	return counted, listed
}
