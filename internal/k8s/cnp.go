package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"
)

var (
	cnpGVR = schema.GroupVersionResource{
		Group:    "cilium.io",
		Version:  "v2",
		Resource: "ciliumnetworkpolicies",
	}
	ccnpGVR = schema.GroupVersionResource{
		Group:    "cilium.io",
		Version:  "v2",
		Resource: "ciliumclusterwidenetworkpolicies",
	}
	npGVR = schema.GroupVersionResource{
		Group:    "networking.k8s.io",
		Version:  "v1",
		Resource: "networkpolicies",
	}
)

// The two families of network policy this page manages. Kubernetes' own is
// always namespaced; Cilium's is namespaced or cluster-wide.
const (
	KindCilium     = "cilium"
	KindKubernetes = "kubernetes"
)

// CNPKinds says which families could be listed. Cilium's is absent on a
// cluster with another CNI, and either is when the RBAC does not grant it.
type CNPKinds struct {
	Cilium     bool `json:"cilium"`
	Kubernetes bool `json:"kubernetes"`
}

// CNPRecord is a network policy, Cilium's or Kubernetes' own, flattened for the UI.
type CNPRecord struct {
	Kind         string `json:"kind"` // "cilium" | "kubernetes"
	Name         string `json:"name"`
	Namespace    string `json:"namespace"` // empty for cluster-wide policies
	Scope        string `json:"scope"`     // "namespace" | "cluster"
	Selector     string `json:"selector"`  // human-readable endpointSelector
	IngressRules int    `json:"ingressRules"`
	EgressRules  int    `json:"egressRules"`
	HasL7        bool   `json:"hasL7"`       // any rule carries toPorts[].rules
	DefaultDeny  string `json:"defaultDeny"` // "ingress" | "egress" | "both" | ""
	CreatedBy    string `json:"createdBy"`
	CreatedAt    string `json:"createdAt"`
	RawYAML      string `json:"rawYaml"`
}

func cnpResource(kind, scope string) schema.GroupVersionResource {
	if kind == KindKubernetes {
		return npGVR
	}
	if scope == "cluster" {
		return ccnpGVR
	}
	return cnpGVR
}

// ListCNP returns every network policy: Cilium's, namespaced and cluster-wide,
// and Kubernetes' own. It says which families it could list, and fails only
// when it could list none.
func (s *Store) ListCNP(ctx context.Context) ([]CNPRecord, CNPKinds, error) {
	if s.client == nil {
		return nil, CNPKinds{}, fmt.Errorf("kubernetes client not initialised")
	}
	records := []CNPRecord{}

	npList, npErr := s.client.Resource(npGVR).Namespace("").List(ctx, metav1.ListOptions{})
	if npErr == nil {
		for _, item := range npList.Items {
			records = append(records, toCNPRecord(item, KindKubernetes, "namespace"))
		}
	}

	nsList, nsErr := s.client.Resource(cnpGVR).Namespace("").List(ctx, metav1.ListOptions{})
	if nsErr == nil {
		for _, item := range nsList.Items {
			records = append(records, toCNPRecord(item, KindCilium, "namespace"))
		}
	}
	cwList, cwErr := s.client.Resource(ccnpGVR).List(ctx, metav1.ListOptions{})
	if cwErr == nil {
		for _, item := range cwList.Items {
			records = append(records, toCNPRecord(item, KindCilium, "cluster"))
		}
	}
	kinds := CNPKinds{Cilium: nsErr == nil || cwErr == nil, Kubernetes: npErr == nil}
	// Nothing listed is not an empty cluster: surface it so the UI can explain
	// instead of showing a misleading empty list.
	if !kinds.Cilium && !kinds.Kubernetes {
		return nil, kinds, fmt.Errorf("list network policies: %w", npErr)
	}

	sort.Slice(records, func(i, j int) bool {
		if records[i].Namespace != records[j].Namespace {
			return records[i].Namespace < records[j].Namespace
		}
		if records[i].Name != records[j].Name {
			return records[i].Name < records[j].Name
		}
		return records[i].Kind < records[j].Kind
	})
	return records, kinds, nil
}

func (s *Store) GetCNP(ctx context.Context, kind, scope, namespace, name string) (CNPRecord, error) {
	gvr := cnpResource(kind, scope)
	var (
		item *unstructured.Unstructured
		err  error
	)
	if scope == "cluster" {
		item, err = s.client.Resource(gvr).Get(ctx, name, metav1.GetOptions{})
	} else {
		item, err = s.client.Resource(gvr).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	}
	if err != nil {
		return CNPRecord{}, fmt.Errorf("get network policy %q: %w", name, err)
	}
	return toCNPRecord(*item, kind, scope), nil
}

// ApplyCNPRaw creates or updates a network policy from raw YAML. Which family
// and scope it is comes from the manifest kind, so the caller does not pass them.
func (s *Store) ApplyCNPRaw(ctx context.Context, rawYAML, createdBy string) error {
	jsonBytes, err := yaml.YAMLToJSON([]byte(rawYAML))
	if err != nil {
		return fmt.Errorf("invalid YAML: %w", err)
	}
	obj := &unstructured.Unstructured{}
	if err := json.Unmarshal(jsonBytes, &obj.Object); err != nil {
		return fmt.Errorf("unmarshal YAML: %w", err)
	}

	kind := obj.GetKind()
	var gvr schema.GroupVersionResource
	switch kind {
	case "CiliumNetworkPolicy":
		gvr = cnpGVR
	case "CiliumClusterwideNetworkPolicy":
		gvr = ccnpGVR
	case "NetworkPolicy":
		gvr = npGVR
	default:
		return fmt.Errorf("unsupported kind %q, expected NetworkPolicy, CiliumNetworkPolicy or CiliumClusterwideNetworkPolicy", kind)
	}
	clusterScoped := gvr == ccnpGVR

	name := obj.GetName()
	if name == "" {
		return fmt.Errorf("metadata.name is required")
	}
	ns := obj.GetNamespace()
	if clusterScoped {
		// Cluster-wide policies must not carry a namespace
		obj.SetNamespace("")
	} else if ns == "" {
		return fmt.Errorf("metadata.namespace is required for %s", kind)
	}

	setCreatedByAnnotation(obj, createdBy)
	obj.SetResourceVersion("")
	obj.SetUID("")
	obj.SetManagedFields(nil)

	ri := s.client.Resource(gvr)
	if clusterScoped {
		_, err = ri.Create(ctx, obj, metav1.CreateOptions{})
	} else {
		_, err = ri.Namespace(ns).Create(ctx, obj, metav1.CreateOptions{})
	}
	if err == nil {
		return nil
	}
	if !k8serrors.IsAlreadyExists(err) {
		return err
	}

	var existing *unstructured.Unstructured
	if clusterScoped {
		existing, err = ri.Get(ctx, name, metav1.GetOptions{})
	} else {
		existing, err = ri.Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	}
	if err != nil {
		return err
	}
	obj.SetResourceVersion(existing.GetResourceVersion())
	preserveCreatedBy(obj, existing)
	if clusterScoped {
		_, err = ri.Update(ctx, obj, metav1.UpdateOptions{})
	} else {
		_, err = ri.Namespace(ns).Update(ctx, obj, metav1.UpdateOptions{})
	}
	return err
}

func (s *Store) DeleteCNP(ctx context.Context, kind, scope, namespace, name string) error {
	gvr := cnpResource(kind, scope)
	var err error
	if scope == "cluster" {
		err = s.client.Resource(gvr).Delete(ctx, name, metav1.DeleteOptions{})
	} else {
		err = s.client.Resource(gvr).Namespace(namespace).Delete(ctx, name, metav1.DeleteOptions{})
	}
	if err != nil {
		return fmt.Errorf("delete network policy %q: %w", name, err)
	}
	return nil
}

func toCNPRecord(item unstructured.Unstructured, kind, scope string) CNPRecord {
	rawYAML := ""
	if rawJSON, err := json.Marshal(item.Object); err == nil {
		if y, err := yaml.JSONToYAML(rawJSON); err == nil {
			rawYAML = string(y)
		}
	}

	// Cilium accepts either a single `specs[]` list or one `spec` object.
	specs := collectSpecs(item.Object)

	ingress, egress := 0, 0
	hasL7 := false
	denyIngress, denyEgress := false, false
	if kind == KindKubernetes {
		ingress, egress, denyIngress, denyEgress = nativeRules(specs)
		specs = nil
	}
	for _, spec := range specs {
		// Whether this spec has rules in each direction. Cilium derives
		// default-deny from that, but enableDefaultDeny overrides it.
		specIngress, specEgress := false, false

		if in, ok, _ := unstructured.NestedSlice(spec, "ingress"); ok && len(in) > 0 {
			ingress += len(in)
			specIngress = true
			if rulesPresent(in) {
				hasL7 = true
			}
		}
		if eg, ok, _ := unstructured.NestedSlice(spec, "egress"); ok && len(eg) > 0 {
			egress += len(eg)
			specEgress = true
			if rulesPresent(eg) {
				hasL7 = true
			}
		}
		if d, ok, _ := unstructured.NestedSlice(spec, "ingressDeny"); ok && len(d) > 0 {
			ingress += len(d)
			specIngress = true
		}
		if d, ok, _ := unstructured.NestedSlice(spec, "egressDeny"); ok && len(d) > 0 {
			egress += len(d)
			specEgress = true
		}

		// enableDefaultDeny lets a policy carry deny rules without switching the
		// selected endpoints into default-deny. Reporting default-deny purely
		// because a rule section exists would tell the operator their workload
		// is locked down when it is not — so the explicit setting wins.
		if v, found, err := unstructured.NestedBool(spec, "enableDefaultDeny", "ingress"); found && err == nil {
			specIngress = v
		}
		if v, found, err := unstructured.NestedBool(spec, "enableDefaultDeny", "egress"); found && err == nil {
			specEgress = v
		}

		// With the specs[] form, any spec enabling a direction enables it.
		denyIngress = denyIngress || specIngress
		denyEgress = denyEgress || specEgress
	}

	defaultDeny := ""
	switch {
	case denyIngress && denyEgress:
		defaultDeny = "both"
	case denyIngress:
		defaultDeny = "ingress"
	case denyEgress:
		defaultDeny = "egress"
	}

	createdAt := ""
	if ts := item.GetCreationTimestamp(); !ts.IsZero() {
		createdAt = ts.UTC().Format("2006-01-02T15:04:05Z")
	}
	createdBy := "k8s-apply"
	if v := item.GetAnnotations()[annotationCreatedBy]; v != "" {
		createdBy = v
	}

	return CNPRecord{
		Kind:         kind,
		Name:         item.GetName(),
		Namespace:    item.GetNamespace(),
		Scope:        scope,
		Selector:     describeSelector(collectSpecs(item.Object)),
		IngressRules: ingress,
		EgressRules:  egress,
		HasL7:        hasL7,
		DefaultDeny:  defaultDeny,
		CreatedBy:    createdBy,
		CreatedAt:    createdAt,
		RawYAML:      rawYAML,
	}
}

// nativeRules counts the rules of a Kubernetes NetworkPolicy and says which
// directions it isolates. That is what policyTypes names; left out, it is
// ingress always and egress when there are egress rules.
func nativeRules(specs []map[string]interface{}) (ingress, egress int, denyIngress, denyEgress bool) {
	for _, spec := range specs {
		in, _, _ := unstructured.NestedSlice(spec, "ingress")
		eg, _, _ := unstructured.NestedSlice(spec, "egress")
		ingress, egress = len(in), len(eg)
		types, found, _ := unstructured.NestedStringSlice(spec, "policyTypes")
		if !found || len(types) == 0 {
			return ingress, egress, true, egress > 0
		}
		for _, t := range types {
			denyIngress = denyIngress || t == "Ingress"
			denyEgress = denyEgress || t == "Egress"
		}
	}
	return
}

// collectSpecs normalizes the spec/specs duality into a single slice.
func collectSpecs(obj map[string]interface{}) []map[string]interface{} {
	var out []map[string]interface{}
	if spec, ok, _ := unstructured.NestedMap(obj, "spec"); ok && spec != nil {
		out = append(out, spec)
	}
	if specs, ok, _ := unstructured.NestedSlice(obj, "specs"); ok {
		for _, s := range specs {
			if m, ok := s.(map[string]interface{}); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// rulesPresent reports whether any toPorts entry carries L7 rules.
func rulesPresent(rules []interface{}) bool {
	for _, r := range rules {
		m, ok := r.(map[string]interface{})
		if !ok {
			continue
		}
		toPorts, ok, _ := unstructured.NestedSlice(m, "toPorts")
		if !ok {
			continue
		}
		for _, tp := range toPorts {
			tpm, ok := tp.(map[string]interface{})
			if !ok {
				continue
			}
			if l7, ok, _ := unstructured.NestedMap(tpm, "rules"); ok && len(l7) > 0 {
				return true
			}
		}
	}
	return false
}

// describeSelector renders endpointSelector / nodeSelector / podSelector as
// "k=v, k2=v2", or "all endpoints" ("all pods" for a Kubernetes policy) when
// the selector is empty, which matches everything.
func describeSelector(specs []map[string]interface{}) string {
	for _, spec := range specs {
		for _, field := range []string{"endpointSelector", "nodeSelector", "podSelector"} {
			sel, ok, _ := unstructured.NestedMap(spec, field)
			if !ok {
				continue
			}
			labels, hasLabels, _ := unstructured.NestedStringMap(sel, "matchLabels")
			if hasLabels && len(labels) > 0 {
				keys := make([]string, 0, len(labels))
				for k := range labels {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				parts := make([]string, 0, len(keys))
				for _, k := range keys {
					parts = append(parts, k+"="+labels[k])
				}
				return strings.Join(parts, ", ")
			}
			if expr, ok, _ := unstructured.NestedSlice(sel, "matchExpressions"); ok && len(expr) > 0 {
				return fmt.Sprintf("%d match expression(s)", len(expr))
			}
			if field == "podSelector" {
				return "all pods"
			}
			return "all endpoints"
		}
	}
	return "—"
}
