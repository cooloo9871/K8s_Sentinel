package handler

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

func trafficDeployment(ns, name string, labels map[string]string) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}},
		},
	}
}

func trafficPolicyObject(apiVersion, kind, ns, name string, spec map[string]interface{}) *unstructured.Unstructured {
	meta := map[string]interface{}{"name": name}
	if ns != "" {
		meta["namespace"] = ns
	}
	o := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": apiVersion, "kind": kind, "metadata": meta, "spec": spec,
	}}
	if apiVersion == "cilium.io/v2" {
		// As Cilium marks a policy it has taken.
		o.Object["status"] = map[string]interface{}{"conditions": []interface{}{map[string]interface{}{"type": "Valid", "status": "True"}}}
	}
	return o
}

// trafficStore is a cluster with a checkout workload in shop that talks to a
// database beside it, to a ledger in payments and to DNS, and a history of the
// last hour saying so.
func trafficStore(t *testing.T) *k8s.Store {
	t.Helper()
	return trafficStoreWith(t, []runtime.Object{ciliumDaemonSet}, nil)
}

// What makes a cluster one that runs Cilium.
var ciliumDaemonSet = &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium"},
	Spec: appsv1.DaemonSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{HostNetwork: true}}}}

// trafficStoreWith is the same cluster with more in it: objects, and policies.
func trafficStoreWith(t *testing.T, objects []runtime.Object, policies []runtime.Object) *k8s.Store {
	t.Helper()
	entry := func(dstNs, dstPod, dstOwner, port, proto, verdict, policy string) k8s.CiliumTopoEntry {
		return k8s.CiliumTopoEntry{
			Key:   dstNs + dstPod + port + proto + verdict,
			SrcNs: "shop", SrcPod: "checkout-7c9-x", SrcOwner: "Deployment/checkout",
			DstNs: dstNs, DstPod: dstPod, DstOwner: dstOwner,
			Port: port, Protocol: proto, Verdict: verdict, PolicyName: policy, Count: 3,
		}
	}
	return trafficCluster(t, append([]runtime.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop", Labels: map[string]string{"kubernetes.io/metadata.name": "shop"}}},
		trafficDeployment("shop", "checkout", map[string]string{"app": "checkout"}),
		trafficDeployment("shop", "orders-db", map[string]string{"app": "orders-db"}),
		trafficDeployment("payments", "ledger", map[string]string{"team": "secret-team"}),
		trafficDeployment("kube-system", "coredns", map[string]string{"k8s-app": "kube-dns"}),
	}, objects...), append([]runtime.Object{
		trafficPolicyObject("networking.k8s.io/v1", "NetworkPolicy", "shop", "shop-baseline", map[string]interface{}{
			"podSelector": map[string]interface{}{}, "policyTypes": []interface{}{"Ingress"},
			"ingress": []interface{}{map[string]interface{}{"from": []interface{}{map[string]interface{}{"podSelector": map[string]interface{}{}}}}},
		}),
		trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "other-app", map[string]interface{}{
			"endpointSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"app": "other"}},
		}),
		trafficPolicyObject("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "platform-lockdown", map[string]interface{}{
			"endpointSelector":  map[string]interface{}{},
			"enableDefaultDeny": map[string]interface{}{"egress": false},
			"egressDeny":        []interface{}{map[string]interface{}{"toCIDR": []interface{}{"192.0.2.0/24"}}},
		}),
		trafficPolicyObject("networking.k8s.io/v1", "NetworkPolicy", "payments", "ledger-ingress", map[string]interface{}{
			"podSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"team": "secret-team"}},
			"ingress":     []interface{}{map[string]interface{}{"ports": []interface{}{map[string]interface{}{"port": int64(8443)}}}},
		}),
	}, policies...), []k8s.CiliumTopoEntry{
		entry("shop", "orders-db-0", "Deployment/orders-db", "5432", "TCP", "allowed", ""),
		entry("payments", "ledger-1", "Deployment/ledger", "8443", "TCP", "allowed", ""),
		entry("payments", "ledger-1", "Deployment/ledger", "9000", "TCP", "dropped", "ledger-ingress"),
		entry("kube-system", "coredns-1", "Deployment/coredns", "53", "UDP", "allowed", ""),
	})
}

// trafficCluster is a cluster on Cilium with these objects and policies, and a
// history of the last hour that holds these connections.
func trafficCluster(t *testing.T, objects, policies []runtime.Object, seen []k8s.CiliumTopoEntry) *k8s.Store {
	t.Helper()
	typed := k8sfake.NewSimpleClientset(objects...)
	kinds := map[schema.GroupVersionResource]string{
		{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}:            "CiliumNetworkPolicyList",
		{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"}: "CiliumClusterwideNetworkPolicyList",
		{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}:          "NetworkPolicyList",
		{Group: "cilium.io", Version: "v2", Resource: "ciliumnodes"}:                      "CiliumNodeList",
		{Group: "projectcontour.io", Version: "v1", Resource: "httpproxies"}:              "HTTPProxyList",
		{Group: "route.openshift.io", Version: "v1", Resource: "routes"}:                  "RouteList",
	}
	// The ways into a pod that are read where it has any pods: none here.
	for _, r := range []string{"v1/httproutes", "v1/grpcroutes", "v1/gateways", "v1alpha2/tcproutes", "v1alpha2/tlsroutes", "v1alpha2/udproutes"} {
		version, resource, _ := strings.Cut(r, "/")
		kinds[schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: version, Resource: resource}] = "List"
	}
	for _, version := range []string{"v1", "v1beta1"} {
		kinds[schema.GroupVersionResource{Group: "networking.istio.io", Version: version, Resource: "virtualservices"}] = "List"
		kinds[schema.GroupVersionResource{Group: "networking.istio.io", Version: version, Resource: "gateways"}] = "List"
	}
	for _, group := range []string{"traefik.io", "traefik.containo.us"} {
		for _, resource := range []string{"ingressroutes", "ingressroutetcps", "ingressrouteudps"} {
			kinds[schema.GroupVersionResource{Group: group, Version: "v1alpha1", Resource: resource}] = "List"
		}
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, policies...)
	store := k8s.NewStore(dyn, typed, nil, "")

	dir := t.TempDir()
	now := time.Now()
	for i := range seen {
		seen[i].LastSeen = now.Add(-time.Hour)
	}
	f, err := os.Create(filepath.Join(dir, now.Add(-time.Hour).UTC().Format("20060102T15")+".json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	if err := json.NewEncoder(zw).Encode(seen); err != nil {
		t.Fatal(err)
	}
	zw.Close()
	f.Close()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	store.StartTopologyHistory(ctx, dir)
	return store
}

func proposal(t *testing.T, store *k8s.Store, namespaces []string, query string) (*httptest.ResponseRecorder, k8s.TrafficProposalResult) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/api/network-policy-proposal?"+query, nil)
	r = r.WithContext(context.WithValue(r.Context(), claimsKey,
		&auth.Claims{Username: "amy", Role: auth.RoleAdmin, Perms: builtInPerms(auth.RoleAdmin), Namespaces: namespaces}))
	w := httptest.NewRecorder()
	proposeNetworkPolicy(store)(w, r)
	var res k8s.TrafficProposalResult
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	return w, res
}

const checkoutQuery = "namespace=shop&kind=Deployment&name=checkout&range=24h"

// An account of the whole cluster is shown every peer by name, and every
// policy on the workload: both kinds, and the cluster-wide one.
func TestProposalForTheWholeCluster(t *testing.T) {
	w, res := proposal(t, trafficStore(t), nil, checkoutQuery)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	peers := map[string]k8s.TrafficRow{}
	for _, r := range res.Rows {
		peers[r.Peer.Namespace+"/"+r.Peer.Name+":"+r.Port] = r
	}
	if r := peers["payments/ledger:8443"]; len(r.Native) != 1 || r.Native[0].Labels["team"] != "secret-team" || r.Native[0].Namespace != "payments" {
		t.Errorf("the ledger row: %+v", r)
	}
	if r := peers["payments/ledger:9000"]; r.DeniedBy != "ledger-ingress" || r.Selected {
		t.Errorf("the denied row: %+v", r)
	}
	var names []string
	for _, p := range res.Policies {
		names = append(names, p.Kind+"/"+p.Name)
	}
	if got := strings.Join(names, " "); got != "cilium/platform-lockdown kubernetes/shop-baseline" {
		t.Errorf("policies on the workload: %s", got)
	}
	if res.HoursRecorded != 1 || res.HoursTotal != 24 || res.Selector["app"] != "checkout" {
		t.Errorf("%d of %d hours, selector %v", res.HoursRecorded, res.HoursTotal, res.Selector)
	}
}

// An account limited to shop is told there is traffic with other namespaces
// and nothing of whose: no namespace, workload, pod, label or policy that is
// not its own to see.
func TestProposalForALimitedAccountNamesNothingOutsideItsNamespaces(t *testing.T) {
	w, res := proposal(t, trafficStore(t), []string{"shop"}, checkoutQuery)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	for _, leaked := range []string{"payments", "ledger", "secret-team", "kube-system", "coredns", "kube-dns", "platform-lockdown"} {
		if strings.Contains(w.Body.String(), leaked) {
			t.Errorf("%q is in what a limited account is sent: %s", leaked, w.Body.String())
		}
	}
	other, own := 0, 0
	for _, r := range res.Rows {
		switch r.Peer.Kind {
		case "Other":
			other++
			if r.Selected {
				t.Errorf("a row for other namespaces is ticked: %+v", r)
			}
		case "Deployment":
			own++
		}
	}
	if other != 3 || own != 1 {
		t.Errorf("%d rows for other namespaces and %d of its own, want 3 and 1: %+v", other, own, res.Rows)
	}
	if len(res.Policies) != 1 || res.Policies[0].Name != "shop-baseline" {
		t.Errorf("policies listed: %+v", res.Policies)
	}
}

func TestProposalRefusals(t *testing.T) {
	store := trafficStore(t)
	for _, c := range []struct {
		namespaces []string
		query      string
		want       int
	}{
		{[]string{"shop"}, "namespace=payments&kind=Deployment&name=ledger&range=24h", http.StatusForbidden},
		{nil, "namespace=shop&kind=Deployment&name=nothing&range=24h", http.StatusNotFound},
		{nil, "namespace=shop&kind=Job&name=checkout&range=24h", http.StatusNotFound},
		{nil, "namespace=shop&kind=Deployment&name=checkout&range=30d", http.StatusBadRequest},
		{nil, "kind=Deployment&name=checkout&range=24h", http.StatusBadRequest},
	} {
		if w, _ := proposal(t, store, c.namespaces, c.query); w.Code != c.want {
			t.Errorf("%v %s = %d, want %d", c.namespaces, c.query, w.Code, c.want)
		}
	}
}

// Reading the traffic is not enough to be proposed a policy: it is for an
// account that could apply one.
func TestProposalNeedsToManageNetworkPolicy(t *testing.T) {
	h, _, c := scopedSession(t, auth.RoleViewer)
	for _, path := range []string{
		"/api/network-policy-proposal?namespace=team-a&kind=Deployment&name=x&range=7d",
		"/api/network-policy-proposal/workloads?namespace=team-a",
	} {
		if w := do(h, c, http.MethodGet, path, ""); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), roleRefusal) {
			t.Errorf("%s = %d %s, want the role refused", path, w.Code, w.Body.String())
		}
	}
}

// The reviewer's M4 to M6: where the flows come from the flow agents the
// proposal is refused, and so is the list it begins with.
func TestProposalIsRefusedWithoutCilium(t *testing.T) {
	store := trafficStoreWith(t, nil, nil)
	if w, _ := proposal(t, store, nil, checkoutQuery); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "needs Cilium") {
		t.Errorf("the proposal: %d %s", w.Code, w.Body.String())
	}
	r := httptest.NewRequest(http.MethodGet, "/api/network-policy-proposal/workloads?namespace=shop", nil)
	r = r.WithContext(context.WithValue(r.Context(), claimsKey, &auth.Claims{Username: "amy", Role: auth.RoleAdmin, Perms: builtInPerms(auth.RoleAdmin)}))
	w := httptest.NewRecorder()
	proposalWorkloads(store)(w, r)
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("the workloads: %d %s", w.Code, w.Body.String())
	}
}

// The reviewer's M1: deny policies written the ways Cilium allows, and a
// policy on the pods at the other end, all written after the connection was
// last seen. Each is found, the ones on the workload are listed, and the
// connection is not said to stay allowed.
func TestProposalFindsPoliciesHoweverTheySelect(t *testing.T) {
	made := func(o *unstructured.Unstructured) *unstructured.Unstructured {
		o.SetCreationTimestamp(metav1.Now())
		return o
	}
	deny := []interface{}{map[string]interface{}{"toEndpoints": []interface{}{map[string]interface{}{}}}}
	store := trafficStoreWith(t, []runtime.Object{ciliumDaemonSet}, []runtime.Object{
		made(trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "by-any-source", map[string]interface{}{
			"endpointSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"any:app": "checkout"}}, "egressDeny": deny,
		})),
		made(trafficPolicyObject("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "by-namespace-label", map[string]interface{}{
			"endpointSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name": "shop"}}, "egressDeny": deny,
		})),
		made(trafficPolicyObject("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "of-another-namespace", map[string]interface{}{
			"endpointSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"k8s:io.kubernetes.pod.namespace": "payments"}}, "egressDeny": deny,
		})),
		made(trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "by-expression", map[string]interface{}{
			"endpointSelector": map[string]interface{}{"matchExpressions": []interface{}{
				map[string]interface{}{"key": "app", "operator": "In", "values": []interface{}{"checkout", "cart"}}}},
			"egressDeny": deny,
		})),
		made(trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "by-cluster-name", map[string]interface{}{
			"endpointSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"io.cilium.k8s.policy.cluster": "east"}}, "egressDeny": deny,
		})),
		made(trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "of-another-account", map[string]interface{}{
			"endpointSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"io.cilium.k8s.policy.serviceaccount": "cart"}}, "egressDeny": deny,
		})),
		made(trafficPolicyObject("networking.k8s.io/v1", "NetworkPolicy", "shop", "orders-db-only-web", map[string]interface{}{
			"podSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"app": "orders-db"}}, "policyTypes": []interface{}{"Ingress"},
		})),
	})
	w, res := proposal(t, store, nil, checkoutQuery)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var names []string
	for _, p := range res.Policies {
		name := p.Name
		if p.Maybe {
			name += "?"
		}
		names = append(names, name)
	}
	if got := strings.Join(names, " "); got != "by-any-source by-cluster-name? by-expression by-namespace-label platform-lockdown shop-baseline" {
		t.Errorf("policies on the workload: %s", got)
	}
	for _, r := range res.Rows {
		if r.Blocked {
			continue
		}
		if r.Doubt == "" || r.DoubtUntouched == "" {
			t.Errorf("%s %s:%s is not in doubt: %+v", r.Direction, r.Peer.Name, r.Port, r)
		}
	}

	// Without them, what was let through is shown to get through.
	_, res = proposal(t, trafficStore(t), nil, checkoutQuery)
	for _, r := range res.Rows {
		if !r.Blocked && (r.Doubt != "" || r.DoubtUntouched != "") {
			t.Errorf("%s %s:%s is in doubt: %+v", r.Direction, r.Peer.Name, r.Port, r)
		}
	}
}

// The second review's R1. Every policy here was written before the traffic and
// stopped nothing then. A label put on a pod template, on a namespace, on the
// peer's template, on one running pod, or a different service account, and it
// stops a connection that was seen to get through: no time on any policy says
// so. The row is judged by the policies and labels there are now, at both
// ends, and is not said to stay allowed.
func TestProposalGoesByThePoliciesAndLabelsThereAreNow(t *testing.T) {
	labels := func(l ...string) map[string]interface{} {
		m := map[string]interface{}{}
		for i := 0; i < len(l); i += 2 {
			m[l[i]] = l[i+1]
		}
		return map[string]interface{}{"matchLabels": m}
	}
	off := map[string]interface{}{"egress": false, "ingress": false}
	denyTo := func(l ...string) []interface{} {
		return []interface{}{map[string]interface{}{"toEndpoints": []interface{}{labels(l...)}}}
	}
	policies := func() []runtime.Object {
		return []runtime.Object{
			trafficPolicyObject("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "restricted-zone-no-e", map[string]interface{}{
				"endpointSelector": labels("zone", "restricted"), "enableDefaultDeny": off, "egressDeny": denyTo("app", "oneoff-e"),
			}),
			trafficPolicyObject("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "lockdown-ns-no-f", map[string]interface{}{
				"endpointSelector": labels("io.cilium.k8s.namespace.labels.lockdown", "true"), "enableDefaultDeny": off, "egressDeny": denyTo("app", "oneoff-f"),
			}),
			trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "api-no-blocked-peers", map[string]interface{}{
				"endpointSelector": labels("app", "api"), "enableDefaultDeny": off, "egressDeny": denyTo("blocked", "yes"),
			}),
			trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "quarantine-in", map[string]interface{}{
				"endpointSelector": labels("quarantine", "yes"),
				"ingress":          []interface{}{map[string]interface{}{"fromEndpoints": []interface{}{labels("app", "nobody")}}},
			}),
			trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "robots-no-e", map[string]interface{}{
				"endpointSelector": labels("io.cilium.k8s.policy.serviceaccount", "robot"), "enableDefaultDeny": off, "egressDeny": denyTo("app", "oneoff-e"),
			}),
			trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "lone-dns-only", map[string]interface{}{
				"endpointSelector": labels("role", "restricted-client"),
				"egress": []interface{}{map[string]interface{}{
					"toEndpoints": []interface{}{labels("k8s:io.kubernetes.pod.namespace", "kube-system", "k8s-app", "kube-dns")},
					"toPorts":     []interface{}{map[string]interface{}{"ports": []interface{}{map[string]interface{}{"port": "53", "protocol": "ANY"}}}},
				}},
			}),
		}
	}
	pod := func(name string, l map[string]string, owner string) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name, Labels: l}}
		if owner != "" {
			yes := true
			p.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: owner, Controller: &yes}}
		}
		return p
	}
	replicas := func(name, of string) *appsv1.ReplicaSet {
		yes := true
		return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name,
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: of, Controller: &yes}}}}
	}
	type cluster struct {
		namespace map[string]string
		api       *appsv1.Deployment
		peers     map[string]map[string]string
		apiPod    map[string]string
		gPod      map[string]string
		lone      map[string]string
	}
	plain := func() cluster {
		return cluster{
			namespace: map[string]string{"kubernetes.io/metadata.name": "shop"},
			api:       trafficDeployment("shop", "api", map[string]string{"app": "api"}),
			peers:     map[string]map[string]string{"e": {"app": "oneoff-e"}, "f": {"app": "oneoff-f"}, "g": {"app": "oneoff-g"}, "h": {"app": "oneoff-h"}},
			apiPod:    map[string]string{"app": "api", "pod-template-hash": "5bbc"},
			gPod:      map[string]string{"app": "oneoff-g", "pod-template-hash": "77d"},
			lone:      map[string]string{"app": "lone"},
		}
	}
	rows := func(c cluster) map[string]k8s.TrafficRow {
		t.Helper()
		objects := []runtime.Object{ciliumDaemonSet,
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop", Labels: c.namespace}},
			c.api, replicas("api-5bbc", "api"), pod("api-5bbc-x", c.apiPod, "api-5bbc"),
			replicas("oneoff-g-77d", "oneoff-g"), pod("oneoff-g-77d-x", c.gPod, "oneoff-g-77d"),
			pod("lone", c.lone, ""),
		}
		seen := []k8s.CiliumTopoEntry{{Key: "lone", SrcNs: "shop", SrcPod: "lone", DstNs: "shop", DstPod: "api-5bbc-x", DstOwner: "Deployment/api",
			Port: "8080", Protocol: "TCP", Verdict: "allowed", Count: 2}}
		for name, l := range c.peers {
			objects = append(objects, trafficDeployment("shop", "oneoff-"+name, l))
			seen = append(seen, k8s.CiliumTopoEntry{Key: name, SrcNs: "shop", SrcPod: "api-5bbc-x", SrcOwner: "Deployment/api",
				DstNs: "shop", DstPod: "oneoff-" + name + "-x", DstOwner: "Deployment/oneoff-" + name, Port: "9100", Protocol: "TCP", Verdict: "allowed", Count: 2})
		}
		w, res := proposal(t, trafficCluster(t, objects, policies(), seen), nil, "namespace=shop&kind=Deployment&name=api&range=24h")
		if w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		out := map[string]k8s.TrafficRow{}
		for _, r := range res.Rows {
			out[r.Peer.Name] = r
		}
		if len(out) != 5 {
			t.Fatalf("rows %v", out)
		}
		return out
	}

	// As the traffic was seen: every policy is there and none stops anything.
	for name, r := range rows(plain()) {
		if r.Doubt != "" || r.DoubtUntouched != "" {
			t.Errorf("%s, before any label: %q / %q", name, r.Doubt, r.DoubtUntouched)
		}
	}

	for _, tc := range []struct {
		name   string
		change func(*cluster)
		row    string
		want   string
	}{
		{"a label on the pod template", func(c *cluster) { c.api.Spec.Template.Labels["zone"] = "restricted" }, "oneoff-e", "restricted-zone-no-e denies it"},
		{"a label on the namespace", func(c *cluster) { c.namespace["lockdown"] = "true" }, "oneoff-f", "lockdown-ns-no-f denies it"},
		{"a label on the peer's template", func(c *cluster) { c.peers["g"]["blocked"] = "yes" }, "oneoff-g", "api-no-blocked-peers denies it"},
		{"a label that brings the peer under a policy", func(c *cluster) { c.peers["h"]["quarantine"] = "yes" }, "oneoff-h", "quarantine-in does not allow it"},
		{"a label on a running pod, not on its template", func(c *cluster) { c.apiPod["zone"] = "restricted" }, "oneoff-e", "restricted-zone-no-e denies it"},
		{"a label on a running pod of the peer", func(c *cluster) { c.gPod["blocked"] = "yes" }, "oneoff-g", "api-no-blocked-peers denies it"},
		{"a peer that is a pod nothing owns", func(c *cluster) { c.lone["role"] = "restricted-client" }, "lone", "lone-dns-only does not allow it"},
		{"a policy that selects by service account", func(c *cluster) { c.api.Spec.Template.Spec.ServiceAccountName = "robot" }, "oneoff-e", "robots-no-e denies it"},
	} {
		c := plain()
		tc.change(&c)
		got := rows(c)
		for name, r := range got {
			want := ""
			if name == tc.row {
				want = tc.want
			}
			if r.Doubt != want || r.DoubtUntouched != want {
				t.Errorf("%s: %s is %q / %q, want %q", tc.name, name, r.Doubt, r.DoubtUntouched, want)
			}
		}
	}
}

// The reviewer's M3: another workload whose pods the policy's selector also
// selects is named.
func TestProposalNamesWhatElseTheSelectorSelects(t *testing.T) {
	store := trafficStoreWith(t, []runtime.Object{ciliumDaemonSet,
		trafficDeployment("shop", "checkout-canary", map[string]string{"app": "checkout", "track": "canary"}),
		trafficDeployment("payments", "checkout", map[string]string{"app": "checkout"}),
	}, nil)
	_, res := proposal(t, store, nil, checkoutQuery)
	if len(res.AlsoSelects) != 1 || res.AlsoSelects[0] != (k8s.TrafficWorkload{Kind: "Deployment", Name: "checkout-canary"}) {
		t.Errorf("also selects %+v", res.AlsoSelects)
	}
	if _, res = proposal(t, trafficStore(t), nil, checkoutQuery); len(res.AlsoSelects) != 0 {
		t.Errorf("also selects %+v", res.AlsoSelects)
	}
}

// The reviewer's M2 and S6: one proposal at a time, and a second is told so
// at once.
func TestProposalsAreOneAtATime(t *testing.T) {
	store := trafficStore(t)
	proposing <- struct{}{}
	w, _ := proposal(t, store, nil, checkoutQuery)
	<-proposing
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("a second proposal: %d %s", w.Code, w.Body.String())
	}
	if w, _ := proposal(t, store, nil, checkoutQuery); w.Code != http.StatusOK {
		t.Errorf("after the first is done: %d %s", w.Code, w.Body.String())
	}
}

// The reviewer's M1 of the third round, on a cluster: checkout may only send
// to the ledger, and the policy that would let it reach the database is one
// Cilium rejected. The database row is not said to stay allowed, and the
// rejected policy is not listed as on the workload.
func TestProposalDoesNotCountAPolicyCiliumRejected(t *testing.T) {
	selector := map[string]interface{}{"matchLabels": map[string]interface{}{"app": "checkout"}}
	to := func(l ...string) []interface{} {
		return []interface{}{map[string]interface{}{"toEndpoints": []interface{}{map[string]interface{}{"matchLabels": map[string]interface{}{l[0]: l[1]}}}}}
	}
	allow := trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "to-database", map[string]interface{}{"endpointSelector": selector, "egress": to("app", "orders-db")})
	rest := trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "to-the-rest", map[string]interface{}{"endpointSelector": selector, "egress": []interface{}{
		map[string]interface{}{"toEntities": []interface{}{"cluster"}, "toPorts": []interface{}{map[string]interface{}{"ports": []interface{}{
			map[string]interface{}{"port": "53", "protocol": "ANY"}, map[string]interface{}{"port": "8443", "protocol": "TCP"}}}}},
	}})
	database := func(valid string) k8s.TrafficRow {
		t.Helper()
		allow.Object["status"] = map[string]interface{}{"conditions": []interface{}{map[string]interface{}{"type": "Valid", "status": valid}}}
		w, res := proposal(t, trafficStoreWith(t, []runtime.Object{ciliumDaemonSet}, []runtime.Object{allow, rest}), nil, checkoutQuery)
		if w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		listed := false
		for _, p := range res.Policies {
			listed = listed || p.Name == "to-database"
		}
		if listed != (valid == "True") {
			t.Errorf("Valid=%s: listed as on the workload: %v", valid, listed)
		}
		for _, r := range res.Rows {
			if r.Peer.Name == "orders-db" {
				return r
			}
		}
		t.Fatalf("no database row in %+v", res.Rows)
		return k8s.TrafficRow{}
	}
	if r := database("True"); r.Doubt != "" || r.DoubtUntouched != "" {
		t.Errorf("valid: %q / %q", r.Doubt, r.DoubtUntouched)
	}
	if r := database("False"); r.Doubt != "" || r.DoubtUntouched != "to-the-rest does not allow it" {
		t.Errorf("rejected: %q / %q", r.Doubt, r.DoubtUntouched)
	}
}

// A policy changed into one Cilium rejects is listed with what Cilium said of
// it. An account that may not read the policy is told neither its name nor
// the message.
func TestProposalShowsWhyCiliumRejectedAPolicy(t *testing.T) {
	const message = "combining FromEndpoints and FromCIDR is not supported yet"
	rejected := trafficPolicyObject("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "platform-edit", map[string]interface{}{
		"endpointSelector": map[string]interface{}{},
	})
	rejected.SetGeneration(2)
	rejected.Object["status"] = map[string]interface{}{"conditions": []interface{}{map[string]interface{}{"type": "Valid", "status": "False", "message": message}}}
	store := trafficStoreWith(t, []runtime.Object{ciliumDaemonSet}, []runtime.Object{rejected})

	w, res := proposal(t, store, nil, checkoutQuery)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	said := ""
	for _, p := range res.Policies {
		if p.Name == "platform-edit" {
			said = p.Rejected
		} else if p.Rejected != "" {
			t.Errorf("%s is listed as rejected: %q", p.Name, p.Rejected)
		}
	}
	if said != message {
		t.Errorf("what Cilium said: %q", said)
	}
	for _, r := range res.Rows {
		if r.Doubt != "platform-edit is not valid" {
			t.Errorf("%s: %q", r.Peer.Name, r.Doubt)
		}
	}

	w, res = proposal(t, store, []string{"shop"}, checkoutQuery)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if body := w.Body.String(); strings.Contains(body, "platform-edit") || strings.Contains(body, "FromCIDR") {
		t.Errorf("an account of one namespace is shown the cluster-wide policy: %s", body)
	}
	for _, r := range res.Rows {
		if r.Doubt != "a policy is not valid" {
			t.Errorf("%s, for an account of one namespace: %q", r.Peer.Name, r.Doubt)
		}
	}
}
