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
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": apiVersion, "kind": kind, "metadata": meta, "spec": spec,
	}}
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
	typed := k8sfake.NewSimpleClientset(append([]runtime.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop", Labels: map[string]string{"kubernetes.io/metadata.name": "shop"}}},
		trafficDeployment("shop", "checkout", map[string]string{"app": "checkout"}),
		trafficDeployment("shop", "orders-db", map[string]string{"app": "orders-db"}),
		trafficDeployment("payments", "ledger", map[string]string{"team": "secret-team"}),
		trafficDeployment("kube-system", "coredns", map[string]string{"k8s-app": "kube-dns"}),
	}, objects...)...)
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}:            "CiliumNetworkPolicyList",
		{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"}: "CiliumClusterwideNetworkPolicyList",
		{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}:          "NetworkPolicyList",
		{Group: "cilium.io", Version: "v2", Resource: "ciliumnodes"}:                      "CiliumNodeList",
	}, append([]runtime.Object{
		trafficPolicyObject("networking.k8s.io/v1", "NetworkPolicy", "shop", "shop-baseline", map[string]interface{}{
			"podSelector": map[string]interface{}{}, "policyTypes": []interface{}{"Ingress"},
		}),
		trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "other-app", map[string]interface{}{
			"endpointSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"app": "other"}},
		}),
		trafficPolicyObject("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "platform-lockdown", map[string]interface{}{
			"endpointSelector": map[string]interface{}{},
			"egressDeny":       []interface{}{map[string]interface{}{"toCIDR": []interface{}{"192.0.2.0/24"}}},
		}),
		trafficPolicyObject("networking.k8s.io/v1", "NetworkPolicy", "payments", "ledger-ingress", map[string]interface{}{
			"podSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"team": "secret-team"}},
		}),
	}, policies...)...)
	store := k8s.NewStore(dyn, typed, nil, "")

	dir := t.TempDir()
	now := time.Now()
	entry := func(dstNs, dstPod, dstOwner, port, proto, verdict, policy string) k8s.CiliumTopoEntry {
		return k8s.CiliumTopoEntry{
			Key:   dstNs + dstPod + port + proto + verdict,
			SrcNs: "shop", SrcPod: "checkout-7c9-x", SrcOwner: "Deployment/checkout",
			DstNs: dstNs, DstPod: dstPod, DstOwner: dstOwner,
			Port: port, Protocol: proto, Verdict: verdict, PolicyName: policy, Count: 3, LastSeen: now.Add(-time.Hour),
		}
	}
	f, err := os.Create(filepath.Join(dir, now.Add(-time.Hour).UTC().Format("20060102T15")+".json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	if err := json.NewEncoder(zw).Encode([]k8s.CiliumTopoEntry{
		entry("shop", "orders-db-0", "Deployment/orders-db", "5432", "TCP", "allowed", ""),
		entry("payments", "ledger-1", "Deployment/ledger", "8443", "TCP", "allowed", ""),
		entry("payments", "ledger-1", "Deployment/ledger", "9000", "TCP", "dropped", "ledger-ingress"),
		entry("kube-system", "coredns-1", "Deployment/coredns", "53", "UDP", "allowed", ""),
	}); err != nil {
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
		made(trafficPolicyObject("cilium.io/v2", "CiliumNetworkPolicy", "shop", "by-service-account", map[string]interface{}{
			"endpointSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"io.cilium.k8s.policy.serviceaccount": "checkout"}}, "egressDeny": deny,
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
	if got := strings.Join(names, " "); got != "by-any-source by-expression by-namespace-label by-service-account? platform-lockdown shop-baseline" {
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

	// With nothing written since, nothing is in doubt.
	_, res = proposal(t, trafficStore(t), nil, checkoutQuery)
	for _, r := range res.Rows {
		if r.Doubt != "" || r.DoubtUntouched != "" {
			t.Errorf("%s %s:%s is in doubt: %+v", r.Direction, r.Peer.Name, r.Port, r)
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
