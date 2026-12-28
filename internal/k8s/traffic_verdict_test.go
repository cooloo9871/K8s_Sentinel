package k8s

import (
	"strconv"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type obj = map[string]interface{}
type list = []interface{}

func matchLabels(l ...string) obj {
	m := obj{}
	for i := 0; i < len(l); i += 2 {
		m[l[i]] = l[i+1]
	}
	return obj{"matchLabels": m}
}

func ports(p ...string) list {
	var out list
	for i := 0; i < len(p); i += 2 {
		out = append(out, obj{"port": p[i], "protocol": p[i+1]})
	}
	return list{obj{"ports": out}}
}

func verdictPolicies(policies ...clusterPolicy) *trafficPolicies {
	return &trafficPolicies{all: policies, namespaces: map[string]map[string]string{
		"shop": {"kubernetes.io/metadata.name": "shop", "tier": "front"},
		"ops":  {"kubernetes.io/metadata.name": "ops"},
	}}
}

func cnp(namespace, name string, spec obj) clusterPolicy {
	return clusterPolicy{kind: KindCilium, namespace: namespace, Name: name, item: unstructured.Unstructured{Object: obj{"spec": spec}}}
}

func netpol(namespace, name string, spec obj) clusterPolicy {
	return clusterPolicy{kind: KindKubernetes, namespace: namespace, Name: name, item: unstructured.Unstructured{Object: obj{"spec": spec}}}
}

func podEnd(namespace string, l ...string) policyEnd {
	m := map[string]string{}
	for i := 0; i < len(l); i += 2 {
		m[l[i]] = l[i+1]
	}
	return policyEnd{pod: true, namespace: namespace, labels: m, account: "default"}
}

// What each kind of rule reaches, read the way Cilium reads it: a connection
// is shown to get through only by a plain yes, and anything this does not work
// out is not one.
func TestTrafficVerdictReadsEachKindOfRule(t *testing.T) {
	api, db, cache := podEnd("shop", "app", "api"), podEnd("shop", "app", "db"), podEnd("ops", "app", "cache")
	world := policyEnd{ip: "203.0.113.9", entities: []string{"world"}}
	nodePort := policyEnd{entities: []string{"world"}}
	apiServer := policyEnd{ip: "10.89.0.2", entities: []string{"host", "kube-apiserver"}}
	// On api, one policy that governs egress with this one rule.
	egress := func(rule obj) *trafficPolicies {
		return verdictPolicies(cnp("shop", "api-egress", obj{"endpointSelector": matchLabels("app", "api"), "egress": list{rule}}))
	}
	deny := func(rule obj) *trafficPolicies {
		return verdictPolicies(cnp("shop", "api-deny", obj{"endpointSelector": matchLabels("app", "api"),
			"enableDefaultDeny": obj{"egress": false}, "egressDeny": list{rule}}))
	}
	native := func(rule obj) *trafficPolicies {
		return verdictPolicies(netpol("shop", "api-egress", obj{"podSelector": matchLabels("app", "api"), "policyTypes": list{"Egress"}, "egress": list{rule}}))
	}
	for _, tc := range []struct {
		name     string
		policies *trafficPolicies
		other    policyEnd
		port     string
		protocol string
		want     string
	}{
		{"no policy on either end", verdictPolicies(), db, "5432", "TCP", ""},
		{"labels in the policy's own namespace", egress(obj{"toEndpoints": list{matchLabels("app", "db")}}), db, "5432", "TCP", ""},
		{"labels do not reach another namespace", egress(obj{"toEndpoints": list{matchLabels("app", "cache")}}), cache, "6379", "TCP", "api-egress does not allow it"},
		{"labels with the namespace named", egress(obj{"toEndpoints": list{matchLabels("app", "cache", "k8s:io.kubernetes.pod.namespace", "ops")}}), cache, "6379", "TCP", ""},
		{"a label from another source", egress(obj{"toEndpoints": list{matchLabels("mesh:app", "db")}}), db, "5432", "TCP", "api-egress may not allow it"},
		{"the right port", egress(obj{"toEndpoints": list{matchLabels("app", "db")}, "toPorts": ports("5432", "TCP")}), db, "5432", "TCP", ""},
		{"another port", egress(obj{"toEndpoints": list{matchLabels("app", "db")}, "toPorts": ports("5433", "TCP")}), db, "5432", "TCP", "api-egress does not allow it"},
		{"another protocol", egress(obj{"toEndpoints": list{matchLabels("app", "db")}, "toPorts": ports("5432", "UDP")}), db, "5432", "TCP", "api-egress does not allow it"},
		{"a port by name", egress(obj{"toEndpoints": list{matchLabels("app", "db")}, "toPorts": ports("postgres", "TCP")}), db, "5432", "TCP", "api-egress may not allow it"},
		{"a range of ports", egress(obj{"toPorts": list{obj{"ports": list{obj{"port": "5000", "endPort": int64(6000)}}}}}), db, "5432", "TCP", ""},
		{"a port with rules on HTTP", egress(obj{"toPorts": list{obj{"ports": list{obj{"port": "5432"}}, "rules": obj{"http": list{obj{"method": "GET"}}}}}}), db, "5432", "TCP", "api-egress may not allow it"},
		{"DNS over one protocol only", egress(obj{"toPorts": ports("53", "UDP")}), db, "53", "UDP+TCP", "api-egress does not allow it"},
		{"DNS over both", egress(obj{"toPorts": ports("53", "ANY")}), db, "53", "UDP+TCP", ""},
		{"a port that was not kept, any port allowed", egress(obj{"toEndpoints": list{matchLabels("app", "db")}}), db, "dynamic", "TCP", ""},
		{"a port that was not kept, one low port allowed", egress(obj{"toPorts": ports("5432", "TCP")}), db, "dynamic", "TCP", "api-egress does not allow it"},
		{"a port that was not kept, one high port allowed", egress(obj{"toPorts": ports("50051", "TCP")}), db, "dynamic", "TCP", "api-egress may not allow it"},
		{"entity cluster and a pod", egress(obj{"toEntities": list{"cluster"}}), cache, "6379", "TCP", ""},
		{"entity world and a pod", egress(obj{"toEntities": list{"world"}}), db, "5432", "TCP", "api-egress does not allow it"},
		{"entity world and outside", egress(obj{"toEntities": list{"world"}}), world, "443", "TCP", ""},
		{"entity kube-apiserver", egress(obj{"toEntities": list{"kube-apiserver"}}), apiServer, "6443", "TCP", ""},
		{"entity cluster and outside", egress(obj{"toEntities": list{"cluster"}}), world, "443", "TCP", "api-egress does not allow it"},
		{"a deny of labelled pods and outside", deny(obj{"toEndpoints": list{obj{"matchLabels": obj{"blocked": "yes"}}}}), world, "443", "TCP", ""},
		{"a deny of a reserved identity and outside", deny(obj{"toEndpoints": list{obj{"matchLabels": obj{"reserved:world": ""}}}}), world, "443", "TCP", "api-deny may deny it"},
		{"an address and outside", egress(obj{"toCIDR": list{"203.0.113.0/24"}}), world, "443", "TCP", ""},
		{"an address with an exception", egress(obj{"toCIDRSet": list{obj{"cidr": "203.0.113.0/24", "except": list{"203.0.113.8/29"}}}}), world, "443", "TCP", "api-egress does not allow it"},
		{"an address and a pod", egress(obj{"toCIDR": list{"0.0.0.0/0"}}), db, "5432", "TCP", "api-egress does not allow it"},
		{"an address and all of outside behind a node", egress(obj{"toCIDR": list{"203.0.113.0/24"}}), nodePort, "443", "TCP", "api-egress may not allow it"},
		{"a name looked up in DNS", egress(obj{"toFQDNs": list{obj{"matchName": "example.com"}}}), world, "443", "TCP", "api-egress may not allow it"},
		{"a rule with nothing in it", egress(obj{}), db, "5432", "TCP", "api-egress may not allow it"},

		{"a deny that reaches it", deny(obj{"toEndpoints": list{matchLabels("app", "db")}}), db, "5432", "TCP", "api-deny denies it"},
		{"a deny for another peer", deny(obj{"toEndpoints": list{matchLabels("app", "other")}}), db, "5432", "TCP", ""},
		{"a deny for another port", deny(obj{"toEndpoints": list{matchLabels("app", "db")}, "toPorts": ports("9000", "TCP")}), db, "5432", "TCP", ""},
		{"a deny that cannot be worked out", deny(obj{"toFQDNs": list{obj{"matchPattern": "*"}}}), world, "443", "TCP", "api-deny may deny it"},
		{"a deny on one of DNS's protocols", deny(obj{"toPorts": ports("53", "TCP")}), db, "53", "UDP+TCP", "api-deny denies it"},

		{"native: pods of the namespace", native(obj{"to": list{obj{"podSelector": matchLabels("app", "db")}}}), db, "5432", "TCP", ""},
		{"native: pods of another namespace need its selector", native(obj{"to": list{obj{"podSelector": matchLabels("app", "cache")}}}), cache, "6379", "TCP", "api-egress does not allow it"},
		{"native: a namespace by its labels", native(obj{"to": list{obj{"namespaceSelector": matchLabels("kubernetes.io/metadata.name", "ops")}}}), cache, "6379", "TCP", ""},
		{"native: no peers is every peer", native(obj{"ports": list{obj{"port": int64(6379)}}}), cache, "6379", "TCP", ""},
		{"native: a port is TCP unless it says", native(obj{"ports": list{obj{"port": int64(53)}}}), db, "53", "UDP+TCP", "api-egress does not allow it"},
		{"native: an address block and outside", native(obj{"to": list{obj{"ipBlock": obj{"cidr": "0.0.0.0/0", "except": list{"203.0.113.0/24"}}}}}), world, "443", "TCP", "api-egress does not allow it"},
		{"native: a port by name", native(obj{"ports": list{obj{"port": "postgres"}}}), db, "5432", "TCP", "api-egress may not allow it"},
	} {
		got := tc.policies.verdict([]policyEnd{api}, []policyEnd{tc.other}, "egress", tc.port, tc.protocol)
		if got.Untouched != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got.Untouched, tc.want)
		}
	}
}

// Which policies govern a direction, and what a rule of the new policy
// changes: it allows at the selected pods, where only a deny still stops the
// connection, and it allows nothing at the other end.
func TestTrafficVerdictAtBothEnds(t *testing.T) {
	api, db := []policyEnd{podEnd("shop", "app", "api")}, []policyEnd{podEnd("shop", "app", "db")}
	check := func(name string, p *trafficPolicies, direction, ticked, untouched string) {
		t.Helper()
		got := p.verdict(api, db, direction, "5432", "TCP")
		if got.Ticked != ticked || got.Untouched != untouched {
			t.Errorf("%s: %q / %q, want %q / %q", name, got.Ticked, got.Untouched, ticked, untouched)
		}
	}
	allowlist := cnp("shop", "api-allowlist", obj{"endpointSelector": matchLabels("app", "api"), "egress": list{obj{"toEndpoints": list{matchLabels("app", "web")}}}})
	check("an allowlist on the selected pods", verdictPolicies(allowlist), "egress", "", "api-allowlist does not allow it")
	check("which governs egress only", verdictPolicies(allowlist), "ingress", "", "")

	dbIngress := netpol("shop", "db-ingress", obj{"podSelector": matchLabels("app", "db"), "ingress": list{obj{"from": list{obj{"podSelector": matchLabels("app", "web")}}}}})
	check("an allowlist at the other end", verdictPolicies(dbIngress), "egress", "db-ingress does not allow it", "db-ingress does not allow it")
	check("which governs what comes in to it only", verdictPolicies(dbIngress), "ingress", "", "")

	// Deny rules alone put the direction under default deny, unless the
	// policy says they do not.
	denyOnly := cnp("", "no-metadata", obj{"endpointSelector": obj{}, "egressDeny": list{obj{"toCIDR": list{"169.254.169.254/32"}}}})
	check("deny rules alone", verdictPolicies(denyOnly), "egress", "", "no-metadata does not allow it")
	denyOnly.item.Object["spec"].(obj)["enableDefaultDeny"] = obj{"egress": false}
	check("deny rules that leave the rest alone", verdictPolicies(denyOnly), "egress", "", "")

	// A policy that may be on the pod, by a label this cannot read.
	unsure := cnp("shop", "east-only", obj{"endpointSelector": matchLabels("io.cilium.k8s.policy.cluster", "east"), "egress": list{obj{"toEndpoints": list{matchLabels("app", "web")}}}})
	check("a policy that may apply", verdictPolicies(unsure), "egress", "", "east-only may not allow it")

	// One the account may not see is counted and not named.
	hidden := allowlist
	hidden.Hidden = true
	check("a policy out of sight", verdictPolicies(hidden), "egress", "", "a policy does not allow it")

	// Every pod at either end is asked about: one labelled by hand is enough.
	two := append([]policyEnd{podEnd("shop", "app", "db", "blocked", "yes")}, db...)
	blocked := cnp("shop", "api-no-blocked", obj{"endpointSelector": matchLabels("app", "api"), "enableDefaultDeny": obj{"egress": false},
		"egressDeny": list{obj{"toEndpoints": list{matchLabels("blocked", "yes")}}}})
	if got := verdictPolicies(blocked).verdict(api, two, "egress", "5432", "TCP"); got.Ticked != "api-no-blocked denies it" {
		t.Errorf("one pod of two: %+v", got)
	}
	if got := verdictPolicies().verdict(api, nil, "egress", "5432", "TCP"); got.Ticked != "Peer not running" {
		t.Errorf("no pod at the other end: %+v", got)
	}
}

// The reviewer's M1 of the third round. Cilium rejects a policy it cannot
// load, and says so in its status: such a policy allows nothing. Where it was
// valid before, the version before stays in force and cannot be read.
func TestTrafficVerdictGoesByWhatCiliumLoaded(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	policy := func(generation int64, valid string, written, checked time.Duration) *unstructured.Unstructured {
		o := &unstructured.Unstructured{Object: obj{"spec": obj{}}}
		o.SetGeneration(generation)
		if valid != "" {
			o.Object["status"] = obj{"conditions": list{obj{"type": "Valid", "status": valid, "lastTransitionTime": now.Add(-checked).Format(time.RFC3339)}}}
		}
		at := metav1.NewTime(now.Add(-written))
		o.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: "kubectl", Time: &at, FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{}}`)}}})
		return o
	}
	for _, tc := range []struct {
		name   string
		item   *unstructured.Unstructured
		loaded int
		unread string
	}{
		{"valid", policy(1, "True", time.Second, 0), loadedYes, ""},
		{"rejected when made", policy(1, "False", time.Hour, time.Hour), loadedNot, ""},
		{"just made, not checked", policy(1, "", time.Second, 0), loadedMaybe, ""},
		{"changed and rejected", policy(2, "False", time.Hour, time.Hour), loadedUnknown, "is not valid"},
		{"changed, never checked", policy(3, "", time.Hour, 0), loadedUnknown, "is not checked yet"},
		{"changed a moment ago, the mark is the old one", policy(2, "True", 5*time.Second, time.Hour), loadedUnknown, "is not checked yet"},
		{"changed a moment ago and marked since", policy(2, "True", 5*time.Second, 2*time.Second), loadedYes, ""},
		{"changed long ago", policy(2, "True", time.Hour, 2*time.Hour), loadedYes, ""},
	} {
		if loaded, unread := policyLoaded(tc.item, now); loaded != tc.loaded || unread != tc.unread {
			t.Errorf("%s: %d %q, want %d %q", tc.name, loaded, unread, tc.loaded, tc.unread)
		}
	}

	api, web := []policyEnd{podEnd("shop", "app", "api")}, []policyEnd{podEnd("shop", "app", "web")}
	onlyBatch := cnp("shop", "t", obj{"endpointSelector": matchLabels("app", "api"), "ingress": list{obj{"fromEndpoints": list{matchLabels("app", "batch")}}}})
	fromWeb := func(loaded int, unread string) clusterPolicy {
		p := cnp("shop", "t2", obj{"endpointSelector": matchLabels("app", "api"), "ingress": list{obj{"fromEndpoints": list{matchLabels("app", "web")}}}})
		p.loaded, p.unread = loaded, unread
		return p
	}
	deny := func(loaded int, unread string) clusterPolicy {
		p := cnp("shop", "t3", obj{"endpointSelector": matchLabels("app", "api"), "enableDefaultDeny": obj{"ingress": false},
			"ingressDeny": list{obj{"fromEndpoints": list{matchLabels("app", "web")}}}})
		p.loaded, p.unread = loaded, unread
		return p
	}
	for _, tc := range []struct {
		name              string
		policies          *trafficPolicies
		ticked, untouched string
	}{
		{"allowed by a valid policy", verdictPolicies(onlyBatch, fromWeb(loadedYes, "")), "", ""},
		{"allowed only by one that was rejected", verdictPolicies(onlyBatch, fromWeb(loadedNot, "")), "", "t does not allow it"},
		{"allowed only by one not checked", verdictPolicies(onlyBatch, fromWeb(loadedMaybe, "")), "", "t may not allow it"},
		{"allowed only by one whose change was rejected", verdictPolicies(onlyBatch, fromWeb(loadedUnknown, "is not valid")), "t2 is not valid", "t2 is not valid"},
		{"a rejected policy alone does nothing", verdictPolicies(fromWeb(loadedNot, "")), "", ""},
		{"denied by one that was rejected", verdictPolicies(deny(loadedNot, "")), "", ""},
		{"denied by one not checked", verdictPolicies(deny(loadedMaybe, "")), "t3 may deny it", "t3 may deny it"},
		{"one whose change was rejected, whatever it says now", verdictPolicies(deny(loadedUnknown, "is not checked yet")), "t3 is not checked yet", "t3 is not checked yet"},
	} {
		if got := tc.policies.verdict(api, web, "ingress", "8080", "TCP"); got.Ticked != tc.ticked || got.Untouched != tc.untouched {
			t.Errorf("%s: %q / %q, want %q / %q", tc.name, got.Ticked, got.Untouched, tc.ticked, tc.untouched)
		}
	}
	// The version in force may select pods this one does not: every pod of
	// the namespace, and of no other.
	other := verdictPolicies(fromWeb(loadedUnknown, "is not valid"))
	if got := other.verdict([]policyEnd{podEnd("shop", "app", "db")}, []policyEnd{podEnd("ops", "app", "cache")}, "egress", "6379", "TCP"); got.Ticked != "t2 is not valid" {
		t.Errorf("another pod of the namespace: %+v", got)
	}
	if got := other.verdict([]policyEnd{podEnd("ops", "app", "batch")}, []policyEnd{podEnd("ops", "app", "cache")}, "egress", "6379", "TCP"); got.Ticked != "" {
		t.Errorf("a pod of another namespace: %+v", got)
	}
}

// The reviewer's M2: what a row costs has a bound, the request's end is
// obeyed, and pods are told apart only by labels a policy asks about.
func TestTrafficVerdictIsBounded(t *testing.T) {
	many := func(app string, n int) []policyEnd {
		out := make([]policyEnd, n)
		for i := range out {
			out[i] = podEnd("shop", "app", app, "shard", strconv.Itoa(i))
		}
		return out
	}
	p := verdictPolicies()
	if got := p.verdict(many("api", 51), many("web", 50), "ingress", "8080", "TCP"); got.Ticked != "Too many pods to check" || got.Untouched != "Too many pods to check" {
		t.Errorf("past the bound: %+v", got)
	}
	if got := p.verdict(many("api", 50), many("web", 50), "ingress", "8080", "TCP"); got.Ticked != "" {
		t.Errorf("at the bound: %+v", got)
	}
	p.stop = func() bool { return true }
	if got := p.verdict(many("api", 1), many("web", 1), "ingress", "8080", "TCP"); got.Ticked != "Too many pods to check" {
		t.Errorf("a request that is over: %+v", got)
	}

	keys := map[string]bool{}
	selectorKeys(obj{"endpointSelector": matchLabels("k8s:app", "api"), "ingress": list{obj{"fromEndpoints": list{
		obj{"matchExpressions": list{obj{"key": "any:tier", "operator": "Exists"}}}}}}}, keys)
	p = &trafficPolicies{keys: keys}
	got := p.asked(map[string]string{"app": "api", "tier": "front", "statefulset.kubernetes.io/pod-name": "api-7", "apps.kubernetes.io/pod-index": "7"})
	if len(got) != 2 || got["app"] != "api" || got["tier"] != "front" {
		t.Errorf("labels a policy asks about: %v (of keys %v)", got, keys)
	}
}

// The reviewer's S1 and N1: an address rule reaches a node or the API server
// only through an address it has, and a policy of the nodes' own firewall is
// not read, so what ends at a node is not known under one.
func TestTrafficVerdictAtANode(t *testing.T) {
	api := []policyEnd{podEnd("shop", "app", "api")}
	among := []string{"10.89.0.5", "10.89.0.6", "10.244.0.0/24"}
	node := []policyEnd{{entities: []string{"remote-node"}, among: among}}
	apiServer := []policyEnd{{entities: []string{"host", "kube-apiserver"}, among: among}}
	outside := []policyEnd{{ip: "1.1.1.1", entities: []string{"world"}}}
	denyCIDR := func(cidr string) *trafficPolicies {
		return verdictPolicies(cnp("", "no-cloud-metadata", obj{"endpointSelector": obj{}, "enableDefaultDeny": obj{"egress": false},
			"egressDeny": list{obj{"toCIDR": list{cidr}}}}))
	}
	for _, tc := range []struct {
		name   string
		p      *trafficPolicies
		others []policyEnd
		want   string
	}{
		{"an address no node has", denyCIDR("169.254.169.254/32"), node, ""},
		{"an address no node has, the API server", denyCIDR("169.254.169.254/32"), apiServer, ""},
		{"a block a node is in", denyCIDR("10.89.0.0/24"), node, "no-cloud-metadata may deny it"},
		{"a block inside the pods' own", denyCIDR("10.244.0.128/25"), node, "no-cloud-metadata may deny it"},
		{"addresses not known", denyCIDR("169.254.169.254/32"), []policyEnd{{entities: []string{"remote-node"}}}, "no-cloud-metadata may deny it"},
	} {
		if got := tc.p.verdict(api, tc.others, "egress", "6443", "TCP"); got.Ticked != tc.want || got.Untouched != tc.want {
			t.Errorf("%s: %q / %q, want %q", tc.name, got.Ticked, got.Untouched, tc.want)
		}
	}

	hosts := verdictPolicies()
	hosts.hosts = []*clusterPolicy{{Name: "node-firewall"}}
	for name, tc := range map[string]struct {
		others []policyEnd
		want   string
	}{
		"a node":                      {node, "node-firewall may deny it"},
		"the API server":              {apiServer, "node-firewall may deny it"},
		"a node by its address":       {[]policyEnd{{ip: "10.89.0.5"}}, "node-firewall may deny it"},
		"outside, in through a node":  {[]policyEnd{{entities: []string{"world"}}}, "node-firewall may deny it"},
		"outside, by its own address": {outside, ""},
		"a pod":                       {[]policyEnd{podEnd("shop", "app", "db")}, ""},
	} {
		if got := hosts.verdict(api, tc.others, "egress", "443", "TCP"); got.Ticked != tc.want || got.Untouched != tc.want {
			t.Errorf("%s: %q / %q, want %q", name, got.Ticked, got.Untouched, tc.want)
		}
	}
}
