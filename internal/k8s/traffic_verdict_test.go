package k8s

import (
	"testing"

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
