package k8s

import (
	"strings"
	"testing"
)

// kubeadm sets --cluster-cidr whatever the CNI; with Cilium allocating from its
// own pool, the pool is where the pods are.
func TestCiliumPoolIsThePodRangeOnlyWhenCiliumAllocates(t *testing.T) {
	cases := []struct {
		name string
		cfg  map[string]string
		want string
	}{
		{"cluster-pool", map[string]string{"ipam": "cluster-pool", "cluster-pool-ipv4-cidr": "10.0.0.0/8"}, "10.0.0.0/8"},
		{"default mode", map[string]string{"cluster-pool-ipv4-cidr": "10.0.0.0/8"}, "10.0.0.0/8"},
		{"several pools, dual stack", map[string]string{"ipam": "cluster-pool", "cluster-pool-ipv4-cidr": "10.0.0.0/9 10.128.0.0/9", "cluster-pool-ipv6-cidr": "fd00::/104"}, "10.0.0.0/9,10.128.0.0/9,fd00::/104"},
		{"kubernetes ipam", map[string]string{"ipam": "kubernetes", "cluster-pool-ipv4-cidr": "10.0.0.0/8"}, ""},
		{"no cilium", nil, ""},
	}
	for _, c := range cases {
		if got := strings.Join(ciliumPoolCIDRs(c.cfg), ","); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestOpenShiftNetworkRanges(t *testing.T) {
	network := func(section string) map[string]interface{} {
		return map[string]interface{}{section: map[string]interface{}{
			"clusterNetwork": []interface{}{
				map[string]interface{}{"cidr": "10.128.0.0/14", "hostPrefix": int64(23)},
				map[string]interface{}{"cidr": "fd01::/48", "hostPrefix": int64(64)},
			},
			"serviceNetwork": []interface{}{"172.30.0.0/16"},
		}}
	}
	// From status, and from spec while there is no status yet.
	for _, section := range []string{"status", "spec"} {
		pods, services := openshiftNetworkCIDRs(network(section))
		if strings.Join(pods, ",") != "10.128.0.0/14,fd01::/48" || strings.Join(services, ",") != "172.30.0.0/16" {
			t.Errorf("%s: pods %v services %v", section, pods, services)
		}
	}
	if pods, services := openshiftNetworkCIDRs(map[string]interface{}{}); len(pods)+len(services) != 0 {
		t.Errorf("an empty object gave %v %v", pods, services)
	}
}
