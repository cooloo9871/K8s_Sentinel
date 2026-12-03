package k8s

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestSplitIstioHost(t *testing.T) {
	cases := []struct{ host, defaultNs, svc, ns string }{
		// A bare name means the VirtualService's own namespace.
		{"reviews", "prod", "reviews", "prod"},
		// Any prefix of the FQDN carries the namespace as its second label.
		{"reviews.staging", "prod", "reviews", "staging"},
		{"reviews.staging.svc.cluster.local", "prod", "reviews", "staging"},
		// An external name reached through a ServiceEntry parses to something
		// that matches no Service, which is how it contributes nothing.
		{"api.example.com", "prod", "api", "example"},
		{"*", "prod", "", ""},
		{"", "prod", "", ""},
	}
	for _, c := range cases {
		svc, ns := splitIstioHost(c.host, c.defaultNs)
		if svc != c.svc || ns != c.ns {
			t.Errorf("splitIstioHost(%q, %q) = %q/%q, want %q/%q",
				c.host, c.defaultNs, svc, ns, c.svc, c.ns)
		}
	}
}

// routeClient builds a dynamic client that serves the CRDs the exposure lookup
// asks for, so an empty cluster is distinguishable from a missing CRD.
func routeClient(objs ...runtime.Object) *dynfake.FakeDynamicClient {
	return dynfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			httpRouteGVR:               "HTTPRouteList",
			gatewayGVR:                 "GatewayList",
			grpcRouteGVR:               "GRPCRouteList",
			istioVirtualServiceGVRs[0]: "VirtualServiceList",
			istioVirtualServiceGVRs[1]: "VirtualServiceList",
			istioGatewayGVRs[0]:        "GatewayList",
			istioGatewayGVRs[1]:        "GatewayList",
			cnpGVR:                     "CiliumNetworkPolicyList",
			ccnpGVR:                    "CiliumClusterwideNetworkPolicyList",
			npGVR:                      "NetworkPolicyList",
			tcpRouteGVR:                "TCPRouteList",
			tlsRouteGVR:                "TLSRouteList",
			udpRouteGVR:                "UDPRouteList",
			contourProxyGVR:            "HTTPProxyList",
			openshiftRouteGVR:          "RouteList",
			{Group: "traefik.io", Version: "v1alpha1", Resource: "ingressroutes"}:             "IngressRouteList",
			{Group: "traefik.io", Version: "v1alpha1", Resource: "ingressroutetcps"}:          "IngressRouteTCPList",
			{Group: "traefik.io", Version: "v1alpha1", Resource: "ingressrouteudps"}:          "IngressRouteUDPList",
			{Group: "traefik.containo.us", Version: "v1alpha1", Resource: "ingressroutes"}:    "IngressRouteList",
			{Group: "traefik.containo.us", Version: "v1alpha1", Resource: "ingressroutetcps"}: "IngressRouteTCPList",
			{Group: "traefik.containo.us", Version: "v1alpha1", Resource: "ingressrouteudps"}: "IngressRouteUDPList",
		},
		objs...,
	)
}

// withGateway seeds a Gateway through the resource interface rather than the
// constructor. The fake client places seeded objects by guessing the resource
// from the kind, and that guess turns a kind ending in "y" into "ies" — so
// "Gateway" lands under "gatewaies" and a List on "gateways" finds nothing.
// The real API server serves "gateways", which the CRD names explicitly.
func withGateway(t *testing.T, c *dynfake.FakeDynamicClient, gw *unstructured.Unstructured) *dynfake.FakeDynamicClient {
	t.Helper()
	_, err := c.Resource(gatewayGVR).Namespace(gw.GetNamespace()).
		Create(context.Background(), gw, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("seeding the Gateway: %v", err)
	}
	return c
}

func httpRoute(ns, name, gateway, host, backendNs, backend string) *unstructured.Unstructured {
	ref := map[string]interface{}{"name": backend}
	if backendNs != "" {
		ref["namespace"] = backendNs
	}
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   map[string]interface{}{"name": name, "namespace": ns},
		"spec": map[string]interface{}{
			"parentRefs": []interface{}{map[string]interface{}{"name": gateway}},
			"hostnames":  []interface{}{host},
			"rules": []interface{}{map[string]interface{}{
				"backendRefs": []interface{}{ref},
			}},
		},
	}}
}

func virtualService(ns, name string, gateways []interface{}, destHost string) *unstructured.Unstructured {
	spec := map[string]interface{}{
		"hosts": []interface{}{"shop.example.com"},
		"http": []interface{}{map[string]interface{}{
			"route": []interface{}{map[string]interface{}{
				"destination": map[string]interface{}{"host": destHost},
			}},
		}},
	}
	if gateways != nil {
		spec["gateways"] = gateways
	}
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "networking.istio.io/v1",
		"kind":       "VirtualService",
		"metadata":   map[string]interface{}{"name": name, "namespace": ns},
		"spec":       spec,
	}}
}

// A Service with an EndpointSlice naming the pod, which is the chain every
// exposure type resolves through.
func servedPod(ns, svc, pod string) []runtime.Object {
	return append(
		[]runtime.Object{&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: svc, Namespace: ns},
			Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP},
		}},
		endpointSlice(ns, svc, svc+"-abc", pod),
	)
}

func endpointSlice(ns, svc, name string, pods ...string) runtime.Object {
	eps := make([]discoveryv1.Endpoint, 0, len(pods))
	for _, p := range pods {
		eps = append(eps, discoveryv1.Endpoint{
			Addresses: []string{"10.0.0.1"},
			TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: p, Namespace: ns},
		})
	}
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			Labels:    map[string]string{discoveryv1.LabelServiceName: svc},
		},
		Endpoints: eps,
	}
}

func exposureTypes(exps []Exposure) []string {
	out := make([]string, 0, len(exps))
	for _, e := range exps {
		out = append(out, e.Type)
	}
	return out
}

func TestGatewayAPIRouteExposesItsBackendPods(t *testing.T) {
	s := &Store{
		typed:  k8sfake.NewSimpleClientset(servedPod("shop", "web", "web-1")...),
		client: routeClient(httpRoute("shop", "web-route", "public-gw", "shop.example.com", "", "web")),
	}

	exps := s.listPodExposures(context.Background())["shop/web-1"]
	if len(exps) != 1 || exps[0].Type != "gateway" {
		t.Fatalf("got %v, want one gateway exposure", exposureTypes(exps))
	}
	// The detail has to name the Gateway, or an audit cannot tell which front
	// door reaches this pod.
	if exps[0].Address != "shop.example.com" {
		t.Errorf("address = %q, want the hostname reached from outside", exps[0].Address)
	}
	// The chain has to name each object, since those are what an operator edits.
	want := []ExposureHop{
		{Kind: "Gateway", Name: "shop/public-gw"},
		{Kind: "HTTPRoute", Name: "shop/web-route"},
		{Kind: "Backend", Name: "shop/web"},
	}
	if len(exps[0].Hops) != len(want) {
		t.Fatalf("hops = %+v, want %+v", exps[0].Hops, want)
	}
	for i := range want {
		if exps[0].Hops[i] != want[i] {
			t.Errorf("hop %d = %+v, want %+v", i, exps[0].Hops[i], want[i])
		}
	}
}

// backendRefs may name another namespace, which is the whole point of a shared
// Gateway. Defaulting to the route's namespace would attribute it to nothing.
func TestGatewayAPIRouteFollowsACrossNamespaceBackend(t *testing.T) {
	s := &Store{
		typed:  k8sfake.NewSimpleClientset(servedPod("shop", "web", "web-1")...),
		client: routeClient(httpRoute("gateways", "web-route", "public-gw", "shop.example.com", "shop", "web")),
	}

	if exps := s.listPodExposures(context.Background())["shop/web-1"]; len(exps) != 1 {
		t.Errorf("got %v, want the backend in another namespace to be reached", exposureTypes(exps))
	}
}

func TestIstioVirtualServiceOnAGatewayExposesItsDestination(t *testing.T) {
	s := &Store{
		typed:  k8sfake.NewSimpleClientset(servedPod("shop", "reviews", "reviews-1")...),
		client: routeClient(virtualService("shop", "reviews-vs", []interface{}{"istio-system/public"}, "reviews")),
	}

	exps := s.listPodExposures(context.Background())["shop/reviews-1"]
	if len(exps) != 1 || exps[0].Type != "istio" {
		t.Fatalf("got %v, want one istio exposure", exposureTypes(exps))
	}
}

// A VirtualService with no gateways, or only the reserved `mesh`, governs
// sidecar traffic inside the cluster. Counting those would mark most of a meshed
// cluster as externally reachable.
func TestIstioMeshOnlyVirtualServiceIsNotAnExposure(t *testing.T) {
	for _, gateways := range []([]interface{}){nil, {"mesh"}} {
		s := &Store{
			typed:  k8sfake.NewSimpleClientset(servedPod("shop", "reviews", "reviews-1")...),
			client: routeClient(virtualService("shop", "reviews-vs", gateways, "reviews")),
		}
		if exps := s.listPodExposures(context.Background())["shop/reviews-1"]; len(exps) != 0 {
			t.Errorf("gateways=%v produced %v, want none", gateways, exposureTypes(exps))
		}
	}
}

// A destination naming an external host resolves to no Service, so it adds
// nothing rather than inventing an exposure.
func TestIstioExternalDestinationAddsNothing(t *testing.T) {
	s := &Store{
		typed:  k8sfake.NewSimpleClientset(servedPod("shop", "reviews", "reviews-1")...),
		client: routeClient(virtualService("shop", "egress-vs", []interface{}{"istio-system/public"}, "api.stripe.com")),
	}
	if exps := s.listPodExposures(context.Background())["shop/reviews-1"]; len(exps) != 0 {
		t.Errorf("got %v, want none", exposureTypes(exps))
	}
}

// Neither CRD being installed is the common case and must not be an error. The
// fake client panics on an unregistered resource rather than answering, so the
// API server's actual response — NotFound — is injected instead.
func TestMissingRouteCRDsAreNotAnError(t *testing.T) {
	client := routeClient()
	for _, resource := range []string{"httproutes", "grpcroutes", "virtualservices"} {
		client.PrependReactor("list", resource,
			func(action k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewNotFound(
					schema.GroupResource{Resource: action.GetResource().Resource}, "")
			})
	}
	s := &Store{
		typed:  k8sfake.NewSimpleClientset(servedPod("shop", "web", "web-1")...),
		client: client,
	}

	// A ClusterIP Service is not an exposure, and a missing CRD must not turn
	// into one — or into a failure that loses the other exposure types.
	if exps := s.listPodExposures(context.Background())["shop/web-1"]; len(exps) != 0 {
		t.Errorf("got %v, want none", exposureTypes(exps))
	}
}

// externalIPs is reachable from outside whatever the Service type says, and a
// ClusterIP Service carrying one used to report no exposure at all.
func TestExternalIPsOnAClusterIPServiceIsAnExposure(t *testing.T) {
	objs := servedPod("shop", "web", "web-1")
	svc := objs[0].(*corev1.Service)
	svc.Spec.ExternalIPs = []string{"203.0.113.10"}
	svc.Spec.Ports = []corev1.ServicePort{{Port: 80}}

	s := &Store{typed: k8sfake.NewSimpleClientset(objs...), client: routeClient()}
	exps := s.listPodExposures(context.Background())["shop/web-1"]
	if len(exps) != 1 || exps[0].Type != "externalip" {
		t.Fatalf("got %v, want one externalip exposure", exposureTypes(exps))
	}
	if exps[0].Address != "203.0.113.10:80" {
		t.Errorf("address = %q, want the external address and port", exps[0].Address)
	}
}

// externalIPs can sit alongside a NodePort, and each is a separate way in.
func TestExternalIPsAndNodePortAreBothReported(t *testing.T) {
	objs := servedPod("shop", "web", "web-1")
	svc := objs[0].(*corev1.Service)
	svc.Spec.Type = corev1.ServiceTypeNodePort
	svc.Spec.ExternalIPs = []string{"203.0.113.10"}
	svc.Spec.Ports = []corev1.ServicePort{{Port: 80, NodePort: 31906}}

	s := &Store{typed: k8sfake.NewSimpleClientset(objs...), client: routeClient()}
	types := exposureTypes(s.listPodExposures(context.Background())["shop/web-1"])
	if len(types) != 2 {
		t.Fatalf("got %v, want both paths", types)
	}
}

// A Service's endpoints span several slices, and the same pod appearing in two
// of them must not produce the exposure twice.
func TestPodListedInSeveralSlicesIsCountedOnce(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop"},
		Spec: corev1.ServiceSpec{
			Type:  corev1.ServiceTypeNodePort,
			Ports: []corev1.ServicePort{{Port: 80, NodePort: 31906}},
		},
	}
	s := &Store{
		typed: k8sfake.NewSimpleClientset(
			svc,
			endpointSlice("shop", "web", "web-aaa", "web-1"),
			endpointSlice("shop", "web", "web-bbb", "web-1"),
		),
		client: routeClient(),
	}
	if exps := s.listPodExposures(context.Background())["shop/web-1"]; len(exps) != 1 {
		t.Errorf("got %v, want one", exposureTypes(exps))
	}
}

// A route alone cannot say whether it is reached over HTTP or HTTPS; only the
// Gateway's listener knows, so it has to be read.
func TestGatewayListenerSuppliesTheScheme(t *testing.T) {
	gw := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata":   map[string]interface{}{"name": "public-gw", "namespace": "shop"},
		"spec": map[string]interface{}{
			"listeners": []interface{}{map[string]interface{}{
				"name": "https", "protocol": "HTTPS", "port": int64(443),
			}},
		},
	}}
	s := &Store{
		typed: k8sfake.NewSimpleClientset(servedPod("shop", "web", "web-1")...),
		client: withGateway(t, routeClient(
			httpRoute("shop", "web-route", "public-gw", "shop.example.com", "", "web"),
		), gw),
	}

	exps := s.listPodExposures(context.Background())["shop/web-1"]
	if len(exps) != 1 {
		t.Fatalf("got %d exposures, want 1", len(exps))
	}
	if exps[0].Detail != "HTTPS · 443" {
		t.Errorf("detail = %q, want the listener's protocol and port", exps[0].Detail)
	}
}

// An Ingress says HTTPS only through a TLS block covering the host.
func TestIngressSchemeFollowsItsTLSBlock(t *testing.T) {
	plain := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Name: "plain", Namespace: "shop"},
		Spec: networkingv1.IngressSpec{Rules: []networkingv1.IngressRule{{
			Host: "shop.example.com",
			IngressRuleValue: networkingv1.IngressRuleValue{HTTP: &networkingv1.HTTPIngressRuleValue{
				Paths: []networkingv1.HTTPIngressPath{{
					Path: "/",
					Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{
						Name: "web", Port: networkingv1.ServiceBackendPort{Number: 8080},
					}},
				}},
			}},
		}}},
	}
	secure := plain.DeepCopy()
	secure.Name = "secure"
	secure.Spec.TLS = []networkingv1.IngressTLS{{Hosts: []string{"shop.example.com"}}}

	for _, c := range []struct {
		ing  *networkingv1.Ingress
		want string
	}{{plain, "HTTP · 80"}, {secure, "HTTPS · 443"}} {
		objs := append(servedPod("shop", "web", "web-1"), c.ing)
		s := &Store{typed: k8sfake.NewSimpleClientset(objs...), client: routeClient()}
		exps := s.listPodExposures(context.Background())["shop/web-1"]
		if len(exps) != 1 {
			t.Fatalf("%s: got %d exposures, want 1", c.ing.Name, len(exps))
		}
		if exps[0].Detail != c.want {
			t.Errorf("%s: detail = %q, want %q", c.ing.Name, exps[0].Detail, c.want)
		}
		// The Ingress itself has to be a hop, not just the Service behind it.
		if len(exps[0].Hops) != 2 || exps[0].Hops[0].Kind != "Ingress" {
			t.Errorf("%s: hops = %+v, want Ingress then Backend", c.ing.Name, exps[0].Hops)
		}
	}
}

// A pod can be reachable several ways at once, and the widest reach is the one
// worth reading first: an address on the internet is a different problem from a
// port that first needs access to a node.
func TestExposuresAreOrderedWidestFirst(t *testing.T) {
	exps := []Exposure{
		{Type: "hostport"},
		{Type: "nodeport"},
		{Type: "gateway"},
		{Type: "externalip"},
	}
	sortByReach(exps)

	want := []string{"gateway", "externalip", "nodeport", "hostport"}
	if got := exposureTypes(exps); len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if exps[i].Type != want[i] {
			t.Fatalf("order = %v, want %v", exposureTypes(exps), want)
		}
	}
}

// Two paths of equal reach keep the order they were found in, so re-reading does
// not shuffle the panel.
func TestEqualReachKeepsDetectionOrder(t *testing.T) {
	exps := []Exposure{{Type: "ingress", Address: "a"}, {Type: "gateway", Address: "b"}}
	sortByReach(exps)
	if exps[0].Address != "a" || exps[1].Address != "b" {
		t.Errorf("order changed: %+v", exps)
	}
}

// The route kinds that share HTTPRoute's backendRefs shape but carried no
// badge: a workload exposed through a TCPRoute read as unreachable from
// outside.
func TestTCPRouteExposesItsBackendPods(t *testing.T) {
	route := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "gateway.networking.k8s.io/v1alpha2",
		"kind":       "TCPRoute",
		"metadata":   map[string]interface{}{"name": "db-route", "namespace": "shop"},
		"spec": map[string]interface{}{
			"parentRefs": []interface{}{map[string]interface{}{"name": "public-gw"}},
			"rules": []interface{}{map[string]interface{}{
				"backendRefs": []interface{}{map[string]interface{}{
					"name": "web", "port": int64(5432),
				}},
			}},
		},
	}}
	s := &Store{
		typed:  k8sfake.NewSimpleClientset(servedPod("shop", "web", "web-1")...),
		client: routeClient(route),
	}
	exps := s.listPodExposures(context.Background())["shop/web-1"]
	if len(exps) != 1 || exps[0].Type != "gateway" {
		t.Fatalf("got %v, want one gateway exposure", exposureTypes(exps))
	}
	if exps[0].Hops[1].Kind != "TCPRoute" {
		t.Errorf("route hop = %+v, want a TCPRoute", exps[0].Hops[1])
	}
	// A TCPRoute has no hostnames; the address is every host the listener takes.
	if exps[0].Address != "*" {
		t.Errorf("address = %q, want *", exps[0].Address)
	}
}

func traefikRoute(group, kind, resource, ns, name, match string, port interface{}) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": group + "/v1alpha1",
		"kind":       kind,
		"metadata":   map[string]interface{}{"name": name, "namespace": ns},
		"spec": map[string]interface{}{
			"entryPoints": []interface{}{"websecure"},
			"routes": []interface{}{map[string]interface{}{
				"match": match,
				"services": []interface{}{map[string]interface{}{
					"name": "web", "port": port,
				}},
			}},
		},
	}}
}

// Traefik's own CRDs are neither Ingress nor Gateway API and carried no badge.
func TestTraefikIngressRouteExposesItsService(t *testing.T) {
	s := &Store{
		typed: k8sfake.NewSimpleClientset(servedPod("shop", "web", "web-1")...),
		client: routeClient(traefikRoute(
			"traefik.io", "IngressRoute", "ingressroutes",
			"shop", "web-route", "Host(`shop.example.com`) && PathPrefix(`/api`)", int64(8080))),
	}
	exps := s.listPodExposures(context.Background())["shop/web-1"]
	if len(exps) != 1 || exps[0].Type != "traefik" {
		t.Fatalf("got %v, want one traefik exposure", exposureTypes(exps))
	}
	// The address is what the outside dials, pulled out of the rule match.
	if exps[0].Address != "shop.example.com" {
		t.Errorf("address = %q, want the Host() value", exps[0].Address)
	}
	if exps[0].Detail != "websecure" {
		t.Errorf("detail = %q, want the entry point", exps[0].Detail)
	}
	if exps[0].Hops[1].Name != "shop/web:8080" {
		t.Errorf("backend hop = %+v", exps[0].Hops[1])
	}
}

// The legacy API group and the TCP variant, whose match is HostSNI.
func TestTraefikLegacyGroupAndHostSNI(t *testing.T) {
	s := &Store{
		typed: k8sfake.NewSimpleClientset(servedPod("shop", "web", "web-1")...),
		client: routeClient(traefikRoute(
			"traefik.containo.us", "IngressRouteTCP", "ingressroutetcps",
			"shop", "db-route", "HostSNI(`db.example.com`)", int64(5432))),
	}
	exps := s.listPodExposures(context.Background())["shop/web-1"]
	if len(exps) != 1 || exps[0].Address != "db.example.com" {
		t.Fatalf("got %v (address %s), want the HostSNI value", exposureTypes(exps),
			func() string {
				if len(exps) > 0 {
					return exps[0].Address
				}
				return ""
			}())
	}
}

// Contour's HTTPProxy: the root names the FQDN; tcpproxy services count too.
func TestContourHTTPProxyExposesItsServices(t *testing.T) {
	proxy := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "projectcontour.io/v1",
		"kind":       "HTTPProxy",
		"metadata":   map[string]interface{}{"name": "web-proxy", "namespace": "shop"},
		"spec": map[string]interface{}{
			"virtualhost": map[string]interface{}{
				"fqdn": "shop.example.com",
				"tls":  map[string]interface{}{"secretName": "shop-cert"},
			},
			"routes": []interface{}{map[string]interface{}{
				"services": []interface{}{map[string]interface{}{
					"name": "web", "port": int64(80),
				}},
			}},
			"tcpproxy": map[string]interface{}{
				"services": []interface{}{map[string]interface{}{
					"name": "web", "port": int64(443),
				}},
			},
		},
	}}
	s := &Store{
		typed:  k8sfake.NewSimpleClientset(servedPod("shop", "web", "web-1")...),
		client: routeClient(proxy),
	}
	exps := s.listPodExposures(context.Background())["shop/web-1"]
	if len(exps) != 2 {
		t.Fatalf("got %v, want the route service and the tcpproxy service", exposureTypes(exps))
	}
	for _, e := range exps {
		if e.Type != "contour" || e.Address != "shop.example.com" || e.Detail != "HTTPS" {
			t.Errorf("exposure = %+v, want contour/shop.example.com/HTTPS", e)
		}
	}
}

func openshiftRoute(name string, admitted string, spec map[string]interface{}) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "route.openshift.io/v1",
		"kind":       "Route",
		"metadata":   map[string]interface{}{"name": name, "namespace": "shop"},
		"spec":       spec,
		"status": map[string]interface{}{"ingress": []interface{}{map[string]interface{}{
			"routerName": "default",
			"host":       spec["host"],
			"conditions": []interface{}{map[string]interface{}{"type": "Admitted", "status": admitted}},
		}}},
	}}
}

// An OpenShift Route: the host, how TLS ends, and every Service it sends to.
func TestOpenShiftRouteExposesItsServices(t *testing.T) {
	route := openshiftRoute("web", "True", map[string]interface{}{
		"host": "shop.apps.example.com",
		"path": "/api",
		"to":   map[string]interface{}{"kind": "Service", "name": "web", "weight": int64(90)},
		"alternateBackends": []interface{}{
			map[string]interface{}{"kind": "Service", "name": "canary", "weight": int64(10)},
			map[string]interface{}{"kind": "Service", "name": "parked", "weight": int64(0)},
		},
		"port": map[string]interface{}{"targetPort": "http"},
		"tls":  map[string]interface{}{"termination": "edge"},
	})
	objs := append(servedPod("shop", "web", "web-1"), servedPod("shop", "canary", "canary-1")...)
	objs = append(objs, servedPod("shop", "parked", "parked-1")...)
	s := &Store{typed: k8sfake.NewSimpleClientset(objs...), client: routeClient(route)}
	all := s.listPodExposures(context.Background())

	for pod, svc := range map[string]string{"shop/web-1": "web", "shop/canary-1": "canary"} {
		exps := all[pod]
		if len(exps) != 1 {
			t.Fatalf("%s: got %v, want one route", pod, exposureTypes(exps))
		}
		e := exps[0]
		if e.Type != "route" || e.Address != "shop.apps.example.com/api" || e.Detail != "HTTPS · 443 · edge" {
			t.Errorf("%s: exposure = %+v", pod, e)
		}
		want := []ExposureHop{{Kind: "Route", Name: "shop/web"}, {Kind: "Backend", Name: "shop/" + svc + ":http"}}
		if len(e.Hops) != 2 || e.Hops[0] != want[0] || e.Hops[1] != want[1] {
			t.Errorf("%s: hops = %+v, want %+v", pod, e.Hops, want)
		}
	}
	if exps := all["shop/parked-1"]; len(exps) != 0 {
		t.Errorf("a backend with weight 0 takes no traffic, got %v", exposureTypes(exps))
	}
}

// A Route no router admitted is served by nothing, and one made from an
// Ingress is already told as the Ingress.
func TestOpenShiftRouteNotServedOrFromAnIngressAddsNothing(t *testing.T) {
	spec := func() map[string]interface{} {
		return map[string]interface{}{
			"host": "shop.apps.example.com",
			"to":   map[string]interface{}{"kind": "Service", "name": "web"},
		}
	}
	rejected := openshiftRoute("rejected", "False", spec())
	unclaimed := openshiftRoute("unclaimed", "True", spec())
	unstructured.RemoveNestedField(unclaimed.Object, "status")
	generated := openshiftRoute("generated", "True", spec())
	generated.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "networking.k8s.io/v1", Kind: "Ingress", Name: "web"}})

	s := &Store{
		typed:  k8sfake.NewSimpleClientset(servedPod("shop", "web", "web-1")...),
		client: routeClient(rejected, unclaimed, generated),
	}
	if exps := s.listPodExposures(context.Background())["shop/web-1"]; len(exps) != 0 {
		t.Errorf("got %v, want none", exposureTypes(exps))
	}

	// Asked for by subdomain: the host is the one the router gave it.
	plain := openshiftRoute("plain", "True", map[string]interface{}{
		"subdomain": "shop",
		"to":        map[string]interface{}{"kind": "Service", "name": "web"},
	})
	plain.Object["status"] = map[string]interface{}{"ingress": []interface{}{map[string]interface{}{
		"host":       "shop.apps.example.com",
		"conditions": []interface{}{map[string]interface{}{"type": "Admitted", "status": "True"}},
	}}}
	s.client = routeClient(plain)
	exps := s.listPodExposures(context.Background())["shop/web-1"]
	if len(exps) != 1 || exps[0].Address != "shop.apps.example.com" || exps[0].Detail != "HTTP · 80" || exps[0].Hops[1].Name != "shop/web" {
		t.Errorf("plain route = %+v", exps)
	}
}
