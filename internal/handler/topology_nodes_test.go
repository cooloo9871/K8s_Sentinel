package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/cooloo9871/K8s_Sentinel/internal/k8s"
)

// A graph with a node's flows missing says so, also when it is empty.
func TestTopologyNamesTheNodesWhoseFlowsAreMissing(t *testing.T) {
	store := k8s.NewStore(nil, nil, nil, "")
	store.Ingestion().MarkHubbleConnected()
	store.Ingestion().SetRelayNodes(1, 1, []string{"m1"})

	get := func(url string) TopologyResponse {
		w := httptest.NewRecorder()
		getNetworkTopology(store)(w, httptest.NewRequest(http.MethodGet, url, nil))
		var got TopologyResponse
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("%v: %s", err, w.Body)
		}
		return got
	}
	if got := get("/api/network-topology"); got.UnavailableNodes != 1 || len(got.UnavailableNodeNames) != 1 || got.UnavailableNodeNames[0] != "m1" {
		t.Fatalf("topology = %+v, want m1 named as missing", got)
	}
	store.Ingestion().SetRelayNodes(2, 0, nil)
	if got := get("/api/network-topology"); got.UnavailableNodes != 0 {
		t.Fatalf("topology = %+v, want no node missing", got)
	}
}

// A pod on the graph says which workload it belongs to and which Services
// select it; a pod nothing owns says neither.
func TestAPodNodeNamesItsWorkloadAndItsServices(t *testing.T) {
	yes := true
	store := k8s.NewStore(nil, k8sfake.NewSimpleClientset(
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "server",
			OwnerReferences: []metav1.OwnerReference{{Kind: "StatefulSet", Name: "db", Controller: &yes}}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "client"}},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "db-public-abc",
				Labels: map[string]string{discoveryv1.LabelServiceName: "db-public"}},
			Endpoints: []discoveryv1.Endpoint{{TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "server"}}},
		},
	), nil, "")
	store.SeedCiliumTopoForTest([]k8s.CiliumTopoEntry{entry("a", "allowed", time.Now())})
	resp := buildCiliumTopology(context.Background(), store, nil, k8s.NodeIPMap{}, nil, nil, false)

	nodes := map[string]TopologyNode{}
	for _, n := range resp.Nodes {
		nodes[n.ID] = n
	}
	server := nodes["demo/server"]
	if server.Workload == nil || *server.Workload != (k8s.Workload{Kind: "StatefulSet", Name: "db"}) {
		t.Errorf("server workload = %v, want StatefulSet db", server.Workload)
	}
	if !reflect.DeepEqual(server.Services, []string{"db-public"}) {
		t.Errorf("server services = %v, want db-public", server.Services)
	}
	if client := nodes["demo/client"]; client.Workload != nil || client.Services != nil {
		t.Errorf("client = %+v, want no workload and no Service", client)
	}
}
