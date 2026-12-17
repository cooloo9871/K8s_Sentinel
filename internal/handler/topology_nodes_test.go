package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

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
