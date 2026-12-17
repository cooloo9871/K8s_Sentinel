package k8s

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	observer "github.com/cilium/cilium/api/v1/observer"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func hubbleSource(h *IngestionHealth) SourceStatus {
	for _, s := range h.Snapshot() {
		if s.Kind == "hubble" {
			return s
		}
	}
	return SourceStatus{}
}

func TestNodesRelayCannotReachAreKeptWhileItsStreamIsUp(t *testing.T) {
	h := NewIngestionHealth()
	h.SetRelayNodes(1, 1, []string{"m1"}) // no stream: nothing to say it of
	if got := hubbleSource(h); got.UnavailableNodes != 0 {
		t.Fatalf("nodes were recorded with no stream: %+v", got)
	}

	h.MarkHubbleConnected()
	h.SetRelayNodes(1, 1, []string{"m1"})
	got := hubbleSource(h)
	if !got.Connected || got.ConnectedNodes != 1 || got.UnavailableNodes != 1 || !reflect.DeepEqual(got.UnavailableNodeNames, []string{"m1"}) {
		t.Fatalf("hubble = %+v, want connected, 1 node reached, m1 not", got)
	}

	h.SetRelayNodes(2, 0, nil)
	if got := hubbleSource(h); got.ConnectedNodes != 2 || got.UnavailableNodes != 0 || got.UnavailableNodeNames != nil {
		t.Fatalf("hubble = %+v, want both nodes reached", got)
	}

	// With the stream down, which nodes Relay reaches is no longer known.
	h.SetRelayNodes(1, 1, []string{"m1"})
	h.MarkHubbleError(errors.New("down"))
	if got := hubbleSource(h); got.ConnectedNodes != 0 || got.UnavailableNodes != 0 || got.UnavailableNodeNames != nil {
		t.Fatalf("hubble = %+v, want no word on nodes while the stream is down", got)
	}
}

// fakeRelay holds a stream open and answers for its nodes.
type fakeRelay struct {
	observer.UnimplementedObserverServer
	mu     sync.Mutex
	status *observer.ServerStatusResponse
}

func (f *fakeRelay) set(st *observer.ServerStatusResponse) {
	f.mu.Lock()
	f.status = st
	f.mu.Unlock()
}

func (f *fakeRelay) GetFlows(_ *observer.GetFlowsRequest, s grpc.ServerStreamingServer[observer.GetFlowsResponse]) error {
	<-s.Context().Done()
	return nil
}

func (f *fakeRelay) ServerStatus(context.Context, *observer.ServerStatusRequest) (*observer.ServerStatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, nil
}

func TestTheFlowStreamReportsTheNodesRelayCannotReach(t *testing.T) {
	relay := &fakeRelay{status: &observer.ServerStatusResponse{
		NumConnectedNodes:   wrapperspb.UInt32(1),
		NumUnavailableNodes: wrapperspb.UInt32(1),
		UnavailableNodes:    []string{"default/m1"},
	}}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	observer.RegisterObserverServer(srv, relay)
	go srv.Serve(lis)
	defer srv.Stop()
	t.Setenv("HUBBLE_RELAY_ADDRESS", lis.Addr().String())

	every := relayStatusEvery
	relayStatusEvery = 20 * time.Millisecond
	defer func() { relayStatusEvery = every }()

	s := NewStore(nil, nil, nil, "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.StreamCiliumFlows(ctx, make(chan CiliumFlow))
	}()
	defer func() { cancel(); <-done }()

	waitFor := func(what string, ok func(SourceStatus) bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !ok(hubbleSource(s.Ingestion())) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: hubble = %+v", what, hubbleSource(s.Ingestion()))
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	// The cluster's name in front of the node's is not shown.
	waitFor("m1 unreachable", func(st SourceStatus) bool {
		return st.ConnectedNodes == 1 && st.UnavailableNodes == 1 && reflect.DeepEqual(st.UnavailableNodeNames, []string{"m1"})
	})
	relay.set(&observer.ServerStatusResponse{
		NumConnectedNodes:   wrapperspb.UInt32(2),
		NumUnavailableNodes: wrapperspb.UInt32(0),
	})
	waitFor("m1 back", func(st SourceStatus) bool { return st.ConnectedNodes == 2 && st.UnavailableNodes == 0 })
}
