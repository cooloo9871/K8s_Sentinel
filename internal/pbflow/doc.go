// Package pbflow is the collector protocol of the NetObserv eBPF agent, the
// flow agent Sentinel installs on a cluster without Cilium.
//
// flow.pb.go and flow_grpc.pb.go are copied unchanged from
// github.com/netobserv/netobserv-ebpf-agent (pkg/pb/flow, v2.0.2-community,
// Apache-2.0). They are copied rather than imported because importing the
// agent's module would bring its whole dependency tree into Sentinel for two
// generated files. Replace both together when the agent's version changes.
package pbflow
