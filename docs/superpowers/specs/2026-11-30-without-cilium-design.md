# Sentinel without Cilium — design

Date: 2026-11-30

## Status

Built, and run on OpenShift 4.22 and the Cilium lab (2026-12-03). What was
built differs from the design below in these ways:

- **Drop causes are learned from each node**, not from a fixed list of
  numbers: a second container in the agent pod reads the kernel's BTF and
  reports name-to-number. The list of names that count is `OVS_DROP_EXPLICIT`
  alone, the one measured.
- **The collector port takes only a certificate** Sentinel issues (mTLS), and
  the node reports use the same port and certificate.
- **The flow agents live in `sentinel-system`**, which is therefore
  `privileged` at the Pod Security level.
- **Quarantine has two providers, not three.** Without Cilium or
  `AdminNetworkPolicy` it is refused; a NetworkPolicy cannot deny.
- **No `FlowSource` interface.** Two stream functions with one signature and a
  name were enough.
- `/api/cilium/status` did not change: the UI never read it. The topology's
  `dataSource` and the ingestion entry's name carry the source.

Not done: VKS and other CNIs, `ClusterNetworkPolicy`, Admission Events on
OpenShift, the offline bundle run on OpenShift.

## Intent

Sentinel installs and runs only on a cluster whose CNI is Cilium. Three features
read Cilium directly: Network Topology and network denial events take their
flows from Hubble, and Quarantine is a `CiliumClusterwideNetworkPolicy`. On
OpenShift (OVN-Kubernetes), VKS (Antrea) or any other cluster without Cilium,
those three are empty or broken.

This makes the Cilium-specific parts replaceable, so the same Sentinel runs on a
cluster with or without Cilium and shows the same pages.

## Goals

- On a cluster without Cilium: Network Topology draws the same graph, with red
  edges for connections a network policy dropped; those drops become Security
  Events and alerts; Quarantine works.
- On a cluster with Cilium: nothing changes. Same code path, same pages, same
  API, no new settings, no new DaemonSet, no migration.
- What stands in for Cilium is something Sentinel installs, not something the
  operator has to bring.

## Non-goals

- L7 HTTP on the topology without Cilium. Cilium sees it because traffic passes
  its proxy. Without that proxy there is nothing to read, and TLS could not be
  read anyway. The L7 fields stay empty on those clusters.
- Cilium network policies, FQDN rules and L7 rules without Cilium. They are
  Cilium's. The Network Policy page already offers only the Native kind there.
- Managing another CNI's own policy kinds (Antrea `ClusterNetworkPolicy`,
  Calico `GlobalNetworkPolicy`). Possible later as one more policy kind.
- Writing an eBPF agent. Sentinel ships an existing one.

## Anti-goals

- A Cilium cluster that behaves differently after upgrading.
- A red edge that is not a policy drop. A connection closing produces kernel
  drops too; drawing those would teach operators to ignore the colour.
- A page that says a feature works on a platform it was never run on.

## What was measured

Two experiments on a VM without Cilium: one node, Kubernetes v1.37, Antrea
(OVS datapath, as OVN-Kubernetes is), kernel 6.8. A NetworkPolicy lets `client`
reach `web:80` and nothing else.

| | Retina v1.3.3 (Hubble mode) | NetObserv eBPF agent v2.0.2 |
|---|---|---|
| Pod-to-pod TCP, ports, direction | yes | yes |
| DNS query names and response codes | yes | yes |
| External destinations | yes | yes |
| `other -> web:80`, dropped by the policy | **not reported** | **reported**: `OVS_DROP_EXPLICIT`, `TCP_SYN_SENT`, real pod addresses |
| Output | Hubble API | its own records, addresses only |

Retina looks for drops in iptables and TCP, not in OVS. A trace of the kernel's
`kfree_skb` during the blocked connection showed the OVS drop reason, which is
what the NetObserv agent reads. That agent is the one that meets the goals.

It also showed what Sentinel must do itself:

- **Names.** A record has addresses, not pods. Sentinel resolves them with the
  address map it already keeps.
- **Which drops count.** An allowed connection also produced one
  `SKB_DROP_UNKNOWN_CAUSE` as it closed. Only causes that mean "a rule dropped
  this" make a flow dropped.
- **Duplicates.** One connection appears once per interface it crosses, and
  once with the Service address and once with the pod's.

### On OpenShift

Measured on OpenShift 4.18.13: Kubernetes 1.31.8, OVN-Kubernetes, RHEL CoreOS
9.4 (kernel 5.14), CRI-O, three control-plane nodes and two workers.

| | Result |
|---|---|
| Policy drop, source and destination on different nodes | reported by the destination node's agent: `OVS_DROP_EXPLICIT` |
| Policy drop, same node | reported: `OVS_DROP_EXPLICIT` |
| Outbound drop from a quarantined pod | reported: `OVS_DROP_EXPLICIT` |
| Allowed connection | reported by both nodes' agents, and once more with the Service address |
| DNS response code | reported |
| DNS query name | **not in the records**, here or on the VM |
| `AdminNetworkPolicy` (`v1alpha1`) with `Deny` in both directions | cuts the pod off, including from a peer a NetworkPolicy allows, and from DNS and the API server; readiness probes keep passing; removing the label restores traffic |
| Sentinel v0.86.3 as shipped | **not admitted**: the fixed UID and fsGroup 10001 are outside what the `restricted-v2` SCC allows |
| Sentinel without `runAsUser`, `runAsGroup`, `fsGroup` | runs under `restricted-v2` with the UID OpenShift assigns |
| Tetragon 1.8.0 as the installer sets it up | **does not start**: unprivileged, SELinux denies it its host directory |
| Tetragon with `tetragon.securityContext.privileged=true` | agents run |
| Tetragon 1.8.0 operator on Kubernetes 1.31 | **fails**: the API server rejects a CEL rule in the TracingPolicy CRD (`self.return`) |
| Tetragon 1.7.1, privileged | runs; Sentinel connects to every node and receives events |

Measured again on OpenShift 4.22.22: Kubernetes 1.35.9, RHEL CoreOS 9.8
(kernel 5.14.0-687), `AdminNetworkPolicy` still `v1alpha1`.

| | Result |
|---|---|
| Tetragon 1.8.0, privileged | runs; the CRD is accepted |
| Sentinel v0.86.3 and Trivy Operator, manifests unchanged, plus one RoleBinding of `system:openshift:scc:nonroot-v2` to the namespace's ServiceAccounts | run |
| Tracing Policy: observe, Protect for a process rule and a file rule | events arrive; the process is killed (exit 137) in the selected pod only |
| Image Lockdown | a binary outside the baseline is killed, with its event |
| Admission Policy and binding made through Sentinel | the pod is refused |
| Admission Events | empty: needs the audit webhook, not set up on OpenShift |
| Vulnerabilities, Behavior Discovery, Native Network Policy | work |
| Quarantine | fails: `the server could not find the requested resource` (expected until section 3 is built) |
| `AdminNetworkPolicy` quarantine | same result as on 4.18 |
| DNS query name | **reported** here (4 of 7 DNS records), unlike 4.18 |
| Policy drop | reported, but **named `SKB_DROP_UNKNOWN_CAUSE`**, the same name ordinary noise gets |

The last row is the important one. The kernel's tracepoint on that node gives
the policy drop as reason `0x20003` at `do_execute_actions [openvswitch]`. On
kernel 6.8 and on RHEL 9.4 the same drop is `0x30003`. The low half (3,
`OVS_DROP_EXPLICIT`) is the same; the high half, the number the kernel gives
the openvswitch subsystem, is not. The agent's table has only one of them.

What this adds to the design:

- **A fixed table of drop causes does not survive a kernel change.** The
  subsystem number must be learned from each node's kernel (its BTF holds
  `enum skb_drop_reason_subsys`), or the drop recognised another way, such as
  by where it was dropped. Until one of these is built and shown to work on
  both kernels, red edges on OpenShift are not established. The NetObserv
  agent as shipped is not enough on OpenShift 4.22.

  Two facts make the first way possible. The agent's gRPC record carries the
  cause as a number (`pkt_drop_latest_drop_cause`), so the naming that went
  wrong is not in the path Sentinel would use. And each node serves its
  kernel's types at `/sys/kernel/btf/vmlinux` and `/sys/kernel/btf/openvswitch`,
  which hold the subsystem's number and the OVS causes. What is not built or
  tested: something on each node that reads them and tells Sentinel.

  Read with `bpftool` on both kernels, the types give exactly the numbers the
  tracepoint showed:

  | | RHEL CoreOS 9.8 (5.14.0-687) | Ubuntu 6.8 |
  |---|---|---|
  | `OVS_DROP_EXPLICIT` in `enum ovs_drop_reason` | 131075 (`0x20003`) | 196611 (`0x30003`) |
  | `SKB_DROP_REASON_NETFILTER_DROP` | 11 | 11 |
  | `SKB_DROP_REASON_TCP_FLAGS` | 24 | 29 |
  | `SKB_DROP_REASON_TC_COOKIE_ERROR` | 98 | 85 |

  The enum value already includes the subsystem, so a node reports a plain
  number-to-name table and Sentinel matches on names. The kernel's own causes
  move as well, which is why a close was misnamed on RHEL: the table is needed
  for them too, not only for OVS.

- **Drop causes are numbers.** The agent names them from a table of its own.
  On the RHEL kernel an ordinary connection close was named
  `SKB_DROP_REASON_TC_COOKIE_ERROR`, which it is not: the kernel's own causes
  are numbered differently there. The OVS causes were named correctly. The
  list of causes that count is therefore safe for OVS-based CNIs and **not
  established for `NETFILTER_DROP`** on a kernel other than the one tested.
- **Quarantine and host traffic.** A host-network client on *another* node
  still reached the quarantined pod: `AdminNetworkPolicy` ingress peers are
  pods and namespaces, and nodes are neither. Cilium's quarantine allows the
  host as well, so this is the same reach, stated.
- **The Kubernetes floor is real for Tetragon 1.8.0.** OpenShift 4.18 needs
  Tetragon 1.7.x; whether every Sentinel feature works against 1.7.x is not
  yet tested. 4.19 and later (Kubernetes 1.32+) were not run.
- **`pods/exec` into Tetragon** was refused (403) for Sentinel's ServiceAccount:
  OpenShift does not let an account exec into a privileged pod it could not
  have created.
- **Pod CIDRs.** `GET /api/cluster/cidr` returned none: OVN-Kubernetes does not
  set `spec.podCIDR` on nodes. `SrcIsWorld` cannot rest on that list.
- **The policy API will be renamed.** Upstream replaced `AdminNetworkPolicy`
  with `ClusterNetworkPolicy` (`v1alpha2`). Which OpenShift release follows is
  not known. The provider is chosen by asking the cluster which API it serves,
  never by version.

## Design

### 1. Flow source

Today `StartCiliumBroadcast` waits for Cilium, then calls `StreamCiliumFlows`,
which fills a channel of `CiliumFlow`. Everything after that channel (topology,
the SSE stream, denial events, attribution) already works on the normalized
`CiliumFlow` and knows nothing of Hubble.

That channel is the seam. A flow source is:

```go
type FlowSource interface {
	Name() string                                    // "hubble" | "agent"
	Available(ctx context.Context) bool              // is it installed here
	Stream(ctx context.Context, out chan<- CiliumFlow) error
	Status(ctx context.Context) FlowSourceStatus     // for the status page
}
```

- `hubbleSource` is today's code, moved, not rewritten: `DetectCilium`,
  `StreamCiliumFlows`, `CheckHubbleReady`.
- `agentSource` is new (section 2).

The broadcast loop asks each source in order, Hubble first, and uses the first
that is available. It asks again every minute while none is, as it does now for
Cilium. A cluster with Cilium therefore always takes the Hubble path, and the
agent source is never consulted.

`CiliumFlow` keeps its name and fields. Renaming it would touch every consumer
for no change in behaviour.

### 2. The agent source

**The agent.** A DaemonSet, `sentinel-flow-agent`, running the NetObserv eBPF
agent image pinned by version, with packet-drop and DNS tracking on. It is
privileged and on the host network, as every agent of this kind is.

**Transport.** The agent pushes: it is configured with a gRPC target and sends
batches of records. Sentinel listens on a second port and implements that
collector service. The alternative, Sentinel pulling from each node, would need
an API the agent does not have.

The generated protobuf code for the collector is copied into the repository
(Apache-2.0) rather than importing the agent's module, which would pull its
whole dependency tree into Sentinel.

**Translation.** Each record becomes one `CiliumFlow`:

| `CiliumFlow` | From |
|---|---|
| `SrcIP`, `DstIP`, ports, `Protocol`, `ICMPType` | the record |
| `SrcPod`, `SrcNs`, `DstPod`, `DstNs` | Sentinel's address map |
| `NodeName` | the agent's address, through the node map |
| `Verdict` | `dropped` when the drop cause is a rule's, else `allowed` |
| `DropReason` | `POLICY_DENIED` and the kernel's cause, so `IsPolicyDenial` holds |
| `L7Type`, `DNSQuery`, `DNSRcode` | the DNS fields, when present |
| `IsReply` | TCP: the side that sent the bare SYN is the request. UDP and the rest: the first direction seen for the connection |
| `SrcIsWorld` | the source address is no pod, node or Service of the cluster |
| `Direction`, `PolicyName` | empty: the kernel does not say which policy or which side |

**Which drops count.** A fixed list of causes: `OVS_DROP_EXPLICIT`,
`OVS_DROP_LAST_ACTION`, `NETFILTER_DROP`. Anything else is not a drop for
Sentinel's purposes. The list is in one place and has a test per cause.

**Duplicates.** A record whose destination is a Service address is skipped when
the same connection is also seen with the pod's address, which it is once the
CNI has translated it. Records of one connection from several interfaces are
merged on the five-tuple within the agent's reporting window.

**Attribution.** `AttributePolicyDenial` takes a direction. With none, it is
asked twice: the destination's ingress policies and the source's egress
policies. Whichever govern are named. If neither does, there is no event, which
is today's rule.

### 3. Quarantine

Quarantine labels a pod, and one standing policy isolates every pod with the
label. Only the policy changes:

| Cluster has | Quarantine uses |
|---|---|
| Cilium | `CiliumClusterwideNetworkPolicy`, as today |
| `AdminNetworkPolicy` API | one `AdminNetworkPolicy` with `Deny` rules |
| neither | a `NetworkPolicy` in the pod's namespace |

The last row has a real weakness, and the page says so where it applies:
NetworkPolicy rules add up. A pod that another policy allows traffic to stays
reachable from there, because a NetworkPolicy cannot deny. `AdminNetworkPolicy`
can, which is why it is preferred when the cluster serves it (OVN-Kubernetes
does; Antrea and Calico do in recent versions).

Kubelet probes keep working in all three: traffic from a node to its own pods
is not subject to NetworkPolicy.

### 4. What the UI is told

`GET /api/cilium/status` already answers "is Hubble there". It gains two
fields, and the pages read them instead of assuming Cilium:

```json
{ "flowSource": "hubble" | "agent" | "none", "quarantine": "cilium" | "admin" | "native" }
```

- Network Topology: the `Cilium · L7` badge shows for `hubble` only. Nothing
  else on the page changes.
- Ingestion health: the entry called `hubble` is named after the source in use.
- Quarantine: the note about additive policies shows for `native` only.
- A cluster with `flowSource: none` gets the explanation it gets today, with
  the agent named as the other way to have flows.

### 5. Installing

`deploy/flow-agent.yaml` holds the DaemonSet, its ServiceAccount and the
Service for Sentinel's collector port. `install.sh` applies it only when it
finds no Cilium, and `uninstall.sh` removes it. The offline bundle and the
image list always carry the agent image, since which cluster a bundle goes to
is not known when it is built.

Platform specifics (OpenShift SCC and arbitrary UIDs, a Route, Pod Security on
VKS) are a phase of their own, below, because they cannot be shown to work
without those platforms.

## What is left to the builder

- The port number and names of the collector Service.
- How the agent authenticates to the collector (see open questions).
- Whether duplicates are merged in the translator or by turning on the agent's
  own de-duplication.

## Phases

Each phase is a release. Each is verified on the Cilium lab before it ships,
and from phase 2 on the VM without Cilium as well.

1. **Seam only.** `FlowSource`, with Hubble behind it. No new behaviour.
   *Verify on Cilium:* topology, the live stream, a denial event and its
   policy name, and the status page read as before.
2. **Agent source.** Collector, translation, DaemonSet manifest, installer,
   status fields, docs.
   *Verify without Cilium:* the graph shows `client -> web`, `other -> web` is
   red, the denial is a Security Event naming the policy, DNS shows.
   *Verify on Cilium:* unchanged, and no agent is deployed.
3. **Quarantine.** The three providers.
   *Verify without Cilium:* a quarantined pod is cut off and its probes pass,
   with and without another policy allowing traffic to it.
   *Verify on Cilium:* unchanged.
4. **Platforms.** OpenShift and VKS installs. Marked untested in the docs until
   run on the real thing.

## Not verified, and said so until it is

- OpenShift's kernel (RHEL 9) reporting the same drop causes. Red Hat's
  documentation says `OVS_DROP` is reported; it was not run here.
- A CNI that drops in iptables (Calico in iptables mode). `NETFILTER_DROP` is
  expected, not measured.
- More than one node: flows that cross the overlay, and the same connection
  reported by two agents.
- The agent's CPU and memory on a busy cluster.
- `AdminNetworkPolicy` on Antrea.

## Open questions

1. **Quarantine without `AdminNetworkPolicy`.** Ship the NetworkPolicy fallback
   with its weakness stated, or refuse to quarantine there?
2. **Agent to collector.** The agent is on the host network, so a NetworkPolicy
   cannot easily single it out. mTLS between agent and collector, or the
   collector port left to cluster-internal trust for a first version?
3. **A second node for the test VM**, so cross-node flows are measured before
   phase 2 ships?
4. **Real OpenShift or VKS** for phase 4.
