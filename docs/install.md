# Installation

How to set up Cilium and Tetragon the way K8s Sentinel expects, install Sentinel
itself, and run it with persistent storage. The kube-apiserver audit-webhook
integration has [its own page](audit-webhook.md).

## Requirements

- **Kubernetes 1.32+** and a configured `kubectl`. ValidatingAdmissionPolicy is GA from 1.30, and 1.32 is the floor this project is developed and tested against
- **Cilium Tetragon** installed in the cluster (process, file and runtime security)
- **Cilium CNI** with kube-proxy replacement and the Hubble agent (network policy management and Network Topology). Without Cilium, Sentinel brings flow agents of its own for the Network Topology: see [Clusters without Cilium](#clusters-without-cilium)

### Tested versions

Sentinel reads what these tools produce, and none of those formats is promised to it. The releases below are the ones Sentinel was last verified against, on running clusters. Another release of a tool is likely to work and is not known to.

| Component | Tested with | Notes |
|---|---|---|
| Kubernetes | 1.36 (containerd 2.1) and 1.35 (CRI-O 1.35) | 1.32 is the floor |
| OpenShift | 4.22 with OVN-Kubernetes | See [OpenShift](#openshift) |
| Cilium and Hubble | 1.19.5 | The DNS Visibility template was also run on 1.20.3 |
| Tetragon | 1.8.0 | The release the installers bring |
| Trivy Operator | 0.36.1, with Trivy 0.76.1 | Why a scan failed is read from the operator's log, whose wording is its own |
| Flow agent | NetObserv eBPF agent 2.0.2 | Pinned in `deploy/flow-agent.yaml`; only where there is no Cilium |

A sample of what each of these releases produced is kept in `internal/k8s/testdata/compat` and read by the tests on every change, so a change to Sentinel that stops reading one of them fails before it ships. A new release of a tool gets its sample added beside the old one.

Once a week Sentinel is also installed on a throwaway cluster beside the newest release of Kubernetes, Cilium, Tetragon and Trivy Operator, and checked to still show a process event, a connection, a refused connection and an image scan. The run is the **Compatibility** workflow on GitHub, and each run lists the releases it met. It first passed with Kubernetes 1.37, Cilium 1.20.3, Tetragon 1.8.0 and Trivy Operator 0.37.0.

Install Cilium with the settings this project relies on:

```bash
cilium install --version <version> \
  --set kubeProxyReplacement=true \
  --set k8sServiceHost=<api-server-ip> \
  --set k8sServicePort=6443 \
  --set hubble.enabled=true \
  --set hubble.relay.enabled=true \
  --set rollOutCiliumPods=true \
  --set operator.rollOutPods=true
```

Which of these K8s Sentinel actually reads, and which are there for other reasons:

| Flag | Needed by Sentinel | Why |
|---|---|---|
| `hubble.enabled=true` | **Yes — required** | Turns on flow observation, the only source for Network Topology and Cilium policy denials |
| `hubble.relay.enabled=true` | **Yes — required** | Deploys Hubble Relay, which aggregates every node's flows behind one gRPC endpoint. Sentinel connects to `hubble-relay` over gRPC rather than reaching into each agent; without Relay there is no aggregated flow source to read |
| `hubble.networkPolicyCorrelation.enabled` | **Yes, on by default** | Nothing to set: it is `true` by default since Cilium 1.18, and does not exist before that. Makes Hubble report *which* policy denied a flow, in `egress_denied_by` / `ingress_denied_by`. Sentinel shows that name as fact. Without it Sentinel has to infer the policy by asking which of yours govern that pod in that direction, and may list several candidates where only one did the denying. Check with `kubectl -n kube-system get cm cilium-config -o jsonpath='{.data.hubble-network-policy-correlation-enabled}'` |
| `kubeProxyReplacement=true` | **Yes** | Cilium's socket-level load balancer rewrites a Service address to the backend pod *before* the flow is observed, so the topology sees the real endpoint. Left to kube-proxy, iptables does the translation after the packet leaves the pod, the flow carries the ClusterIP, and Sentinel drops that edge — a VIP is not an endpoint. It is also what lets Hubble see inbound NodePort traffic before SNAT |
| `k8sServiceHost` / `k8sServicePort` | Indirectly | Not read by Sentinel. Required *by Cilium* once kube-proxy is gone: the agents can no longer reach the API server through a Service VIP |
| `rollOutCiliumPods` / `operator.rollOutPods` | **No** | Nothing to do with Sentinel. They restart the agent and operator on a config change, so a `cilium upgrade` takes effect without a manual rollout — worth having, for its own sake |

Note what correlation cannot do: it only names a policy for an **explicit** `ingressDeny` / `egressDeny` rule. A whitelist denies by the *absence* of an allow rule, so there is no rule to report and the fallback is used either way. If your policies are mostly whitelists, this setting changes little.

**Not needed at all:**

- **Hubble UI.** Sentinel is the only UI; Relay is required (above) but the UI is not.
- **`hubble.metrics`**. Sentinel does not scrape Hubble metrics
- **Tetragon's `podInfo`** — see below

### Ports between the nodes

Hubble Relay runs on one node and reads the flows of every other node over **TCP 4244**. A node firewall has to let it through, on every node, beside the ports Cilium itself needs:

| Port | For |
|---|---|
| **4244/tcp** | Hubble: Relay reads each node's flows |
| 4240/tcp | Cilium health checks |
| 8472/udp | VXLAN, the default tunnel |

With firewalld, on each node:

```bash
sudo firewall-cmd --permanent --add-port=4244/tcp
sudo firewall-cmd --reload
```

The port is for the cluster's nodes only; do not open it to other networks. The commands open it in the default zone, so use the zone the node's interface is in where that is another one.

With 4244 closed nothing looks broken: Cilium reports healthy, Relay runs and its stream stays connected, but what only the unreachable node sees is missing from Network Topology, and so are the policy denials it reports. Sentinel names the node on the Dashboard, on **Event Sources** and on **Network Topology**. To ask Relay itself:

```bash
kubectl -n kube-system exec ds/cilium -c cilium-agent -- hubble status \
  --server "$(kubectl -n kube-system get svc hubble-relay -o jsonpath='{.spec.clusterIP}'):80"
```

`Connected Nodes` has to be every node of the cluster, for example `2/2`. An unavailable node is listed by name.

### Preserving the client source IP

Inbound NodePort traffic forwarded to a pod on **another** node is SNATed to the ingress node's `cilium_host` address, so the original client IP is lost before the flow is observed. Cilium still reports the source identity as `reserved:world`, and Network Topology labels such an edge **world via `<node>`** rather than pretending the node initiated it.

Two ways to keep the real address, if you need it:

```bash
# Simplest: only nodes running a backend pod serve the Service, so nothing is forwarded
kubectl patch svc <name> -p '{"spec":{"externalTrafficPolicy":"Local"}}'
```

```bash
# Or Direct Server Return, which keeps any node able to accept the connection
cilium install --version <version> \
  --set kubeProxyReplacement=true \
  --set loadBalancer.mode=hybrid \
  --set loadBalancer.dsrDispatch=geneve
```

`hybrid` uses DSR for TCP and SNAT for UDP, which avoids DSR's MTU edge cases. `dsrDispatch=geneve` avoids the default IP-option dispatch, which intermediate routers and firewalls sometimes drop. Note that DSR makes the return path asymmetric — a stateful firewall between the client and the cluster may reject it.

Behind an **Ingress or Gateway API**, the client IP is not available at L3/L4 at all: the proxy terminates the connection and opens its own to the backend, so the flow reaching the pod comes from the ingress controller. The client address survives only in `X-Forwarded-For`.

The installers put Tetragon in `sentinel-system`, with everything else Sentinel installs. Before v0.89.0 they put it in `kube-system`. A Tetragon that is already installed is left where it is, whichever namespace that is, and Sentinel finds it there by itself; set `TETRAGON_NAMESPACE` only to overrule what it finds. Upgrading a cluster installed before v0.89.0 therefore moves nothing: its Tetragon, the NetworkPolicy on its gRPC port and Sentinel's Role there all stay in `kube-system`. Moving it means removing Tetragon and installing it again, and nothing is enforced in between; do that only when you choose to.

To install Tetragon yourself, after `deploy/sentinel.yaml` has made the namespace:

```bash
helm repo add cilium https://helm.cilium.io/
helm install tetragon cilium/tetragon -n sentinel-system \
  --set hostNetwork=false \
  --set tetragon.grpc.address=0.0.0.0:54321 \
  --set tetragon.exportFilename= \
  --set export.mode=
kubectl apply -n sentinel-system -f deploy/tetragon-grpc-policy.yaml
```

`deploy/tetragon-grpc-policy.yaml` names no namespace: apply it into the one Tetragon is in.

- **`tetragon.grpc.address=0.0.0.0:54321`** is required. Sentinel collects runtime events over the Tetragon gRPC API, and by default the agent does not listen anywhere Sentinel can reach from another pod
- **`tetragon.exportFilename=` and `export.mode=`**, both empty, switch off the agent's own log of events, `/var/log/tetragon/tetragon.log`, and the sidecar that prints it. Sentinel reads events over gRPC and never from that file. Left on, a tracing policy that watches writes under `/var/log` records each write of an event as an event, which is written in turn: the agent makes tens of thousands of events a second out of nothing, cannot send them all, and drops real ones with them, a process a policy killed included. A Tetragon installed before v0.94.15, or by you, still writes the file: run the upgrade below to switch it off, or keep the file and see that no policy watches its directory. The Tracing Policy list marks a policy caught at it **Records Tetragon's own log**
- **`hostNetwork=false` and the NetworkPolicy** are what keep that API to Sentinel. Tetragon's gRPC server has no authentication and no TLS: whoever can connect reads every process started on the node, command line included, and can list, disable or delete tracing policies. On the host network, which is the chart's default, the port is open on every node's address to every pod in the cluster, and a NetworkPolicy does not apply to it. Off the host network it is an ordinary pod port, and `deploy/tetragon-grpc-policy.yaml` admits only the Sentinel pod. Apply it into Tetragon's namespace, and edit the namespace it admits from if Sentinel is installed elsewhere. A NetworkPolicy governs traffic between pods: a process on the node itself, or a pod on the host network of that node, can still reach the port

`deploy/install-job.yaml` and `deploy/install.sh` do all of this for you.

Off the host network Tetragon starts once the node's CNI is up, so the first seconds of a node's boot are not observed.

> **Moving an existing Tetragon off the host network.** The installers skip Tetragon when its DaemonSet is already present, so one installed earlier is still on the host network with its gRPC port open to the cluster. Installed as a Helm release (`helm list -A` shows `tetragon` and its namespace):
>
> ```bash
> helm upgrade tetragon cilium/tetragon -n <tetragon namespace> --reset-then-reuse-values \
>   --set hostNetwork=false \
>   --set tetragon.grpc.address=0.0.0.0:54321 \
>   --set tetragon.exportFilename= \
>   --set export.mode=
> kubectl apply -n <tetragon namespace> -f deploy/tetragon-grpc-policy.yaml
> ```
>
> Installed by an earlier `deploy/install.sh`, which applied rendered templates and left no release:
>
> ```bash
> helm template tetragon cilium/tetragon -n kube-system \
>   --set hostNetwork=false \
>   --set tetragon.grpc.address=0.0.0.0:54321 \
>   --set tetragon.exportFilename= \
>   --set export.mode= | kubectl apply -f -
> kubectl apply -n kube-system -f deploy/tetragon-grpc-policy.yaml
> ```
>
> Sentinel finds the agents at their new addresses by itself within half a minute. To check, from any other pod: `nc -zv <tetragon pod IP> 54321` must time out.

What attributes events to pods is the agent's Kubernetes metadata enrichment —
`tetragon.enableK8sAPIAccess`, on by default — which fills the `process.pod`
field that Security Events read for namespace, pod and container.

> `tetragon.podInfo.enabled` is **not** required, despite what earlier versions of
> this file said. That flag enables the `PodInfo` CRD, which maps pod IPs for
> network-event enrichment; K8s Sentinel does not use it. Pod IPs are resolved
> from the Kubernetes API directly, and network observation comes from Hubble.
> The Tetragon manifest bundled in `deploy/tetragon.yaml` runs with
> `enable-pod-info: "false"`. It is an older rendering, for `kube-system`, that
> no installer applies.

## Install

```bash
git clone https://github.com/cooloo9871/K8s_Sentinel.git
cd K8s_Sentinel
```

**Option A — Kubernetes Job** — installs Tetragon, K8s Sentinel and Trivy
Operator, no local helm needed. Runs in the cluster, so it needs egress to
`helm.cilium.io`, `raw.githubusercontent.com`, `aquasecurity.github.io` and
`github.com`.

```bash
kubectl create namespace sentinel-system --save-config
kubectl apply -f deploy/install-job.yaml
kubectl wait --for=condition=ready pod -l job-name=sentinel-installer -n sentinel-system --timeout=120s
kubectl logs -n sentinel-system job/sentinel-installer -f
```

The Job always installs what is on the `main` branch: it fetches `deploy/sentinel.yaml`, `deploy/tetragon-grpc-policy.yaml` and `deploy/trivy-operator-values.yaml` from GitHub and does not read your clone. To install a pinned version or edited manifests, use Option B or C. The Job runs in `sentinel-system`, which is why the namespace is made first; it is not in the Job's file, so that `kubectl delete -f deploy/install-job.yaml` removes the Job and never the namespace. The Job runs as cluster-admin and removes that binding itself as its last step, once everything is installed; the Job is deleted ten minutes after it finishes. A Job that failed keeps the binding so that it can retry: remove it with `kubectl delete -f deploy/install-job.yaml`.

**Option B — local script** — the same three steps, run from your machine.

```bash
bash deploy/install.sh
```

**Option C — manifests only** — when Tetragon is already installed. No
kustomize. This does not install Trivy Operator; see the next section.

```bash
kubectl apply -f deploy/sentinel.yaml
kubectl apply -n <tetragon namespace> -f deploy/tetragon-grpc-policy.yaml
```

Options A and B also make the token the audit webhook asks for. Applied this way Sentinel has none and takes no audit log until you [make the Secret](audit-webhook.md#the-token).

On a cluster without Cilium, add the flow agents, which Options A and B apply for you:

```bash
kubectl apply -f deploy/flow-agent.yaml
```

### Nodes on CRI-O

Nothing extra to set up: install the same way, with Tetragon as the installers leave it.

On CRI-O with crun, the processes of a container sit in a cgroup one level below the one named after the container, and Tetragon, which reads the pod from that name, reports every event without one. K8s Sentinel places those processes itself, from the container ID on the command line of what started them (see [architecture.md](architecture.md#31-tetragon--runtime-events)). Tracing Policies are enforced as on any other runtime, and Behavior Discovery and Security Events name the pod.

**Leave Tetragon's `tetragon.cri.enabled` and `tetragon.cgidmap.enabled` off.** They are Tetragon's own answer to this, and with Tetragon 1.8.0 they place only some processes while stopping namespaced Tracing Policies from being enforced at all: nothing a policy says to kill is killed. The v0.77.0 installers switched them on for CRI-O clusters. If yours was installed with that release, or you set them by hand, switch them back, with the version of the chart that is installed (`helm list -A`), in the namespace Tetragon is in:

```bash
helm repo update cilium
helm -n <tetragon namespace> upgrade tetragon cilium/tetragon --version <installed version> --reuse-values \
  --set tetragon.cri.enabled=false \
  --set tetragon.cgidmap.enabled=false
kubectl -n <tetragon namespace> rollout status daemonset/tetragon
kubectl -n sentinel-system rollout restart deployment/sentinel
```

An offline install made with the v0.77.0 bundle applied `tetragon-crio.yaml`; apply `manifests/tetragon.yaml` from this bundle over it instead.

### OpenShift

Install the same way, with any of the options above or the [offline bundle](#offline-install). Tested on OpenShift 4.22 (Kubernetes 1.35) with OVN-Kubernetes. OpenShift 4.19 is the first release on Kubernetes 1.32; on 4.18 the Tetragon 1.8.0 that the installers bring is refused by the API server, and Sentinel is not supported there.

Two things differ from other clusters, and both are taken care of:

- **Tetragon runs privileged.** The installers see that the cluster is OpenShift and install it with `tetragon.securityContext.privileged=true`, and `deploy/sentinel.yaml` gives its ServiceAccount the `privileged` security context constraint in `sentinel-system` (OpenShift did not ask for one in `kube-system`). Unprivileged, SELinux keeps the agent from the directories it holds on the node and it never becomes ready. For a Tetragon that was installed before Sentinel, set the value yourself with the version of the chart that is installed:

  ```bash
  helm -n <tetragon namespace> upgrade tetragon cilium/tetragon --version <installed version> --reuse-values \
    --set tetragon.securityContext.privileged=true
  ```

- **Pods in `sentinel-system` name their own user ID.** OpenShift gives each namespace a range of user IDs and refuses a pod that asks for one outside it. `deploy/sentinel.yaml` holds a RoleBinding, `sentinel-openshift-nonroot`, that gives the namespace's ServiceAccounts the `nonroot-v2` security context constraint: a pod may name its ID as long as it is not root, and gains nothing else. On a cluster that is not OpenShift the binding names a ClusterRole that does not exist and has no effect.

**Quarantine** works without Cilium: it isolates the pod with an `AdminNetworkPolicy`, which OVN-Kubernetes serves. See [Quarantine](features.md#quarantine) for how it differs.

**Network Topology** and **network denial events** come from the flow agents the installers add where there is no Cilium: see [Clusters without Cilium](#clusters-without-cilium). The flow agents run under the `privileged` security context constraint, granted to their ServiceAccount alone by a RoleBinding in `deploy/flow-agent.yaml`.

What does not work on OpenShift, because it is Cilium's: the **Network Policy** page offers the Native kind only, and the topology has no HTTP detail.

**Admission Events** need the API server's audit log, and on OpenShift the API server's settings belong to the platform: it cannot be pointed at Sentinel. The installers add audit forwarders instead, a DaemonSet on the control-plane nodes that reads the audit log the API server writes there and sends Sentinel the requests an admission policy refused or warned about. See [OpenShift](audit-webhook.md#openshift). The forwarders run as root under the `privileged` security context constraint, granted to their ServiceAccount alone by a RoleBinding in `deploy/audit-forwarder.yaml`.

**Vulnerabilities** lists every workload, the platform's own included, and those start as not scanned: their images are pulled with the cluster's pull secret, which the scan jobs do not have. See [Images only the nodes can pull](#images-only-the-nodes-can-pull) for how to scan them.

To reach the UI from outside the cluster, the `sentinel` Service is a NodePort as elsewhere, or give it a Route:

```bash
oc -n sentinel-system create route edge sentinel --service=sentinel
```

### Clusters without Cilium

Sentinel reads network flows from Hubble where the cluster runs Cilium. Anywhere else the installers apply `deploy/flow-agent.yaml`, and a cluster with Cilium never gets it. Tested on OpenShift 4.22 with OVN-Kubernetes, and on kind with OVN-Kubernetes, Calico 3.30 (IP-in-IP and VXLAN), kindnet and Flannel, the last three with kube-proxy in iptables mode and kindnet also in nftables mode. What each of them can and cannot tell is below.

What it adds, all in `sentinel-system`:

- **A DaemonSet, `sentinel-flow-agent`**, one pod on every node with two containers:
  - `agent` is the [NetObserv eBPF agent](https://github.com/netobserv/netobserv-ebpf-agent), the one underneath Red Hat's Network Observability Operator. It watches the node's packets and reports connections, DNS lookups, dropped packets and what a Service's address was translated to. It observes and blocks nothing. It is privileged and on the host network, as every agent of this kind is. It reads the translations from the kernel's own address translation (`nf_nat`), which every node has where kube-proxy or OVN-Kubernetes runs. On a node without it, or where it cannot tell (`/proc/kallsyms` cannot be read), the agent runs without translations and says which of the two once in its log, and connections to the API server and to Services of pods on the host network are not recorded from that node. It looks when it starts: where `nf_nat` is loaded later, restart the DaemonSet.
  - `drop-causes` is Sentinel's own image, unprivileged. The agent reports why a packet was dropped as a number, and each kernel numbers its causes as it was built: the same cause is one number on one node and another on the next, even between two patch releases of one kernel. This container reads the node's own numbering from `/sys/kernel/btf` and tells Sentinel, so that a connection a network policy dropped can be told from one that merely closed.
- **A Service, `sentinel-flows`**, port 9443, where the agents send. Sentinel opens the port only when it finds the DaemonSet and no Cilium.
- **Two Secrets**, made by Sentinel on first use. The port takes a caller only with a certificate signed by an authority Sentinel makes for itself: `sentinel-flow-tls` holds the authority and the port's certificate, and `sentinel-flow-agent-tls` holds the certificate the agents present, which is the one they mount. An agent on the host network cannot be singled out by a NetworkPolicy, so without this any pod in the cluster could send flows that never happened. The certificates last ten years and are not rotated. Delete both Secrets and restart Sentinel to have new ones made; the agents pick theirs up within five minutes.

`sentinel-system` enforces the `privileged` Pod Security level, since Tetragon and the flow agents cannot run under a stricter one. Sentinel's own pod and Trivy Operator's still run as non-root with every capability dropped, by their own settings.

What the Network Topology shows there, and what it does not:

- **Connections, external destinations, and connections a network policy dropped**, in red with the policy named, and a Security Event for each. Only a drop the kernel reports as a policy's counts. On OVN-Kubernetes that is `OVS_DROP_EXPLICIT`. On Calico, and any other network whose policy drops packets in iptables or nftables, it is the packet filter's drop (`NETFILTER_DROP`) of the packet that opens a connection, or of every packet of a UDP exchange. The kernel gives that cause for every rule of the packet filter, so it counts only with a pod at one end at least. The packets a kernel drops for its own reasons are not drawn as denials.
- **A drop the kernel gives no reason for cannot be told from silence.** A TCP connection nobody answered is not drawn, whatever the reason. UDP has no answer to wait for, so UDP that a policy dropped out of the agent's sight is drawn as allowed traffic, or not at all:

  | Network | Where the policy dropped it | TCP | UDP |
  |---|---|---|---|
  | OVN-Kubernetes | on either node | denied | denied from the second packet on; a first packet alone is **drawn as allowed** |
  | Calico, VXLAN | on the node it was opened on | denied | denied |
  | Calico, VXLAN | on the node that received it | denied | denied, and **also recorded as allowed** by the sending node (see below) |
  | Calico, IP-in-IP | on the node it was opened on | denied | denied |
  | Calico, IP-in-IP | on the node that received it, sent to the pod's address | not drawn | **drawn as allowed** |
  | Calico, IP-in-IP | on the node that received it, sent through a Service | not drawn | not drawn |
  | kindnet | on either node | not drawn | **drawn as allowed** |

  All of it was measured on kind, whose nodes are containers on one kernel. There each agent is told of every node's drops, so UDP dropped on the receiving node came out as denied and nothing else on Calico with VXLAN, and so did what OVN-Kubernetes dropped in the kernel. On nodes with a kernel each, the sending node's agent sees the packet leave and no drop: it records the UDP as allowed, beside the denial from the receiving node's agent. The graph draws a pair that has both as blocked. This part follows from the code and from replaying the recordings with the other node's drops taken out. It was not measured on such a cluster.

  Open vSwitch decides on the first packet of a flow outside the kernel, which reports no drop for it, and drops the ones that follow in the kernel, which does. kindnet hands packets to its own program to decide, and the kernel reports no drop for the ones it refuses. Flannel enforces no policy. Do not read a UDP connection in those rows as proof that a policy lets it through.
- **What kube-proxy refuses is not drawn**, as allowed or as blocked. kube-proxy refuses in the same packet filter, and the kernel gives the cause it gives for a policy: a NodePort of a Service with no ready pod, and one with `externalTrafficPolicy: Local` on a node that has none of its pods. Nothing sent to the first is recorded, from anywhere, and nothing sent to the second from outside the cluster. Sentinel reads which ports those are every half minute, so it goes by the record as well: a connection that was answered, or a packet that was translated on to a pod, is recorded whatever the list says, from the first one after a Service gets a ready pod. The other way round, for up to half a minute after a Service loses its last ready pod, what kube-proxy refuses there is still drawn as it looks: a pod's refused connection as blocked, UDP as allowed. Any other drop of the packet filter with a pod at neither end is no policy's either, since policies govern pods, and is not recorded. Two things are still taken for what they look like: UDP from a pod to a `Local` NodePort on another node, which kube-proxy may drop, is drawn as allowed; and a pod's connection to a node that some other rule of the packet filter drops (a host firewall) is drawn as blocked.
- **A connection through a Service is the connection to the pod behind it**, on the pod's own port, whichever node the pod is on. One to the API server, or to any Service of pods on the host network, is the connection to the node it ended at. With kube-proxy in IPVS mode those last two are not recorded.
- **A NodePort is two connections**: the client's to the node and port it called, and the node's to the pod.
- **Where nodes reach each other through an IP-in-IP tunnel** (Calico's default), an agent cannot read what its node receives through the tunnel, so it does not see a policy drop a connection that came from another node. Such a TCP connection is not drawn at all, as one nobody answered; UDP dropped that way and sent to the pod's address is drawn as allowed, since from the sending node it is the same as UDP nobody answers; sent through a Service it is not drawn, since the sending node has it only with the Service's address. A connection dropped on the node it was opened on, by the sender's own egress policy or an AdminNetworkPolicy, is drawn as the denial it is. With VXLAN or no encapsulation both ends are seen.
- **Up to about 1000 new connections a second through one node.** The agent holds a number of flows between two sendings, five seconds apart (`CACHE_MAX_FLOWS` in `deploy/flow-agent.yaml`, 30000), and a connection is several flows. What does not fit is not recorded. Measured with short connections through a Service across two nodes: all of 975 a second recorded with 30000, the agent at about 120Mi of its 800Mi; 99% with 25000; 91% with 20000; and with the agent's own default of 5000, which Sentinel shipped up to v0.98.0, 63% of 430 a second and 27% of 1000. For a busier node raise it: 100000 took about 140Mi at the same load.
- **DNS lookups**, with the result code. The name asked for is reported for some lookups and not others, and on some kernels not at all (it was missing on RHEL CoreOS 9.4 and on Ubuntu 6.8).
- **No HTTP detail.** Cilium sees requests because traffic passes its proxy. Nothing does here.
- **Which side dropped a connection is not known.** The policies of the destination's ingress and of the source's egress are both named.
- **Nothing for about 20 seconds after Sentinel starts.** Until every node has said how it numbers its drop causes, a dropped connection would look like an allowed one, so no flows are taken.
- On OVN-Kubernetes and Calico, a node's own addresses on the pod network are named after the node. One of them comes from OVN's join network, 100.64.0.0/16 unless the cluster changed it; where it was changed, those addresses appear as plain external addresses.

A cluster that already runs the Network Observability Operator has its own copy of the same agent. The two together were not tested.

Upgrading a cluster without Cilium from a version before this one: apply `deploy/sentinel.yaml`, then `deploy/flow-agent.yaml`. Keep to that order on every upgrade: a newer agent sending to an older Sentinel has what it newly reports (a Service's translation, by itself) taken for allowed traffic.

## Offline install

For a cluster with no internet access. Every [release](https://github.com/cooloo9871/K8s_Sentinel/releases) from v0.71.0 on carries two assets:

| Asset | What it is |
|---|---|
| `sentinel-images-<version>.txt` | Every image that release needs: Sentinel, Tetragon, Trivy Operator, Trivy, and Trivy's two vulnerability databases |
| `sentinel-offline-<version>.tar.gz` | The manifests and scripts. It holds no images, so it is small |

The bundle installs the versions the image list names and no others: Tetragon and Trivy Operator are rendered from their charts when the release is built, so the cluster side needs `kubectl` only, not Helm.

**1. On a machine with internet access**, download the bundle and save the images:

```bash
tar xzf sentinel-offline-v0.71.0.tar.gz
cd sentinel-offline-v0.71.0
bash mirror-images.sh save        # about 2 GB, into ./images
```

**2. Carry the directory to the offline side** and push the images to a registry the cluster's nodes pull from:

```bash
bash mirror-images.sh push harbor.example.com/sentinel
```

Add `--insecure-registry` to that command when the registry's certificate is one this machine does not trust (`x509: certificate signed by unknown authority`), or it serves plain HTTP. With docker the registry also has to be listed under `insecure-registries` in the daemon's configuration: docker has no per-command switch for pushing images.

**3. Install**, on a machine with `kubectl` access to the cluster:

```bash
bash install.sh --registry harbor.example.com/sentinel
```

`install.sh` has an `--insecure-registry` of its own, for when the registry's certificate is signed by a CA of your own, or it serves plain HTTP: Trivy then downloads its databases, and reads the images it scans, without verifying certificates.

An image keeps its path under the registry: `quay.io/cilium/tetragon:v1.8.0` becomes `harbor.example.com/sentinel/cilium/tetragon:v1.8.0`. With Harbor, `sentinel` is a project you create first. `bash install.sh --registry ... --render-only out/` writes the manifests it would apply and applies nothing.

What to know before you start:

- **Tools.** `mirror-images.sh` needs `docker` or `podman`, on both sides, and uses docker when a machine has both (`CONTAINER_CLI=podman` chooses otherwise). Trivy's databases are OCI artifacts, which neither can pull or push as an image; the script runs `skopeo` from a container image for those, and `save` takes that image along so `push` has it offline. Log in to the registry first (`docker login`, `podman login`)
- **The registry has to be pullable without credentials** by the nodes and by Trivy. The bundle sets no image pull secret
- **Its certificate has to be trusted by the nodes.** That is the container runtime's configuration on every node (containerd's `certs.d`), which the bundle does not touch; if other workloads already pull from this registry, it is done. Trivy runs in pods and does not use that configuration: either its certificate comes from a public CA, or you install with `--insecure-registry`, which turns verification off for Trivy everywhere, the registries it scans included. `bash mirror-images.sh push ... --insecure-registry` is for pushing to a registry on plain HTTP or with a certificate the pushing machine does not trust; it does not change what the cluster trusts
- **CPU architecture.** Images are saved for the architecture of the machine that runs `save`. Run it on one that matches your nodes
- **The vulnerability databases age.** A scan knows the vulnerabilities published up to the day the databases were saved. Run `save` and `push` again on a schedule to refresh them
- **A Tetragon or a Trivy Operator already in the cluster is left as it is**, as with the online installers, but for [one setting](#what-trivy-contacts) of a Trivy Operator in `sentinel-system`. For Tetragon, see [Requirements](#requirements) for the gRPC setting Sentinel needs
- **Upgrading** is the same three steps with the new release's bundle. `install.sh` re-applies Sentinel's manifest, so the note under [Vulnerability scanning](#vulnerability-scanning) about re-applying it holds here too
- **Signed Images needs nothing added.** No flag, and no image beyond the list: see [Installing and upgrading](signed-images.md#installing-and-upgrading) and [A cluster without a way out](signed-images.md#a-cluster-without-a-way-out)
- **Uninstalling** uses the `uninstall.sh` in the bundle; see [Uninstall](#uninstall)

## Vulnerability scanning

The Vulnerabilities page shows what [Trivy Operator](https://github.com/aquasecurity/trivy-operator) finds. Sentinel does not scan images itself, so without the operator the page says scanning is not enabled and everything else works as before.

Options A and B install the operator into `sentinel-system`, next to Sentinel, as the Helm release `trivy-operator`, and skip it when a Trivy Operator Deployment already exists in any namespace. Of one that is already in `sentinel-system` they change a single thing: they [switch off Trivy's version check and usage data](#what-trivy-contacts) if it is not yet. With Option C, or to add it to an existing install, run the same command yourself after `deploy/sentinel.yaml` has created the namespace:

```bash
helm repo add aqua https://aquasecurity.github.io/helm-charts/
helm repo update
helm install trivy-operator aqua/trivy-operator \
  --namespace sentinel-system \
  --values deploy/trivy-operator-values.yaml
```

`deploy/trivy-operator-values.yaml` does five things:

- **Turns off every scanner except the vulnerability scanner.** Sentinel reads `VulnerabilityReport` and nothing else, so configuration audit, RBAC and infrastructure assessment, compliance, exposed-secret scanning and SBOM generation would only add load. The infrastructure assessment also starts a `node-collector` pod with host access on every node
- **Keeps the pods unprivileged.** The operator and its scan pods run as a non-root user with the default seccomp profile, which is the restricted Pod Security level, although the namespace no longer enforces it (the [flow agents](#clusters-without-cilium) share it)
- **Runs one Trivy server for all scans.** A `trivy-server` pod holds the vulnerability database and the scan cache, and the scan pods are its clients. Left to the chart's default, every scan pod downloads the database for itself, and the containers of one scan pod compete for a single cache lock: the ones that lose fail with `cache may be in use by another process`, and a workload with several images stays partly scanned or not scanned. The server keeps its database in an `emptyDir`, so it needs no StorageClass and downloads the database again after a restart
- **Gives a scan 15 minutes instead of 5.** Pulling a large image over a slow link can take longer than the chart's default, and a scan that runs out of time is removed without an error in the operator's log: the workload just stays not scanned
- **Switches off Trivy's version check and usage data.** See [What Trivy contacts](#what-trivy-contacts)

The operator scans every workload once after it starts and again when a workload changes or a report expires (24 hours by default). Each scan is a short-lived `scan-vulnerabilityreport-*` pod in `sentinel-system`, one per workload with one container per image, at most ten at a time (`operator.scanJobsConcurrentLimit`). A burst of them right after install is the first pass over the cluster; they are removed as they finish. Reports appear as they complete:

```bash
kubectl get vulnerabilityreports -A
```

**Why a scan failed** is read from the operator's log, and shown beside the image on the Vulnerabilities page. Sentinel may read pod logs in `sentinel-system` only, so an operator in another namespace needs a Role there, or the page shows the image as not scanned without a reason:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: sentinel-trivy-log
  namespace: <operator-namespace>
rules:
  - apiGroups:
      - ""
    resources:
      - pods/log
    verbs:
      - get
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: sentinel-trivy-log
  namespace: <operator-namespace>
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: sentinel-trivy-log
subjects:
  - kind: ServiceAccount
    name: sentinel
    namespace: sentinel-system
```

**Moving an operator installed into `trivy-system` by an earlier version:**

```bash
helm uninstall trivy-operator --namespace trivy-system
kubectl delete namespace trivy-system
bash deploy/install.sh
```

Existing vulnerability reports stay where they are, in the namespaces of the workloads they describe.

**Clearing what the other scanners left behind.** An operator that ever ran with the chart's defaults wrote reports for every scanner, and switching a scanner off does not remove what it already wrote. Nothing reads them now, nothing will expire them, and the SBOM reports alone can outweigh all the vulnerability reports put together. Delete them once:

```bash
kubectl delete sbomreports,configauditreports,exposedsecretreports,rbacassessmentreports,infraassessmentreports --all --all-namespaces
kubectl delete clustersbomreports,clusterconfigauditreports,clusterrbacassessmentreports,clusterinfraassessmentreports --all
```

Leave these alone if you read them with another tool; Sentinel does not use them.

**Re-applying `deploy/sentinel.yaml` puts back what the file says.** If you changed the Deployment or the Service by editing the file (a PersistentVolumeClaim in place of the `emptyDir`, a pinned image tag, a `NodePort`), carry those edits into the new file before applying it, or apply your own copy. Applied as it comes, the data volume goes back to `emptyDir`, which is an empty Sentinel with the `admin` / `admin` account. Changes made with `kubectl set env` or `kubectl patch`, and a `clusterIP` you chose, are kept. An `AUDIT_WEBHOOK_TOKEN` written in the file is dropped from the Deployment: the file now reads the [audit webhook's token](audit-webhook.md#the-token) from the Secret `sentinel-audit-webhook`, which is not touched. Where the variable took its value from that Secret nothing changes. Where it held the value itself, or took it from another Secret, `deploy/install.sh` and the installer Job put that value into the Secret before they apply the file; applying the file yourself, [put it there first](audit-webhook.md#upgrading-from-v0980-or-earlier), or the audit log is refused.

**Upgrading from v0.100.0 or earlier, to a version with Signed Images:** re-apply `deploy/sentinel.yaml`. It defines the two kinds Signed Images policies are kept in, `ImageSignaturePolicy` and `ImageSignaturePolicyBinding`, and lets Sentinel write them. Upgraded by image alone, Sentinel runs as before, and the Signed Images rule on the Admission Policy page says that the file has to be applied; nothing else is affected. Going back to v0.100.0 needs nothing: it does not read the two kinds, and what was made stays in the cluster for the next upgrade. Each way of upgrading is listed under [Installing and upgrading](signed-images.md#installing-and-upgrading).

**Upgrading from v0.98.0 or earlier, where the API server sends its audit log to Sentinel:** the audit webhook now takes nothing without a token. An API server that sends no token is refused from the moment Sentinel is upgraded, **Event Sources** shows the audit log as **Refused**, and Admission Events records nothing of it until the token is in the API server's file. Do the [three steps](audit-webhook.md#upgrading-from-v0980-or-earlier) first, in their order, and nothing is missed. A cluster that already sends a token and upgrades with `kubectl apply -f deploy/sentinel.yaml` reads the same section: a token written in its own copy of the file has to be put into a Secret first.

**Upgrading to v0.70.0, from any version:** re-apply `deploy/sentinel.yaml`, then restart Sentinel. The `VulnerabilityGate` kind gains what the Scanned Images rule and the Not counted list of a Vulnerability Limit read. Without it a Scanned Images policy admits everything and a limit counts every vulnerability, and Sentinel's log says the kind is older than it. From this version the kind keeps fields it does not know, so later versions will not need this step for it. Policies made before v0.70.0 are unchanged and still open in the form.

**Upgrading to v0.69.0:** no manifest change is required. Vulnerability Limit, Blocked CVEs, Host Path Volumes and Environment Variables policies made before it keep working as they were written and open in the YAML editor; make them again in the form to get the corrected rules, of which the first two matter: the earlier ones could be passed by a manifest that names an owner for itself.

**Upgrading to v0.68.0, from any version:** re-apply `deploy/sentinel.yaml`, then restart Sentinel. The `VulnerabilityGate` kind gains the list of named vulnerabilities each image has; without it a Blocked CVEs policy admits everything, and Sentinel's log says the kind is older than it.

**Upgrading to v0.67.0, from any version:** re-apply `deploy/sentinel.yaml`, then restart Sentinel. The `VulnerabilityGate` kind gains the counts of vulnerabilities with a fix available; without them a Vulnerabilities policy set to count only those admits everything, and Sentinel's log says the kind is older than it. Registries scanned before the upgrade have no such counts until their next scan.

**Upgrading to v0.66.0, from any version:** re-apply `deploy/sentinel.yaml`, then restart Sentinel. It defines the `VulnerabilityGate` kind Sentinel keeps its scan counts in, which admission policies made with the Vulnerability Limit rule read; until then such a policy cannot be created, and nothing else is affected. v0.65.0 had this as a page of its own, Deployment Gate: the policy that page made is removed on upgrade, so make it again under Admission Policy.

**Upgrading to a version with registry scanning (v0.62.0):** re-apply `deploy/sentinel.yaml`, which adds a Role in `sentinel-system` for the scan Jobs; without it every registry scan fails with a permission error. Then pass the current values to the operator, so it leaves those Jobs alone:

```bash
helm upgrade trivy-operator aqua/trivy-operator \
  --namespace sentinel-system \
  --values deploy/trivy-operator-values.yaml
```

**Workloads that stay partial or not scanned:** an operator installed from an earlier copy of the values file runs without the Trivy server described above. Pass it the current values with the same `helm upgrade` command, then restart it so it scans what is missing:

```bash
kubectl -n sentinel-system rollout restart deployment/trivy-operator
```

**Upgrading Sentinel from a version before the Vulnerabilities page:** re-apply `deploy/sentinel.yaml`. The ClusterRole gained read-only rules for `vulnerabilityreports` and for `jobs`; without the first the page reports that Sentinel is not permitted to read reports.

### What Trivy contacts

A scan needs two things from outside the cluster: the vulnerability databases, which Trivy downloads from `mirror.gcr.io` unless [pointed elsewhere](#air-gapped-clusters), and the image it scans, read from that image's registry.

Left to itself Trivy makes a third call. At every scan it asks `https://check.trivy.dev/updates` whether a newer Trivy exists, and sends usage data with the request: an identifier for the installation, the command, the names of some flags, the operating system and CPU architecture. Sentinel switches both off, wherever Trivy is started:

| Trivy is started by | Switched off with | Takes effect |
|---|---|---|
| Sentinel, for a [registry scan](features.md#registry-scanning) | `TRIVY_SKIP_VERSION_CHECK` and `TRIVY_DISABLE_TELEMETRY` on the scan Job | With the Sentinel version that has it; nothing to do |
| Trivy Operator, for a workload scan | `scan.skip-version-check` and `scan.disable-telemetry` in Trivy's config file, the `trivy.configFile` key of the operator's ConfigMap `trivy-operator-trivy-config`. The chart has no value for either, and the operator passes Trivy no other setting of yours | On a new install. **An operator installed before this goes on making the call at every scan until one of the two steps below is taken** |

For an operator that is already installed, either:

- **Run the installer again** (`deploy/install.sh`, `deploy/install-job.yaml`, or the offline bundle's `install.sh`). For an operator in `sentinel-system` it sets that one key and leaves the release and every other setting as they are
- **Or run this**, which is all the installer does to it. Changing Sentinel's image is not enough: the operator's configuration is not Sentinel's to rewrite, and Sentinel has no permission to

```bash
kubectl -n sentinel-system patch configmap trivy-operator-trivy-config --type merge \
  -p '{"data":{"trivy.configFile":"scan:\n  skip-version-check: true\n  disable-telemetry: true\n"}}'
```

To check that it is in effect:

```bash
kubectl -n sentinel-system get configmap trivy-operator-trivy-config -o jsonpath='{.data.trivy\.configFile}'
```

It prints the two settings, both `true`. The operator reads its configuration at every scan, so the next scan runs without the call and nothing needs a restart; a scan pod then has `--config /etc/trivy/trivy-config.yaml` in its command.

- **A later `helm upgrade`** keeps the setting, with the current `deploy/trivy-operator-values.yaml` or with an earlier copy of it
- **An operator with a Trivy config file already** (`trivy.configFile` holds something): the command above would replace it, and the installers leave it alone and say so. Add `skip-version-check: true` and `disable-telemetry: true` under `scan:` in that file instead
- **An operator in another namespace** is not touched by the installers. The same command works there, with its namespace

### Images only the nodes can pull

A scan job fetches the image from its registry itself. It signs in with the `imagePullSecrets` of the workload it scans, and with nothing else. Where the nodes hold the credentials instead, and the pods name none, the job is refused and the workload stays **not scanned**:

```
GET https://quay.io/v2/openshift-release-dev/ocp-v4.0-art-dev/manifests/sha256:...
UNAUTHORIZED: access to the requested resource is not authorized
```

OpenShift is the common case. The platform's own images, over a hundred workloads in the `openshift-*` namespaces, are pulled with the cluster's pull secret, which is on every node and in no pod. The Vulnerabilities page lists every workload that runs whether or not it could be scanned, so on a new OpenShift install most of them are counted as not fully scanned. Trivy Operator does not try a failed scan again, which is why no more scan jobs appear.

To scan them, give the scan jobs the credentials the nodes have.

```bash
# 1. A copy of the cluster's pull secret, where the scan jobs run.
oc get secret pull-secret -n openshift-config -o jsonpath='{.data.\.dockerconfigjson}' \
  | base64 -d > pull-secret.json
kubectl -n sentinel-system create secret generic platform-pull-secret \
  --type=kubernetes.io/dockerconfigjson \
  --from-file=.dockerconfigjson=pull-secret.json
rm pull-secret.json
```

```yaml
# 2. scan-credentials.yaml: mount it in every scan job, where Trivy looks for
#    registry credentials. A scan job runs as a user with no home directory,
#    so that place is /.docker/config.json.
trivyOperator:
  scanJobCustomVolumes:
    - name: platform-pull-secret
      secret:
        secretName: platform-pull-secret
        items:
          - key: .dockerconfigjson
            path: config.json
  scanJobCustomVolumesMount:
    - name: platform-pull-secret
      mountPath: /.docker
      readOnly: true
```

```bash
# 3. Add it to the release the installer made, keeping every other value.
helm repo add aqua https://aquasecurity.github.io/helm-charts/ --force-update
helm upgrade trivy-operator aqua/trivy-operator -n sentinel-system \
  --version "$(helm list -n sentinel-system -f '^trivy-operator$' -o json | sed 's/.*"chart":"trivy-operator-\([^"]*\)".*/\1/')" \
  --reuse-values -f scan-credentials.yaml

# 4. Restart the operator: it then scans again what failed before.
kubectl -n sentinel-system rollout restart deployment/trivy-operator
```

The scans take some minutes, ten at a time. Sentinel reads the reports every five minutes; **Refresh** on the Vulnerabilities page reads them at once. On OpenShift 4.22 this took the count of workloads not fully scanned from 112 to 14 within ten minutes, with scans still running.

- **What you are copying.** The pull secret signs in to Red Hat's registries as your account. In `sentinel-system` it can be read by whoever can read Secrets there, and by any pod started there that mounts it. That is why the installers do not do this for you
- **It is a copy.** When the cluster's pull secret changes, make the Secret again
- **An install from the offline bundle** has no Helm release. Set the same two values on the ConfigMap `trivy-operator` in `sentinel-system`, as the keys `scanJob.customVolumes` and `scanJob.customVolumesMount`, each holding the list above written as JSON, and restart the operator
- **Any other registry whose credentials are on the nodes** is scanned the same way: put its credentials in the Secret

### Air-gapped clusters

Trivy downloads its vulnerability database as an OCI artifact, and by default pulls it and its own image from `mirror.gcr.io`. In a cluster with no internet access, copy these into a registry the cluster can reach and point the chart at it:

| What | Default location |
|---|---|
| Trivy image | `mirror.gcr.io/aquasec/trivy` |
| Vulnerability database | `mirror.gcr.io/aquasec/trivy-db` |
| Java index database | `mirror.gcr.io/aquasec/trivy-java-db` |

```yaml
trivy:
  image:
    registry: registry.internal.example
  dbRegistry: registry.internal.example
  dbRepository: aquasec/trivy-db
  javaDbRegistry: registry.internal.example
  javaDbRepository: aquasec/trivy-java-db
```

```bash
helm install trivy-operator aqua/trivy-operator \
  --namespace sentinel-system \
  --values deploy/trivy-operator-values.yaml \
  --values trivy-values.yaml
```

Registry scans are started by Sentinel, not by the operator, so they take the same locations from Sentinel's own environment: `TRIVY_IMAGE`, `TRIVY_DB_REPOSITORY` and `TRIVY_JAVA_DB_REPOSITORY` (see [Environment variables](#environment-variables)).

With those set Trivy asks for nothing outside the cluster: its version check is [switched off](#what-trivy-contacts).

The database is only as current as the copy in your registry, so refresh the mirror on a schedule. The operator's own image and the registries your workloads pull from need the same treatment; the [Trivy Operator documentation](https://aquasecurity.github.io/trivy-operator/) covers private registries and credentials.

## Uninstall

```bash
bash deploy/uninstall.sh --dry-run   # shows what would be removed
bash deploy/uninstall.sh             # asks, then removes
```

It removes K8s Sentinel with the `sentinel-system` namespace (settings, accounts and stored events included, and the flow agents and audit forwarders where they were installed), Trivy Operator with its Trivy server, Tetragon, and what the installer Job left. The audit webhook's token goes with the namespace: an install after it makes a new one, and a new address for the Service unless [you chose it](audit-webhook.md#keeping-the-address-fixed); the API server's [audit webhook file](audit-webhook.md#the-api-server) has to be given both. The quarantine policy and the quarantine labels go as well, because a pod left isolated with no Sentinel to release it would stay that way. So does `sentinel-host-connections`, the tracing policy Sentinel keeps for itself.

| Option | Effect |
|---|---|
| `--dry-run` | Lists what would be deleted and deletes nothing |
| `--keep-tetragon` | Leaves Tetragon alone, for a cluster where it was installed before Sentinel. The NetworkPolicy that limited its gRPC API to Sentinel is still removed, since it would let nobody in |
| `--purge` | Also deletes the tracing, network and admission policies made or edited in Sentinel, every vulnerability report, the Signed Images policies with their two kinds, and the Tetragon and Trivy CRDs |
| `--yes` | Does not ask |

Without `--purge` the policies stay and go on being enforced: network policies by Cilium or whichever CNI enforces them, admission policies by the API server. The exception is admission policies made with the Vulnerability Limit and Blocked CVEs rules: they go by Sentinel's scan results, which are removed, and admit everything from then on. Tracing policies are kept as objects but do nothing once Tetragon is gone. Tetragon is removed from the namespace it is found in; set `TETRAGON_NAMESPACE` to name another. With `--keep-tetragon` and Tetragon in `sentinel-system`, the namespace stays and everything in it that is not Tetragon's is removed. A Trivy Operator outside `sentinel-system` was not installed by Sentinel and is left alone, with its reports and CRDs. A persistent volume you added for Sentinel's data is deleted with the namespace's claim, subject to its reclaim policy.

## Container image

```
ghcr.io/cooloo9871/sentinel:latest
```

Per-version tags are listed under [Releases](https://github.com/cooloo9871/K8s_Sentinel/releases). For production, pin a version in `deploy/sentinel.yaml` (for example `:v0.34.0`) instead of `:latest` so deployments are reproducible.

## Access the UI

```bash
kubectl port-forward -n sentinel-system svc/sentinel 8080:80
# open http://localhost:8080
```

**Through Rancher or the Kubernetes API server.** The Service as installed (ClusterIP, port 80) can be opened from Rancher. In the cluster's **Service Discovery > Services**, with `sentinel-system` among the namespaces chosen in the filter at the top, the **Target** column of the `sentinel` row shows the cluster IP and port (such as `10.43.40.186:80`) as a link. It opens Sentinel in a new tab, below a path of Rancher's own address, which can also be typed or bookmarked:

```
https://<rancher>/k8s/clusters/<cluster-id>/api/v1/namespaces/sentinel-system/services/http:sentinel:80/proxy/
```

`<cluster-id>` is the one in the address of the cluster's pages in Rancher (`/dashboard/c/<cluster-id>/...`). When the Service has been changed to a NodePort, the link in that column is the node port instead and goes to the node itself, not through Rancher; the address above works all the same. This is what Rancher 2.13 shows.

Nothing has to be configured for it. Anyone who opens it this way signs in to Rancher first and to Sentinel second. Another reverse proxy has to serve Sentinel at the root of a host name of its own: below a path it works only when the proxy also rewrites the addresses in the HTML, as these two do.

Default credentials are `admin` / `admin`. The first login is forced to a password change before the console opens, and the new password must be at least 8 characters. Login attempts are rate limited per source IP to slow brute forcing.

## Sign-in with Active Directory

Optional, and set up in the UI under **Settings → Active Directory / LDAP** after the install; see [features.md](features.md#settings). It adds no image and no pod, so an offline install is the same with or without it. What it needs from outside the cluster:

| From | What |
|---|---|
| The network | The Sentinel pod reaches a domain controller on **TCP 636** (LDAPS). Plain LDAP on 389 is not used |
| The AD administrator | An ordinary domain account for Sentinel to read the directory with (no special rights, a password that does not expire), and the base DN to search under |
| The AD administrator | The certificate of the CA that issued the domain controller's LDAPS certificate, as PEM; or the SHA-256 fingerprint of that CA certificate or of the domain controller's own certificate, to compare with what **Get from server** shows before it is trusted: it shows the fingerprint of the server's certificate, and of the CA when a CA is what is trusted. A domain controller has such a certificate once the domain runs a certificate authority (AD CS) or one was installed on it by hand; without one it does not answer on 636 |

The domain controller's certificate carries its DNS name, not its address. If the cluster's DNS does not resolve that name, put the address in the server URL and the name in **Certificate name**. **Get from server** fills in both the CA certificate and that name from what the server presents, once you have looked at the fingerprint and pressed **Trust**; when the server sends no CA certificate, it is the server's own certificate that is trusted, and it is fetched again when the server gets a new one. The certificate is always checked.

One server URL is used, and one domain is searched: the one the base DN names. Sentinel does not try a second domain controller when the first is down, and does not follow a referral to another domain; a base DN the server is not the authority for is answered with the referral as an error. For several domain controllers, give a name that reaches whichever is up (a load balancer, or the domain's own DNS name where the certificate carries it). AD itself refuses to sign in an account that is in more than about a thousand groups.

Keep a local account with the Admin role: it is how you sign in when the domain controller cannot be reached. The settings are in `directory.json` under the data directory, so on an `emptyDir` they are gone after a Pod restart, as the accounts are. To remove the saved bind password, switch sign-in with Active Directory off, clear the bind account and save: a bind account that is cleared takes its password with it. To point the settings at another server (another host, port or kind of encryption), or to change the CA certificate or the certificate name, type the bind password again: the saved one is not sent to a server other than the one it was saved for. Roles given to accounts by name are kept when the settings change, so look them over afterwards: in another directory the same name can be another person.

## Sign-in with LDAP

Optional as well, on the same page with **LDAP** chosen, for a general LDAP directory (OpenLDAP, 389 Directory Server, FreeIPA); see [features.md](features.md#settings). It can be switched on beside Active Directory. What it needs from outside the cluster:

| From | What |
|---|---|
| The network | The Sentinel pod reaches the LDAP server on **TCP 636** (LDAPS) or **TCP 389** (StartTLS). Nothing is sent unencrypted on either |
| The directory's administrator | An account for Sentinel to read the directory with, by its DN (it needs to read and search the people and the groups, not their passwords), and the base DN both are under |
| The directory's administrator | The certificate of the CA that issued the server's certificate, as PEM, or the SHA-256 fingerprint of that CA certificate or of the server's own certificate, to compare with what **Get from server** shows (the server certificate's, and the CA's when a CA is what is trusted) |

Most directories need nothing else set: accounts are found by `uid` among entries of class `person`, and groups by the DNs they list in `member` or `uniqueMember`. That suits OpenLDAP with `groupOfNames` or `groupOfUniqueNames`, 389 Directory Server and FreeIPA (base DN `cn=accounts,dc=...`, or the whole suffix). For `posixGroup` groups choose **Members by name**. A group in **Group access** is kept as its DN: a name typed there is looked up when the settings are saved and must be exactly one group under the group base DN, so the directory has to answer for that save; set **Group base DN** to the branch the groups are in when a name is more than one group under the base DN. The certificate's name and the server URL work as for Active Directory, and so do the single server URL, the local account to keep, and the bind password, which is kept in `ldap.json`.

When Active Directory and LDAP are both switched on and one of them cannot be reached, people who have signed in before are not affected unless theirs is the one that is down; a name Sentinel has not seen yet waits until both answer, unless it is typed as `EXAMPLE\name`, which only Active Directory can have: that sign-in goes through after the 10 seconds LDAP is given to say whether it has somebody of that name too.

Three things about the directory itself are worth knowing:

- A name that is two entries under the base DN is nobody, so whoever may add an entry there can keep an account from signing in by adding a second one of its name. Narrow **User filter** or the base DN to where only administrators write; the local administrator is not affected.
- The directory's own password policy is the directory's: an account it has locked is refused, a password it has marked to be changed is accepted when the server accepts the bind, and wrong guesses on Sentinel's sign-in form count towards the directory's lockout (Sentinel limits them per address, not per account).
- With **memberOf on the account**, what the account's entry lists is believed, for the groups under the group base DN that the bind account can read. Where people may write their own `memberOf`, use **Members by DN**.

A **Group base DN** the directory does not have is refused when the settings are saved; if the branch is removed later, LDAP sign-ins fail saying that LDAP is set up wrongly, not that it cannot be reached.

An upgrade from a version without LDAP needs nothing done: `directory.json` is read as before. A session of an Active Directory account that was open during the upgrade is ended once, and the person signs in again.

## Persistent storage

K8s Sentinel stores the following under `/data/sentinel/` (override with the `DATA_DIR` environment variable).

The bundled manifests mount `/data/sentinel` as an `emptyDir`, which needs no StorageClass and suits evaluation. To keep data across Pod restarts (accounts, alert and syslog settings, custom templates, event history, the Network Topology's history), mount a PersistentVolume instead, as shown below. For a single-instance deployment, also set the Deployment's update strategy to `Recreate` so a rollout does not briefly run two pods that both stream events.

| File | Contents |
|---|---|
| `users.json` | Accounts and session settings |
| `directory.json` | The Active Directory settings (**Settings → Active Directory / LDAP**), with the bind account's password. Readable by Sentinel's user only |
| `ldap.json` | The LDAP settings, likewise |
| `.jwt-secret` | JWT signing secret (skipped entirely when `JWT_SECRET` is set, which keeps sessions valid across restarts even on an `emptyDir`) |
| `templates.json` | Custom policy templates |
| `internal-networks.json` | The internal networks of **Settings → Internal Networks** |
| `topology-history/` | Every connection the Network Topology saw, one compressed file an hour, for the days the retention says. Tens of kilobytes an hour on a small cluster; it grows with the number of pods that talk to each other, and with pods that come and go |
| `alerts.json` | Webhook alert rules |
| `rsyslog.json` | Syslog forwarding settings |
| `audit/` | The Audit Log, one file a day, with the retention period in `retention`. Kept for ever unless **Settings → Event Retention → Audit Log** says otherwise |
| `audit-forward.json` | For each syslog destination that takes the Audit Log, the place in the log it has been sent up to |
| `admission-events.json` | Admission events (default 500 warnings and 500 criticals, 30-day TTL) |
| `security-events.json` | Security events (default 800, 7-day TTL) |
| `registries.json` | Registries to scan, including their credentials |
| `registry-scans/` | Registry scan results, a directory per registry |

A syslog destination that takes the Audit Log over TCP is sent each entry until the receiver has read it, and is shown as behind while it has not, **only when Sentinel's connection ends at the syslog receiver itself**: give the destination the receiver's own address, or one that reaches it through layer-4 pass-through that carries the connection's close from end to end. Through a proxy or load balancer that ends the TCP connection and opens its own (HAProxy in `mode tcp`, nginx `stream`) nothing is guaranteed and nothing is shown: entries sent while the receiver behind it is stopped or stuck are lost, and Sentinel cannot tell. See [Syslog](features.md) for what was measured.

```yaml
volumeMounts:
  - name: data
    mountPath: /data/sentinel
volumes:
  - name: data
    persistentVolumeClaim:
      claimName: sentinel-data
```

> The pod runs as user `sentinel` (UID 10001), so the volume needs `fsGroup: 10001`.

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `DATA_DIR` | `/data/sentinel` | Data directory; a warning is logged at startup if it is not writable |
| `TETRAGON_NAMESPACE` | *(found)* | Namespace where Tetragon is installed. Unset, Sentinel looks in its own namespace and then for the Tetragon DaemonSet in any other |
| `CILIUM_NAMESPACE` | `kube-system` | Namespace where Cilium is installed |
| `TETRAGON_GRPC_PORT` | `54321` | Port of the Tetragon agent's gRPC server |
| `HUBBLE_RELAY_ADDRESS` | `hubble-relay.<ns>.svc:80` | Hubble Relay endpoint; the default resolves the namespace Cilium was found in |
| `FLOW_COLLECTOR_ADDR` | `:9443` | Where Sentinel listens for its own agents: the flow agents on a cluster without Cilium, and the audit forwarders on OpenShift. Closed until one of them is installed. The `sentinel-flows` Service and the agents' `TARGET_PORT` must agree with it |
| `GOMEMLIMIT` | nine tenths of the container's memory limit | How much memory Sentinel lets itself use before it collects harder. Read from the container's limit when unset; set it only to override that. |
| `HUBBLE_RELAY_TLS` / `TETRAGON_GRPC_TLS` | *(unset)* | Set to `true` when the endpoint serves TLS; `*_CA` names a CA file when the certificate is not signed by a system root, and `*_SERVER_NAME` names the identity to verify against (required for the Tetragon agents, which are dialed by pod IP) |
| `AUDIT_WEBHOOK_TOKEN` | *(unset)* | A token the [audit webhook](audit-webhook.md) takes beside the one in the Secret `sentinel-audit-webhook`, for a cluster that set its token this way with an earlier version. The Secret is the way to set it now. With neither, the audit webhook refuses every post |
| `JWT_SECRET` | *(unset)* | Session-token signing key, at least 32 characters. Inject it from a Kubernetes Secret and sessions survive Pod restarts without a PersistentVolume; unset, the key lives in `DATA_DIR/.jwt-secret` and on an `emptyDir` regenerates on every restart, logging everyone out |
| `TRIVY_IMAGE` | `mirror.gcr.io/aquasec/trivy:0.76.1` | The Trivy image registry scans run |
| `TRIVY_INSECURE` | *(unset)* | `true` has registry scans verify no certificate, neither the database mirror's nor the scanned registry's. For a mirror with a certificate Trivy cannot be made to trust |
| `TRIVY_DB_REPOSITORY` / `TRIVY_JAVA_DB_REPOSITORY` | *(Trivy's defaults)* | Where registry scans download the vulnerability databases from; set both to your mirror in an air-gapped cluster |
| `TRUST_PROXY_HEADERS` | *(unset)* | Set to `true` only behind a proxy or ingress that overwrites `X-Forwarded-For`; the login rate limiter and sign-in audit entries then use the forwarded client IP instead of the connection address. Never enable it when clients reach Sentinel directly, since the header is client-controlled |

---

## Resource requirements

| | requests | limits |
|---|---|---|
| CPU | 200m | 2 |
| Memory | 128Mi | 512Mi |

The requests are what Sentinel uses as installed: 45 MiB idle and up to 80 MiB in use, on a cluster of 1000 pods, and a fifth of a core. The limits are for the [Event Retention](features.md#settings) numbers at their maximum:

- **Memory.** With every list full of ordinary events (about 500 bytes each) Sentinel was measured at 180 MiB. With every list full of the largest events the API server and Tetragon send (about 5 KiB each: an admission policy whose `messageExpression` gives its 5120 bytes, a file path of 4000) at 410 MiB; under a limit of 256Mi that had the Pod killed for its memory again and again (`CrashLoopBackOff`), on an `emptyDir` as on a PersistentVolume, until the events file was removed.

  **An installation still on 500m and 256Mi** (the limits up to v0.98.0; upgrading the image alone does not change them) is safe at the default retention and not at the largest: with 5000 events of each severity and large events (8 KB) in the lists, 256Mi had the Pod killed by a single read of the Events page. Use the shipped 512Mi: apply `deploy/sentinel.yaml` again, or set the limit on the Deployment. A Pod killed this way says nothing of the events it lost on the Events pages; see [Security Events](features.md#security-events).
- **CPU.** Storing an event costs the same whatever the lists hold: with the lists full, 1000 new events a second took about a third of a core and none was lost, under 500m as well. The limit is for what else is asked of Sentinel at the same time: under 500m the Events pages then answered in about 0.1 seconds against 0.04, and reading the Network Topology of 7 days took 12 seconds against 5.

---

## RBAC

Sentinel collects events over the Tetragon and Hubble gRPC APIs, so its
ClusterRole holds **no `pods/exec`**, the permission that would let it run any
command in any container of the cluster. The one exec it does is in Tetragon's
namespace, under [a Role of its own](#exec-in-the-tetragon-namespace) that you can
remove. The only cluster-wide write it keeps is `patch` on `pods`, for the
quarantine label; everything else is read-only.

| API Group | Resources | Verbs |
|---|---|---|
| `cilium.io` | `tracingpolicies`, `tracingpoliciesnamespaced` | CRUD |
| `cilium.io` | `ciliumnetworkpolicies`, `ciliumclusterwidenetworkpolicies` | CRUD |
| `networking.k8s.io` | `networkpolicies` | CRUD |
| `cilium.io` | `ciliumnodes` | get, list |
| `cilium.io` | `ciliumendpoints` | get |
| `admissionregistration.k8s.io` | `validatingadmissionpolicies`, `validatingadmissionpolicybindings` | CRUD |
| `sentinel.io` | `vulnerabilitygates` | get, create, update |
| `sentinel.io` | `imagesignaturepolicies`, `imagesignaturepolicybindings` | get, list, create, update, delete |
| `""` (core) | `namespaces` | get, list |
| `""` (core) | `pods` | get, list, watch, **patch** |
| `""` (core) | `events` | get, list, watch |
| `""` (core) | `nodes`, `services` | get, list |
| `discovery.k8s.io` | `endpointslices` | get, list |
| `""` (core) | `configmaps` (`cilium-config`, `kube-proxy`) | get, list |
| `networking.k8s.io` | `ingresses` | get, list |
| `gateway.networking.k8s.io` | `gateways`, `httproutes`, `grpcroutes`, `tcproutes`, `tlsroutes`, `udproutes` | get, list |
| `traefik.io`, `traefik.containo.us` | `ingressroutes`, `ingressroutetcps`, `ingressrouteudps` | get, list |
| `projectcontour.io` | `httpproxies` | get, list |
| `route.openshift.io` | `routes` | get, list |
| `config.openshift.io` | `networks` | get |
| `networking.k8s.io` | `servicecidrs` | get, list |
| `networking.istio.io` | `virtualservices`, `gateways` | get, list |
| `apps` | `replicasets`, `deployments`, `daemonsets`, `statefulsets` | get, list |
| `aquasecurity.github.io` | `vulnerabilityreports` | get, list |
| `batch` | `jobs` | get, list |
| `policy.networking.k8s.io` | `adminnetworkpolicies` | get, create |

On a cluster without Cilium, `deploy/flow-agent.yaml` (and on OpenShift `deploy/audit-forwarder.yaml`, which carries the same Role) adds a Role in `sentinel-system` for the two Secrets that hold the flow agents' certificates: `get` on both, `update` on the agents', and `create`. These are the only Secrets Sentinel can read.

### Exec in the Tetragon namespace

Behavior Discovery lists each process by the path it was started by, because that
is what a process rule matches. For a process that was already running when
Tetragon started, Tetragon has only the file the kernel loaded, with links
followed: a `sleep` that is a link to `coreutils` is `coreutils`, `/bin/sh` is
`dash`. A profile learned from those names would refuse the real ones the next
time the pod starts. Tetragon's API does not carry the started-by path, so
Sentinel reads it on the node, by running one fixed script in the `tetragon`
container that takes process IDs and nothing else.

That needs a **Role in Tetragon's namespace**, which `deploy/tetragon-grpc-policy.yaml` holds beside the NetworkPolicy:

| API Group | Resources | Verbs |
|---|---|---|
| `""` (core) | `pods/exec` | get, create |

Kubernetes cannot grant exec for one kind of pod, so this is exec in every pod of
that namespace, Tetragon's privileged ones included: someone who takes over
Sentinel can get onto the nodes with it. To do without, delete the Role and its
binding:

```bash
kubectl -n sentinel-system delete rolebinding,role sentinel-tetragon-exec
```

Everything else keeps working. Processes that were running before Tetragon are
then listed by the file the kernel loaded, and Sentinel's log says so; check those
entries before turning a profile into a whitelist. Where Tetragon is installed in
another namespace (`TETRAGON_NAMESPACE`), create the Role and binding there
instead.

Registry scanning adds a **Role in `sentinel-system` only**, for the Trivy Jobs Sentinel starts there:

| API Group | Resources | Verbs |
|---|---|---|
| `batch` | `jobs` | create, get, list, delete |
| `""` (core) | `pods` | get, list |
| `""` (core) | `pods/log` | get |
| `""` (core) | `secrets` | create, delete |

The Secret verbs carry a registry's credentials to its scan pod, so the password is never written into a Job. Sentinel cannot read Secrets.
