# Recorded flow agent records

What the flow agents of real clusters sent, kept so that `TestRecordedClusters`
can put it through `translate` again. Each directory is one throwaway kind
cluster of two nodes (Kubernetes v1.37.0, kernel 6.8) with one network, and the
same cases run on each.

| File | |
|---|---|
| `cluster.json` | The cluster's pods, Services and nodes, cut down to what Sentinel reads of them |
| `records.jsonl.gz` | Every record of both nodes' agents that touches the cases, in the order they arrived, as the agent's own protobuf in JSON |
| `truth.tsv` | Each connection that was made: case, client, target, the address and port it left from, what it reached, the HTTP status, curl's exit code |
| `expect.tsv` | What Sentinel is to make of each case. Written by `UPDATE_RECORDED=1 go test ./internal/k8s -run TestRecordedClusters`, then read by a person |

The agent is the one `deploy/flow-agent.yaml` installs, with the same settings,
sending to a stand-in collector that writes down what arrives. The scripts and
the manifests of the cases are in `test/flow-agent`.

## The cases

`client-w` and `web-w` are on the worker node, `client-c` and `web-c` on the
control-plane node, so every case is run on one node and across two.

| Case | |
|---|---|
| `svc-web-*`, `udp-svc-web-*` | Through a Service, port 80 to the pod's 8080 (UDP 81 to 8081) |
| `pod-web-*`, `headless-web-*` | To the pod's address, and by a headless Service's name |
| `dns-on-*` | The lookups the cases above made |
| `apiserver` | `kubernetes.default.svc` |
| `svc-hostnet`, `node-hostnet` | A pod on the host network, through a Service and at its node's address |
| `hostnet-to-*` | From a pod on the host network |
| `nodeport-via-*`, `outside-nodeport-via-*` | A NodePort on each node, from a pod and from outside the cluster |
| `denied-*`, `udp-denied-*` | To a pod whose NetworkPolicy lets nothing in |
| `egress-denied-*` | From a pod whose NetworkPolicy lets it send nothing but DNS |
| `anp-denied-*`, `udp-anp-denied-*` | From a pod an AdminNetworkPolicy keeps from the web pods, where the cluster has that kind |
| `hostnet-denied-*` | To the same closed pod from the host network, which a policy does not stop on the pod's own node |
| `refused-web-*` | A port nothing listens on |
| `nobody-there` | An address of the pod network no pod has |
| `empty-svc` | A Service with no pod behind it |
| `external` | `1.1.1.1` |
| `(source rewritten)` | What reached the cases' servers from an address and port that are not the client's: the second half of a NodePort connection, and a connection from the host network through a Service |

## What kind does that a real cluster does not

kind's nodes are containers on one kernel. The agent's packet hooks are per
interface and see only their node, but its drop and translation hooks are the
kernel's, so each agent reports every node's drops and translations, and those
of any other kind cluster on the same machine. Such a record has no packets of
its own. The records here have them, which is why some addresses in them belong
to no pod of the cluster.
