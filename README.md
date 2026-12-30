# K8s Sentinel

<p align="center">
  <img src="assets/sentinel-lockup-light.svg" alt="K8s Sentinel" width="340" />
</p>

**K8s Sentinel** is a Kubernetes security console that runs inside the cluster. It puts Cilium Tetragon runtime monitoring, Cilium network policy enforcement and ValidatingAdmissionPolicy admission control behind one web UI — manage policies, watch security events, route alerts and see live network topology without hand-writing YAML. It also shows the known vulnerabilities in the images you run and in the registries you pull from, scanned by Trivy.

Each layer does what only it can do:

| Layer | Responsibility |
|---|---|
| **Tracing Policy** (Tetragon) | Process execution and file access, with full process context — it can tell a legitimate server process apart from a cryptominer inside the same pod, and kill it |
| **Network Policy** (Cilium) | Network access control by workload identity — cannot be bypassed by connecting straight to a pod IP; drops packets instead of killing processes |
| **Admission Policy** (VAP) | Rejects non-compliant resources before they are admitted to the cluster |
| **Vulnerability scanning** (Trivy) | Known CVEs in container images, both running and still in a registry — it reports, and does not block a deployment |

## Features

- **Tracing Policy** — process and file whitelist/blacklist rules through a form builder (file rules with read/write scoping and per-process exceptions; for every container of a pod, or only the ones you name), with Monitoring / Protect modes per policy and one switch that sets them all back to Monitoring
- **Image Lockdown** — one switch per workload, nothing to fill in: its containers run only the files their images came with, started by their own processes, so a downloaded tool or a `kubectl exec` is stopped. A new image the lock keeps from starting is marked on the list for you to let through; Sentinel never lowers a lock on its own
- **Network Policy** — CiliumNetworkPolicy builder with ingress and egress in one policy, whitelist/blacklist per direction, cross-namespace peers and L7 HTTP rules; Kubernetes NetworkPolicy in the same list, with a form of its own
- **Admission Policy** — twenty rule types: a CEL builder covering nineteen (labels, annotations, images, replicas, resource limits, security context, capabilities, read-only filesystem and seccomp, host access, host ports, hostPath volumes, environment variables, service accounts, Service exposure, ConfigMap and Secret size, vulnerability limits, blocked CVEs and scanned images) and Signed Images, which is recorded and not enforced yet, plus bindings
- **Quarantine** — cut a suspect pod off from the network without killing it, so the evidence survives; one click from a Security Event or from a pod on the Network Topology, one to release
- **Behavior Discovery** — learns what each workload actually executes, and turns it into a policy prefill
- **Network Topology** — live connection graph from Hubble flows, or from Sentinel's own flow agents on a cluster without Cilium: policy denials in red with the denying policy named, exposure paths traced hop by hop, quarantined pods and pods with critical vulnerabilities marked
- **Workload vulnerabilities** — the known CVEs in the images of running workloads, read from Trivy Operator's reports, with workloads that are both critical and reachable from outside the cluster listed first. A workload nothing has scanned shows as not scanned, never as clean; filter by namespace, severity, exposure or fix available, expand for each CVE with its fixed version, export CSV
- **Vulnerability limit at admission** — an Admission Policy rule that refuses, or only warns about, workloads whose image has more critical or high vulnerabilities than you allow, from the scan results Sentinel keeps supplied to it
- **Registry scanning** — the same check for images that are not running yet: point Sentinel at Harbor, a Docker Registry or quay.io, choose what to scan with filters such as `library/*` or `team/app:v1.*`, and it scans every 1 to 30 days as you set, or on demand. A scan that failed is listed as failed with the reason
- **Security & Admission Events** — persisted, deduplicated, filterable, exportable; webhook alerts (Slack; Discord via its Slack-compatible endpoint) and syslog forwarding fire once per event, paced and retried so a burst does not trip provider rate limits
- **Audit Log** — every administrative action recorded (who did what, when), filterable, with CSV export
- **Event Sources** — live ingestion health per source, so a Tetragon agent that is Ready but whose gRPC stream is not actually delivering shows as down rather than falsely healthy; Trivy Operator is listed too, and turns stale when it stops writing reports
- **Dashboard & Settings** — agent and ingestion health, event counts, quarantine status, critical and high vulnerability totals with the workloads to fix first; local accounts with roles that grant each part of the product separately (forced first-login password change, per-IP login rate limiting), sign-in with Active Directory accounts over LDAPS and with LDAP accounts (OpenLDAP, 389 Directory Server, FreeIPA) over LDAPS or StartTLS, with a role per account or per group, retention tuning
- **Hardened by default** — same-origin Content-Security-Policy and security headers on every response; sessions can survive restarts without persistent storage by injecting `JWT_SECRET` from a Kubernetes Secret

## Limits

- **At most 127 Tracing Policies in a cluster.** Tetragon holds 128 policies on a node, one of which it keeps for itself, and loads every policy on every node. The count is of all of them together: policies written by hand, policies made from Behavior Discovery and each **Image Lockdown**. A policy past the limit is created and does nothing; the Tracing Policy list marks it **Not active**. Deleting other policies does not bring it to life: delete it and create it again. Measured on Tetragon 1.8.0. The number is fixed in Tetragon ([cilium/tetragon#4191](https://github.com/cilium/tetragon/issues/4191)) and is raised here when Tetragon raises it.

## Quick start

Requires **Kubernetes 1.32+**, **Cilium** (kube-proxy replacement + Hubble Relay), and **Tetragon** with its gRPC server on the pod network — setup details in [docs/install.md](docs/install.md). Without Cilium, including on OpenShift, the installer adds flow agents for the Network Topology and Quarantine uses `AdminNetworkPolicy`; Cilium network policies are not available there. **Trivy Operator** supplies the workload vulnerability results; the installer below sets it up alongside Sentinel in `sentinel-system`, and Sentinel runs without it.

```bash
git clone https://github.com/cooloo9871/K8s_Sentinel.git && cd K8s_Sentinel

# Installs Tetragon, Sentinel and Trivy Operator from inside the cluster
kubectl create namespace sentinel-system --save-config
kubectl apply -f deploy/install-job.yaml

kubectl port-forward -n sentinel-system svc/sentinel 8080:80
# open http://localhost:8080 — admin / admin, change it on first login
```

No internet access in the cluster? Each release carries an offline bundle and the list of every image it needs: see [Offline install](docs/install.md#offline-install).

Image: `ghcr.io/cooloo9871/sentinel` — pin a [release tag](https://github.com/cooloo9871/K8s_Sentinel/releases) in production.

## Documentation

**Technical documentation site: [sentineldoc.github.io](https://sentineldoc.github.io/)**

In-repo references:

| Doc | Covers |
|---|---|
| [docs/install.md](docs/install.md) | Cilium and Tetragon setup with the flags explained, install options, Trivy Operator and air-gapped vulnerability databases, persistent storage, environment variables, resources, RBAC |
| [docs/audit-webhook.md](docs/audit-webhook.md) | Wiring the kube-apiserver audit log to Sentinel for full admission-event coverage, and the audit forwarders that do it on OpenShift |
| [docs/features.md](docs/features.md) | Every feature in detail, and what to know before switching on enforcement |
| [docs/signed-images.md](docs/signed-images.md) | What Sentinel's check of an image signature reads and what it does not compared with `cosign verify`, how long an answer is kept, what it asks of a registry |
| [docs/architecture.md](docs/architecture.md) | How the pieces fit together — ingestion pipelines, topology decisions, known limitations |

## License

[MIT License](LICENSE)
