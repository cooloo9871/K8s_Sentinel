# Admission Events — kube-apiserver audit webhook

Without any setup, Admission Events are sourced from Kubernetes Warning Events,
which only cover violations that raise one. Pointing the kube-apiserver audit
webhook at Sentinel gives complete coverage, including requests rejected
straight from `kubectl apply`.

Sentinel takes the audit log only from a sender that has its token, so the
token comes first.

## The token

The installers (`deploy/install.sh`, `deploy/install-job.yaml` and the offline
bundle's `install.sh`) make a random token and keep it in the Secret
`sentinel-audit-webhook` in `sentinel-system`, under the key `token`. Read it:

```bash
kubectl -n sentinel-system get secret sentinel-audit-webhook -o jsonpath='{.data.token}' | base64 -d
```

A Sentinel installed by applying `deploy/sentinel.yaml` alone has no such
Secret. Make it, and Sentinel reads it within seconds, without a restart:

```bash
kubectl -n sentinel-system create secret generic sentinel-audit-webhook \
  --from-literal=token="$(openssl rand -hex 24)"
```

## The API server

```yaml
# /etc/kubernetes/audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: Metadata
    verbs:
      - create
      - update
      - patch
      - delete
    omitStages:
      - RequestReceived
```

The token goes at the **end of the server URL**:

```yaml
# /etc/kubernetes/audit-webhook.yaml
apiVersion: v1
kind: Config
clusters:
  - name: sentinel
    cluster:
      server: http://<sentinel-clusterip>/api/admission-events/webhook/<token>
users:
  - name: sentinel
contexts:
  - name: default
    context:
      cluster: sentinel
      user: sentinel
current-context: default
```

The file holds the token, so let only root read it (`chmod 600`).

Add to the kube-apiserver flags:

```
--audit-policy-file=/etc/kubernetes/audit-policy.yaml
--audit-webhook-config-file=/etc/kubernetes/audit-webhook.yaml
--audit-webhook-batch-max-wait=5s
```

## Keeping the address fixed

The kube-apiserver runs on the host network and resolves names with the node's DNS, not the cluster's, so `sentinel.sentinel-system.svc` does not work in this file: it has to be an IP.

A Service keeps its ClusterIP for as long as it exists. Restarting or upgrading Sentinel does not change it; deleting the Service does, which is what an uninstall and reinstall amounts to. To get the same address back every time, choose it yourself. Pick a free address in the cluster's Service range and set it on the Service:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: sentinel
  namespace: sentinel-system
spec:
  clusterIP: 10.96.100.100
  selector:
    app: sentinel
  ports:
    - port: 80
      targetPort: 8080
  type: ClusterIP
```

`clusterIP` cannot be changed on a Service that exists, so delete the Service and apply it again:

```bash
kubectl -n sentinel-system delete service sentinel
kubectl apply -f sentinel-service.yaml
```

Keep this Service in a file of your own, applied after `deploy/sentinel.yaml`: re-applying the manifest with a Service that has a different or no `clusterIP` is refused or leaves yours in place, never silently moved. The range differs per cluster (`kubectl cluster-info dump | grep -m1 service-cluster-ip-range`), which is why the manifest does not set one.

## Restarting the API server

The API server reads both files at startup. After changing its flags it
restarts itself (a static pod). After changing only
`/etc/kubernetes/audit-webhook.yaml` it does not: move its manifest out and
back.

```bash
sudo mv /etc/kubernetes/manifests/kube-apiserver.yaml /tmp/ && sleep 5 && \
  sudo mv /tmp/kube-apiserver.yaml /etc/kubernetes/manifests/
```

Events start arriving within a few seconds; the **Source** filter on Admission
Events shows which pipeline each event came from. On a cluster with several
control-plane nodes, each API server has the two files and is restarted in
turn.

## What the token protects

The API server posts audit batches to Sentinel's ClusterIP, so this endpoint
sits outside the session sign-in: the API server has no session. Open, it let
anything in the cluster forge Admission Events, and since retention evicts the
oldest first, a flood of fakes pushed the real ones out. So:

- **A post without the token is refused**, with `401`, before its body is read, and nothing of it is stored. There is no setting that opens the endpoint
- **A Sentinel that has no token refuses every post.** That is the state after `kubectl apply -f deploy/sentinel.yaml` with no Secret, and it ends when the Secret is made
- **In the URL, not as a kubeconfig `user.token`.** client-go silently refuses to send bearer tokens to a plain-HTTP server. No error is raised anywhere: the API server posts without the token and every delivery is refused. The URL is sent as it is, so the token always arrives; Sentinel strips it before access logging, so it is in none of its logs. A `user.token` does work where Sentinel is reached over TLS, behind an ingress for one: the endpoint takes it as a bearer token too
- **The installers never replace a Secret that is there**, and never print the token. Running one again, or upgrading, keeps the token the API server already has
- **Uninstalling removes the Secret** with the namespace. An install after it makes a new token, and unless the [address is fixed](#keeping-the-address-fixed) a new address: the API server's file needs both
- **To change the token**, delete the Secret, make it again as [above](#the-token), put the new value in the URL on every control-plane node and restart each API server. Between the first step and the last the audit log is refused
- **`AUDIT_WEBHOOK_TOKEN`**, the environment variable an earlier version of this page had you set from the same Secret, is still taken, beside the token in the Secret. Nothing needs changing on a cluster set up that way; the manifest now reads the Secret through a mount and no longer needs the variable

## When the audit log does not arrive

**Event Sources** has the audit log as a source on every cluster, under **Audit
log**, and says which of three things is the case:

| State | Meaning |
|---|---|
| **Receiving** | An API server sent a batch with the token in the last 24 hours. Every batch counts, with a refusal in it or not, so a quiet cluster stays here; **Last batch** says when |
| **Nothing Received** | No batch in the last 24 hours, or ever. The audit webhook is not set up, or the API server posts to an address where Sentinel is not (after a reinstall without a [fixed address](#keeping-the-address-fixed)). Admission Events then has only what raises a Warning Event |
| **Refused** | A post arrived with a wrong or missing token, or Sentinel has no token; the card says which, and when. It lasts until a batch gets in, and for a minute and a half after the last refused post, so one API server of several that is still refused is not hidden by the others. Anything in the cluster can cause it by posting to the endpoint: it is refused all the same, and here is where that shows |

The Dashboard's **Event Sources** card counts the audit log as one of the
cluster's sources: red when it is refused, and not counted as delivering, in
grey with **No audit log**, when nothing is received. The time of the last
batch is kept in Sentinel's data directory, so with a
[persistent volume](install.md#persistent-storage) a restart does not turn a
quiet API server into **Nothing Received**.

Two logs say the same as **Refused**. Sentinel's own, at most one line a
minute:

```bash
kubectl -n sentinel-system logs deploy/sentinel | grep audit-webhook
# audit-webhook: rejected a request whose token is wrong or missing: the
# kube-apiserver's audit-webhook config must carry the token of the Secret
# sentinel-audit-webhook at the end of its server URL, ... its audit events
# are NOT being recorded
```

And the API server's, a static pod, so on the control-plane node:

```bash
kubectl -n kube-system logs kube-apiserver-<node> | grep "audit plugin"
# Error in audit plugin 'webhook' affecting 12 audit events: the server has
# asked for the client to provide credentials
```

The most common cause is the token as a kubeconfig `user.token` instead of in
the server URL, then a token that was changed or reinstalled on one side only.
After fixing `/etc/kubernetes/audit-webhook.yaml`,
[restart the API server](#restarting-the-api-server).

### What the API server does with a refused batch

It keeps the batch and sends it again four times, after about 10, 15, 22 and
34 seconds (`--audit-webhook-initial-backoff`, 10 seconds, grows by half each
time). After those 80 seconds it gives the batch up: its events are added to
the metric `apiserver_audit_error_total{plugin="webhook"}` and written to the
API server's log with the line above. A request to the API server is never
held up by this: in the default `batch` mode the events wait in a queue of
10,000, apart from the request that caused them, and when the queue is full
further events are dropped.

What a refused API server holds in memory is therefore its last 80 seconds of
audit events, and no more. On a kind cluster (Kubernetes 1.37, one API server)
under 460 audited requests a second it used 600 MiB while every batch was
refused, against 380 MiB while they were accepted: it rose for the first 80
seconds and stayed there for the rest of five minutes. A quieter cluster holds
correspondingly less. The
latency of a write and the time the API server takes to restart were the same
in both. Sentinel answers a refused post without reading it.

It ends when the token is right. Nothing has to be cleared on either side, and
what was given up in the meantime is not sent again.

## Upgrading from v0.98.0 or earlier

Up to v0.98.0 the endpoint was open unless `AUDIT_WEBHOOK_TOKEN` was set. An
API server that sends its audit log **without a token** is refused from the
moment Sentinel is upgraded, and Admission Events records nothing of it until
the token is in the API server's file. Done in this order nothing is missed,
because the version before takes a URL that ends in a token as well:

1. **Make the Secret**, while the old version still runs: the `kubectl create secret` in [The token](#the-token). The old version does not read it
2. **Put the token at the end of the URL** in `/etc/kubernetes/audit-webhook.yaml` on every control-plane node and [restart each API server](#restarting-the-api-server). The old version goes on recording
3. **Upgrade Sentinel.** It reads the Secret, which the installers keep as it is, and the batches already carry its token

Then **Event Sources** shows **Receiving** under **Audit log**. Upgraded first,
it shows **Refused** and the Dashboard's Event Sources card is red until steps
1 and 2 are done; what the API server sent in between is not recorded.

Nothing is needed on a cluster that set `AUDIT_WEBHOOK_TOKEN` (its token is
still taken), on one that never set the audit webhook up (**Nothing
Received**, as before but now said), or on OpenShift.

## OpenShift

On OpenShift the kube-apiserver's flags belong to the platform, and it cannot be
given an audit webhook. It writes its audit log to the control-plane nodes all the
same, and Sentinel reads it there. The installers apply `deploy/audit-forwarder.yaml`
on OpenShift; nothing on this page needs doing by hand.

```bash
kubectl apply -f deploy/audit-forwarder.yaml
```

- **What it installs.** A DaemonSet, `sentinel-audit-forwarder`, on the control-plane nodes in `sentinel-system`. Each pod follows `/var/log/kube-apiserver/audit.log` and `/var/log/openshift-apiserver/audit.log`, the second for the resources that are OpenShift's own, a `Route` for one
- **What leaves the node.** Only the requests an admission policy refused or warned about. The rest of the log, which is nearly all of it, is read and dropped where it is
- **How it reaches Sentinel.** Over the port Sentinel's flow agents use, which takes a caller only with the certificate Sentinel issues them. The token above plays no part: the forwarders work with or without the Secret
- **What Event Sources shows.** A card for each node's forwarder under **Audit log**. The **API server** card of the webhook is not there beside them, since nothing is meant to post to it; it appears only while something does
- **What it needs.** Root, to read a file only root may read, and on a node with SELinux the unconfined type. It has no capabilities, cannot gain any, and mounts the two log directories read only
- **What it does not catch.** A forwarder that cannot reach Sentinel keeps the newest 5000 events and sends them when it can; what it had to give up beyond that is counted, and **Event Sources** shows the count on that node's card under **Audit log**. A forwarder that starts again goes on from where it had read to, which Sentinel keeps for each node: requests refused while it was not running are still in the log and are passed on. They are missed only when the log was rotated in that time (what is in the rotated file is not read), or when Sentinel has no record of the node, as on a first install or after Sentinel's own data was lost: then the forwarder starts at the end of the log. A forwarder that has not reported for 90 seconds is shown as **Not Reporting**

The audit profile is left as the cluster has it. `Default` records what is needed.

To check that it works:

```bash
kubectl -n sentinel-system logs ds/sentinel-audit-forwarder
# audit-forwarder: forwarding /var/log/kube-apiserver/audit.log, ... to https://sentinel-flows.sentinel-system.svc:9443/audit-events
```

The same file serves any cluster where the API server's flags are out of reach but its audit log is on the control-plane nodes: set `AUDIT_LOG_PATHS` and the two `hostPath` volumes to where the log is.
