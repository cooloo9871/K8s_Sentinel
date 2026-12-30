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
Secret. Make it, and Sentinel takes it without a restart, within a minute or
two: that is how often the kubelet brings a Secret into a running pod.

```bash
kubectl -n sentinel-system create secret generic sentinel-audit-webhook \
  --from-literal=token="$(openssl rand -hex 24)"
```

`secrets "sentinel-audit-webhook" already exists` means there is a token
already: read it as above and leave it.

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

On a cluster made with kubeadm the API server is a static pod and sees
neither file until its manifest mounts them. Without the mounts it does not
start again. So in `/etc/kubernetes/manifests/kube-apiserver.yaml`, put the
three flags under `command:` and add, in the same edit:

```yaml
    volumeMounts:
    - mountPath: /etc/kubernetes/audit-policy.yaml
      name: audit-policy
      readOnly: true
    - mountPath: /etc/kubernetes/audit-webhook.yaml
      name: audit-webhook
      readOnly: true
  volumes:
  - name: audit-policy
    hostPath:
      path: /etc/kubernetes/audit-policy.yaml
      type: File
  - name: audit-webhook
    hostPath:
      path: /etc/kubernetes/audit-webhook.yaml
      type: File
```

Both lists are there already: add the entries to them. Write both files before
saving the manifest. The kubelet starts the API server again when the manifest
is saved; `kubectl` answers again within a minute.

### What Sentinel takes

The API server sends up to 400 events in one request
(`--audit-webhook-batch-max-size`) and puts no limit on its bytes unless
truncation is turned on (`--audit-webhook-truncate-enabled`). Sentinel reads a
request an event at a time, whatever its size, and keeps the refusals and
warnings in it.

- An event over 4 MiB is passed over. The API server takes no request over 3 MiB, so the event of a refused request stays under that at every audit level
- A request that cannot be read to its end as audit events gives the events before that point
- Either makes the request one that was not read in full. Such requests are counted, one for each whatever it held, shown on **Admission Events** in one line beside the counts, and logged
- The events of a request are stored when its body has ended. A request whose connection breaks before that stores nothing and is answered 400, so that the batch sent again is stored once. This holds for up to 1000 events in a request (the API server sends 400, Sentinel's audit forwarder 200); a larger one is stored as it is read, and broken off and sent again it stores twice what had arrived. Sentinel cannot tell a batch sent again from a new one with the same refusals: a sender that repeats a batch which was answered 200 has its events counted twice
- The answer is 200 in each of these cases, so that nothing is sent again that would be passed over again. A request with a wrong or missing token is answered 401
- The requests under way have 32 MiB between them for what they hold until they end: the event each is reading and the events each has found. Three API servers that send every batch they may at once, 400 events in each, hold about a third of it. A request that finds no room waits for it, up to 2 seconds in all, and is then answered 429 with `Retry-After`, with nothing of it stored: the API server sends a batch again after any answer but a success, and so does Sentinel's audit forwarder. These requests are counted in the server log, not on the page, since nothing is lost unless the sender gives up
- A request has 30 seconds to arrive in full, which is how long the API server waits for the answer. One that takes longer is given up as a broken connection is: nothing of it is stored and what it held is free again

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
turn; **Event Sources** [lists them one by one](#each-api-server-by-itself)
and shows in red the ones that were left out.

## What the token protects

The API server posts audit batches to Sentinel's ClusterIP, so this endpoint
sits outside the session sign-in: the API server has no session. Open, it let
anything in the cluster forge Admission Events, and since retention evicts the
oldest first, a flood of fakes pushed the real ones out. So:

- **A post without the token is refused**, with `401`, before its body is read, and nothing of it is stored. There is no setting that opens the endpoint
- **A Sentinel that has no token refuses every post.** That is the state after `kubectl apply -f deploy/sentinel.yaml` with no Secret, and it ends when the Secret is made
- **In the URL, not as a kubeconfig `user.token`.** client-go silently refuses to send bearer tokens to a plain-HTTP server. No error is raised anywhere: the API server posts without the token and every delivery is refused. The URL is sent as it is, so the token always arrives; Sentinel strips it before access logging, so it is in none of its logs. A `user.token` does work where Sentinel is reached over TLS, behind an ingress for one: the endpoint takes it as a bearer token too
- **The installers never replace a Secret that is there**, and never print the token. Running one again, or upgrading, keeps the token the API server already has. A Secret that is there without a token under the key `token` is kept too, and the installer says so in one line: Sentinel then has no token
- **Uninstalling removes the Secret** with the namespace. An install after it makes a new token, and unless the [address is fixed](#keeping-the-address-fixed) a new address: the API server's file needs both
- **To change the token**, delete the Secret, make it again as [above](#the-token), put the new value in the URL on every control-plane node and restart each API server. Between the first step and the last the audit log is refused
- **`AUDIT_WEBHOOK_TOKEN`**, the environment variable of earlier versions, is still taken, beside the token in the Secret. The manifest no longer sets it, and applying the manifest takes the variable off a Deployment whose own file had it. What then keeps its token is the Secret: see [upgrading](#upgrading-from-v0980-or-earlier)
- **Not in Sentinel's log either way.** The token is taken off the address before the request is logged. Sent to an address mistyped before the token, or in a query, it is logged as `<token>` or not at all

## When the audit log does not arrive

**Event Sources** has the audit log as a source on every cluster, under **API
Server**, and says which of four things is the case:

| State | Meaning |
|---|---|
| **Receiving** | Batches with the token arrive. Every batch counts, with a refusal in it or not; **Last batch** says when the last one came |
| **Stopped** | Batches were arriving and none has come for longer than this API server is ever quiet. Something stopped them: the address in the API server's file is wrong (mistyped, or Sentinel's Service was made again with another address), the flags were lost in a control-plane upgrade, a NetworkPolicy is in the way. Admission Events is missing refusals from **Last batch** on |
| **Refused** | Posts arrive with a wrong or missing token, or Sentinel has no token, and none gets in; the card says which, and when |
| **Nothing Received** | No batch in the last 24 hours, or ever. The audit webhook is not set up. Admission Events then has only what raises a Warning Event |

- **How long quiet is too long** is taken from the API server itself, since one whose policy records little posts seldom: three times its usual gap between two batches, at least 5 minutes and at most 24 hours. With the policy above an idle cluster posts every few seconds, so **Stopped** shows after 5 minutes
- **Its usual gap is the second longest of the last eight days**: a gap counts once it has come twice. A cluster that posts once an hour shows **Stopped** in its first two hours, until the next batch each time, and is allowed three hours from its third hour on. A cluster that is only worked on by day shows **Stopped** in its first two nights and then no more; what was learnt of the nights is kept over the weekend, a long one included. The one time the audit log really was cut off changes nothing, however long that was: the next stop shows as soon as before. A second one within eight days does: the allowance is then three times the shorter of the two, until the first is nine days old
- **Where the usual gap is eight hours or more**, as on that cluster, the allowance is the full 24 hours, and a quiet of 24 hours is **Nothing Received**: its weekends read **Receiving** for a day and then **Nothing Received**, in grey, and a real stop there reads the same, never **Stopped**. Sentinel goes by the gaps, not by the time of day
- **Sentinel's own time down is not counted.** What it knows of the batches is kept in its data directory, with a [persistent volume](install.md#persistent-storage) over a restart of the pod as well. After a start the quiet is counted from the start
- **Refused means nothing gets in.** It begins once posts were refused and no batch arrived for as long as this API server's batches are apart anyway (at least 30 seconds, at most 2 minutes), and it ends with the first batch that gets in, or 5 minutes after the last refused post; the card is then what it would have been without them
- **A refused post beside batches that arrive changes nothing but a line**: the state stays **Receiving** and the card shows **Last refused**, for a day. Anything in the cluster can post to the endpoint without the token, and that is not the audit log failing. Of several API servers, one that is refused while the others get in is shown by itself as not sending, [where they can be told apart](#each-api-server-by-itself); where they cannot, it shows as **Last refused** only, not in red. Its own log says so, see below
- **On a cluster that sends no audit log**, posts without the token that keep coming do read as **Refused**: Sentinel cannot tell them from an API server whose file lacks the token
- **Where audit forwarders deliver the log** (OpenShift) the **API server** card is shown only while batches arrive at the webhook. Posts that are refused add no card and no red

The Dashboard's **Event Sources** card counts the audit log as one of the
cluster's sources: red, with **API Server refused** or **API Server stopped**,
in those two states, red with **API Server on** and the nodes' names when
some API servers send and others do not, and not counted as delivering, in
grey with **No API server events**, when nothing is received.

### Each API server by itself

A cluster with several control-plane nodes has an API server on each, and each
has its own two files. One that was left out sends nothing, the requests it
refuses are missing from Admission Events, and the others' batches keep the
state at **Receiving**. So while batches arrive, **Event Sources** lists the
API servers one by one, each under the name of its node, in place of the one
**API server** card:

| State | Meaning |
|---|---|
| **Receiving** | Its batches arrive: one known to be its own came in the last 2 minutes, and since Sentinel started and the API server was listed. **Last batch** says when |
| **Stopped**, in red | Its batches were arriving and none has come for 2 minutes, while other API servers' do. Raised from 2 minutes after its last batch, also when Sentinel has started again since |
| **Nothing Received**, in red | None of its batches has arrived, or none for a day, while other API servers' do. The audit webhook is not set up on that node, or its file has another address or token |
| **Nothing Received**, in grey | Not heard yet, and it has not had its 2 minutes: Sentinel has just started, or the API server has. **Last batch** is the one from before, if there was one |

**Last refused** is on the card of an API server that is not receiving when a
post was refused for its token after that API server's last batch: a wrong
token on its node is the likely reason. Which API server a refused post came
from cannot be known, so it is on each such card.

- **A batch is told apart by what is in it, not by where it comes from.** The address a batch arrives from is not the API server's: measured on a kubeadm cluster of three, all three came from one address when Sentinel ran on a worker node, and it changes with the node Sentinel runs on, the CNI, a NodePort or a proxy. What only one API server's audit log holds is the renewal of its own Lease: every API server keeps a Lease named `apiserver-…` in `kube-system` (`kubectl -n kube-system get lease -l apiserver.kubernetes.io/identity=kube-apiserver`), named after the host it runs on, and renews it every 10 seconds over its own loopback as `system:apiserver`. A batch with that write in it is that API server's
- **The audit policy has to record that write.** The policy [above](#the-api-server) does, as does any that records writes at `Metadata` or more. One that leaves out `leases`, the namespace `kube-system` or the user `system:apiserver` does not, and then no API server can be told apart: the one **API server** card stays, as before
- **Only the Lease it makes and renews counts.** An API server also deletes the Lease of another that stopped renewing it, an hour or more later, as `system:apiserver` too: that write is in the deleter's audit log and is not taken for a batch of the other
- **Which API servers there are** is read from what Sentinel may read already: the addresses behind the Service `kubernetes` in `default`, each matched to the node that has it. The Lease name is worked out from the node's name and its hostname. Sentinel needs no permission it did not have. The Service is read every 15 seconds. The nodes are read when an address is on none of those read before, when a Lease renewal is heard that belongs to no listed API server (a node replaced by one of another name at the same address), at most once a minute for either, and otherwise every 10 minutes
- **Why 2 minutes.** An API server whose policy records its Lease renewal has a write every 10 seconds, however idle the cluster, and holds a batch for 30 seconds at most unless `--audit-webhook-batch-max-wait` says otherwise (5 with the flags above). Measured idle: a batch of its own every 10 to 15 seconds with the flags above, every 30 with the default. 2 minutes is three times the longest of those
- **An API server that is down is not listed**, and so not raised: it leaves the Service `kubernetes` when it stops and has no requests to audit. One that starts, or a control-plane node that joins, is listed within a quarter of a minute, is grey until it is heard, and has 2 minutes before it is raised. A node that is removed leaves no card behind
- **Sentinel's own time down is not counted**: after a start each API server is grey until it is heard and has its 2 minutes again. When each was last heard is kept in the data directory with the rest, so one that had stopped is raised again from when it stopped
- **When the API servers cannot be named for a moment** (an address behind `kubernetes` that no node has yet), the cards stay as they were for a minute, and a red one stays red. After a minute the one **API server** card is shown, and when they can be named again each starts as after a start
- **When no batch gets in at all**, the one **API server** card is back with **Refused**, **Stopped** or **Nothing Received** as above: that is the audit log as a whole, on every API server at once

Nothing is said of single API servers, and the one **API server** card is
shown as before, where it could not be said truthfully:

- **The API servers cannot be matched to nodes**: a managed cluster, a control plane hosted outside the cluster, or one whose API servers are reached at addresses no node has
- **A host is not named as its node is**, nor as the node's `kubernetes.io/hostname` label or `Hostname` address, in full or up to the first dot. A host named in capitals where the node is not is such a one. Then a Lease is renewed that Sentinel cannot put a node to, and while it is heard, and for 2 minutes after, no API server is listed
- **A sender never says whose its batches are**, see below
- **Audit forwarders deliver the log** (OpenShift): they are listed by node already, see below. The cards of single API servers and those of forwarders are never shown together
- **An API server that names its Lease otherwise.** The Lease is named this way from Kubernetes 1.28 to 1.37 (read in `k8s.io/apiserver` for each; run here on 1.33 with K3s and 1.37 with kubeadm). 1.27 was not read. 1.26 names it `kube-apiserver-…` and earlier ones at random, and a cluster with the feature gate `APIServerIdentity` off has none: there no renewal is recognised and the one card stays

#### A sender that does not say whose its batches are

API servers with different audit policies, one that records the Lease and one
that does not: the second would read as sending nothing while its batches
arrive. Sentinel follows each connection that batches come on:

- **A connection that has posted for a minute and never had a Lease renewal in a batch** is such a sender. No API server is listed until an hour after its last batch: an API server whose policy leaves the leases out and that is written through seldom posts a batch now and then, each on a new connection
- **Once every listed API server has been heard**, at one time and a minute or more after that sender's last batch, it no longer counts: it was one of them, or nobody the cards are about. So when the policy is corrected and the API server started again, the cards are back within 2 minutes (measured: 45 seconds), and a single post from elsewhere while every API server sends takes no card away
- **A Sentinel that did not get to run** (a node under pressure, a paused machine) is sent to all the same: each API server opens a connection for every batch that falls due, and uses it once. Sentinel notices that its own clock was not read for 3 seconds or more, and a connection whose first batch came in that time or the 10 seconds after, and whose last came within a minute of its first, is not taken for such a sender. Measured with Sentinel stopped for 15 and for 25 seconds: 4 and 6 such connections, the cards stay
- **A post without an audit event in it** says nothing of who sends
- **What is held has an end**: 256 connections, 64 Lease names that no listed API server has, 4 names from one request. Only the listed API servers' names are kept and written to the data directory, so a name anyone made up cannot push one of theirs out. When there is no room for another connection the one that posted longest ago is dropped, and if it never said whose it was it still counts for its hour

Where both cannot be had, Sentinel would sooner show the one card than raise
an API server that sends. What is left:

- **One post with the token that has audit events in it and no Lease renewal**, from anywhere, alone on its connection, while an API server is raised or not heard: Sentinel cannot tell it from the one batch of an idle API server whose policy leaves the leases out. The cards are gone from a minute after it until an hour after it, and the one card reads **Receiving** meanwhile, unless every listed API server is heard in that time
- **The network between an API server and Sentinel fails for a quarter of a minute or more** while Sentinel itself runs: the connections opened meanwhile are not explained by Sentinel's clock, and count as above
- **A policy without leases is corrected while another API server is not sending**: the cards are back an hour after the last batch from before the correction, not 2 minutes
- **An API server whose policy leaves the leases out and that has posted nothing for an hour**, or nothing since Sentinel started, reads **Nothing Received** in red although it would send. So does one whose only batch came in on a connection of its own in the seconds after Sentinel did not get to run
- **An API server under such load that it posts on several connections at once** for over a minute can be taken for a sender that does not say, with the one card as the result
- **Behind a proxy that puts every API server's batches on the same connections** Sentinel cannot notice a sender that does not say, and that API server reads **Stopped** or **Nothing Received** in red

Give every API server the same policy, and one that records the Lease.

Whoever has the token can post what an API server would: a batch with a Lease
renewal in it makes that API server read **Receiving**, and one naming a Lease
nobody has takes the cards away for 2 minutes. The token is held by the
control-plane nodes.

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
the metric `apiserver_audit_error_total{plugin="webhook"}`, and the API server
writes the line above to its own log, followed by **every event of the batch,
one `AUDIT:` line each**, about 450 bytes at the `Metadata` level. At 50
audited requests a second that is 2 GB a day through the kubelet's log
rotation, which then keeps only the last minutes of the API server's log. A request to the API server is never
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

1. **Make the Secret**, while the old version still runs: the `kubectl create secret` in [The token](#the-token). The old version does not read it. If it answers `already exists`, there is one: go on
2. **Put the token at the end of the URL** in `/etc/kubernetes/audit-webhook.yaml` on every control-plane node and [restart each API server](#restarting-the-api-server). The old version goes on recording
3. **Upgrade Sentinel.** It reads the Secret, which the installers keep as it is, and the batches already carry its token

Then **Event Sources** shows **Receiving** under **API Server**. Upgraded first,
it shows **Refused** and the Dashboard's Event Sources card is red until steps
1 and 2 are done (step 1 only if the installer has not made the Secret
already); what the API server sent in between is not recorded.

A cluster that **already sends a token**, set as `AUDIT_WEBHOOK_TOKEN`:

- **Upgraded by `deploy/install.sh`, the installer Job or the offline bundle's `install.sh`**: nothing to do. Where there is no Secret `sentinel-audit-webhook` the installer puts the token the running Sentinel has into it, whether the variable held the value itself or took it from a Secret of any name, and makes no new one
- **Upgraded by `kubectl apply -f deploy/sentinel.yaml`**, with the variable taken from the Secret `sentinel-audit-webhook` as this page used to say: nothing to do, the manifest mounts that Secret
- **Upgraded by `kubectl apply -f deploy/sentinel.yaml`**, with the variable written into your copy of the manifest as a value or from another Secret: the apply takes the variable off and Sentinel is left without that token. Put it into the Secret first:

  ```bash
  kubectl -n sentinel-system create secret generic sentinel-audit-webhook \
    --from-literal=token='<the value of AUDIT_WEBHOOK_TOKEN>'
  ```

- A variable set with `kubectl set env` stays through all of these

Nothing is needed on a cluster that never set the audit webhook up (**Nothing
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
- **What Event Sources shows.** A card for each node's forwarder under **API Server**. The **API server** card of the webhook is not there beside them, since nothing is meant to post to it; it appears only while batches with the token arrive there
- **What it needs.** Root, to read a file only root may read, and on a node with SELinux the unconfined type. It has no capabilities, cannot gain any, and mounts the two log directories read only
- **What it does not catch.** A forwarder that cannot reach Sentinel keeps the newest 5000 events and sends them when it can; what it had to give up beyond that is counted, and **Event Sources** shows the count on that node's card under **API Server**. A forwarder that starts again goes on from where it had read to, which Sentinel keeps for each node: requests refused while it was not running are still in the log and are passed on. They are missed only when the log was rotated in that time (what is in the rotated file is not read), or when Sentinel has no record of the node, as on a first install or after Sentinel's own data was lost: then the forwarder starts at the end of the log. A forwarder that has not reported for 90 seconds is shown as **Not Reporting**

The audit profile is left as the cluster has it. `Default` records what is needed.

To check that it works:

```bash
kubectl -n sentinel-system logs ds/sentinel-audit-forwarder
# audit-forwarder: forwarding /var/log/kube-apiserver/audit.log, ... to https://sentinel-flows.sentinel-system.svc:9443/audit-events
```

The same file serves any cluster where the API server's flags are out of reach but its audit log is on the control-plane nodes: set `AUDIT_LOG_PATHS` and the two `hostPath` volumes to where the log is.
