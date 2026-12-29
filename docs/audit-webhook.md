# Admission Events — kube-apiserver audit webhook

Without any setup, Admission Events are sourced from Kubernetes Warning Events,
which only cover violations that raise one. Pointing the kube-apiserver audit
webhook at Sentinel gives complete coverage, including requests rejected
straight from `kubectl apply`.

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

```yaml
# /etc/kubernetes/audit-webhook.yaml
apiVersion: v1
kind: Config
clusters:
  - name: sentinel
    cluster:
      server: http://<sentinel-clusterip>/api/admission-events/webhook
users:
  - name: sentinel
contexts:
  - name: default
    context:
      cluster: sentinel
      user: sentinel
current-context: default
```

Add to the kube-apiserver flags:

```
--audit-policy-file=/etc/kubernetes/audit-policy.yaml
--audit-webhook-config-file=/etc/kubernetes/audit-webhook.yaml
--audit-webhook-batch-max-wait=5s
```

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

## Protecting the endpoint

The apiserver posts audit batches to Sentinel's ClusterIP, so this endpoint sits
outside the session auth — the apiserver has no session. Left open, anything in
the cluster could forge admission events, and since retention evicts the oldest
first, flooding fakes can push the real ones out. Protect it with a shared
token:

```bash
kubectl -n sentinel-system create secret generic sentinel-audit-webhook \
  --from-literal=token="$(openssl rand -hex 24)"
```

Give Sentinel the token as an environment variable, in the container spec of
`deploy/sentinel.yaml`:

```yaml
        env:
        - name: AUDIT_WEBHOOK_TOKEN
          valueFrom:
            secretKeyRef:
              name: sentinel-audit-webhook
              key: token
```

Then put the same value at the **end of the server URL** in the audit-webhook
kubeconfig:

```yaml
# /etc/kubernetes/audit-webhook.yaml
apiVersion: v1
kind: Config
clusters:
  - name: sentinel
    cluster:
      server: http://<sentinel-clusterip>/api/admission-events/webhook/<the same value>
users:
  - name: sentinel
contexts:
  - name: default
    context:
      cluster: sentinel
      user: sentinel
current-context: default
```

In the URL, not as a kubeconfig `user.token` — **client-go silently refuses to
send bearer tokens to a plain-HTTP server**. No error is raised anywhere: the
apiserver just posts without the token and every delivery is rejected. The URL
is sent as-is, so the token always arrives; Sentinel strips it before access
logging, so it does not end up in its own logs. (A `user.token` does work if
Sentinel is served over TLS — the endpoint accepts it as a bearer token too.)

The apiserver reads this file at startup, so restart it after the change —
editing the webhook kubeconfig alone does not restart the static pod; move its
manifest out and back:

```bash
sudo mv /etc/kubernetes/manifests/kube-apiserver.yaml /tmp/ && sleep 5 && \
  sudo mv /tmp/kube-apiserver.yaml /etc/kubernetes/manifests/
```

With `AUDIT_WEBHOOK_TOKEN` unset the endpoint stays open, so existing setups
keep working — but set it anywhere the cluster runs workloads you do not fully
trust.

## When the tokens do not match

If Sentinel has the token but the audit-webhook kubeconfig does not (or carries
a different value), the apiserver's audit events are rejected and **silently
stop appearing** — the Admission Events page just shows nothing new from the
`audit` source. Two places say why:

Sentinel's own log prints an explicit line, at most once a minute:

```bash
kubectl -n sentinel-system logs deploy/sentinel | grep audit-webhook
# audit-webhook: rejected a request whose bearer token is missing or wrong —
# AUDIT_WEBHOOK_TOKEN is set here, so the kube-apiserver's audit-webhook config
# must carry the same value in its user token (see docs/audit-webhook.md);
# its audit events are NOT being recorded
```

The kube-apiserver logs the failed deliveries on its side (a static pod, so on
the control-plane node):

```bash
kubectl -n kube-system logs kube-apiserver-<node> | grep -i audit
# ... Failed to send audit events ... the server has asked for the client to
# provide credentials
```

After fixing the token in `/etc/kubernetes/audit-webhook.yaml`, restart the
kube-apiserver the same way as above — the audit-webhook kubeconfig is read at
startup. The most common cause of a mismatch is carrying the token as a
kubeconfig `user.token` instead of in the server URL: over plain HTTP,
client-go silently drops bearer tokens, so the apiserver posts with no token
at all and no error anywhere says why. After
changing the flags, the kube-apiserver restarts itself (static pod) and events
start arriving within a few seconds; the **Source** filter on Admission Events
shows which pipeline each event came from.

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
- **How it reaches Sentinel.** Over the port Sentinel's flow agents use, which takes a caller only with the certificate Sentinel issues them. `AUDIT_WEBHOOK_TOKEN` plays no part
- **What it needs.** Root, to read a file only root may read, and on a node with SELinux the unconfined type. It has no capabilities, cannot gain any, and mounts the two log directories read only
- **What it does not catch.** A forwarder that cannot reach Sentinel keeps the newest 5000 events and sends them when it can; what it had to give up beyond that is counted, and **Event Sources** shows the count on that node's card under **Audit log**. A forwarder that starts again goes on from where it had read to, which Sentinel keeps for each node: requests refused while it was not running are still in the log and are passed on. They are missed only when the log was rotated in that time (what is in the rotated file is not read), or when Sentinel has no record of the node, as on a first install or after Sentinel's own data was lost: then the forwarder starts at the end of the log. A forwarder that has not reported for 90 seconds is shown as **Not Reporting**

The audit profile is left as the cluster has it. `Default` records what is needed.

To check that it works:

```bash
kubectl -n sentinel-system logs ds/sentinel-audit-forwarder
# audit-forwarder: forwarding /var/log/kube-apiserver/audit.log, ... to https://sentinel-flows.sentinel-system.svc:9443/audit-events
```

The same file serves any cluster where the API server's flags are out of reach but its audit log is on the control-plane nodes: set `AUDIT_LOG_PATHS` and the two `hostPath` volumes to where the log is.
