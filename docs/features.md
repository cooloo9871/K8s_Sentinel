# Features

Everything the UI does, and the reasoning behind the sharp edges. For how the
pieces fit together internally, see [architecture.md](architecture.md); for
getting it running, see [install.md](install.md).

## Policies

### Tracing Policy

- Create, edit and delete **TracingPolicy** resources, cluster-wide or namespace-scoped
- Filter the list by namespace and scope
- **Process Rules** — control which binaries may execute (whitelist / blacklist). **Absolute paths, matched exactly.** A bare program name is refused: it would have to be matched as a suffix, and a whitelist of suffixes is walked straight past by a binary at a path ending in an allowed one — `/tmp/usr/sbin/nginx` satisfies a rule meant for `/usr/sbin/nginx`. Behavior Discovery lists the paths each workload actually runs, so the exact value does not have to be guessed. The path is the one the program is started by, links not followed: `/bin/sh` is listed as `/bin/sh`, whatever it links to, and on an image where every command is a link to one multi-call binary each command is still its own entry. It is compared once the kernel has found the file, so a program that tries a command in each directory of `PATH` (`env`, `nice`, `xargs`, `timeout`, a subprocess call given a bare name) is not stopped for the directories the command is not in. Policies saved before v0.84.6 compare at the `execve` call instead, where those tries are seen and, in Protect, killed: open such a policy and apply it again to move it
- **File Rules** — control which paths may be accessed (whitelist / blacklist). A blacklist blocks the listed paths, each rule with its own read/write scope and process exceptions; a whitelist monitors everything **except** one excluded set of paths, with one access scope and one list of exception processes for the whole set (Tetragon OR-s separate selectors, so a whitelist is necessarily a single exclusion set). Paths are absolute, prefix-matched A rule on a file the container runtime reads on its way into a container (`/etc/passwd` and `/etc/group`, for the user to run as) stops every `kubectl exec` into it when in Protect; the event names the runtime (`runc`) as the process, and is recorded only when the runtime was stopped, its reads being otherwise left out as not the workload's. To keep `kubectl exec` working under such a rule, add the runtime to the rule's exceptions, by the path that event shows for it (`/usr/local/sbin/runc` on one node, `/usr/bin/crun` on another: it is the node's file, and differs with the runtime and how it was installed). **An exception process is named by the file itself, not by a link to it**, which is not how a process rule or an event names a program: those give the path it was started by. Where `/bin/cat` is a link to `/bin/busybox`, an exception for `/bin/cat` exempts nothing; `/bin/busybox` does, and exempts every command that is a link to it, there being one file. Measured on Tetragon 1.8.0, whose `matchBinaries` compares the file. In a policy that has process rules as well, the file rules with exceptions are preceded in the YAML by one for `/sentinel/none`, a path nothing is under: it is there on purpose and has to stay (see [architecture.md](architecture.md), *The spacer before file exceptions*). The form does not show it
- **Containers** — name the containers a policy applies to. With none named it applies to every container of the pods it selects: sidecars, containers a webhook adds, and init containers too, all against the same rules, so a process whitelist then has to list what each of them runs. Naming the main container leaves the others alone. The form offers the containers of the pods the selector matches now, init containers among them, to choose from; when it matches none, the name is typed. A policy that selects containers some other way (by image repository, or by exclusion) is written and edited as YAML
- Switch each policy between **Monitoring** (observe) and **Protect** (block) mode. **Set all to Monitoring** turns enforcement off for every policy at once; Protect is turned on one policy at a time
  - **Set all to Monitoring** is carried out in Sentinel to its end once it is asked for, also when the browser is closed or a proxy cuts the request before the answer; the page then asks again until Sentinel says how it ended, and the Audit Log has the outcome either way. Asked for again while it runs, the second request is answered as the first, when that is done. The policies in Protect are switched first, four at a time; a policy that is in Monitoring and is not being changed costs no request to the cluster. A Sentinel killed in the middle leaves some policies in Protect: the next Sentinel finishes the switch when it starts within ten minutes and its data directory is kept, and writes **Finished after Sentinel was restarted** in the Audit Log. Started later than that, it switches nothing and the entry reads **Not changed**. Where the data directory is lost with the pod (an `emptyDir`) nothing is known of it afterwards: the list shows what is in Protect
  - A selector with no conditions (the shape of **Monitor All Process Executions**: report every call) stays in Monitoring under Protect, because killing on every call would stop every process in the pods it selects
  - **A mode switch or an edit leaves no moment without the policy.** Tetragon takes a change by unloading the policy and loading it again, about a second on each node in which it does nothing. Sentinel first adds a temporary policy with the new content beside it (`sentinel-bridge-…`, label `sentinel.io/bridge=true`), waits until every Tetragon agent has loaded that, changes the policy, and removes the temporary one when every agent has loaded the change. Meanwhile the row shows the mode it is going to and on how many nodes the change is in force, and the policy cannot be edited, deleted from the list or switched by anyone else: a second change is refused with the name of whoever is changing it. The temporary policy is in no list and no count, and its events are the policy's
    - Saving from the form or the YAML editor is answered at once and goes on in the background the same way. The temporary policy has the whole new `spec`, fields the form does not know included; the policy gets its new labels and annotations in the one write that changes it, and keeps the labels and annotations that were put on it from outside meanwhile. A save that changes nothing does nothing. An editor that was opened before someone else changed the policy is refused (HTTP 409) and keeps its text: open the policy again. Over the API this is checked when the manifest carries `metadata.resourceVersion`, or the request a `resourceVersion`; without either an edit is taken as before. What is being tightened applies as soon as the temporary policy is loaded; what is being loosened applies when the policy itself is changed, a few seconds later than it used to
    - Sentinel treats as a temporary policy only what it can prove it made itself, for that policy and that change. The name prefix `sentinel-bridge-`, the label `sentinel.io/bridge` and the annotations `sentinel.io/bridge-…` are reserved: the form, the YAML editor and the API refuse them. A policy that carries them without the proof, made with `kubectl` for instance, is an ordinary policy: listed with its own mode, counted, switched by **Set all to Monitoring**, deletable
    - An agent that does not load the temporary policy within 60 seconds, or reports an error loading it (a node at Tetragon's limit of policies), leaves the policy as it was: the row says **Not changed** and names the node. A node that is NotReady is not waited for
    - **Apply without bridge**, on such a row, makes that change at once, for whoever may change the policy, and shows whose change it is and the fields it changes before it does: each node is then without the policy for about a second, and the Audit Log says so. `POST /api/policies/{name}/apply?namespace=` does the same, also for a change that is still waiting. The offer is kept by the Sentinel that gave the change up, for an hour, and is gone when the policy has been changed since
    - The Audit Log has two entries: **Started**, when it was asked for, and one for how it ended: the nodes it is on and how long the temporary policy was there, or why it was not changed (**Not changed**), also when **Set all to Monitoring** or a deletion ended it. An entry reads **Incomplete** when the change did not end as one should, and says what is missing or left: no Tetragon agent confirmed it in time, the temporary policy could not be removed, the policy was changed and then changed again from outside before every node had it, or Sentinel could not follow the change to its end
    - Sentinel restarted in the middle goes on from where the cluster is. A policy deleted or changed with `kubectl` meanwhile keeps that change, and the temporary policy is removed within about a second. **Set all to Monitoring** and deleting a policy do not wait: they remove the temporary policy first
    - A temporary policy that cannot be removed (the delete fails, or a finalizer keeps the object) is not left hidden: Sentinel sets it to Monitoring, lists it from then on as an ordinary policy under its `sentinel-bridge-…` name, says so in the Audit Log, and removes it when that becomes possible. Where it cannot be set to Monitoring either, **Set all to Monitoring** switches every policy it can, fails, and names what is still in Protect, also when the change ended by itself while it ran. That a change is over is then written on the policy (annotation `sentinel.io/last-change`), so that no Sentinel that starts later takes the change up again. This is the one case in which Sentinel writes an annotation alone to a policy, which Tetragon before v1.8 takes as a change and loads again
    - Deleting a policy that a finalizer holds is answered as not yet deleted, with what holds it
    - The proof is made with a key of its own, in the Secret `sentinel-bridge-key` that the installers create and only Sentinel mounts, so it holds across a restart and for every Sentinel of the install. An install applied with `kubectl apply -f deploy/sentinel.yaml` has no such Secret and keeps the key as a file in the data directory, gone with the pod on the default `emptyDir`; running an installer later adds the Secret and loses nothing. To replace the key, delete the Secret and make it again (any 16 characters or more under `key`) while no mode switch is under way. A temporary policy whose proof can no longer be checked is listed as an ordinary policy, in force, under its `sentinel-bridge-…` name; delete it. The Sentinel that was following its change writes an **Incomplete** entry for it; one that finds it after a restart cannot tell whose change it was and writes nothing
    - With no Tetragon agent running, the policy is changed at once
    - After a downgrade to a version before this one in the middle of a change, the temporary policy stays, enforcing, and is listed as an ordinary policy. `kubectl get tracingpolicies,tracingpoliciesnamespaced -A -l sentinel.io/bridge=true` finds it; delete it
- **Image Lockdown** — a policy nobody fills in. Choose a Deployment, StatefulSet or DaemonSet, and its containers may run only the executable files their images came with, started by the container's own processes. A tool downloaded or written into the container afterwards is not on the list; a command sent in with `kubectl exec` is not started by the container. Sentinel reads the list from a running container on the node and reads it again when the workload's images change; an image that a lock in Protect keeps from starting is marked on the list and left for you to let through. The policy opens to be read, not edited; its mode is switched like any other
- **Not active** marks a policy Tetragon failed to load on some node, with Tetragon's reason on hover. Such a policy exists in the cluster and does nothing. The list does not wait for Tetragon, which takes seconds to load a policy on some nodes: after a save, a delete or a mode switch it is shown at once, and reads again by itself about five seconds later, so the mark appears without a reload. Tetragon loads one policy at a time, so with several changed together the page goes on reading, less and less often, for up to five minutes. Nothing is shown for a policy that is in force, nor for one whose state is not known yet: a state is shown only once Tetragon is known to have taken the policy as it is stored now
- **Created By** records who created each policy; resources applied with `kubectl` show as `k8s-apply`
- **+ New Policy** opens the form builder; **+ New YAML** starts from a manifest. Editing reopens the form when the policy can be represented in it, and the YAML editor otherwise — a policy carrying network kprobes opens as YAML so a save cannot drop those rules
- **Templates** — built-in and custom, searchable and filterable by scope. Its own page, listed with the policies. A custom template is any of three kinds, each under its own tab: **Tracing Policy**, **Admission Policy** (a `ValidatingAdmissionPolicy` or its binding) and **Network Policy** (Cilium's two kinds or the Kubernetes one). It is filed by the `kind` of its YAML, not by a choice, so it is always under what it would create; YAML of any other kind is refused. **Use Template** makes a tracing policy on the spot, and takes a template of the other two to that policy's own YAML editor, opened on the template's text, where it is applied with that page's checks. A role sees and changes the templates of the kinds of policy it views and manages. The built-in ones:
  - **Monitor All Process Executions** — observe process execution across every pod
  - **Monitor All File Access** — observe reads and writes on sensitive paths. Writes by the Tetragon agent itself are left out: it writes every event to its own log under `/var/log`, which this policy watches, and recording that write made another event without end. A policy of your own that watches `/var/log` needs the same exception, or a Tetragon with its log switched off as the [installers](install.md#requirements) set it; the list marks a policy caught at it **Records Tetragon's own log**
  - **DNS Visibility** (Network Policy, only on a cluster with Cilium) — makes every pod's DNS lookups known to Hubble, so the topology says what was looked up. It blocks nothing. A built-in template of a kind the cluster cannot create is not listed there

> Network rules are not part of the Tracing Policy templates or form — network access control belongs to [Network Policy](#network-policy). A `tcp_connect` kprobe bound to process context (for example, killing any binary other than an allow-listed one that opens an outbound connection) is still expressible in the YAML editor; it is the one network control CNP cannot represent, because CNP judges by workload identity and cannot distinguish processes inside a pod.

### Network Policy

One list holds both families of network policy, and the **Kind** column says which each one is:

- **Cilium** — `CiliumNetworkPolicy` and `CiliumClusterwideNetworkPolicy`. Needs Cilium as the CNI
- **Native** — Kubernetes' own `NetworkPolicy` of `networking.k8s.io/v1`, enforced by whichever CNI the cluster runs. On a cluster without Cilium it is the only kind offered

A filter beside the namespace filter narrows the list to one kind. **+ New Policy** asks for the kind first. **+ New YAML** takes a manifest of either. **+ From Traffic** proposes one from what a workload was seen to do: see [From traffic](#from-traffic). Two policies of one name in one namespace, one of each kind, are two policies: each is edited and deleted as itself, and an edit cannot turn one into the other.

#### Cilium


- Manage **CiliumNetworkPolicy** and **CiliumClusterwideNetworkPolicy** through a form builder, with a raw YAML editor for anything the form cannot express
- A policy is anchored on **one** `endpointSelector`, which is what the form shows: **Applies to** belongs to the policy, while each rule contributes a peer with its own ports and HTTP rules
- **Ingress and egress are separate sections of the same policy**, and either may be left empty. "This pod reaches the database and nothing else reaches it" is one intent, so it is one policy — a section with no rules is left out of the manifest entirely, rather than written as an empty `ingress: []` that would switch the endpoint to default-deny for a direction nobody filled in
- **Mode** is per direction, and it is named for what it does rather than as Allow/Deny. It has to be per direction because it decides whether that direction goes default-deny, and `enableDefaultDeny` is itself keyed by direction:
  - **Blacklist** — blocks only what the rules name; everything else is untouched. Writes `ingressDeny`/`egressDeny` with `enableDefaultDeny: false` for that direction, so one deny rule does not lock the whole direction down
  - **Whitelist** — permits only what the rules name and **drops everything else** reaching the endpoint, because in Cilium an allow section switches the endpoint to default-deny for that direction
- **Scope** — namespaced, or cluster-wide. A namespaced policy's `endpointSelector` only ever matches its own namespace, so governing pods elsewhere requires `CiliumClusterwideNetworkPolicy`
- Labels are **Key / Value** fields, not free text: a mistyped `app=web` does not fail, it selects nothing
- **Live selector preview**: while editing, the form shows which pods the selector matches right now (`Selects 3 pods in demo: ...`), turns red when it selects nothing, and warns when an empty selector is about to govern every pod. The Tracing Policy form has the same preview on its Pod Selector
- A peer is **Labels**, an **Entity** (`world`, `cluster`, `host` and the rest, for peers that have no labels to select), an **IP / CIDR** (a bare IP means that one host), or an **FQDN** (`github.com`, `*.github.com`). FQDN rules exist on the egress allow side only: Cilium learns a name's addresses from the DNS answers the pod receives, so there is nothing to match on ingress or in a deny rule. A DNS visibility rule to kube-dns rides along automatically, because a whitelist egress section would otherwise block DNS itself and the names would never resolve
- **A peer in another namespace has to name it.** A namespaced policy's `toEndpoints`/`fromEndpoints` match only its own namespace, so allowing egress to CoreDNS in `kube-system` needs the namespace alongside the selector — without it the rule selects nothing and the traffic is dropped by the default deny the allow section created. Each rule has its own **Peer namespace** field for this, which writes `io.kubernetes.pod.namespace` — the label nobody types from memory. A namespace on its own is a complete selector: it names everything in that namespace. A cluster-wide policy gets the same field for its subject, since it has no Namespace of its own; a namespaced one does not, because its selector is confined to its Namespace already
- Ports are rows with a protocol each; **L7 HTTP rules** are a list of alternatives (method and path), and are disabled under Blacklist because Cilium deny rules match on L3/L4 only
- Policies built here carry `sentinel.io/builder: "true"`, so **Edit** reopens the form; anything else opens as YAML, since a hand-written policy can hold rules the form cannot show
- The list shows what is easy to miss in raw YAML: whether a policy carries **L7** rules, and which direction it puts into **default deny**
- Policy denials become Security Events, fire webhook alerts, reach syslog and show as red edges in Network Topology

#### Native

The form has the same shape, **Applies to** above the rules of each direction, and is narrower where Kubernetes is:

- **Always namespaced.** There is no cluster-wide `NetworkPolicy`
- **Applies to** may be left without a label, which selects every pod in the namespace. That is how a namespace-wide default deny is written
- **Allow rules only.** Kubernetes has no deny rule, so there is no Blacklist and no Mode. A direction with rules permits what they name and drops the rest
- **A direction with no rules is either Unrestricted or Deny all.** Unrestricted leaves it out of the policy. Deny all names it in `policyTypes` with nothing allowed. The form always writes `policyTypes`, since it is the one place that says a direction is restricted
- A peer is **Labels** (with an optional **Peer namespace**), an **IP / CIDR**, or **Any**. Labels and a namespace in one rule mean pods with those labels *in* that namespace. The namespace is written as `kubernetes.io/metadata.name`, the label every namespace carries with its own name. **Any** writes a rule with no peer: every source or destination, on the ports given
- **No Entity, FQDN or L7 HTTP rule.** Those are Cilium's
- Policies built here carry `sentinel.io/builder: "true"`, so **Edit** reopens the form. Anything the form cannot show opens as YAML: `matchExpressions`, a namespace chosen by other labels, `ipBlock.except`, a named port, a port range, several peers in one rule, or `policyTypes` left out

What Sentinel shows from a Kubernetes NetworkPolicy depends on the CNI. Under Cilium its denials are flows like any other, so they become Security Events naming the policy, fire alerts, and show as red edges in Network Topology. Under another CNI the policies are managed here and enforced there, and Sentinel does not see what they drop.

Upgrading from a version before this one needs the ClusterRole in `deploy/sentinel.yaml` applied again: it now grants `networkpolicies` in `networking.k8s.io`. Without it the list shows Cilium policies only and the Native kind reads **no access**.

#### From traffic

**+ From Traffic** proposes a policy for one Deployment, StatefulSet or DaemonSet from the connections the [Network Topology](#network-topology) history holds for it, in four steps:

1. **Workload** — the namespace, the workload and the period (24 hours, 3 days or 7 days). The page shows how much of the period was recorded, hour by hour, the other workloads the policy would select too, and the policies already on the workload, of both kinds
2. **Rules** — one row per peer and port, each with how often and when it was seen, ticked or not
3. **Preview** — what the ticked rules would do to every connection seen
4. **Policy** — the existing form, filled in. Nothing reaches the cluster before **Apply** there, and Apply is audited like any other policy

It only ever adds one policy, `<workload>-from-traffic`, and changes or deletes none. The policy carries `sentinel.io/from-traffic` with the period it was made from.

**Needs Cilium with Hubble.** Where the flows come from Sentinel's flow agents the button is disabled, **+ From Traffic (Cilium not installed)**, and the API answers 422: the agents do not record every connection, record some that a policy dropped as allowed, and cannot always tell whose an address is, so a policy made from them would cut off traffic it never showed.

**Kind.** A Cilium policy, or on the Rules step a native one while every ticked row can be written natively: a row marked **Cilium only** (an entity such as `host` or `kube-apiserver`) cannot.

**Which pods.** The policy selects by the workload's selector. When that selector also selects pods of another workload (`app=api` and a canary labelled `app=api, track=canary`), step 1 names those workloads under **Also Selected**, every later step repeats it, and their traffic is read with the workload's own: the rules and the preview are about every pod the policy would govern.

**How a peer is written**

| Seen | Cilium | Native |
|---|---|---|
| Pods of a workload | the labels of that workload's selector, with the namespace when it is another one | the same, as `podSelector` and `namespaceSelector` |
| DNS to the cluster's DNS pods | port 53, UDP and TCP in one rule | the same |
| The API server | entity `kube-apiserver` | — |
| The pod's own node, another node | entity `host`, `remote-node` | — |
| Outside the cluster, arriving through a node (NodePort, LoadBalancer) | entity `world` | `0.0.0.0/0`, shown on the row |
| Outside the cluster, by address | that address | that address |
| An address in the pod network that is no pod Sentinel knows | no rule: **Unknown identity** | the same |
| A port of 32768 and above that the pod's containers declare, or a Service's `targetPort` (by number or by name) | that port | that port |
| A port of 32768 and above that nothing declares | recorded as `dynamic`, so the rule has no port: **Any port**, not ticked | the same |
| A pod in a namespace the account may not see | one row, **Other namespaces**, with neither name, label nor address: entity `cluster`, not ticked | any peer, not ticked |

Labels come from the workload object, never from one pod, so `pod-template-hash` and its like are not written. A peer whose workload is gone, or has no label that lasts, gets a row and no rule. External destinations are addresses: there is no FQDN rule in this version. ICMP and the kubelet's probes get no rule.

**Marks on a row**

- **Also `<workload>`** — the row's labels also match that workload, which was not seen: the rule lets it through too (`app=db` and an admin pod labelled `app=db, role=admin`). The row stays ticked
- **Denied** (red) — a policy denied it the last time it was seen, with the name of each policy that stands against it now and was there at the time; no name where there is none. Not ticked
- **Denied `<when>`** (amber) — it was denied once and has got through since. Ticked once it has got through for an hour after the denial
- **First seen `<when>`** — first seen in the last 24 hours, when the history goes back more than two days. The whole history is asked, whatever the period chosen. Not ticked
- **`n` of `m` hours** — rare. Ticked: a job that runs once a week is still needed
- **Any peer**, **Gone**, **Unknown identity** — wider than what was seen, or nothing to write. Not ticked. A row without a port says **Any port** in the Port column, here, in the preview and in the form, and is not ticked either

**The preview** judges every connection seen against all the ticked rules of its direction, so a connection whose own row is not ticked and which a wider ticked rule reaches (`0.0.0.0/0`, an entity, a rule with no port) is not listed as blocked:

- **Stays Allowed** — a ticked rule allows it, and Sentinel can show that the policies and labels there are now let it through at both ends
- **Would Be Blocked** — in a direction the new policy governs, with no ticked rule that reaches it. A direction with one rule becomes default deny for everything else, also where no policy governed it before
- **Blocked Today, Stays Blocked** — a policy denies it now
- **Not Known** — everything else, with the reason on the row: **`<policy>` denies it**, **`<policy>` does not allow it**, **may deny it** or **may not allow it** where Sentinel cannot work the policy out, **was rejected by Cilium**, **is not checked yet**, **Peer not running**, **Peer not known**, **Too many pods to check**. Or a ticked rule may reach it and Sentinel cannot tell

**How Stays Allowed is decided.** Not from when a policy was changed: a policy written long ago starts to stop a connection the day a label is put on a pod or a namespace, and nothing dependable records when that was. Sentinel reads the cluster as it is and works out the answer itself, for each connection, at the selected pods and at the other end:

- every NetworkPolicy, CiliumNetworkPolicy and CiliumClusterwideNetworkPolicy, with `specs`, deny rules and `enableDefaultDeny`
- the labels of the pods that run now and of the workload's template (so `kubectl label pod` counts, and so does a pod nothing owns), the labels of their namespaces, and their service accounts
- selectors by labels, `matchExpressions`, `k8s:` and `any:` keys, the namespace, the namespace's labels and the service account; peers by labels, entity, address block and port

A rule it does not work out counts as *maybe*, never as allowed: HTTP, DNS and other layer-7 rules, `toFQDNs`, `toServices`, `toGroups`, named ports, a label from another source than Kubernetes, node selectors, ICMP rules. A policy that selects the workload with such a selector is listed in step 1 with **May apply**. A policy Cilium rejected is listed there with **Rejected by Cilium** and Cilium's own message. A peer with no pod running now cannot be judged and is **Peer not running**.

A Cilium policy counts only as far as Cilium has taken it, which Cilium says in the policy's `Valid` condition:

| The policy | Counts as |
|---|---|
| Valid | what it says |
| Rejected, and never changed since it was made | nothing: Cilium did not load it, so its allow rules allow nothing and its deny rules deny nothing |
| Rejected after a change | Cilium keeps the version before in force, and that cannot be read: every connection of every pod in its namespace (every pod, for a cluster-wide one) is Not Known, **`<policy>` was rejected by Cilium** |
| Changed in the last minute and not marked since, or changed and never marked | the same, **`<policy>` is not checked yet** |
| Just made and not marked yet | what it says, as *maybe* |

On a Cilium that does not report the condition, connections that a Cilium policy touches are therefore Not Known.

A policy of the nodes' own firewall (a cluster-wide policy with `nodeSelector`) is not read. Where there is one, a connection that ends at a node or the API server, or comes in through a node, is Not Known: **`<policy>` may deny it**.

An address rule reaches a node or the API server only through an address it has: a deny of `169.254.169.254/32` leaves those rows alone.

Pods are told apart only by labels some policy asks about, so the replicas of a StatefulSet are judged once. A row that still has more than 2,500 pairs of a selected pod and a pod at the other end is **Too many pods to check**.

The preview works out the new policy alone. Policies already on the workload still allow what they allow, so **Would Be Blocked** can name a connection that stays open; it does not miss one. It speaks only for the hours that were recorded: the hours with no record, and the hours recorded in part (those that reached the 50,000-entry limit, and those written by v0.98.0, which did not record whose a pod was, so the traffic of pods replaced since is missing) are counted above the lists.

In the form, the numbers of the preview stay above it until a rule is changed; after that the banner says **Edited since preview**.

**Limits**

- One proposal is worked out at a time. Changing the workload or the period ends the request under way, and the page asks again by itself while Sentinel is busy with another, for 100 seconds, then shows **Another proposal is being worked out. Try again in a moment.**; the API answers a second request 429 at once
- One that takes longer than 90 seconds ends with **This period took too long to read. Choose a shorter period.** (503). On the half core and 256 MiB Sentinel is given, a week of full hours (50,000 entries each) with a tenth of them touching the workload takes about 40 seconds for 7 days and 5 for 24 hours, under 135 MiB. With every entry of every hour touching the workload, 24 hours take about 20 seconds and 3 days about a minute; 7 days do not finish and end with that line
- Whether a connection is new is asked of a small file Sentinel keeps beside the history, `first-seen.json.gz`: every connection between two workloads on a port, with the first and last hour it was in. It holds 50,000 connections; a history that was there before the file is taken in over the first minutes, the newest hours first, and until then a row can say **First seen** that is not new (it is then not ticked)
- A workload with more than 5,000 peer-and-port rows in the period is refused (422)
- A policy takes a few seconds to be enforced after it is written, and a declared port is noticed within 30 seconds of the pod starting: a connection in those seconds is judged by what Sentinel reads, not by what the node enforced

**What it cannot see.** A connection that did not happen in the period is not in the proposal and will be blocked. On a cluster without Cilium the flows come from the [flow agents](install.md#clusters-without-cilium), tested on OVN-Kubernetes. On Calico with IP-in-IP and kube-proxy (measured on kind) the agents do not record a connection that goes through a Service to a pod on another node, so a proposal there misses those connections: read the Rules step against what the workload is known to need before applying.

Needs **Network: manage**. An account limited to namespaces can propose for a workload in its namespaces only, and is shown no peer, label or policy from any other.

### Quarantine

Cut a suspect pod off from the network **without killing it**, so the process, its
memory and its open files are still there to examine. Killing the process is what
Tetragon's `Sigkill` already does; deleting the pod is worse, because the
Deployment hands back a replacement and the evidence goes with it.

- **Quarantine** from a Security Event, in the expanded detail — it contains the one pod that event names
- **Quarantine this pod** on the Network Topology, in the detail panel of a pod you clicked — for a pod seen connecting out, or being reached from outside, before any event names it
- **Policies → Quarantine** lists what is contained, with who asked and when, whether it is kept, and releases it
- On **Network Topology** a contained pod carries a red border and a lock

One label and one standing policy, not a policy per pod:

```
pod labelled  sentinel.io/quarantine=true
      +
CCNP sentinel-quarantine  selects that label
```

A CiliumNetworkPolicy selects endpoints by label anyway, so a per-pod policy would
need a unique label as well. This way there is one object to read, one to undo, and
**the cluster holds the state** — a Sentinel restart cannot lose track of who is
contained, and `kubectl label pod … sentinel.io/quarantine-` releases a pod without
the UI. The standing policy is created the first time it is needed and left in
place afterwards; with nothing labelled it selects no endpoints and has no effect.

The policy's shape carries one decision worth knowing about:

```yaml
ingress:
  - fromEntities:       # the kubelet's probes still get through
      - host
      - health
egressDeny:
  - toEntities:         # a deny beats any allow
      - all
```

On a cluster without Cilium the standing policy is an `AdminNetworkPolicy` of the
same name, where the cluster serves that API (OVN-Kubernetes on OpenShift does).
A Kubernetes NetworkPolicy would not do: its rules only add up, so a pod that
another policy allows traffic to would stay reachable.

```yaml
priority: 0             # nothing overrides it
ingress:
  - name: deny-in
    action: Deny
    from:
      - namespaces: {}  # every pod; a node is not one, so probes still arrive
egress:
  - name: deny-out
    action: Deny
    to:
      - networks:
          - 0.0.0.0/0
          - ::/0
```

It denies every pod, the cluster's DNS and API server, and addresses outside the
cluster, including for a pod a NetworkPolicy allows traffic to. Tested on
OpenShift 4.22. Two things differ from Cilium's:

- A process on **another node's host network** still reaches the pod, since the policy can name pods and namespaces but not nodes.
- Another `AdminNetworkPolicy` at priority 0 that allows the same traffic leaves the outcome to the CNI. Keep priority 0 for this one.

With neither Cilium nor `AdminNetworkPolicy`, Quarantine is refused and says so.

#### How soon it takes effect

On OVN-Kubernetes the pod is cut off within a second or two of the label.

On Cilium it takes between 5 and 35 seconds, a different time on each occasion. This is Cilium's doing and Sentinel cannot shorten it. A Cilium policy selects pods by *identity*, a number that stands for a set of labels, so a pod given the quarantine label must first be given a new identity. Cilium waits twice on the way:

| Cilium setting | Default | What it waits for |
|---|---|---|
| `identity-max-jitter` | `30s` | After a pod's labels change, a random time up to this before the new identity is worked out. It spreads the load when many pods change labels at once, a relabelled namespace for one |
| `identity-change-grace-period` | `5s` | Before the new identity is used, so that every other node has learnt of it and does not drop the pod's traffic as unknown |

Until both have passed, the pod is labelled while its connections still go through, open ones included. Sentinel reads the pod's `CiliumEndpoint` and says which it is, in the **Status** column of the Quarantine list, on the Dashboard and on the pod in the Network Topology:

| Status | Meaning |
|---|---|
| **Isolating** | Labelled, and still on the network: the endpoint's identity does not carry the label yet |
| **Isolated** | The identity carries the label. From that moment new connections are refused and open ones are cut |
| **Not isolated** | Still not applied a minute after the label. Waiting will not do it: check the Cilium agent on the pod's node. A pod on the host network has no endpoint and no policy governs it, so its quarantine ends here too |

Without Cilium, and with a ClusterRole from before v0.94.22, there is no Status. In the agent's log the wait lies between `Resolving identity labels (non-blocking)` and `Identity of endpoint changed`, and `cilium-dbg endpoint list` shows the endpoint as `waiting-for-identity` for the length of it. Measured on Cilium 1.19 with the defaults: 28 and 35 seconds. Release is delayed the same way.

To shorten it, lower the first of the two. It is the cluster's Cilium configuration, and the agents read it when they start:

```bash
# The random wait before a pod whose labels changed is given its new identity:
# at most 1 second, in place of the default 30. Quarantine should then take
# effect about 5 seconds after the label, the grace period that remains. That
# figure is worked out from Cilium's source and has not been measured.
kubectl -n kube-system patch configmap cilium-config --type merge \
  -p '{"data":{"identity-max-jitter":"1s"}}'

# The agents read the ConfigMap at start. Traffic keeps flowing while they
# restart, one node at a time.
kubectl -n kube-system rollout restart daemonset/cilium
kubectl -n kube-system rollout status daemonset/cilium
```

- **What it costs.** With little jitter, every pod whose labels change at the same moment asks for its identity at the same moment. On a large cluster, relabelling a namespace with many pods puts that load on the agents and the API server at once. On a small cluster it is not noticeable
- **A Cilium installed with Helm** has the ConfigMap written again on every `helm upgrade`, and a patch made by hand is lost. Set it in the release instead, with the chart's `extraConfig` value: `--set extraConfig.identity-max-jitter=1s` (not tried here)
- **Leave `identity-change-grace-period` as it is.** Shortened, a pod's own traffic can be dropped by nodes that have not yet learnt its new identity, on every label change and not only a quarantine

Upgrading from a version before this one needs the ClusterRole in `deploy/sentinel.yaml` applied again: it now grants `adminnetworkpolicies` in `policy.networking.k8s.io`. The Status above needs it applied again from v0.94.22, which grants `get` on `ciliumendpoints`.

On OpenShift, a pod that an administrator created directly (not through a Deployment
or another controller) may refuse the label: OpenShift checks a changed pod against
the security context constraints its ServiceAccount and Sentinel may use, and such a
pod runs under the administrator's.

**Ingress from the node stays open on purpose.** Block it and the kubelet's probes
fail, then readiness, then liveness — the container is restarted and the Deployment
hands back a fresh, uncontained pod. The containment and the evidence would go in
one move.

Cilium cannot tell the kubelet from anything else on that node, so **whatever runs
on the node hosting the pod still reaches it**: a `curl` from a shell there, to the
pod IP, the ClusterIP or the NodePort, gets an answer. That is expected and does not
mean the quarantine failed. Other nodes, other pods and clients outside the cluster
are refused, so test from one of those.

A pod that is deleted and recreated comes back without the label, and so without
the quarantine: the new pod is not the one that was contained.

#### Keep through rollouts

A rollout, a rollback or a scale-down deletes a quarantined pod like any other, and
the evidence with it. For a Deployment's pod the quarantine dialog has **Keep through
rollouts**, ticked. With it, the request that quarantines the pod then sets its
`pod-template-hash` label to `quarantined`:

```
pod-template-hash: 7c9d8f6b5  →  quarantined
sentinel.io/kept-from: web/7c9d8f6b5      # annotation: the Deployment and the hash it had
```

- The ReplicaSet no longer counts the pod, so no rollout, rollback or scale-down deletes it, and deleting the Deployment leaves it
- The Deployment starts **one replacement** at once and is back at its full count. The replacement is a new pod and is **not quarantined**
- Every other label stays, so the quarantine policy, every Tracing Policy and every Network Policy that selected the pod still does
- The **Kept** column of the Quarantine list says `Yes`, `No`, or `—` for a pod that is no Deployment's. **Keep** on a row does it later, for a pod quarantined without it or by an earlier version
- **Release** lifts the quarantine and nothing else. The pod stays outside its Deployment until someone deletes it: put back, its ReplicaSet would have one pod too many and delete one at once, possibly a healthy one. Sentinel deletes no pod and has no permission to

Only a Deployment's pod can be kept. A StatefulSet would never replace the member taken out of it; for a DaemonSet or a Job the label to change is often the one a Tracing Policy selects by; a bare pod is deleted by nothing. For those there is no checkbox.

The pod is quarantined first, and whatever happens to keeping, it stays quarantined. If it could not be kept (it is no Deployment's, it is already being deleted, it kept changing, the cluster refused), the console says so and the Audit Log entry carries `kept: no` and the reason.

A kept pod is found with `kubectl get pods -A -l pod-template-hash=quarantined`, quarantined or released. For as long as it lives:

- A Service that selects the Deployment's labels still lists it, as it lists any quarantined pod, and connections to it fail
- A PodDisruptionBudget or an autoscaler that selects by those labels still counts it. Its probes still pass, so a budget counts it as available: with `minAvailable: 2`, two replicas and one kept pod, a drain may evict one serving pod
- If the replacement cannot start (quota, no room on a node), the Deployment runs one short and says so in its own status
- `kubectl drain` refuses a node with a kept pod, which has no owner, unless `--force` is given, and then the pod is gone. A lost node, an eviction or a crash of its container ends it too

`POST /api/quarantine` takes `"keep": true`. Without the field nothing is kept and the answer is `204`, as before. With it the answer is `200` and `{"kept": true}`, or `{"kept": false, "notKept": "<why>"}` for a pod that is quarantined and not kept. With `"only": "keep"` the request keeps a pod that is quarantined already and does nothing else, which is what **Keep** on the list sends: who quarantined the pod and when stay, and a pod that cannot be kept, or that somebody has released, is answered `400` with the reason and left as it is.

> **Manual only.** Automatic quarantine on a policy violation is deliberately not
> here. The Tracing Policy form defaults to whitelist mode, where anything *not*
> listed fires, so one mis-scoped policy could contain an entire Deployment in
> seconds.

### Admission Policy (ValidatingAdmissionPolicy)

- Manage native Kubernetes VAP resources and bindings, via YAML editor or a UI builder that generates CEL
- The builder covers nineteen rule types and reverse-parses existing policies so they can be reopened in the form:

  | Rule Type | Description |
  |---|---|
  | **Label Check** | Require or forbid specific label key=value pairs; multiple rules; scoped to chosen resources |
  | **Annotation Check** | Require or forbid specific annotation key=value pairs; scoped to chosen resources |
  | **Image Policy** | Forbid the `:latest` tag (the tag colon is looked for after the last slash, so a registry port cannot satisfy it; digest pins pass); require images from named registries (prefix compared case-insensitively, trailing slash enforced against subdomain tricks). Covers containers, initContainers and ephemeral (kubectl debug) containers across every workload type, ReplicationControllers included |
  | **Replica Limit** | Cap replicas on Deployments and StatefulSets. The guard reads the request resource, so `kubectl scale` and HPA changes through the scale subresource are capped too |
  | **Resource Limits** | Require CPU limits, memory limits or both, and optionally cap the ones required (a limit over `4Gi`, say, is refused, and so is a container with no such limit); covers every workload type and initContainers |
  | **Security Context** | Forbid privileged containers (ephemeral debug containers included); require runAsNonRoot, honouring pod and container level inheritance; require `allowPrivilegeEscalation: false`, which has to be written out since unset means allowed. Capabilities, the read-only root filesystem and seccomp have rule types of their own |
  | **Host Access** | Forbid hostNetwork, hostPID and hostIPC across Pods and template-based workloads. `hostPort` has a rule type of its own |
  | **ConfigMap Size Limit** | One cap on the total size of a ConfigMap (`data` and `binaryData` combined, key names included). A new ConfigMap must fit; an existing oversized one may stay or shrink but not grow (its content may still be rewritten at equal size). A cost-budget guard skips maps with over 200 keys so they cannot become permanently unwritable, which also means such maps are not size-checked |
  | **Secret Size Limit** | The same total cap for Secrets (`data`, base64 decoded). Service-account tokens, bootstrap tokens and Helm release blobs are exempt; the exemption keys on `type`, which a Secret author sets, so it is a convenience not a boundary. `stringData` needs no handling since the apiserver folds it into `data` before admission |
  | **Vulnerability Limit** | Refuse images with more critical or high vulnerabilities than allowed, by the counts of Sentinel's own scans. See [Refusing vulnerable images](#refusing-vulnerable-images) |
  | **Blocked CVEs** | Refuse images that have any of the vulnerabilities named, whatever their severity. IDs are compared as scanners write them (`CVE-2024-3094`); the form puts a `cve-` or `ghsa-` prefix typed in lower case right. Sentinel looks the IDs up in its scan results when the policy is saved and keeps them current; like the limit, it acts only on images it has scanned. For the day a vulnerability is serious enough to stop by name |
  | **Scanned Images** | Refuse images Sentinel has no scan result for, so that nothing is deployed unseen. See [Refusing vulnerable images](#refusing-vulnerable-images) |
  | **Host Path Volumes** | Forbid `hostPath` volumes, all of them or those that reach given paths: with `/var/run` given, `/var/run/docker.sock` is refused, and so are `/var` and `/`, which contain it, and a path written to dodge the comparison (`//var/run`). Other volume types are not looked at, and a symbolic link on the node is not followed |
  | **Environment Variables** | Require variables in every container, and forbid others. A forbidden name is matched whole and in any capitalisation (`pass` refuses `PASS`, not `DB_PASS`); a required name has to be exact. Forbidden names are checked in init and ephemeral containers too. Variables a container takes with `envFrom` are not seen: their names are in a ConfigMap or Secret the policy cannot read |
  | **Capabilities** | Forbid containers from adding named capabilities, and require every container to drop `ALL`. A name is matched with or without `CAP_` and in any capitalisation, and adding `ALL` is refused along with the named ones. Init and ephemeral containers are checked too, so with drop `ALL` required `kubectl debug` needs `--profile=restricted` |
  | **Read-only Filesystem and Seccomp** | Require `readOnlyRootFilesystem: true` in every container and init container, and require the `RuntimeDefault` or a `Localhost` seccomp profile. A container without a profile of its own has the pod's; with neither set the workload is refused, whatever the node's default is |
  | **Host Ports** | Forbid `hostPort`, all of them or all but a list of allowed ports. A pod on the host network is given a `hostPort` for every port it declares, so those count. The API server does that to the Pod and not to a workload's template: a Deployment on the host network is accepted and its pods are then refused |
  | **Service Account** | Forbid the `default` service account, which a workload that names none runs as, and require `automountServiceAccountToken: false` in the pod spec. The same setting on the ServiceAccount object is not seen |
  | **Service Exposure** | Forbid Services of type `LoadBalancer`, `NodePort` or `ExternalName`, each chosen on its own, and forbid `externalIPs`. Applies to Services only |

- **Binding Builder** — pick the policy, the namespace scope and validation actions (Deny / Audit / Warn). The scope is all namespaces, **only** a chosen set, or **all except** a chosen set (e.g. everywhere but `kube-system`), with several namespaces selectable at once
- Resources created through the UI are tagged `sentinel.io/builder: "true"` so Edit reopens the builder

## Behavior Discovery

- Learns the processes each pod actually executes from the Tetragon base sensor — **no TracingPolicy required**
- Processes that were already running are learned too, whenever Tetragon was installed or restarted, and are listed by the path they were started by (`/usr/bin/sleep`, not the `coreutils` it links to). That last part reads the node through the Tetragon container; see [install.md](install.md#exec-in-the-tetragon-namespace) for the permission and how to do without it
- Grouped by Deployment, DaemonSet and StatefulSet
- **Create Policy** prefills a policy form with the observed pod selector and binaries

## Network Topology

Graphs live pod network connections from Cilium Hubble flows. On a cluster without Cilium the flows come from Sentinel's own flow agents, with some differences: see [Clusters without Cilium](install.md#clusters-without-cilium).

- **A 15-minute window.** The graph shows what is happening now: a connection that stops falls off, and one that resumes reappears. Fifteen rather than five so a workload that only talks every few minutes does not make its edge flicker
- **A port is a number and a protocol.** A connection's detail lists `53/UDP` and `53/TCP` apart, each with its own count. A history recorded before v0.94.12 has the number alone
- **What the count is.** On Cilium a connection's detail counts **flows**: Hubble reports each packet it traces, so one HTTP request is several flows. With the flow agents it counts connections, each once: a connection between two nodes is reported by the agent of each, and the first of the two to report it is the one counted. On the live graph the count runs from when the pair was first seen, which the detail gives as **Counted since**, and not from the start of the window; on the past it is for the stretch chosen
- **Allowed beside refused.** A pair is drawn once, and red when anything was refused. The detail of a red connection lists the **Blocked ports** and, below them, the **Allowed ports** the same pair got through on, so one port refused does not read as nothing getting through. A port that was refused is not also listed as allowed
- **Which way.** The **Traffic** control keeps the connections that cross the cluster's edge one way: **Inbound** (from an address outside the cluster to a pod), **Outbound** (from the cluster to an address outside), or **Within the cluster**. It works on the live graph and on the past, with the other filters
- **Internal networks.** To whoever runs the network, a connection from the office is from outside the cluster and still not from the internet. **Settings → Internal Networks** takes a list of names and address ranges (an office, a data centre, a VPN). An address in one is drawn in its own colour under that network's name, and the **Traffic** control then offers the internet and the internal networks apart, each way
  - The list is read when the graph is drawn, not when the connection is recorded, so a change to it re-reads the past as well
  - Empty by default, and no private range is assumed: the pod and Service ranges are usually private too, and what counts as internal differs from one organisation to the next
  - A pod reached from an internal network with no declared exposure path is still flagged, and the flag says where from
  - What is known is the address the connection had when it reached the cluster. One that came through a NodePort or load balancer that replaced the client's address is drawn as **world via** *node* and cannot be placed in any network; behind an ingress controller or an OpenShift router the client's address is on the hop to the router, not on the hop from it to the pod
- **The past.** The first control on the page chooses between **Live** and a stretch of the past: the last hour, 6 hours, 24 hours, 3 or 7 days. Every connection is kept by the hour, allowed and denied alike, for as many days as **Settings → Event Retention → Network Topology** says (7 by default and at most, 1 at least). The past differs from the live graph in three ways:
  - A pod that no longer exists is still drawn, dashed and faded, with the address it had. At first only those a connection was refused to or from: every run of a Job leaves a pod of its own, and a week of them is more than a graph can show. **View → Show deleted and completed pods** draws them all, each as itself. A pod that ran to an end and is still there, as a Job's are, is drawn faded with a solid border and the legend calls it **Completed**
  - A pair that was denied at any time in the period is drawn as denied, with the policy that denied it as it was worked out at the time. Finding a refusal nobody was watching for is what looking back is for
  - It is not refreshed on its own, and a connection's detail says when it was last seen

  A connection last seen before the stretch began is not drawn. The counts are kept by the whole hour, so the count of a connection that is drawn includes what it did earlier in the hour the stretch begins in. The history is on Sentinel's data volume: with the default `emptyDir` it is lost when the pod is replaced, so keeping days of it needs a [PersistentVolume](install.md#persistent-storage)
- **Node kinds** — Pod (neutral), Node (blue), Link-local (slate), External IP (amber). Distinct hues so a glance separates workloads from infrastructure from what is outside the cluster. The legend lists only the kinds actually on the canvas. Service ClusterIPs are not drawn: a VIP is an intermediate routing concept, not an endpoint, and under Cilium the destination is already rewritten to the backend pod before the flow is observed
- **Link-local** (`169.254.0.0/16`, `fe80::/10`) is its own kind rather than external. Those addresses are not routable beyond the local link, so one can never be a client from outside — calling them external also made the pod light up as receiving unexplained external traffic, which is a pod's own sidecar plumbing reported as an intrusion. `169.254.169.254` is named **cloud metadata**: reaching it is a known credential-theft path, and an Istio sidecar probes it at startup to detect the platform
- **A pod is drawn under its workload's name**: `nginx`, not `nginx-7f8fbb96d-sskjp`, and each pod is still a node of its own. The detail panel gives the pod's full name and, below it, the **Workload**: its kind and name, followed up the owners from the pod (a ReplicaSet to its Deployment or Argo Rollout, a Job to its CronJob; a StatefulSet, a DaemonSet or a custom resource as the pod names it). A pod nothing owns keeps its own name and has no such row, and so does a pod of the past that no longer exists
- A **quarantined** pod carries a red border and a lock, with the reason in the detail panel
- **Edges** take the colour of what they point at: indigo inside the cluster (pod or node — the node cards already say which), slate to link-local, amber to outside, red dashed for policy-denied. A denial that is still arriving wins over the allowed traffic it rides on, which is what an **L7 denial** always looks like: the connection is permitted and only the request is refused, so Hubble reports both verdicts at once
- Click a red edge for the policy that denied it. Where no policy can be named, it says so rather than inventing one — a default-deny drop has no rule to attribute. On the live graph a denial ends when the policy named for it is deleted and no other governs the pod in its place, within half a minute; a denial that never had a policy to name stays until it ages out, since nothing says its cause is over
- **Aggregated per source/destination pair** with a per-port breakdown in the detail panel, so ephemeral client ports do not fan out into parallel lines
- **Hover focus** — labels appear only on the hovered node's edges and unrelated traffic dims out; hovering an edge makes it glow, and clicking the canvas clears the selection
- **View** gathers the toggles into one panel, with a dot on the trigger when any of them is hiding something: **Hide kube-system** (on), **Hide health probes** (on), **Exposed only**, **Auto refresh**
- **Hide kube-system** keeps one thing of the namespace: a workload's DNS lookups, drawn to the DNS pod they went to. Nothing else of that pod is shown, and a DNS pod that answered only kube-system's own lookups stays hidden. On OpenShift the DNS pods are in `openshift-dns`, which is not hidden at all
- **What a lookup says** depends on where flows come from. The flow agents read DNS off the wire, so every lookup carries **Protocol DNS** and the name asked for. The agent carries the first 30 characters or so of a name and drops the label that does not fit, so a longer one arrives cut short at a dot. A lookup that resolved and begins with a Service that exists is given its end back, since the cluster's domain is known: `web.shop.svc.cluster` is shown as `web.shop.svc.cluster.local`. Any other long name stays as it arrived. Hubble knows a lookup only where Cilium's DNS proxy handled it, and the proxy handles it only for pods that a policy with a DNS rule selects; for any other pod the lookup is a connection to port 53 and nothing more. The **DNS Visibility** template is that policy for every pod, with `enableDefaultDeny.egress: false` so that it allows nothing less than before (Cilium 1.16 or later). Every lookup then goes through the proxy, which costs a little latency
- **Exposure badges** — pods reachable from outside are marked, with each path listed. Every entry point is followed to the pods behind it, not just recorded:

  | Type | Resolved from |
  |---|---|
  | `nodeport` / `loadbalancer` | Service type |
  | `externalip` | `spec.externalIPs`, which is reachable whatever the type says and can sit alongside the others |
  | `ingress` | Ingress rules and default backend, any controller |
  | `gateway` | Gateway API `HTTPRoute` / `GRPCRoute` / `TCPRoute` / `TLSRoute` / `UDPRoute` `backendRefs`, including cross-namespace ones |
| `traefik` | Traefik `IngressRoute` / `IngressRouteTCP` / `IngressRouteUDP` (both API groups), hosts read from the rule matches |
| `contour` | Contour `HTTPProxy`: the virtualhost FQDN, route services and tcpproxy services; delegated child proxies show as `*` |
  | `route` | OpenShift `Route`: the host each router serves it on and the path, how TLS ends, and the Service with its `alternateBackends`. A Route no router has admitted is left out, and one OpenShift made from an Ingress is shown as the Ingress |
  | `istio` | `VirtualService` destinations, met with the hosts and ports its **Gateway** publishes — only where a real Gateway is attached, since `mesh` alone is sidecar traffic and exposes nothing |
  | `hostnetwork` / `hostport` | pod and container spec |

  Each one is shown as the chain of objects between the outside and the pod, rather than a joined-up sentence — the hops name what you would edit to close the path. Every kind reads the same way: the way in, the routes where there are any, the Service, and the workload the pod belongs to. A layer that is not there is left out: `hostnetwork` and `hostport` have no Service, and a pod nothing owns has no workload:

  ```
  GATEWAY
  www.test.com
  HTTPS · 443
  ↓
  Gateway
  envoy-gateway-system/eg
  ↓
  HTTPRoute
  default/backend2-route
  ↓
  Service
  default/svc-backend2:8080
  ↓
  Deployment
  backend2
  ```

  Every entry point resolves through **Service → EndpointSlice → Pod**. EndpointSlice rather than the deprecated Endpoints API, which truncates at 1000 addresses per object — enough to drop pods out of a large Service, in the one place a missing pod reads as "not reachable".

  For Istio, reading the `VirtualService` alone is not enough. Its `hosts: ["*"]` means *every host the attached Gateway serves* — a wildcard relative to the Gateway, not an address — and the hostname and port exist only on the Gateway. The two are met and **the more specific wins**, which is what Istio itself resolves to; a `VirtualService` naming a host its Gateway does not serve is inert in Istio and is not reported as a path at all. A Gateway that cannot be read falls back to the `VirtualService`'s own hosts rather than dropping the row.

  Gateway API and Istio are optional: without the CRDs the lookup is skipped rather than failing.

  Known gaps: controller-specific CRDs beyond Traefik and Contour, such as Emissary `Mapping`, Gloo `VirtualService` and `CiliumEnvoyConfig`. A workload exposed only through one of those carries no badge. A pod receiving external traffic with **no declared exposure path** is flagged red, which catches config drift, a hostPort bypass or an active probe
- **L7 detail** — HTTP method, path and status code on edges where Cilium's proxy is in the path
- Traffic arriving from outside is identified by Cilium's `reserved:world` identity rather than by its address, so a connection SNATed to a node's `cilium_host` still reads as external — labelled **world via `<node>`**, with the detail panel explaining that the address is the node's and how to keep the client's
- **A node Hubble Relay cannot reach is named above the graph.** Relay's stream carries on without it, so the graph would otherwise look complete while what only that node sees is missing. Most often the node's firewall does not let [TCP 4244](install.md#ports-between-the-nodes) through. Relay is asked every 30 seconds; the **Event Sources** page shows how many of the nodes it reaches
- **A pod's connection to outside the cluster is drawn once, from the pod.** The node puts its own address in place of the pod's on the way out, and Hubble reports the packet again with that address. The second sighting is left out; a connection the node itself opens is drawn from the node
- **Traffic between two node addresses is never drawn.** It is Cilium's own plumbing — inter-node health probing and tunnel chatter — and never a workload's traffic. Node-to-pod is always shown, because that is how the outside reaches a workload
- **ICMP error messages do not become edges.** An unreachable or time-exceeded report names the *reporter* as the source, so drawing one states the opposite of what happened: a pod whose metadata lookup went nowhere appeared to be receiving traffic from an unknown address. Echo request and reply are kept — a ping is real traffic, and a ping sweep is worth seeing
- **Kubelet probes** are recognised and hidden by default. Detection needs both the source node *and* a port the pod declares, so the same port reached from anywhere else is ordinary traffic. It covers `httpGet` / `tcpSocket` / `grpc` probes, named ports resolved against the container's own declarations, `postStart` and `preStop` httpGet lifecycle hooks, and **native sidecars** — restartable init containers, which is how Istio injects its proxy on Kubernetes 1.29+, and where its readiness probe on 15021 lives. `kubectl port-forward` arrives from the node too and is deliberately **not** hidden: that is a person reaching into a pod

- **Traffic between two addresses outside the cluster is not drawn**, on a cluster whose flows come from Sentinel's flow agents. An agent watches its node's interfaces, which also carry what other hosts on the same network segment say to each other and their broadcasts. With neither end a pod or a node, it is none of the cluster's
- **A connection nobody answered is not drawn.** A request to a closed port, to a host that is not there, or to anything that does not reply leaves no edge and no port in a connection's detail. No policy refused it, and drawn it reads as a connection that works. With the flow agents, what they report of it is the same as the first packet of a connection a policy then refuses, which is drawn as the denial where it was dropped. That is TCP. UDP has no answer to wait for, so with the flow agents UDP that nobody answered is drawn as allowed, and so is UDP a policy dropped where the agent cannot see the drop: [which networks](install.md#clusters-without-cilium). On Cilium, Hubble reports the request as forwarded; Sentinel keeps it back for up to 15 seconds and draws it when the answer is seen
- A **hostNetwork** pod shares the node's IP with the kubelet, the API server and every other hostNetwork pod there, and a flow carries only that address. Sentinel tells such a pod's traffic from the node's in two ways, and what neither settles stays the node's:
  - What **arrives** at the node on a port one such pod declares is drawn to that pod. A port no pod declares, or more than one does, says nothing
  - What such a pod **sends** is drawn from it where Tetragon saw the pod's process open the connection. For this Sentinel keeps a tracing policy of its own, `sentinel-host-connections`, which reports the TCP connections that pods open from the host network. It is not in the Tracing Policy list and its events are not security events; deleted, it is put back within a minute. A connection opened before Sentinel started is not known until it is opened again, and UDP is not followed

  This is how an ingress router on the host network (OpenShift's, on bare metal) shows up with the traffic from outside landing on it and its connections to the pods behind each route
- Dagre auto-layout, a search that finds a pod by its own name, its workload's or that of a Service that selects it (a ClusterIP one too), and a namespace filter that takes several at once. Auto refresh every 60 seconds, and it can be turned off. The poll is silent — it does not replace the graph with a loading state, and only redraws when it brings something new, so a count ticking up neither blanks the view nor moves the camera

## Vulnerabilities

Lists every running workload with the known vulnerabilities in its images.

**Sentinel does not scan.** [Trivy Operator](https://github.com/aquasecurity/trivy-operator) does, and Sentinel reads the `VulnerabilityReport` resources it writes. The installers set Trivy Operator up; Sentinel runs without it. See [install.md](install.md#vulnerability-scanning).

- **Ordered by what to fix first.** A workload with a critical finding that is also reachable from outside the cluster comes first, then by critical and high counts. "Reachable from outside" is the same exposure detection the Network Topology uses, so the **Exposed** badge here and the exposure badge there always agree
- **One row per workload**, not per report. Trivy Operator files reports under the active ReplicaSet; Sentinel rolls them up to the Deployment, which is the object you would actually edit
- **Not scanned is not clean.** The list is built from the pods that are running, so a workload with no report appears as **Not scanned** with dashes for counts, never as zeros. A workload where only some images have a report is marked **partial**. Trivy Operator scans a workload's pod template, so an old image still running after the template changed stays unscanned
- **A failed scan says why.** When Trivy Operator tried to scan an image and could not, the workload's detail shows **scan failed** beside that image with the reason the operator logged, most often the registry's answer (not found, access denied, rate limited). The operator retries on its own, so the fix is on the registry or credentials side. An image with no reason was never attempted: a sidecar injected at admission, for one, is not in the pod template the operator scans. The reason is read from the operator's log, which Sentinel may read when the operator runs in `sentinel-system`; see [Vulnerability scanning](install.md#vulnerability-scanning) for an operator installed elsewhere
- **A container without a report of its own uses one of the same image.** What a scan finds belongs to the image, wherever it runs. This covers containers of one workload that share an image, where the operator sometimes completes only some of the scans and does not retry until the next day's rescan, and a sidecar injected at admission (a service mesh proxy), which is not in the template the operator scans but is usually scanned where it is declared. The image has to be the same: same repository and tag or digest, and from another workload the same registry. A sidecar image that nothing else in the cluster declares stays **partial**
- **Stale** marks a scan more than 7 days old. Trivy Operator rescans on its own schedule; an old report says nothing about CVEs published since
- **Fixable** counts the findings that name a fixed version, the ones an image upgrade removes
- **Filters**: search by workload, image, or a vulnerability's ID (`CVE-2024-3094` for one, `CVE-2024` for a year of them, four characters at least), which lists the workloads that have it and opens each on that finding; several namespaces at once, severity, and **Show only** Exposed / Fix available / Not fully scanned. The flags combine, so Exposed plus Fix available is a to-do list
- **Expand a row** for each image's own counts and the findings: severity, CVE ID linking to its advisory, package, installed version and fixed version. Worst first, and within a severity the ones with a fix first. 50 are shown until you ask for the rest. If a report cannot be read at that moment (Trivy Operator rewrites it on every rescan) the row says so, instead of showing no findings
- **Refresh** re-reads the cluster. Otherwise the list of workloads is cached for a minute and the scan reports for five, so a scan that has just finished can take up to five minutes to appear
- **Export CSV** writes what is on screen, one line per image
- Init containers are included. Finished pods (completed Jobs) and Trivy Operator's own scan jobs are not. A CronJob's running pods are listed under the CronJob
- When there is nothing to show, the page says why: Trivy Operator was not found, or Sentinel's ClusterRole lacks the rule to read reports (an upgrade from an earlier version needs `deploy/sentinel.yaml` re-applied)

The same results appear in three other places:

- **Network Topology** marks a pod whose own images have critical findings with a red bug in its top-left corner, next to whatever the other corner says about its network state. The detail panel gives the count, and says so when the pod is also reachable from outside the cluster. The mark follows each pod's own image, so a pod still running an old, unscanned image is not marked on the strength of its replacement
- **Dashboard** has a Vulnerabilities card: critical and high totals, how many workloads are both critical and exposed, how many are not fully scanned, and the five workloads to fix first
- **Event Sources** shows Trivy Operator as a source: **Reporting**, **Not detected**, **No reports yet**, **Not permitted** or **Error**, with the number of reports and the time of the newest. It turns **Stale** when no report has been written for 7 days, which with the operator's default daily rescan means it has stopped

### Registry scanning

The Workloads list covers what is running. **Vulnerabilities → Registries** covers what could be: the images sitting in a registry, scanned before anything deploys them.

Trivy Operator only looks at workloads in the cluster, so here Sentinel starts the scans itself, one short-lived Trivy pod per image in `sentinel-system`.

- **Registries**: Harbor, a self-hosted Docker Registry, and quay.io. Each has a URL and optional credentials. The type decides how repositories are listed, so saving or testing a registry asks it what it is and refuses a type that does not match: Docker Hub entered as Harbor, say. Anything that is neither Harbor nor Quay is a Docker Registry. A registry that cannot be reached is not refused on this account
- **A registry with a certificate from your own CA**: paste the contents of the CA's `ca.pem` into **CA certificate** and the registry is verified against it, for listing and for the scans alike. The CA is added to the public ones, not swapped for them, so a scan can still download its vulnerability database. **Skip TLS certificate verification** is the other way in, and checks nothing
- **Filters choose what is scanned**, one per line or separated by commas, as `repository` or `repository:tag` with `*` as a wildcard:
  - `library/*` is every image in the project `library`
  - `team/app` is every tag of one repository
  - `team/app:v1.*` is its v1 tags
  - `library/*:latest` is `latest` wherever a repository has it

  On Harbor and quay.io the project or organisation before the first slash has to be written out, since that is what those registries can list
- **Test filters** lists the registry without scanning and says how many images match, with a sample, before you save
- **Schedule**: each registry is scanned when it is added, again whenever it is edited, and then every 1 to 30 days as you set. **Scan now** starts one at once
- **500 images a scan.** Every image is a pod that downloads the vulnerability database, so a scan stops at 500. When the filters match more, the page says how many were left out; narrow the filters or split them across entries
- **Three scans run at a time**, across all registries, so a large registry takes a while. Results appear as each image finishes, and the previous results stay listed until then
- **A failed scan is not a clean image.** An image whose scan failed shows **Scan failed** with dashes for counts and Trivy's reason when expanded, and is counted separately. A scan that could not list the registry, or whose pods could not run (an image that cannot be pulled), shows **Scan failed** on the registry with the reason, and is tried again within the hour instead of after the whole interval
- **Expand an image** for its findings, in the same layout as the workload list. Search, filter by severity, fix available or scan failed, and export CSV
- **Credentials** are stored in Sentinel's data directory with the other settings and are never sent back to the browser. A scan pod reads them from a Secret that exists only for that pod, as a login for that one registry host, so they are never written into a Job and never offered to the registry Trivy downloads its database from. Changing a registry's URL asks for the password again, so a saved one cannot be redirected to another host
- **Results are kept in the data directory**, so they survive a restart when it is on persistent storage. On the default `emptyDir` a restart clears them and the registries, like every other setting
- A role that views Vulnerabilities can read the results; adding, editing, deleting and starting scans need Manage and are recorded in the Audit Log
- This does not block deployments, and does not yet mark which registry images are running in the cluster

### Refusing vulnerable images

The **Vulnerability Limit** rule on the [Admission Policy](#admission-policy-validatingadmissionpolicy) page keeps an image with too many known vulnerabilities from being deployed. It is made, bound and removed like any other admission policy.

- **The limit** is how many critical vulnerabilities an image may have, how many high ones, or both. An image with more is refused. Several policies may set different limits for different namespaces
- **Count only vulnerabilities with a fix available** leaves out the ones no newer version of the package fixes yet, which whoever built the image can do nothing about. With it on, an image that is refused is one an upgrade would let through
- **Not counted** is a list of vulnerability IDs the limit leaves out: the ones you have looked at and found not to matter to you. An image is then judged by what remains, and the refusal message gives the counts without them. The list belongs to the policy, so two policies may leave out different ones, and it is kept in the cluster with the policy, not in Sentinel. A vulnerability the scan counted three times, once for each package that has it, is taken off three times
- **The binding** chooses where it applies and what happens: Deny refuses the workload, with the image and its counts in the message; Warn admits it and returns a warning. Start with Warn
- **What is checked** is a workload being created or changed (Deployment, StatefulSet, DaemonSet, ReplicaSet, ReplicationController, Job, CronJob), a pod created on its own, and a container added with `kubectl debug`. What the cluster's own controllers create for a workload already admitted is not checked, so a node restart or a reschedule brings back what was running even if its image has gone over the limit since. A controller is recognised by the account making the request (kube-controller-manager, a service account in `kube-system`, a kubelet), not by the object naming an owner, which anyone can write. Changing such a workload's spec is checked, which includes a `kubectl rollout restart`; scaling it, labelling it and deleting it are not
- **Only what has been scanned can be refused.** The counts come from the two places Sentinel has them, the workload reports and the registry scans. An image neither has seen is admitted. To have images checked before their first deployment, add their registry under Registries
- **The Scanned Images rule closes that gap**: bound to a namespace, it refuses every image there Sentinel has no scan result for, clean or not. A workload report only exists once an image is running, so an image new to the cluster has to be scanned from a registry under Registries before its first deployment. The rule refuses nothing until Sentinel has listed every scanned image for it, which it does within seconds of the policy being saved on the Admission Policy page; and it admits everything again, with a line in Sentinel's log, if there are more scanned images than the list can hold
- **`kube-system` and Sentinel's own namespace are never refused**, whatever the binding says, so the cluster's components and the scanner itself are not held back
- **The same image under another name** is covered: `nginx`, `nginx:latest` and `docker.io/library/nginx:latest` are one image. A tag and a digest of the same image are not matched to each other, so a scan of `app:v1` does not stop `app@sha256:...`

A ValidatingAdmissionPolicy cannot look anything up while it decides. Sentinel therefore keeps the counts for every scanned image in an object of its own kind, a `VulnerabilityGate` named `sentinel-vulnerability-gate`, and rewrites it within seconds of a registry scan finishing an image or of a policy being saved on the Admission Policy page, and within two minutes of a workload report changing. The binding passes that object to the policy. Sentinel writes nothing else: the policy and the binding stay as you made them. If Sentinel is down the policy goes on working from the last counts; if the object is removed, the policy admits everything. A refusal is returned to whoever applied the workload; it reaches Admission Events only where the [audit webhook](audit-webhook.md) is set up.

## Events

### Security Events

- Live stream of Tetragon events and Cilium policy denials; persisted across restarts
- **Every hook kind a TracingPolicy can attach to lands here** — kprobes, tracepoints, uprobes and LSM hooks. The trigger point shows in one Function field whichever kind it is (`tcp_connect`, `raw_syscalls/sys_enter`, `/usr/lib/libssl.so:SSL_write`, `file_open`), and the expanded detail names the hook kind. An LSM or kprobe **Override** action — the call forced to return an error — reads as Critical, the same as a Sigkill: both prevented something
- Warning / Critical severity, with content-based deduplication over 30 seconds. The client-side port is collapsed for that comparison, so a pod retrying a denied destination accumulates a count rather than filling the list
- A network denial names the workload that **attempted** the connection, the same way a process or file event names the pod that acted, and carries its containers. All of them are listed when a pod has several: they share one network namespace, so the flow cannot say which opened the connection
- **Only policies that exist are ever named.** A drop Hubble cannot correlate is attributed by asking which of your policies govern that pod in that direction; if none match, no event is recorded rather than one naming nothing
- Expand a row for the triggering file path, connection endpoints, process UID, policy name, drop reason and more
- **Filters** — search by pod, several namespaces at once, and one panel for **Severity** (Warning, Critical) and **Rule** (Process, File, Network, Kernel — the last for kernel functions outside the other three). Every group is multi-select, and nothing ticked in a group means no filter for that group
- **Quarantine this pod** on an expanded row — see [Quarantine](#quarantine). Every event from a contained pod shows a lock and offers no second button
- **Pause / Resume** freezes the view while buffering new events with an unread count
- **Export CSV**
- Default retention: 500 warnings, 300 criticals, 7-day TTL (adjustable in Settings)
- **An event that was received is stored.** Events wait for the list in the order they came, and storing one costs the same whatever the list holds. What waits is at most 16 MiB, tens of thousands of events. Beyond that the oldest waiting Warnings are given up to make room, and a Critical only when nothing but Criticals is waiting
- **When events were lost the page says so**, in one line beside the counts: `Lost since 2026/12/29 10:02:39: 1,922 critical, 12 warning`. It is counted since Sentinel started and is not there when nothing was lost. The server log has one line for a burst of losses, not one for each event. An account limited to some namespaces is told what was lost in those, as it is shown the events of those, and nothing of the rest of the cluster
- **A text without a limit of its own is kept cut.** A binary, its arguments, its parent and a file path are kept up to 4096 bytes each, the other texts up to 1024. A longer one ends in `… [truncated]`
- **A stop keeps what was received.** When Sentinel is stopped or restarted in the ordinary way, the events it had received are stored and written to the data directory before it exits. A process that is killed, or that runs out of memory, loses the events still waiting and up to a second of the list's last changes. **No line says so afterwards**: the count of what was lost is kept in memory and goes with the process. What does say it is the Pod, whose restart count has gone up and whose last state reads `OOMKilled` or `Error` (`kubectl -n sentinel-system get pod`, `describe pod`)

> **Alerts and syslog fire once per event, matching this list.** All three used to
> read the raw event stream and each decide for itself what counted as distinct, so
> a pod retrying a denied connection was one row here, a webhook every cooldown
> period, and a syslog line per attempt. This store is the only arbiter now: it
> publishes an event the first time it records one, and a repeat folded into an
> existing row notifies nobody. The alert cooldown still applies on top, keyed on
> the same identity — it catches repeats spaced further apart than the 30-second
> folding window, and can no longer swallow *different* events from one pod.
>
> **Every event recorded is handed on.** Each alert webhook and each syslog
> destination has a queue of its own, at most 4 MiB, sent in the order the events
> came. A receiver that is slow or away holds up only itself, and never the list.
> When its queue is full the oldest waiting Warnings are given up before any
> Critical; what was given up is counted in the server log, and for a webhook on
> the **Alerts** page as a failed delivery.
>
> **What waits is judged again when its turn comes.** An alert rule or a syslog
> destination that was deleted or disabled sends nothing more of what waited
> for it. One that was changed sends what it would send as it is now: its
> severities, namespaces, policies and event types are asked of each waiting
> event again. What waits goes to the address the destination or the rule has
> then: after a change of a rule's webhook URL nothing more is sent to the old
> one, and what waited for it is sent to the new one in the same order. An
> alert that is sent carries the rule name it was made with.

### Admission Events

- ValidatingAdmissionPolicy violations, with several namespaces selectable at once and one panel for **Severity** and **Source**. **API Server**, the events from the API server's audit log, alone is the default view
- **Critical** for `Deny` (request blocked) and **Warning** for `Audit` (request allowed but recorded)
- Sourced from Kubernetes Warning Events (no setup) or the **kube-apiserver audit webhook** (full coverage, [setup required](audit-webhook.md)). On OpenShift, where the API server cannot be given a webhook, the installers add [audit forwarders](audit-webhook.md#openshift) that read its audit log instead
- **The audit webhook takes nothing without its token.** The installers make one, in a Secret; a post without it is refused and stored nowhere. **Event Sources** says whether the audit log is arriving: **Receiving**, **Stopped**, **Refused** or **Nothing Received**, [with what each means](audit-webhook.md#when-the-audit-log-does-not-arrive). With nothing to list, Admission Events says **No admission events yet**, and while the audit log is not arriving it links to **Event Sources**, for an account that may open that page. On a cluster with several control-plane nodes **Event Sources** lists each API server by itself and shows in red the ones that do not send, [where they can be told apart](audit-webhook.md#each-api-server-by-itself)
- 30-second deduplication, persisted; a refusal and a warning for the same object are kept apart; default retention: 500 warnings, 500 criticals, 30-day TTL (adjustable in Settings)
- Storing an event costs the same whatever the list holds. A policy's message is kept up to 5120 bytes and the other texts up to 1024; a longer one ends in `… [truncated]`
- **When an audit request was not read in full the page says so**, in one line beside the counts: `Not read in full since 2026/12/29 11:28:59: 2 audit requests`. The count is of requests, since what was in the part not read, and how many events, is not known: a request with an event over 4 MiB in it, or one that could not be read to its end as audit events. Only an account of the whole cluster is shown it, the namespace of what was not read being unknown. See [what Sentinel takes](audit-webhook.md#what-sentinel-takes)

## Dashboard

- **A restarted Tetragon agent is read again as soon as it runs, and the time it was not read is shown.** Sentinel watches the agents and connects to a new one when it is running, and to one whose stream ended at once, instead of up to 30 seconds later. A connection that died without being closed, as when a node loses power, is found within about half a minute. What a policy stopped on that node in between is in no list and cannot be filled in. **Event Sources** shows the node's last such period as **Not recorded**, and **Reconnecting** while it lasts; **Security Events** has a row for each period of a second or more, where it happened in time: `w1 · not recorded · 2026/12/29 08:36:02 – 08:36:07 · 5 s`. A period that still lasts is the first row. A node whose agent has never been read has one too. Nodes whose periods begin and end in the same second share a row, as after a restart of Sentinel itself, whose own time away is a period of every node. A row of more than three nodes counts them, and names them when clicked. The rows are not events: they are not counted, do not take room in the retention limits, raise no alert and are not in the CSV export. They are kept for as many days as the events
- **Event Sources**: how many of the cluster's sources are delivering, each kind counted once: Tetragon, the flow stream (Hubble or the flow agents), the API server (its audit log) and Trivy Operator. A flow stream or a Trivy Operator the cluster does not have is not counted. The audit log is counted on every cluster: as delivering while the API server's batches arrive, as not delivering and red when none gets in because they are refused for their token (**API Server refused**) or when batches that were arriving have stopped (**API Server stopped**), or when some API servers send and others do not (**API Server on** and the names of their nodes), and as not delivering without the red, in grey with **No API server events**, when none was sent in the last 24 hours. A post that is refused while batches arrive does not turn the card red. A cluster may leave the audit webhook out on purpose, so that is not a failure, but its Admission Events are not complete and the count says so. Tetragon counts as delivering only when every node's agent is ready and its gRPC stream is connected, and the card names the nodes where it is not. A source that is connected and dropping events is counted as not delivering too, for five minutes after its last loss (below). Hubble is also counted as not delivering while Hubble Relay cannot reach one of the nodes, and the card names it. The losses are: a Tetragon agent whose own counters say it dropped events (the kernel buffer or its queue filled, or Sentinel read too slowly), Hubble when it sends a lost-events notice, and Sentinel itself when more events were waiting for the Security Events list than it holds for it (16 MiB). The **Event Sources** page shows how many were lost on each source since Sentinel started and when the last loss was. A lost event is in no list and cannot be recovered; the count says the lists are incomplete for that node and that time. Tetragon's counters are read from each agent's metrics port (2112, or `TETRAGON_METRICS_PORT`); an agent whose metrics cannot be read shows no count. On a cluster with audit forwarders (OpenShift) they are the audit log: not delivering when a node's forwarder has stopped reporting or has dropped events. Trivy Operator counts as not delivering when its reports cannot be read or none has been written for 7 days. Red when any source is not delivering; a banner appears as well when a stream (Tetragon or the flow stream) has failed, the audit log is refused or has stopped, an API server is not sending its own, or Hubble Relay cannot reach a node. The card opens the **Event Sources** page, which has the detail for each source
- **Vulnerabilities** — critical and high totals from Trivy Operator's reports and the five workloads to fix first. Always shown: without a scanner it says scanning is not enabled, never an empty table that could pass for a clean cluster
- Security and Admission event counts by severity, updating live, plus how many Tracing Policies are in Protect
- Recent Tracing Policy, Admission Policy and Network Policy lists
- **Quarantine** — what is currently contained, with who asked and when. The count turns red when it is not zero, because a contained pod is an incident in progress

## Settings

- The running version is shown at the bottom of the sidebar, so a `kubectl rollout restart` can be confirmed from the UI
- **Users** — local accounts, and accounts from Active Directory and from LDAP (below), with JWT sessions and revocation on logout, roles, session timeout. The default admin must change its password on first login; passwords are at least 8 characters, changing your own requires the current one, and failed logins are rate limited per source IP
- **Roles** — a role grants each part of the product separately, at None, View or Manage: Tracing Policy (with Behavior Discovery), Network Policy (with Network Topology), Admission Policy, each with its own Templates, Quarantine, Events (with Event Sources), Vulnerabilities (with Registries), Notifications (Alerts, Syslog) and System (Users, Roles, Active Directory, Audit Log, Event Retention, Internal Networks, Session Timeout)
  - **Admin** and **Viewer** are built in. Admin manages everything; Viewer views everything except Notifications and System
  - Make others under **Settings → Roles**, for example one that only views Events, or one that manages Network Policy and views Events. A role's name is fixed once made; what it grants can be edited and reaches sessions already open
  - A page the role does not show is absent from the sidebar and its data is refused by the API, not only hidden
  - An account's role is changed from **Users → Access**. A role some account still has, or an Active Directory or LDAP group is mapped to, cannot be deleted, and the last account with the Admin role and the whole cluster cannot be deleted, re-roled or limited
  - Managing System includes giving any account any role
- **Active Directory** — people sign in on the same form with their Active Directory name and password, checked against a domain controller over LDAPS. Nothing is installed beside Sentinel, and no password of theirs is kept. Set it up under **Settings → Active Directory / LDAP**, with **Active Directory** chosen at the top of the page: the server URL (`ldaps://` only), the CA certificate that issued the domain controller's certificate (typed, or fetched with **Get from server**, below), an ordinary account to read the directory with, and the base DN. **Test** tries the settings before they are saved, and with a username shows the groups that account is in and what they would give it. The saved bind password goes to the saved server only: for another host, port, kind of encryption, CA certificate or certificate name it is typed again, on **Test** and on **Save**. A server that does not answer is given up: a connection has 10 seconds to be made, and everything asked for one sign-in or one test has 20
  - *One page for both directories.* **Active Directory** and **LDAP** at the top choose which one's settings are shown, and nothing else: each is switched on, tested and saved by itself, and both can be switched on. What was typed for one stays while the other is shown. The address says which (`/settings/directories/ad`, `/settings/directories/ldap`); without one, the page opens the directory that is switched on, Active Directory when both are or neither is
  - *The certificate can be fetched from the server.* **Get from server**, beside **CA certificate**, connects to the server URL and shows what the server presented: its names, its issuer, when it expires and its SHA-256 fingerprint, then the name connections will be checked against and what would be trusted, with the SHA-256 fingerprint of that certificate too when it is a CA. Compare a fingerprint with what the server's administrator says it is. **Trust** fills in **CA certificate** and **Certificate name**; nothing is saved before **Save**. During the fetch the server is sent a TLS handshake and nothing else: no bind account and no password. It is for accounts that may change the settings, and each fetch is an entry in the Audit Log.
    - *What is trusted*: the CA furthest up the chain the server sent, so that the certificates that CA issues the server later are taken too; when the server sent no CA of its own, the server's own certificate and no other. A server's own certificate that is itself a CA (a self-signed one often is; `openssl req -x509` makes one) is shown and trusted as a CA: certificates it issues are taken too. A certificate that a public CA Sentinel already trusts issued needs neither, and **CA certificate** stays empty.
    - *The connection is checked as before, always*: against that certificate, the name and the dates, at every sign-in and every test. There is no way to switch the check off. When the server later presents a certificate that is not the one trusted, nor issued by it, sign-in through that directory stops and **Test** says that the certificate has changed, with the fingerprint of the new one: look at it and fetch it again. With the server's own certificate trusted that is every time the server gets a new one.
    - *The name*: **Certificate name** is left empty when the certificate carries the server URL's host, and otherwise becomes a name the certificate has: a DNS name with a domain before an address, before a short name, and `localhost` last. The panel shows the name as **Certificate name**, marked with the server URL's host when it is not that host. With an address in the server URL that is expected; with a name in it, the certificate is for another name than the one that was typed, so make sure it is the right server before trusting it.
    - *What cannot be trusted* is shown with the reason and without **Trust**, because no connection would be accepted afterwards: a certificate that has expired or is not valid yet, one with no subject alternative name (a common name alone is not taken for the server's name), one with wildcard names only while the server URL has an address, one that is not for a server. A server that presents no certificate at all (a domain controller without one takes the connection on 636 and ends it) is said to have none.
    - A new CA certificate or certificate name is another server as far as the saved bind password goes: it is typed again
  - *What an AD account may do is set in Sentinel*, in two ways. **For one account:** **Users → + New User → Active Directory**, the logon name, a role (custom roles included) and the whole cluster or some namespaces; the name is looked up in AD, so one AD does not have is refused. **For a group:** under **Group access**, an AD group by name or DN, a role, and **Whole cluster** or **Selected namespaces** with the namespaces ticked, as on the Users page; members of nested groups count. Selected namespaces with none ticked cannot be saved. A namespace a group was given that the cluster no longer has stays listed and ticked until it is unticked. Written as a DN it is that one group and nothing else; written as a name (its CN or its `sAMAccountName`) it is every group of that name under the base DN, so where others may create groups in the domain, write the DN. A mapping no group could match (a DN that is not under the base DN, or a DN that was mistyped) is refused when the settings are saved
  - *In the API a whole-cluster group says so.* In `PUT /api/settings/directory` and `PUT /api/settings/ldap`, and in their `/test`, a mapping without namespaces must carry `"wholeCluster": true`; without it the request is refused with `400`, and so is one that has both. Up to v0.98.0 an empty `namespaces` alone meant the whole cluster, so a script that sets such a group has to add the field. `GET` returns it. The stored files are as before
  - *Which applies:* a role given to the account itself wins over its groups; among groups the first from the top that the account is in; an account with neither is refused, and told that it has not been given access rather than that its password is wrong
  - An AD account is on the **Users** page with an **AD** badge, and **By group** while its role comes from a group. Its access is changed with **Access** like a local account's and reaches a session already open; changing it makes it the account's own, so its groups no longer decide. Deleting it ends its sessions; if a group still lets it in, it is back at its next sign-in with what the group gives
  - *The name* may be typed as `jsmith`, `jsmith@example.com` or `EXAMPLE\jsmith`; the account is always called by its logon name in lower case. Where lower case would make it the name of another entry the directory keeps apart, it is nobody. Whether two entries are the same, accounts or groups, is decided on what the directory returns with only `A` to `Z` taken as their small letters: letters that look alike (`K` and the Kelvin sign, `s` and the long s) are different, and a DN in **Group access** must spell letters outside ASCII as the directory does
  - *Local accounts stay* and are tried first. A name that is a local account's is never tried against AD, and the last local account with the Admin role and the whole cluster cannot be removed, so there is a way in when AD cannot be reached. An AD account's sign-in then fails saying so; it is not called a wrong password
  - *What AD changes* (an account disabled, locked, or taken out of a group) applies at the account's next sign-in, so at the latest when its session ends (**Session Timeout**). To end it sooner, delete the account on the **Users** page. Saving the Active Directory settings makes every AD account sign in again: no session from before the save is good after it (nor to an earlier version of Sentinel the installation is rolled back to), nor is one from before its account was deleted, also when an account of that name is made again. A sign-in that was under way during the save is refused and tried again. Roles given by name are kept through a save; look them over when the settings are pointed at another directory, where a name can be another person
  - Its password is changed in AD, not here. In the **Audit Log** what an AD account did carries the **AD** badge, and its sign-ins, refused ones included, are listed as **Sign in (Active Directory)**. Why AD refused a sign-in (disabled, locked out, expired) is in Sentinel's own log, not shown to the browser
  - *Not included:* signing in without typing a password (Kerberos, AD FS), plain LDAP or StartTLS to a domain controller, more than one domain, and turning certificate checking off
- **LDAP** — the same for a general LDAP directory (OpenLDAP, 389 Directory Server, FreeIPA), beside Active Directory or without it: people sign in on the same form with their name and password there. Set it up under **Settings → Active Directory / LDAP**, with **LDAP** chosen at the top of the page. It is the Active Directory form with what differs between directories added (**Get from server** works over LDAPS and StartTLS alike), and everything said above of an AD account holds for an LDAP one (a role by name on **Users → + New User → LDAP** or by group under **Group access**, the **LDAP** badge, **Sign in (LDAP)** in the Audit Log, sessions ended when the settings are saved)
  - *Encryption* is **LDAPS** (`ldaps://`, port 636) or **StartTLS** (`ldap://`, port 389). The certificate is checked either way and nothing is sent before TLS is up: a server that will not start TLS is not spoken to, and there is no unencrypted LDAP and no switch to turn the check off
  - *Accounts* are found under the base DN by **User name attribute** (`uid` unless changed) among the entries that match **User filter** (`(objectClass=person)` unless changed; narrow it to let only some entries in). The name is the attribute's value in lower case. A name that matches two entries is nobody, and so is an entry with two values of the attribute, or one whose name has a `/` or a `\` in it
  - *Groups* are found in one of three ways. **Members by DN**, the default: groups that list their members' DNs in `member` or `uniqueMember` (`groupOfNames`, `groupOfUniqueNames`, FreeIPA's groups). **Members by name**: `posixGroup`, which lists names in `memberUid`. **memberOf on the account**: the groups the account's own entry lists, where the bind account can read them. An entry is a group only with the object class that goes with the way chosen (`groupOfNames` or `groupOfUniqueNames`; `posixGroup`), and only under **Group base DN** (the base DN when empty); `posixGroup` lists the account's `uid`, whatever the user name attribute is
  - *A group in **Group access** is a DN*, and at a sign-in nothing is matched by name. A name may be typed (the `cn` the group's DN starts with): **Save** looks it up under the group base DN among the groups of the way chosen, and with exactly one group of that name saves that group's DN and shows it in the field. With no such group, or more than one, the save is refused and says which mapping and which groups; so is a DN that is not under the group base DN, and a **Group base DN** the directory does not have. **Test** does the same with what is on the page. A DN is kept as typed and the directory is not asked about it. While LDAP is switched off a name is saved as it is, and looked up when LDAP is switched on. Saving with a name or a group base DN in the settings therefore needs the directory to answer
  - *Nested groups.* By DN, a group in a group counts, to any depth: Sentinel follows the chain itself, reads each group once (so groups that contain each other end it), and refuses an account that turns out to be in more than 1000 groups, or in more than the server will list (OpenLDAP's size limit is 500 unless raised for the bind account), rather than decide on part of them; that reads as a wrong password, with the reason in Sentinel's log and on **Test**. By `memberOf`, what the server lists counts (FreeIPA and 389 Directory Server list nested groups there; OpenLDAP lists the direct ones) and the groups those list are followed the same way. By name (`posixGroup`) there is no nesting
  - *A password that is empty is refused before the directory is asked*, since a directory answers such a bind with success. An account the server has switched off or locked is refused by the server, and reads as a wrong password; **Test** marks an account with `nsAccountLock` as disabled
  - *With both directories switched on* an account is from one of them and stays so. A name Sentinel already has an account for is checked against that account's directory only, however it is typed (`JSmith`, `EXAMPLE\jsmith`), and whether or not the other directory can be reached. `EXAMPLE\name` is Active Directory's way to write a name and no LDAP account's, so a sign-in typed that way is not refused because LDAP cannot be reached. LDAP is still asked whether the name is somebody's there too, and given 10 seconds to answer: when it answers that it is, the name is two people's as below; when it does not answer, the Active Directory account signs in and has the name, and a person of that name in LDAP cannot sign in until an administrator deletes that account on the **Users** page; a name with an `@` can be an LDAP account's and waits for both. Otherwise a name it has no account for is let in only when both directories have answered and exactly one has it: while one of them cannot be reached the sign-in fails saying so (which, during an outage, tells a name that has an account from one that has none), and a name that is an account in both is refused as a wrong password, with the reason in the Audit Log, until an administrator adds the one that is meant on the **Users** page. The other person of that name then cannot sign in. No password is sent to either directory before that is settled, and a session does not pass to an account of the same name from the other directory
  - *Not included:* more than one LDAP directory, several servers tried in turn, an anonymous bind in place of the bind account, SASL, and changing a password from Sentinel
- **Audit Log** — every change made through Sentinel (quarantine, protect mode, policy and user changes, and the rest), with who did it, the target, and whether it succeeded. Recorded by middleware on every admin write, so no action route is missed
  - Each entry says what was changed, field by field, with the value before and after; a secret is never written, only that it was set, changed or removed. A refused or failed attempt is recorded with its reason. Sign-in attempts (success and wrong credentials) are recorded too
    - Nothing of a request's body is read before the request is admitted: the session, the role, the declared length, the account's requests under way and its limit below are all known from the headers. A request refused by any of these is named in its entry by what its URL says. What it would have created is named from its body only when the whole body is 16 KiB or less
  - Every change that succeeded is an entry of its own, on disk before the change is answered. Changes to one thing (one account, one role, one policy, one alert rule, one registry, one setting) are made one at a time, each with its entry written before the next begins; changes to different things do not wait for each other. So for anything changed through Sentinel, the entries about it are in the order the changes took effect, and each entry's value before is the value the previous entry left
    - *Not guaranteed:* a cluster object (a Tracing, Network or Admission Policy, a binding) can also be changed from outside Sentinel, with `kubectl` or by another tool. Such a change has no entry, and the next entry's value before then differs from what the previous entry left. Each entry about a cluster object carries the object's `resourceVersion` after the change, so its place among the cluster's own changes can be established from the API server's audit log. If Sentinel is killed between making a change and writing its entry, the change stands without an entry; it was not answered as done
    - A change waits up to 30 seconds for its turn behind another change to the same thing and is then refused (HTTP 503). When eight changes already wait for that thing, the next is refused at once (HTTP 503). An account with **System → Manage** over the whole cluster is never refused a place among those that wait, and waits ahead of every account that is not one, so it waits for the one change being made and no longer; quarantining and releasing a pod are never refused a place either. **Set all to Monitoring** changes every Tracing Policy, so it waits for each of them and they wait for it. Creating something takes the turn of the name it is created under, so of two creations of one name sent at once the second is told the name is taken. Saving a policy that is no longer there (it was deleted meanwhile) creates it again, and is recorded as the creation it is, with every field. Reading and testing a setting wait for nothing
    - A request waits for a turn only after it has passed every check that costs nothing: the session, the role and namespaces, the size of the body, the form of the request, and the account's limit below. A password change with a wrong current password is refused before it takes a turn, and at most two current passwords are checked at a time
    - One account has at most four changes under way at once, waiting ones included. A fifth is refused at once (HTTP 429) without its body being read. A preview of a policy or a selector counts as one; reading does not. The web interface sends one change at a time
    - The body of a request that changes something is at most 256 KiB, or 2 MiB where it carries a manifest (policies, bindings, templates); a preview's is at most 256 KiB. A longer one is refused by its declared length (HTTP 413) before any of it is read
    - The body of an admitted request has 30 seconds to arrive, 2 minutes where it may carry a manifest, and is then given up (HTTP 408) along with its place among the account's four. When a session ends (its password is set, it signs out, the account is deleted) the requests it was still sending are given up at once
    - Bodies longer than 256 KiB are carried out two at a time for all accounts that do not manage the whole cluster; the next waits up to 30 seconds and is then refused (HTTP 503)
    - Sentinel serves at most 1024 connections at once, and keeps 16 KiB of what each has sent and it has not read. A manifest near 2 MiB therefore takes longer to send over a slow link than it otherwise would. The same goes for what Sentinel has sent and the other side has not read: 32 KiB a connection, so an answer nobody reads costs that and no more, and a large answer (the page's script, 340 KB) takes about ten round trips. A write that the other side does not take within 30 seconds ends the connection; a slow reader that keeps reading is not affected. When all 1024 are open and another arrives, one is closed for it: one whose request was answered and that is still open, else the one that has been idle longest, else one that just had a request, else one that was only just opened, and only last a request of nobody signed in (a sign-in, a page being loaded), the oldest first. So connections that are opened and left idle, or kept busy with small requests, however many, keep nobody out, and the health probes are answered. A request of a signed-in account is never closed for this, nor what the cluster's API server sends with its token; one account has at most 64 requests under way at once, the event streams of its open pages included (two a page), and a further one is refused (HTTP 429) until one is done. Behind an ingress that turns a browser's HTTP/2 into one HTTP/1.1 connection for each request, that is about 32 open pages for one account. The accounts that do not administer the whole cluster (System at manage, no namespace limit) have at most 896 of the 1024 places for their requests under way, all together and their streams included; a further request is refused (HTTP 503, after a second) until one is done, and its connection is the first to be closed when a place is wanted. So the health probes, a sign-in and an administrator get through whatever those accounts have under way, and the administrator can remove them. Event streams have at most 768 of the 1024 places, by all accounts together, so that requests and the health probes get through however many pages are open; a further stream is refused (HTTP 503) and that page is not kept up to date as things happen. An account's open streams end when it is deleted, signs out, has its password set, or has its role or namespaces changed, and when what its role grants is changed, whatever the change; a page that is still signed in opens them again, and gets what the role allows now
    - *Lists.* The lists that grow with the cluster (policies of every kind, workloads, the topology, events, vulnerability reports, a registry's images and findings), and a single policy, which can be as large, are built few at once: an account has one under way at a time, with up to 16 more waiting (a further one is HTTP 429), and a list whose last answer was over 1 MiB is built alone. An account with **System → Manage** over the whole cluster takes its turn ahead of the others and is never refused for waiting. For any other account a list that has not had its turn in 20 seconds is answered HTTP 503 with `Retry-After`; the pages ask again twice before they show it, and then show what Sentinel said. So one account that asks for a large list many times at once costs the memory of one, and the pages of that account load one list after another
    - *For scripts:* a request that changes something can be answered 429 (a fifth at once for the account, or a limit below), 503 (eight already wait for the same thing, or its turn did not come in 30 seconds), 408 or 413, each with the reason in `error`. The refusals for number are immediate; try again after a short wait. A refused request with a long body is not read, and its connection is closed after the answer: a client still sending may see the connection reset instead of the status
    - *Signing in.* A password is checked for one address at a time, and for all addresses three at a time: one for the addresses an account with **System → Manage** has signed in from since Sentinel started, one for the addresses any other account has signed in from, one for every other address. At most 16 wait for each of the first two and 128 for the third, some ten seconds of checks; a further sign-in is answered at once, HTTP 503 with `Retry-After`, and a second one from an address that has one under way HTTP 429. Neither is checked, counted as a failed sign-in in the Audit Log, written to it, or counted among the address's 5 sign-ins a minute, so trying again is not held against whoever was told to. So sign-ins from many addresses at once, with wrong passwords, cost three checks at a time at most and do not hold up the health probes or anyone signed in; an administrator signing in from an address they have used before waits for one check. From an address that is new, a sign-in during such a flood waits its turn behind it, ten seconds at most, when the flood comes over fewer than 128 connections; over more it is told Sentinel is busy, and gets in by trying again, between them, only by chance. The addresses are remembered for each account, its last 8, in memory (after a restart every address is new). An account that signs in from many addresses forgets its own earlier ones and nobody else's, and when more than 4096 accounts have signed in, room is made by one that does not manage the system. The limit of 5 failed sign-ins a minute for an address is as before
  - Only refusals and failures are ever counted together: the same refusal repeated within a minute is one entry with a count, and past 30 different refusals a minute for an account (120 failed sign-ins a minute from all addresses) one summary entry lists the accounts tried, how often, and from how many addresses. A request refused before it did anything is such a refusal whatever it asked for, a Test included. A Test that connected out and then failed is an entry each time, and counts toward the account's limit below
  - What is withheld from a policy or a setting, and shown as `(withheld)` or as **secret set / changed / removed**. A field whose value was withheld on both sides still shows as changed
    - *By position:* every field of Sentinel's own settings that holds a credential (passwords, a webhook URL beyond its host); in a manifest, the value under a key named like a credential (`password`, `token`, `secret`, `apiKey`, `authorization`...) unless it is a switch or a reference to a Secret by name, the values of `env[].value`, of HTTP header matches and headers, and the contents of `data`, `stringData` and `binaryData`
    - *By shape, wherever it is written:* a private key (PEM, the same in base64, SSH2, PuTTY); the account in a URL, the path of a webhook URL, and any query value that is not an ordinary word; `account:password@host`; tokens of known makes (GitHub, GitLab, Slack, AWS, JWT, `sk-`) and runs of 32 or more mixed letters and digits; the token after `Bearer` or `Basic` when it is 8 characters or more and not a word; the whole value of an `Authorization`, `Cookie`, `Set-Cookie` or `X-…-Key/Token/Auth/Secret` header; the value after `-u account:`, and after `-p` in an `sshpass` or `login` command; the value beside a credential's name written as `name=value`, `name = value`, `name := value`, `name => value`, `"name": "value"`, `'name': 'value'`, `--name value` or, alone on its line, `name: value`
    - Under a password's name (`password`, `passwd`, `passphrase`, `passcode`, `pwd`, `pw`) the value is withheld whatever it looks like, except words that say there is none (`true`, `none`, `required`, `$(VAR)`...). `pwd` is such a name, so the directory in `PWD=/home/app` is withheld too. Under any other credential's name (`token`, `secret`, `key`, `auth`, `session`, `access`, `pin`...) a value that reads as an ordinary word is kept: `--anonymous-auth=false`, `auth: none`, `session=sticky`, `--user 0:0`, `secret=regcred`
    - *Kept as written:* names, labels, selectors, image references, command-line switches, mail addresses, URL paths (other than a webhook's) and CEL expressions
    - *Can still be recorded,* because it has no shape to go by: a secret in a sentence (`password is X`, `token X`); a passphrase of several words written without quotes after `password:` (its first word at most is withheld); a password that is a lower-case word under a name other than a password's (`token=hunter`, `curl -u bob:hunter`); a short secret under a neutral name (an annotation value, a literal in a CEL expression, an argument a Tracing Policy matches); a hex or UUID key (kept so that digests stay readable); `code=X`; a `Bearer` token under 8 characters; `mysql -pX`, `AUTH X`, `htpasswd … X`; a secret that is a path, a host name or `account:word@mail.host`; a name written with look-alike letters, percent-encoding or HTML entities. Do not type secrets into free-text fields of a policy
  - **System → View** reads the whole log, and with it the content of every policy that was changed, whatever the role's other permissions
  - Append-only: Sentinel does not delete an entry to make room, and keeps the log for ever unless a retention period is set (below). The log is one file a day under `audit/` in the data directory, read a page at a time, with search, filters and a CSV export of what the filter shows. The page shows how much the log takes and how much of the volume is free, and how many lines on file it had to skip as unreadable. One account runs one export at a time (four in all, one of them kept for accounts with System → Manage, as are four of the sixteen places for reading the list), and an export nobody is reading is dropped after 30 seconds. When no place is free, **Export CSV** says so instead of downloading
  - **Retention.** **Settings → Event Retention → Audit Log** takes a number of days, 180 or more; left empty, the log is kept for ever, which is how it starts. It is changed by **System → Manage** only, and the change is an entry with the period before and after. Whole days are removed, never part of one: a day goes once it is older than the period, within the hour and at once when the period is shortened. Each removal is an entry, **Days removed, older than the retention period**, by `(Sentinel)`, with the days, the number of files and the number of entries they held, the period, the account that set it, and any syslog destination that had not been sent those days. The setting is saved, and the entry written, before the first day is removed, and nothing is removed while the saved setting is for ever. If Sentinel is stopped in the middle of a removal it finishes it when it starts, with an entry **Removal of days finished after a restart**. The setting can be changed while the data volume is full, where other changes are refused: it is how room is made. Entries taken over from a version before v0.96.0 are one file and go when the day they were taken over is older than the period
  - **Quarantine.** A **Quarantine pod** entry lists what was put on the pod (the label, who and when) with the value before, which is empty unless the pod was already quarantined. The first quarantine on a cluster also creates the cluster-wide policy `sentinel-quarantine`; that is the row `policy` of the same entry, from nothing to the policy's kind and name. A **Release pod** entry lists the same fields going back to nothing
  - What one account's changes add to the log is at most 8 MiB at once and 512 KiB a minute after that, however many requests it sends side by side: room for an entry (up to 128 KiB) is set aside before the change is made, and a change for which there is not that much room left is refused (HTTP 429) until a few minutes have passed. Ordinary work is far below this. A Test that connected out counts as a change. Refusals are not counted against it; they are limited as described above
  - What all accounts' changes together add is at most 24 MiB at once and 1.5 MiB a minute after that, however many accounts there are; the changes of two accounts cannot reach it. When it is reached every account's changes are refused (HTTP 429) for a few minutes; the Audit Log page shows a warning, and the log has an entry **Changes refused, too much written** that names the accounts that wrote the most
  - Never refused for either limit, and written on top of them: quarantining and releasing a pod, and signing in and out
  - An account with **System → Manage** over the whole cluster can delete a user, set a user's role and set a user's password when all accounts together have reached their limit, to stop an account that is misused. Three of these are never refused for the log's sake, whatever has been written and by whom: deleting a user; giving a user a role that manages nothing when its role managed something; and setting a user's password. Deleting is done once; the role is taken once, and again after the account has been given a managing role; the password is set once after each time the account signs in. Everything else these do (giving a role that manages something, changing between roles that manage nothing, setting the password of an account that has not signed in since it was made or since its password was last set) has a limit of its own, shared by all such accounts however many there are: 8 MiB at once and 512 KiB a minute after that, on top of the limit of all accounts (the account's own limit applies too). When that is reached they are refused (HTTP 429) for a few minutes, the Audit Log page shows a warning, and the log has an entry **Changes refused, too much written**. All are recorded like any change, and refused like any when the data volume is full
  - So the most the log grows by, whoever writes and however many accounts they make: 32 MiB at once and 2 MiB a minute (120 MiB an hour), plus quarantines, releases and sign-ins, and plus the three that are never refused, of which there are at most two for each account created (its role taken, and its deletion) and one for each managing role given and each sign-in
  - When the data volume is full or read-only, changes are refused (HTTP 507) until space is freed, so that nothing is done without its entry. Signing in, reading, quarantining and releasing a pod, changing a retention setting, deleting a registry and clearing Behavior Discovery results stay allowed. With the default `emptyDir` the log is lost when the pod is replaced and shares the node's disk: keeping it needs a [PersistentVolume](install.md#persistent-storage)
- **Access by namespace** — an account can be limited to some namespaces, when it is created or later (**Users → Access**; the change reaches a session already open). Its role still applies inside them: a limited account creates and edits there what its role manages, and reads what its role views. Notifications and System are the cluster's and stay out of reach of a limited account whatever its role.
  - *Sees and manages, in its namespaces only:* namespaced Tracing Policies and Network Policies, Behavior Discovery, Security Events, Admission Events, Vulnerabilities (Workloads), Quarantine
  - *Sees whole:* the Network Topology, since a connection has two ends and the far one is seldom its own. Quarantine from the topology still works on its own pods only
  - *Does not see:* cluster-wide Tracing Policies and Network Policies, the cluster's Admission Policies, Registries, Event Sources, the switch that sets all policies to Monitoring, the Audit Log and all of Settings. An event caused by a cluster-wide policy on one of its pods is shown, with the policy's name
  - *Admission Policy:* a limited Admin makes policies and bindings for its own namespaces, and sees those only. Kubernetes has no namespaced admission policy, so Sentinel marks each one with the namespaces it is for (`sentinel.io/namespaces`) and holds it to them:
    - the policy matches namespaced resources only (`scope: Namespaced` is set on every rule), because a binding's namespace selector does not keep a policy off nodes, cluster roles or namespaces themselves
    - the binding must be **Only these namespaces**, among the account's own and those its policy is for. All namespaces, All except, and selecting by any other label are refused
    - it can bind only policies marked for its namespaces, not the cluster's, and cannot change or delete a binding the cluster's Admin made for its namespace
    - parameters are refused, except the scan counts the vulnerability rules read
    - a policy is not created under a name some binding already refers to
    - a policy made this way stays marked when an Admin of the whole cluster edits it. Limited accounts of the same namespaces share it; one with fewer namespaces than the policy is marked for does not see it
  - *Templates:* read, and used to make policies; adding, editing and deleting them is for an Admin of the whole cluster, since they are shared by everyone
  - An Admin of some namespaces cannot manage accounts or reset another account's password. An account cannot limit itself, so one that manages the others always remains
  - It is enforced by the server on every request and event stream, not by hiding pages. It is a division of work inside a team, not isolation between tenants: the topology shows the names of every namespace and workload
- **Internal Networks** — the address ranges outside the cluster that are the organisation's own, as names and CIDRs (a single address is taken as a range of one; at most 200; the same range twice, or a range of every address, is refused). Used by the [Network Topology](#network-topology)
- **Event Retention** — Security Events (warning and critical caps, TTL 1–90 days) and Admission Events (warning and critical caps, TTL 1–365 days), how many days of Network Topology history are kept (1–7), and the Audit Log's retention period (180 days or more, or for ever; see [Audit Log](#settings)). The four are on one page with one **Save**, which sends only what was changed. If one of them is refused the others are still saved: the page says which were saved and which were not, the refused one keeps what was typed with the reason beside it, and **Save** again sends only that one. Nothing can be typed while a save is on its way. After a request that fails or is not answered, the page reads that setting again before it says what is stored: a change the server did apply is shown as saved, and if the server cannot be reached at all the card says **Not confirmed** and **Save** stays until it answers
  - **Each severity has its own number**, for Security Events and for Admission Events alike: up to 5000 warnings and 2000 criticals of Security Events, up to 5000 of each of Admission Events, where a refusal (`Deny`) is critical and a violation let through (`Audit`) is a warning. A severity that is full drops its own oldest event for each new one and never one of the other, so a flood of warnings does not push a refusal out. Lowering a number removes the oldest events of that severity at once, and the change is an entry in the Audit Log with each number before and after
  - **Admission Events had one number up to v0.98.0.** After the upgrade both severities have the number that was set, so nothing that was kept is removed and nothing needs to be done; with both full the list is twice as long as before (at 5000 of each and ordinary messages, about 8 MiB on the data volume and some tens of MiB of memory). The API takes the old `maxEvents` as both numbers. The file still carries one number, the two together, for a version before the change: after a downgrade it keeps every event, and on the way back up both severities get that sum (at most 5000 each)
- **Alerts** — push Security and Admission events to a Slack incoming webhook, with filters and cooldown. The payload is Slack-formatted: Discord accepts it when `/slack` is appended to the Discord webhook URL, while Microsoft Teams is not supported (it expects its own card format). Deliveries are paced per webhook (about one per second) and retried on HTTP 429 honouring `Retry-After`, so a burst of events does not trip the provider's rate limit or silently drop alerts. Each webhook has its own queue, so one that does not answer holds up no other; a burst of thousands reaches the receiver at that pace, the last of it later by as many seconds
- **Syslog** — forward events to a rsyslog/syslog server over UDP or TCP. Each destination chooses what it takes: Security Events, Admission Events, the Audit Log, or any of them together. Severity, namespaces and policies filter the events; the Audit Log is sent whole. Events go to each destination in the order they came, from a queue of its own
  - **The Audit Log as syslog.** One message per entry, RFC 5424, app-name `sentinel-audit`, the timestamp the entry's own, facility `local0`, severity `notice`, or `warning` for an attempt that was refused or failed. The message is the entry as the log holds it, as one JSON object: the same fields as the page and the CSV, the changed fields with before and after included, and what the log withheld is withheld here, since it was never written. `id` is the entry's id in the log. (Security and Admission Events keep the form they had, RFC 3164 with tag `sentinel`.)
  - **Each entry until the receiver has read it, in the log's order.** Sentinel sends from the log's files, and keeps for each destination the place it has sent up to, in `audit-forward.json` on the data volume. After an outage of the receiver, or a restart or crash of Sentinel, sending goes on from that place. Syslog has no acknowledgement, so over TCP Sentinel sends the entries a batch to a connection (up to 256 KiB), closes its side, and waits for the receiver to close in answer, which a syslog server does when it has read to the end. Only then does the batch count. If the receiver resets the connection, closes it early, does not answer within five minutes, or is not there, the whole batch is sent again on a new connection. So a receiver that stopped reading and was restarted, and one that vanished without closing (power off, a dropped route) and was replaced, are sent everything they had not read. An entry can therefore arrive more than once, with the same `id`: remove duplicates by `id`
    - **This holds only when Sentinel's TCP connection ends at the syslog receiver itself**: the receiver's own address, or a path that passes the connection through at layer 4 and carries its close from end to end (a NodePort or Service, a router, a firewall, a load balancer that only forwards packets). **Through a proxy or load balancer that ends the connection and opens one of its own to the receiver (HAProxy in `mode tcp`, nginx `stream`) nothing is guaranteed and nothing is shown.** The proxy reads the batch and closes in answer whether the receiver behind it is running, stopped or stuck, so the batch counts, the entries are lost, and the destination is not shown as behind. Measured with a receiver that was down for 25 seconds behind HAProxy: 42 of 43 entries lost; with one that had stopped reading behind nginx `stream`: 41 of 43. Sentinel cannot tell such a proxy from a receiver, so it cannot warn of it. Where no entry may be missed, point the destination at the receiver itself
    - What can still be lost over TCP to the receiver itself: an entry the receiving program had read from the connection and had not yet stored when it stopped (rsyslog keeps what it has read in a memory queue unless a disk-assisted queue is configured). Plain syslog cannot close this, nor the case of the proxy; only a protocol that acknowledges each message can. RELP is such a protocol; Sentinel does not speak it yet
    - A receiver that never closes a connection when the sender does is never counted as having taken anything, and shows as behind
    - Over UDP nothing tells whether a message arrived: use TCP where no entry may be missed
  - **A destination that stays down** is tried again after 1 second, then 2, up to every 30. Nothing is queued for it, in memory or on disk: the log is the queue, and the destination costs its place, a few bytes. When it is back it gets everything from its place on, however long it was away. The one bound is the retention period: days removed before they were sent are passed over, and sending goes on with the oldest day still kept. The entry of that removal names the destination. Meanwhile the Syslog page shows **Audit Log behind since** and the time of the oldest entry the destination has not taken, with the error on hover. A line of the log's files that is not an entry (a hand, or a volume that filled mid-line) does not stop the sending: it is passed over, with an entry **Line passed over, not an entry** that says where
  - **A new destination starts from now.** Switching the Audit Log on for a destination sends the entries written from then on, the entry of that change first, not the log so far. Entries taken over from a version before v0.96.0 are not sent
  - **What a destination misses.** Disabled, it is first sent the entry that says so, keeps its place, and is sent everything it missed when it is enabled: nothing. With the Audit Log unticked, or deleted, it is sent the entry of that change as its last (Sentinel tries for 30 seconds) and nothing after; ticked again it starts from then, so it misses what was written between. Both changes are entries in the Audit Log
  - **Who may send the Audit Log on.** Creating, changing or deleting a destination that takes the Audit Log, and ticking Audit Log on one that does not, needs **System → View**, which reading the Audit Log needs, as well as **Notifications → Manage**. Without it the request is refused (HTTP 403) and the refusal recorded
  - **Message size.** Over TCP an entry is always sent whole, one line ending in a line feed. An entry is at most 128 KiB, so set the receiver's maximum message size to that or more (rsyslog: `$MaxMessageSize 128k`, before the input is loaded; its default of 8k cuts longer entries). Over UDP a message is one datagram of at most 2048 bytes (RFC 5426). An entry that is longer is cut to fit and marked `"truncated":true`: first the object before and after as a whole, then the changed fields from the end, half at a time (`changesOmitted` says how many), then the reason and the target. The log has the whole entry under the same `id`
  - Entries of a day reach the destination up to two minutes late just after midnight UTC, while the day before is closed
- **What was not delivered.** A rule or syslog config whose messages did not reach their destination since Sentinel started shows how many, as **N not delivered**, with the last error and its time on hover: a webhook that answered an error or could not be reached, a syslog server that refused the connection, or more alerts than could be sent. Red while the last one sent failed too, amber once one has got through since. Over UDP a syslog server that is not there is not noticed: nothing answers either way

## Things worth knowing before you enforce

Each of these is a real way to cause an outage or to think you are protected when you are not.

- **A whitelist blocks more than it names.** In Cilium an allow section switches the selected endpoint to default-deny for that direction. A policy permitting `app=frontend` on ingress also drops **kubelet's liveness and readiness probes**, which come from the node and match no pod label, and Cilium's own health checks. Add rules for the `host` and `health` entities alongside the one you wanted:

  | Rule | Peer | Why |
  |---|---|---|
  | 1 | Labels `app=frontend` | what you wanted |
  | 2 | Entity `host` | kubelet probes |
  | 3 | Entity `health` | Cilium health checks |

- **Deny rules are L3/L4 only.** Cilium rejects an HTTP rule inside `ingressDeny`/`egressDeny`, which is why the form disables the L7 fields under Blacklist. "Deny POST /admin" has to be expressed as a whitelist of what *is* allowed
- **A drop is not always attributable.** Default-deny drops are caused by the *absence* of an allow rule, so Hubble has no rule to report. Sentinel resolves those by asking which of your policies govern the pod in that direction, and stays silent when none do — the Policy column never shows something that is not in the cluster
- **Image Lockdown allows everything the image has, by path.** A shell or `curl` that ships in the image may be run by whoever gets into the application; only what was added afterwards is stopped. And the list is paths: a file of the image that is overwritten in place and run again is still on it, a script handed to an interpreter the image has (`sh x.sh`, `python x.py`) is the interpreter running, and so is a new binary run through the image's own loader. A read-only root filesystem closes the first; nothing here closes the other two
- **Image Lockdown and `kubectl exec`.** In Protect, nothing can be run in the container from outside, including by you: set the policy to Monitoring to debug. Where the workload has exec probes or lifecycle hooks, shares a process namespace or uses the host's, commands from outside are left alone, because the kubelet's own arrive the same way; only the file list applies, and the confirmation says so
- **Image Lockdown during a rollout.** A new image's files can only be read once a container of it runs, which Sentinel checks every 15 seconds. Until then a file that is new in that image is treated as not belonging. Between versions of the same image most paths are the same and nothing happens. **When the new image starts with a file the old one did not have, a lock in Protect stops the new container as it starts, it never runs, its files are never read, and the workload stays down until someone acts.** The Tracing Policy list marks that lock **New image blocked, set to Monitoring**: set it to Monitoring, the container starts on the kubelet's next retry (after several failed starts that can be a few minutes away), the list is read again within 15 seconds, and you set it back to Protect. Better, set the lock to Monitoring before a rollout that changes the image that much. **Sentinel does not take a lock out of Protect on its own.** It could tell that a new image is being stopped, and letting it through unasked would be a way to switch a lock off: anyone allowed to create a pod carrying the workload's labels could do it with an image of their choosing, with no right to touch the policy. Taking protection away is left to the administrator
- **Image Lockdown and a container's first seconds.** Tetragon applies a policy to a container a moment after it starts. In the lab the first loop of a new pod, about three seconds in, still ran a file it had just written, and the next one did not
- **Image Lockdown leaves out volumes and init containers.** Only the image's own filesystem is listed, so a script mounted from a ConfigMap and run directly is stopped. Init containers that run once and exit are not covered at all. A sidecar written as an init container with `restartPolicy: Always` stays running and is covered like any other container, and so is a container a webhook adds to the pod
- **A cluster holds 127 Tracing Policies.** Tetragon's limit, counted over every policy of every kind. The one past it is marked **Not active**. It stays that way after room is made: delete it and create it again
- **Set all to Monitoring is a switch on live enforcement.** It stops every Tracing Policy killing anything. The change is recorded in the Audit Log, like every other admin action
- **Tetragon cannot see pre-SNAT inbound addresses.** Its `tcp_connect` kprobe fires after the kernel has rewritten the source, which is why network observation is Cilium's job here and the network templates were removed from Tracing Policy
