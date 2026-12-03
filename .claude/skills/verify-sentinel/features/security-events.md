# Security Events

A live table of what the policies caught: a process, file or network action, the pod and container it happened in, the policy responsible and how severe it is. Rows arrive as they happen, without a reload.

## Sub-features

- `ev-list` shows an event for an action a tracing policy watches.
- `ev-live` adds a row for a new action while the page is open.
- `ev-search` narrows the table by pod name.
- `ev-deny` shows a connection a network policy dropped.

## How to get to it (user POV)

- Sidebar, **Security Events**: `/security/events`.
- A policy name elsewhere in the product does not link here; the page is reached from the sidebar.

## Driving it with Playwright and kubectl

Preconditions:

- Baseline.
- A tracing policy that watches process execution governs `verify-ws`. Check with `python3 scripts/api.py GET /api/policies`. If there is none, apply one and wait for it:

```sh
. scripts/target.sh
t_apply <<'YAML'
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: verify-exec
spec:
  kprobes:
    - call: security_bprm_check
      syscall: false
      args:
        - index: 0
          type: string
          resolve: filename
      selectors:
        - matchNamespaces:
            - namespace: Pid
              operator: NotIn
              values:
                - host_ns
YAML
```

- **ev-list: cause an event.** `t_kubectl "-n verify-ws exec client -- cat /etc/hostname"` prints `client`.
- **ev-list: see it.** `await page.goto(URL + '/security/events'); await page.getByPlaceholder('Search pod name...').fill('client');`. Within ten seconds a row reads `Process Rule`, `cat`, `verify-ws`, `client / client` and the policy's name. The badge beside the heading reads `Live`.
- **ev-list: the API agrees.** `python3 scripts/api.py GET '/api/security-events?limit=100'` holds an entry with `namespace: verify-ws`, `pod: client`, `binary: /bin/cat`.
- **ev-live.** With the page open and filtered to `client`, run `t_kubectl "-n verify-ws exec client -- ls /"`. A row for `ls` appears with no reload: `await page.locator('tbody tr', { hasText: 'ls' }).first().waitFor()`.
- **ev-search.** Clear the box and fill `other`. Rows for `client` leave the table.
- **ev-deny.** Run `np-events` in [network-policy.md](network-policy.md). The row's **Policy** column names the network policy.
- **Proof.** Screenshot the table with the row and the `Live` badge, `security-events.<sub-feature>.png`, and save the matching API entry as `.json`.

## Gotchas

- The verify instance starts with no events. It only shows what happened after it started.
- It receives Tetragon events only because `launch.sh` adds the NetworkPolicy `tetragon-grpc-verify`. If `doctor.sh` fails that line, no process or file event will ever arrive, and an empty table proves nothing.
- Repeats of one action within a short window fold into one row whose count rises. Assert on the row, not on the number of rows.
- `kubectl exec` runs through the container runtime. A file rule that covers `/etc/passwd` in Protect mode kills the runtime's own read of it, so every `exec` into that pod fails. That is the rule working, not a broken pod.
- A tracing policy a run adds is cluster-wide: name it `verify-<something>` so `cleanup.sh` removes it.
- The API returns a bare JSON array.
