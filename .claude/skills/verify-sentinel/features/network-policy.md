# Network Policy

One list holds Cilium policies (`CiliumNetworkPolicy`, `CiliumClusterwideNetworkPolicy`) and Kubernetes `NetworkPolicy`, told apart by the **Kind** column. A policy is made in a form, which differs by kind, or from YAML. A policy the form made reopens in the form; any other opens in the YAML editor.

## Sub-features

- `np-list` lists both kinds with Kind (`Cilium` or `Native`), Scope, Applies to, Rules and Default Deny.
- `np-kind-filter` narrows the list to one kind with the select right of the namespace filter (`All kinds`, `Cilium`, `Native`).
- `np-create` makes a Kubernetes policy in the form and the cluster enforces it.
- `np-deny-all` makes a namespace-wide default deny: no label, a direction set to Deny all.
- `np-edit` reopens a form-made policy in the form and saves a change.
- `np-yaml-fallback` opens a policy the form did not make in the YAML editor.
- `np-same-name` keeps a Cilium and a Kubernetes policy of one name in one namespace apart.
- `np-delete` deletes from the list.
- `np-events` turns a dropped connection into a Security Event naming the policy.
- `cnp-create` makes a Cilium policy in the form (Mode, Entity, FQDN, L7 HTTP).

## How to get to it (user POV)

- Sidebar, **Policies**, **Network Policy**: `/policies/network`.
- **+ New Policy** on that page: `/policies/network/new`. The first field, **Kind**, chooses the form.
- **+ New YAML**: `/policies/network/new?mode=yaml`.
- **Edit** on a row: `/policies/network/<name>/edit?kind=<cilium|kubernetes>&scope=<namespace|cluster>&namespace=<ns>`.

## Driving it with Playwright and kubectl

Preconditions:

- Baseline. No network policy in `verify-ws`: `t_kubectl "-n verify-ws get networkpolicy,cnp"` lists nothing.
- The cluster's CNI enforces NetworkPolicy. `np-events` and `cnp-create` need Cilium with Hubble.

`pick` is the helper from `SKILL.md`. `tb` is `page.getByRole('textbox')`.

- **np-create: open the form.** `await page.goto(URL + '/policies/network/new'); await page.getByText('Generated YAML').waitFor();` then `await pick(page.getByRole('combobox').first(), 'Native');`. The badge beside **Generated YAML** reads `NetworkPolicy`, and each direction shows a select reading `Unrestricted`.
- **np-create: fill it.** Name `tb.nth(0).fill('np-create')`. Namespace `pick(page.getByRole('combobox').nth(1), 'verify-ws')`. Applies to `tb.nth(1).fill('app'); tb.nth(2).fill('web')`. Ingress rule: `page.getByRole('button', { name: '+ Add rule' }).first().click()`, then `tb.nth(3).fill('app'); tb.nth(4).fill('client')`, then `page.getByRole('button', { name: '+ Add port' }).click(); tb.nth(5).fill('80')`. The line `Selects 1 pod in verify-ws: web` appears, and the YAML pane (`page.locator('pre')`) shows `policyTypes` with `Ingress` only.
- **np-create: apply.** `page.getByRole('button', { name: 'Apply' }).click()`, then `page.locator('tbody tr', { hasText: 'np-create' }).waitFor()`. The row reads `np-create | Native | verify-ws | app=web | in 1 | Ingress | admin`.
- **np-create: the cluster.** `t_kubectl "-n verify-ws get networkpolicy np-create -o jsonpath='{.metadata.annotations}{.spec}'"` shows `sentinel.io/builder` and `sentinel.io/created-by: admin`. `sh scripts/reach.sh client 80` prints `OK`; `sh scripts/reach.sh other 80` prints `BLOCKED`.
- **np-kind-filter.** On the list, `pick(page.getByRole('combobox').filter({ hasText: 'All kinds' }), 'Native')`. Every row's Kind reads `Native` and `sentinel-quarantine` is gone. Pick `Cilium`: only Cilium rows remain. Pick `All kinds`: both return.
- **np-deny-all.** Open the form as above, Kind `Native`, Name `np-deny`, Namespace `verify-ws`, leave Applies to empty. For each direction: `pick(page.getByRole('combobox').filter({ hasText: 'Unrestricted' }).first(), 'Deny all')`. The line `No labels: selects every pod in verify-ws, currently 3.` appears and the YAML shows `podSelector: {}` with both `policyTypes`. Apply. The row reads `all pods` under Applies to and `Ingress + Egress` under Default Deny. `reach.sh client 80` prints `BLOCKED`.
- **np-edit.** On the list, `page.locator('tbody tr', { hasText: 'np-create' }).getByRole('button', { name: 'Edit' }).click()`. The heading is `Edit np-create`, the Kind select is disabled, and the textboxes hold `np-create, app, web, app, client, 80`. Add an egress rule with the last `+ Add rule`, fill the last two textboxes with `k8s-app` and `kube-dns`, `pick(page.getByRole('combobox').filter({ hasText: 'Select a namespace' }).last(), 'kube-system')`, add a port `53` and pick `UDP` in the last protocol select. Apply. The row's Rules read `in 1 · out 1`, and the object's `egress[0].to[0]` holds both `namespaceSelector` and `podSelector`.
- **np-yaml-fallback.** Make a policy the form did not write: `printf 'apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np-hand\n  namespace: verify-ws\nspec:\n  podSelector: {}\n  policyTypes:\n    - Ingress\n' | t_apply`. Refresh the list; its Created By reads `k8s-apply`. **Edit** on it shows the heading `Edit np-hand` and no `Generated YAML` pane: `await page.getByText('Generated YAML').count()` is `0`.
- **np-same-name.** `python3 scripts/api.py POST /api/cnp '{"rawYaml":"apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: np-create\n  namespace: verify-ws\nspec:\n  endpointSelector:\n    matchLabels:\n      app: nobody\n  ingress:\n    - fromEndpoints:\n        - matchLabels:\n            app: x\n"}'` exits 0. The list shows two `np-create` rows, one `Cilium` and one `Native`. Sending that Cilium manifest as an edit of the Kubernetes one, `python3 scripts/api.py PUT '/api/cnp/np-create?namespace=verify-ws&scope=namespace&kind=kubernetes' '<same body>'`, prints status `400`. `python3 scripts/api.py DELETE '/api/cnp/np-create?namespace=verify-ws&scope=namespace&kind=cilium'` exits 0, and `t_kubectl "-n verify-ws get networkpolicy np-create"` still finds the Kubernetes one.
- **np-delete.** `page.locator('tbody tr', { hasText: 'np-hand' }).getByRole('button', { name: 'Delete' }).click()`, then `page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click()`. The row goes, and `t_kubectl "-n verify-ws get networkpolicy np-hand"` answers `NotFound`.
- **np-events.** With `np-create` in place, run `sh scripts/reach.sh other 80` three times and wait ten seconds. `python3 scripts/api.py GET '/api/security-events?limit=100'` holds an entry with `namespace: verify-ws`, `action: deny`, `function: cilium-ingress-deny` and `policyName: np-create`. On `/security/events` the same row shows under **Policy**.
- **cnp-create.** Not written as a recipe yet. The Cilium form is the default Kind and adds a Scope select, a Mode select per direction, and Entity, FQDN and L7 HTTP on a rule.
- **Proof.** Screenshot the filled form (`fullPage: true`) and the list after Apply, and save the `reach.sh` lines and the object beside them: `network-policy.<sub-feature>.form.png`, `.list.png`, `.cluster.txt`.

## Gotchas

- Textbox order shifts as rows are added. Count again after every **+ Add label**, **+ Add rule** or **+ Add port**, or address the newest with `.last()`.
- A direction's `Unrestricted` / `Deny all` select is only there while the direction has no rules. With a rule it is gone, because a rule already restricts the direction.
- A rule only narrows a direction that is restricted. With `np-deny` and `np-create` both present, `client` still cannot reach `web`: `np-deny` shuts `client`'s egress. Remove one before reading the other's effect.
- The page says `Native`; the API and the edit URL say `kubernetes`. The API returns `{available, kinds, policies}`. `kinds.kubernetes` is `false` when the ClusterRole lacks `networkpolicies`; the verify instance has its own role from the working tree, so `false` there means `deploy/sentinel.yaml` is wrong.
- The same name can be two rows. Select a row by name and kind, `page.locator('tbody tr', { hasText: 'np-create' }).filter({ hasText: 'Native' })`, once `np-same-name` has run.
- `sentinel-quarantine` shows **View** and no **Delete**: it is Sentinel's own. `tetragon-grpc` and `tetragon-grpc-verify` in `kube-system` are not test objects. Deleting either cuts a Sentinel off from Tetragon.
- A denial event needs the policy to be attributable: the pod must still exist and the selector must use `matchLabels`. A drop under a `matchExpressions` selector raises no event.
- The Security Events API returns a bare JSON array, not `{events: ...}`.
