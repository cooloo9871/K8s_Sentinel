---
name: verify-sentinel
description: Drives a real K8s Sentinel the way a user does, to prove a change works. Builds the working tree, runs it as a second instance beside the installed one on a test cluster, and drives its web UI with Playwright and its effects with kubectl. Use when a change to Sentinel needs proof beyond unit tests, when asked to test or verify on the lab or a cluster, and before a release.
---

# Verify K8s Sentinel

Sentinel is a web console that runs inside a Kubernetes cluster. What a user touches is the web UI. What matters is what the cluster then does: a policy object exists, a connection is dropped, an event appears. A proof here always has both halves.

Paths below are relative to this skill's folder, `.claude/skills/verify-sentinel/`.

## How it works

`launch.sh` does not touch the Sentinel that is installed on the cluster. It builds the working tree into an image and starts a second instance, `sentinel-verify`, in the same namespace on its own NodePort, with its own ServiceAccount and roles copied from `deploy/sentinel.yaml` in the working tree. Everything it creates carries the label `sentinel.io/verify=true`.

The installed Sentinel keeps its data in an `emptyDir`. Restarting it or changing its image wipes its accounts and events. Never do either from this skill. If a proof truly needs the installed instance, stop and ask the user.

Only one verify instance fits on a cluster: the names and the NodePort are fixed. If `doctor.sh` shows one that this machine did not launch, do not drive it and do not clean it up. Ask whose it is.

## Launch

The cluster is named in a file outside the repository, `~/.config/sentinel-verify/target.env`. Nothing about a particular cluster belongs in this repository. If the file is missing, ask the user for these and write it with mode 600:

```sh
VERIFY_CONTROL=user@host          # ssh target that has kubectl for the cluster
VERIFY_NODES="user@n1 user@n2"    # ssh targets of every node that can run the pod
VERIFY_URL_HOST=host              # address a NodePort is reached on
VERIFY_SSH_PASSWORD=...           # only when the hosts take a password, not a key
```

Optional: `VERIFY_NODEPORT` (default 31815), `VERIFY_IMPORT_CMD` and `VERIFY_IMAGE_RM_CMD` (defaults are for containerd: `sudo ctr -n k8s.io images import -` and `sudo ctr -n k8s.io images rm`), `VERIFY_BUILD` (default `sudo -n podman`). The cluster needs Tetragon installed, and Cilium for network features.

Then:

```sh
sh scripts/launch.sh
```

It takes about a minute and a half. It builds the image, loads it on each node over ssh, applies the instance, waits until a sign-in succeeds, and seeds the scene. It ends with the URL and the evidence folder for this run:

```
launch: ready at http://<host>:31815 (admin, password from api.py), run 20261130-153951
launch: evidence goes in ~/.cache/sentinel-verify/evidence/20261130-153951
```

Sign in as `admin` with the password `Verify-Sentinel-1!` (set `VERIFY_ADMIN_PASSWORD` before launching to use another).

The scene is the namespace `verify-ws` with three pods: `web` (nginx on port 80, label `app=web`), `client` (`app=client`) and `other` (`app=other`). `sh scripts/seed.sh` puts it back.

After changing code, run `launch.sh` again. It replaces the instance, which starts with empty data.

## Doctor

Run this first, and again whenever something looks off. It changes nothing.

```sh
sh scripts/doctor.sh
```

Every line must read `ok`, and it exits 0 only then. It checks that kubectl answers, that `sentinel-verify` runs the image this machine built and is ready, that the URL answers, that a sign-in works, and that the instance is admitted to Tetragon. The page footer in the sidebar shows the same build: `verify-<run id>`.

## Drive

Three tools, each for its own half of a proof.

**The page: Playwright.** Use the Playwright MCP tools (`browser_run_code_unsafe` runs a whole journey in one call, `browser_take_screenshot` captures it). This is the user path and the only thing that proves a page works.

Sign in:

```js
await page.goto(URL + '/login');
await page.getByLabel('Username').fill('admin');
await page.getByLabel('Password').fill('Verify-Sentinel-1!');
await page.getByRole('button', { name: 'Sign in' }).click();
await page.waitForURL(u => !u.pathname.startsWith('/login'));
```

A dropdown is a Radix select. Click the combobox, then the option:

```js
const pick = async (combo, name) => {
  await combo.click();
  await page.getByRole('option', { name, exact: true }).click();
};
await pick(page.getByRole('combobox').first(), 'Native');
```

Comboboxes and textboxes on a form have no accessible names of their own, so they are addressed by order (`getByRole('textbox').nth(0)`) or by what they currently show (`getByRole('combobox').filter({ hasText: 'Unrestricted' })`). Buttons, table rows and headings are addressed by their text. Wait for a result the page shows (`locator('tbody tr', { hasText: name }).waitFor()`), not for time.

**The cluster: kubectl.** Source `scripts/target.sh` for `t_kubectl 'ARGS'` and `t_apply` (manifest on stdin), both run on the control host:

```sh
. scripts/target.sh
t_kubectl "-n verify-ws get networkpolicy np-create -o yaml"
sh scripts/reach.sh client 80     # prints: client -> web:80 OK   or   ... BLOCKED
```

**The API: `scripts/api.py`.** For setting a scene, reading state back, and what a page cannot show, such as a refusal's status code. It is not a substitute for driving the page.

```sh
. scripts/target.sh
python3 scripts/api.py GET /api/cnp
python3 scripts/api.py POST /api/users '{"username":"limited","password":"Limited-User-1!","role":"admin","namespaces":["verify-ws"]}'
python3 scripts/api.py login limited 'Limited-User-1!'    # the session is now this account's
python3 scripts/api.py login                              # back to admin
```

It prints the body on stdout and the status on stderr, and exits non-zero for a status of 400 or above. Five failed sign-ins from one address within a minute lock sign-in for that minute.

The recipes for each feature are in `features/`. Read `features/README.md` first.

## Evidence

Everything goes in the run's folder, `~/.cache/sentinel-verify/evidence/<run id>/`, named `<feature>.<sub-feature>.<what>.<ext>`.

A proof holds:

- the action on the page and the state after it: a screenshot of the filled form, and one of the result, with the build in the sidebar footer visible;
- the same thing seen from the cluster: the object from `kubectl`, and for anything that enforces, the effect (`reach.sh`, an `exec` that is killed, an event that appears);
- for a refusal, the status and message from `api.py`.

Use the real path. Make the policy in the form, not by `kubectl apply`, when the form is what changed. Read the result back through a second view: the list after the form, the cluster after the list. A toast that says saved is not proof.

Report what was driven and what was not. An entry point that was not driven is not verified through another one.

## Cleanup

```sh
sh scripts/cleanup.sh
```

It deletes every namespace and object labelled `sentinel.io/verify=true` (the instance, its roles, `verify-ws` and what is in it), the cluster-wide policies named `verify-*`, and the image from the nodes and from this machine. It ends by listing anything left, and exits non-zero if there is any. Evidence is kept.

Two rules make cleanup complete:

- Put test workloads and namespaced policies in `verify-ws`, or in a namespace you labelled `sentinel.io/verify=true`.
- Name every cluster-wide policy a run creates `verify-<something>`. Objects made through the UI carry no label, so the name is all cleanup has.

Run it after a failed run too.

## What the verify instance is not

It differs from an installed Sentinel in these ways. A proof that depends on one of them is not complete until it is run against a real install.

- Its ServiceAccount and roles are named `sentinel-verify`, and its pods are labelled `app=sentinel-verify`.
- The CRD in `deploy/sentinel.yaml` is not applied. A change to it is not exercised.
- It was not installed by `deploy/install.sh`, and the offline bundle is not involved.
- It starts with empty data every time: no alerts, registries or retention settings are configured.
- Two Sentinels run at once. Both keep the quarantine policy and image locks in step, with the same code unless the change under test is in that code. If it is, say so in the report: the installed instance may undo what the verify instance does.
- Tetragon admits it through an extra NetworkPolicy, `tetragon-grpc-verify`.

## Helpers

| Script | Use |
|---|---|
| `sh scripts/launch.sh` | Build, load, start, seed. |
| `sh scripts/doctor.sh` | Read-only health check. |
| `sh scripts/seed.sh` | Put the `verify-ws` scene back. |
| `sh scripts/reach.sh FROM [PORT]` | Whether pod FROM in `verify-ws` reaches `web`. |
| `. scripts/target.sh` | Loads the target; gives `t_kubectl`, `t_apply`, `t_ssh HOST CMD`, `$VERIFY_URL`, `$VERIFY_STATE`. |
| `python3 scripts/api.py METHOD PATH [BODY]` | Call the API as the signed-in account. |
| `python3 scripts/render.py IMAGE NODEPORT` | Print the instance's manifest. `launch.sh` calls it. |
| `sh scripts/cleanup.sh` | Remove everything a run created. |
