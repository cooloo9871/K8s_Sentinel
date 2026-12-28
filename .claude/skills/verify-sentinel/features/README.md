# Sentinel verification map

The maintained source for verifying what a user can do in K8s Sentinel. Read this before driving the app, then use the matching feature file as the recipe.

## Baseline preconditions

- `sh scripts/launch.sh` has run from this checkout, and `sh scripts/doctor.sh` reads `ok` on every line.
- The scene is in place: namespace `verify-ws` with pods `web` (`app=web`, nginx on 80), `client` (`app=client`) and `other` (`app=other`). `sh scripts/seed.sh` restores it.
- With no network policy in `verify-ws`, `sh scripts/reach.sh client 80` and `sh scripts/reach.sh other 80` both print `OK`.
- Drive only the instance at `$VERIFY_URL`. The installed Sentinel on its own port is not part of a run.

## Driving conventions

- Start every recipe from the baseline. Remove what a recipe made before the next one, through the page when the recipe covers deleting, and with `t_kubectl` otherwise.
- Sign in once per browser session with the snippet in `SKILL.md`, as `admin`.
- Address buttons, rows and headings by their text. Form fields have no accessible names: address textboxes by order and comboboxes by order or by the value they show.
- Wait for what the page shows, not for a fixed time.
- Namespaced things go in `verify-ws`. A cluster-wide policy is named `verify-<something>`.

## Proof and skip reporting

- Capture the action and the state after it: the filled form, then the list or page that shows the result.
- Every mutation is read back from the cluster with `t_kubectl`, and anything that enforces is shown enforcing.
- Save artifacts in `$VERIFY_STATE/evidence/$VERIFY_RUN_ID/` as `<feature>.<sub-feature>.<what>.<ext>`.
- Report a path that could not be driven with the command tried and the precondition that was missing.
- A sub-feature that was not driven is reported as not verified, not as covered by another one.

## Feature entry contract

Each feature file has an H1, one paragraph on what the user sees, and four H2 sections in this order: `Sub-features`, `How to get to it (user POV)`, `Driving it with Playwright and kubectl`, `Gotchas`.

## Features

| File | Feature | Last driven end to end |
|---|---|---|
| [network-policy.md](network-policy.md) | Network Policy: Cilium and Kubernetes policies in one list, a form for each | `np-create` on 2026-11-30, when this map was made. The other sub-features were driven by hand the same day, before these recipes existed. |
| [security-events.md](security-events.md) | Security Events: what Tetragon and Cilium report, live | `ev-list` on 2026-11-30. |
| [users-and-access.md](users-and-access.md) | Users: accounts limited to namespaces | `access-limited` through the API on 2026-11-30. The page was not driven. |
| [ldap.md](ldap.md) | LDAP: sign-in with accounts of a general LDAP directory, alone or beside Active Directory | Every sub-feature on 2026-12-28, against OpenLDAP 2.4 and 389 Directory Server 2.4 in containers, and with a Windows Server 2019 domain controller beside them. |
| [active-directory.md](active-directory.md) | Active Directory: sign-in with AD accounts, a role per account or per group | Every sub-feature through the page on 2026-12-21, against a Windows Server 2019 domain controller. |

## Not mapped yet

These are user-facing and have no recipe. Add a file when one is first verified: Tracing Policy (form, YAML, templates, mode switch, Image Lockdown), Behavior Discovery, Admission Policy, Quarantine, Network Topology, Vulnerabilities and Registries, Alerts and Syslog, Roles, Audit Log, Event Retention, Dashboard.
