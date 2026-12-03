# Users and access

An account has a role, and may be limited to namespaces. A limited account sees and manages only what is in its namespaces: namespaced policies, events and workloads. It does not see cluster-wide policies or Settings.

## Sub-features

- `user-create` makes an account with a role and an access scope.
- `access-limited` shows a limited account only its namespaces, and refuses the rest.
- `user-delete` removes an account.

## How to get to it (user POV)

- Sidebar, **Settings**, **Users**: `/settings/users`.
- **+ New User** on that page: `/settings/users/new`. Fields: Username, Password, Role, Access (`Whole cluster` or `Selected namespaces`).

## Driving it with Playwright and kubectl

Preconditions:

- Baseline, signed in as `admin`.
- No account named `limited`: `python3 scripts/api.py GET /api/users` does not list it.
- A network policy exists in `verify-ws` and one outside it. `np-create` from [network-policy.md](network-policy.md) gives the first; `tetragon-grpc` in `kube-system` is the second.

- **user-create.** Not driven through the page yet. Through the API: `python3 scripts/api.py POST /api/users '{"username":"limited","password":"Limited-User-1!","role":"admin","namespaces":["verify-ws"]}'` prints status `201`.
- **access-limited: sign in as it.** `python3 scripts/api.py login limited 'Limited-User-1!'` prints a body with `"namespaces":["verify-ws"]`.
- **access-limited: it sees its namespace only.** `python3 scripts/api.py GET /api/cnp` lists policies whose `namespace` is `verify-ws` and no others: not `sentinel-quarantine`, not `tetragon-grpc`.
- **access-limited: it is refused elsewhere.** `python3 scripts/api.py GET '/api/cnp/tetragon-grpc?namespace=kube-system&kind=kubernetes'` prints status `403`. Creating a policy in `default` prints `403` with `this account has no access to namespace "default"`. Creating one in `verify-ws` exits 0.
- **access-limited: the page.** Sign in on `/login` as `limited`. `/policies/network` lists only `verify-ws` rows, the Scope select on the Cilium form offers no `Cluster-wide`, and the sidebar has no **Settings**.
- **Back to admin.** `python3 scripts/api.py login`.
- **user-delete.** `python3 scripts/api.py DELETE /api/users/limited` exits 0, and a sign-in as `limited` then prints `401`.
- **Proof.** Save the API bodies and statuses as `users-and-access.<sub-feature>.txt`, and for the page a screenshot of the list and of the sidebar signed in as `limited`.

## Gotchas

- `api.py` keeps one session. After `login limited ...` every call is that account's until `api.py login` signs `admin` back in. A `403` that should not be there is usually this.
- Five failed sign-ins from one address in a minute lock sign-in for that minute, for every account. Space out the refusal checks.
- A fresh account made by an admin is not forced to change its password; only the bootstrapped `admin/admin` is.
- A password shorter than 8 characters is refused with `400`.
- The browser and `api.py` hold separate sessions. Signing in as `limited` in one does not change the other.
