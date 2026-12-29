# Active Directory

People sign in on the ordinary sign-in form with an Active Directory name and password. What an AD account may do is set in Sentinel: a role for the one account on the Users page, or a role for an AD group on the Active Directory page. Local accounts keep working.

## Sub-features

- `ad-settings` saves how the domain controller is reached, and tests it.
- `ad-group-access` lets the members of an AD group in with a role and namespaces.
- `ad-user-access` gives one AD account a role by name, changes it, and removes it.
- `ad-refusals` refuses an account with no access, a wrong password and a disabled account.
- `ad-unreachable` says so when the domain controller cannot be reached, and the local admin still signs in.

## How to get to it (user POV)

- Sidebar, **Settings**, **Active Directory / LDAP**, tab **Active Directory**: `/settings/directories/ad` (`/settings/directory` lands there). Fields: Server URL, Certificate name, CA certificate with **Get from server** (shows names, issuer, expiry and SHA-256, then **Trust** fills in the CA certificate and the name), Bind account, Bind password, Base DN; **Group access** rows (group, role, then **Whole cluster** or **Selected namespaces** with a tick per namespace; the group `Access of group N`); **Test** with an optional username; **Save**.
- Sidebar, **Settings**, **Users**, **+ New User**, **Active Directory**: `/settings/users/new`. Fields: Active Directory username, Role, Access.
- The sign-in form, `/login`, is the same one.

## Driving it with Playwright and kubectl

Preconditions:

- Baseline, signed in as `admin`.
- A domain controller the cluster's nodes reach on TCP 636, with an LDAPS certificate. Nothing about it belongs in this repository: its address, the CA certificate, the bind account and the test accounts with their passwords are kept outside it, beside `target.env`.
- In the directory: a bind account; an account in a group that will be mapped to the whole cluster; one in a group mapped to `verify-ws`; one in a group nested in a mapped group; one in no mapped group; one that is disabled.

- **ad-settings.** Fill the form. With an IP address in the URL and no Certificate name, **Test** shows `cannot validate certificate for <address> because it doesn't contain any IP SANs` in the alert. With the name, the status reads `Connected, and the bind account was accepted.` With a username it lists the account's groups, nested ones included, and what they give it; for a disabled account it says so. **Save**, reload: the fields are back and Bind password is empty with the placeholder `Saved. Leave empty to keep it.`
- **ad-group-access.** Sign in on `/login` as the account in each mapped group. `fetch('/api/auth/me')` in the page gives `"source":"ad"` with the mapping's role and namespaces. The header has no **Change password**. The account limited to `verify-ws` has no **Settings** in the sidebar and `GET /api/users` answers `403`. The name works as `name`, `name@domain` and `DOMAIN\name`.
- **ad-user-access: add.** As `admin`, **+ New User**, **Active Directory**, the name of the account in no mapped group, a role, **Selected namespaces**, `verify-ws`, **Add**. The list shows it with the **AD** badge and no **By group**. A name AD does not have shows `Active Directory has no account named "..."` and adds nothing.
- **ad-user-access: change.** Sign that account in, in a second browser context. As `admin`, **Access** on its row, another role, **Whole cluster**, **Save**. `fetch('/api/auth/me')` in the account's context has the new role without signing in again.
- **ad-user-access: over a group.** **Access** on an account that shows **By group**, a lesser role. The **By group** badge goes, and the account's next sign-in has that role, not its group's.
- **ad-user-access: remove.** **Delete** on the row. The account's open session answers `401`, and its next sign-in is refused as in `ad-refusals`.
- **ad-refusals.** On `/login`: the account in no mapped group reads `This Active Directory account has not been given access to K8s Sentinel. Ask an administrator for it.`; a wrong password and the disabled account both read `Invalid username or password`. The instance's log (`t_kubectl "-n sentinel-system logs deploy/sentinel-verify"`, lines starting `auth: Active Directory`) says which it was: `wrong password`, `the account is disabled`.
- **ad-unreachable.** Cut the instance off from the domain controller with a policy cleanup removes:

  ```sh
  . scripts/target.sh
  t_apply <<'EOF'
  apiVersion: cilium.io/v2
  kind: CiliumNetworkPolicy
  metadata: {name: verify-block-ad, namespace: sentinel-system, labels: {sentinel.io/verify: "true"}}
  spec:
    endpointSelector: {matchLabels: {app: sentinel-verify}}
    enableDefaultDeny: {egress: false, ingress: false}
    egressDeny: [{toCIDR: ["<domain controller>/32"]}]
  EOF
  ```

  An AD account's sign-in reads `Active Directory could not be reached, so this account could not be checked. Local accounts still work.` after about five seconds, `admin` signs in at once, and **Test** on the settings page shows `i/o timeout`. Delete the policy: `t_kubectl "-n sentinel-system delete cnp verify-block-ad"`.
- **Proof.** Screenshots of the settings page after each **Test**, of the Users list with the badges, of each sign-in and each refusal; `/api/auth/me` for each account; the `auth: Active Directory` log lines; and **Settings → Audit Log**, where the sign-ins are `Sign in (Active Directory)` and what AD accounts did carries the **AD** badge.

## Gotchas

- Five failed sign-ins from one address in a minute lock sign-in for that minute. The three refusals count; a sign-in that succeeds clears the count.
- Saving the Active Directory settings signs every AD account out. Accounts that came in by a group disappear from the Users list until they sign in again.
- An account that shows **By group** cannot be added again with **+ New User** (`already exists`): use **Access** on its row.
- A name that is a local account's is never tried against AD. Do not give a test account in AD the name `admin`.
- The domain controller's certificate names the host, not its address, and the cluster's DNS does not know a test domain: the URL takes the address and **Certificate name** the host name.
- The instance's files cannot be read with `kubectl exec`: the image has no shell and no `cat`.
