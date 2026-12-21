# Sign-in with Active Directory accounts

## Intent

An organisation that runs Active Directory wants its people to sign in to K8s
Sentinel with the account they already have, and to decide who gets in, with
which role and over which namespaces, by AD group membership. Today every
account is local: a name, a bcrypt hash, a role and optional namespaces in
`users.json`.

## Goals

- A person signs in on the existing form with their AD account name and password.
- What an AD account may do is set in Sentinel: for one account by name (a role, custom ones
  included, over the whole cluster or some namespaces, as for a local account), or for every
  member of an AD group. No password is kept and no local account is made.
- Local accounts keep working, and the local admin can still sign in when AD cannot be reached.
- Nothing new to install: no extra image, no extra pod, nothing that an air-gapped install has to carry.
- Sign-ins through AD are in the audit log like the local ones.

## Non-goals

- Sign-in without typing a password (Kerberos/SPNEGO, AD FS). See Approaches.
- Plain LDAP or StartTLS. Passwords travel only over LDAPS.
- More than one domain or directory server, and directories other than AD.
- Changing an AD password from Sentinel.

## Anti-goals

- An AD outage that locks everybody out.
- An AD account that can take over a local account of the same name.
- The bind password, or any password, in a response, a log or the audit log.

## Approaches

1. **LDAPS bind with group mapping (chosen).** Sentinel looks the person up
   with a read-only service account, binds as them to check the password, and
   reads their groups. AD side: one ordinary service account and the CA
   certificate. Works behind Rancher's proxy, over a NodePort, by IP, offline.
   Not single sign-on in the strict sense: the password is typed once more.
2. **Kerberos/SPNEGO.** True single sign-on from domain-joined machines. Needs
   an SPN and keytab from the AD administrator, a fixed DNS name for Sentinel,
   browsers set to trust it, clocks in step; does not work through Rancher's
   proxy or by IP; still needs LDAP for groups. Large, and hard to debug on a
   customer's site. A possible second stage on top of 1.
3. **AD FS (OIDC or SAML).** True single sign-on. Needs AD FS, which many
   sites do not run, HTTPS and a fixed URL for Sentinel, and a route from the
   cluster to AD FS.

The owner chose 1, with local accounts kept and tried first, and asked that an
AD account can be given its role in Sentinel by name. Group mappings stay
beside that. A role given by name wins over the groups; that order is the
coordinator's reading, not the owner's words.

## Design

### Settings

One directory, kept in `DATA_DIR/directory.json` (0600), edited on a new page
**Settings → Active Directory** (`system` area, whole-cluster accounts only):

| Field | Meaning |
|---|---|
| `enabled` | Whether AD accounts may sign in. |
| `url` | `ldaps://host[:port]`. Only `ldaps` is accepted. |
| `tlsServerName` | Optional. The name the server's certificate is checked against, when `url` carries an IP address or a name the certificate does not. |
| `caCert` | PEM. The CA that signed the server's certificate. Empty: the image's own roots. Verification cannot be turned off. |
| `bindDN` | The service account, as a DN or `name@domain`. |
| `bindPassword` | Write-only. Never returned; an edit that leaves it empty keeps the saved one. |
| `baseDN` | Where people and groups are searched for. |
| `mappings` | Ordered list of `{group, role, namespaces}`. |

A mapping's `group` is the group's name (`sAMAccountName`) or its DN, compared
without regard to case. The first mapping, top to bottom, whose group the
person is in gives the role and the namespaces (none is the whole cluster).
Membership counts through nested groups (`LDAP_MATCHING_RULE_IN_CHAIN`).
Mappings are optional: with none, only accounts given a role by name get in.

`POST /api/settings/directory/test` connects and binds with the settings as
they are on the form, and with a username also reports what that person would
get: found or not, disabled, groups, the mapping that applies. It needs no
password of theirs.

### What an AD account may do

An AD account is a record in the user store like any other, with
`source: "ad"` and no password hash, named by its lower-cased
`sAMAccountName`. That is the whole fit: the session check on every request,
roles, namespace scope and the Users page are the existing code.

- **By name.** On the Users page, **Add AD User** takes a name, looks it up in
  AD (`POST /api/users` with `source: "ad"`; 404 if AD has no such account) and
  stores it with the chosen role and namespaces, marked `assigned`. Its access
  is changed with the same dialog and the same routes as a local account's, so
  a change applies on the account's next request. Deleting it ends its
  sessions and its access.
- **By group.** An account with no role given by name, in a mapped group, is
  stored on sign-in with what the mapping gives, not marked `assigned`, and
  refreshed on every sign-in. Changing its access on the Users page marks it
  `assigned`: from then on it is that account's own.
- **Precedence.** `assigned` wins; else the first matching mapping; else the
  sign-in is refused with 403 and a message that says so.

Saving the directory settings makes every AD account sign in again: the ones
that came in by a group are dropped and decided afresh, the assigned ones keep
their role. What changes on the AD side (disabled, removed from a group)
applies at the latest when the session ends.

"The last account with the admin role and the whole cluster" counts local
accounts only, so there is always a local way in. An AD account's password is
not changed here (409).

The Users page marks AD accounts with an `AD` badge (and `By group` when the
role came from a mapping). Audit entries carry `source: "ad"` for what an AD
account did, shown as the same badge, and its sign-ins are recorded as
`Sign in (Active Directory)`.

### Sign-in

`POST /api/auth/login`, same body, same cookie:

1. The local accounts are tried first, as now.
2. If that fails, AD is enabled, and the name is not a local account's: look
   the person up by `sAMAccountName` or `userPrincipalName` (`DOMAIN\name` is
   read as `name`), bind as them, read their groups.
3. Decide what they may do, as above.

A local account's name always wins: an AD account whose name is a local
account's cannot sign in. An empty password is refused before any bind, since
AD accepts an empty-password bind as anonymous.

| Outcome | Status | What the form says |
|---|---|---|
| Unknown name, wrong password, disabled, locked, expired | 401 | Invalid username or password |
| Password right, no role by name, no mapped group | 403 | The account has not been given access |
| Directory unreachable or the bind account refused | 503 | Active Directory could not be reached; local accounts still work |

The reason AD gave (for example `data 533`, disabled) goes to the server log,
not to the browser.

## Left to the builder

Page layout, wording, timeouts (5 s to connect, 10 s per operation).
