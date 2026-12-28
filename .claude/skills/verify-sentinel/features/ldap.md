# LDAP

People sign in on the ordinary sign-in form with a name and password from a general LDAP directory (OpenLDAP, 389 Directory Server, FreeIPA). What an LDAP account may do is set in Sentinel, as for Active Directory: a role for the one account on the Users page, or a role for a group on the LDAP page. Active Directory can be switched on beside it, and local accounts keep working.

## Sub-features

- `ldap-settings` saves how the server is reached, over LDAPS or StartTLS, and tests it.
- `ldap-accounts` finds accounts by the user name attribute and the user filter.
- `ldap-groups` lets the members of a group in with a role and namespaces, by each of the three ways groups are found, nested groups included.
- `ldap-user-access` gives one LDAP account a role by name.
- `ldap-refusals` refuses an account with no access, a wrong password, an empty password, a locked account, and a name that is two entries.
- `ldap-two-directories` keeps an account to one directory when Active Directory is switched on too.
- `ldap-unreachable` says so when the server cannot be reached, and the local admin still signs in.

## How to get to it (user POV)

- Sidebar, **Settings**, **Active Directory / LDAP**, tab **LDAP**: `/settings/directories/ldap` (`/settings/ldap` lands there). Both forms are on the page and one is hidden, so find fields by role, not by label alone. **Connection**: Encryption (LDAPS, StartTLS), Server URL, Certificate name, CA certificate with **Get from server**, Bind account, Bind password, Base DN. **Accounts and groups**: User name attribute, User filter, Groups, Group base DN. **Group access** rows (group, role, **Whole cluster** or **Selected namespaces**); **Test** with an optional username; **Save**. The API wants `"wholeCluster": true` on a mapping with no namespaces. The inputs have the ids of the Active Directory page with `ldap-` in place of `ad-`.
- Sidebar, **Settings**, **Users**, **+ New User**, **LDAP**: `/settings/users/new`. Fields: LDAP username, Role, Access.
- The sign-in form, `/login`, is the same one.

## Driving it with Playwright and kubectl

Preconditions:

- Baseline, signed in as `admin`.
- An LDAP server the cluster's nodes reach on its LDAPS and StartTLS ports, with a certificate from a CA you hold. A container on the machine that drives the run does: OpenLDAP for `groupOfNames`, `groupOfUniqueNames` and `posixGroup`; 389 Directory Server for `memberOf` with nested groups and for `nsAccountLock`. Nothing about it belongs in this repository: addresses, certificates and accounts with their passwords are kept outside it, beside `target.env`. Remove the containers after the run, by name; do not prune.
- In the directory: a bind account that may read people and groups; an account in a group that will be mapped to the whole cluster; one in a group mapped to `verify-ws`; one in a group that is in a mapped group, with the two groups listing each other; one in a `posixGroup`; one in no group; two entries with one name; names with a space, brackets, a star and letters that are not ASCII, and a DN with a comma in it.
- For `ldap-two-directories`: the Active Directory preconditions of [active-directory.md](active-directory.md), and one name that is an account in both directories, with a different role in each.

- **ldap-settings.** Fill the form. **Encryption** rewrites the URL's scheme: `ldaps://` for LDAPS, `ldap://` for StartTLS; set the port to match. With an IP address in the URL and no Certificate name, **Test** shows `cannot validate certificate for <address> because it doesn't contain any IP SANs`; with another CA, `certificate signed by unknown authority`; with StartTLS the same errors start with `StartTLS:`. With the name and the CA the status reads `Connected, and the bind account was accepted.` An `http://` URL is refused with `the server URL must look like ldaps://ldap.example.com, or ldap://ldap.example.com for StartTLS`. **Save**, reload: the fields are back and Bind password is empty with the placeholder `Saved. Leave empty to keep it.` `GET /api/settings/ldap` has no `bindPassword`.
- **ldap-accounts.** **Test** with a username shows the account, its DN and its groups. A name with two entries, `*`, and `name)(uid=*` show `No account named "..." was found under the base DN.` A **User filter** the account does not match shows the same.
- **ldap-groups.** Sign in on `/login` as the account in each mapped group. `fetch('/api/auth/me')` in the page gives `"source":"ldap"` with the mapping's role and namespaces, and the header has no **Change password**. Change **Groups** to **Members by name (posixGroup)**, save, and the `posixGroup` member signs in. On 389 Directory Server change it to **memberOf on the account**: the account in the nested group signs in.
- **ldap-groups, who is a group.** As somebody who may write to one branch only, add there a `groupOfNames` named like a mapped group with yourself in it, and one named anything whose second `cn` is the mapped group's DN. With the mapping written as the DN of the real group neither lets you in. With the mapping typed as the name, **Save** and **Test** answer `the mapping "...": there are 2 groups of that name under ...` and name both; with **Group base DN** set to the branch of the real groups the save goes through and the field then shows the real group's DN. A name no group has answers `there is no group of that name under ...`; a **Group base DN** the directory does not have answers `the group base DN ... was not found in the directory`. An entry of another class that has `member` is never a group.
- **ldap-user-access.** As `admin`, **+ New User**, **LDAP**, the name of the account in no group, a role, **Add**. The list shows it with the **LDAP** badge and no **By group**. A name the directory does not have shows `LDAP has no account named "..."`.
- **ldap-refusals.** On `/login`: the account in no mapped group reads `This LDAP account has not been given access to K8s Sentinel. Ask an administrator for it.`; a wrong password, an empty one (send it with `api.py`, the form will not), a locked account and the name with two entries all read `Invalid username or password`. The instance's log has the reason in lines starting `auth: LDAP`.
- **ldap-two-directories.** With both switched on, an account that is in one directory signs in as before. The name that is in both is refused with `Invalid username or password` with either password; the Audit Log entry reads `the name is an account in more than one directory; give the one that is meant a role by name on the Users page`, and the Users list has no such account. Add it with **+ New User** from one directory: that person signs in, the other is refused, and adding it from the other directory too answers `already exists`. Delete it and add it from the other directory: the session the first person still had answers `401`.
- **ldap-unreachable.** A listener that answers the StartTLS request with success and then nothing: **Test** answers after 10 s with `StartTLS:` and a timeout, a sign-in after the same, and nothing is left waiting (the next change is not refused with `too many changes under way`). Stop the LDAP container. An account Sentinel has from LDAP reads `LDAP could not be reached, so this account could not be checked. Local accounts still work.`; an Active Directory account that has signed in before signs in, also typed in capitals or as `DOMAIN\name`; a name Sentinel has no account for reads the same `LDAP could not be reached` whichever directory it is in, unless it is typed as `DOMAIN\name`, which signs in; `admin` signs in. Start the container. Cut the domain controller off with the policy in [active-directory.md](active-directory.md) for the same the other way round.
- **Proof.** Screenshots of the settings page after each **Test**, of the Users list with the badges, of each sign-in and each refusal; `/api/auth/me` for each account; the `auth: LDAP` log lines; and **Settings → Audit Log**, where the sign-ins are `Sign in (LDAP)`, the settings changes are `Set LDAP settings` with the fields before and after and no password, and what LDAP accounts did carries the **LDAP** badge.

## Gotchas

- Five failed sign-ins from one address in a minute lock sign-in for that minute, the local admin's included. A sign-in that succeeds clears the count.
- Saving the LDAP settings signs every LDAP account out, and no Active Directory account. Accounts that came in by a group disappear from the Users list until they sign in again. No session from before the save answers afterwards, also once its account is back.
- **Test** and **Save** with another server URL and the bind password left empty answer `the bind password must be typed again for another server, CA certificate or certificate name`; so does another CA certificate or Certificate name for the same URL.
- A sign-in that the directory could not be asked about (503) is not one of the address's five attempts.
- Only one LDAP directory is set up at a time: to drive a second server, save its settings over the first.
- A port published by a container answers `connection refused` at once when the container is stopped; a server cut off by a policy takes five seconds to time out.
- The server's certificate names the host, and the cluster's DNS does not know a test name: the URL takes the address and **Certificate name** the host name.
- `launch.sh` and `cleanup.sh` end with a blanket `image prune`. On a machine other sessions share, give them a `VERIFY_BUILD` that passes everything to podman but that.
