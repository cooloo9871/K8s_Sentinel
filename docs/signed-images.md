# Signed Images

A Signed Images policy names images and the public keys that may have signed
them ([features.md](features.md), *Admission Policy*). This page says what
Sentinel's check of a signature reads, what it does not, and what it asks of
a registry.

**Nothing is admitted or refused by it in this version.** The check only
tells.

## The Images page

**Policies → Admission Policy → Images**, on the line of a Signed Images
policy. It lists every image that runs where the policy is (see **Bindings**
below), one line for each workload and image, with what the check found:

| | |
|---|---|
| **Signed**, and the key's name | A signature by that key is in the registry |
| **Not signed** | The registry has the image and no signature by one of the policy's keys. Under the image: why, when it is more than there being none |
| **Not checked** | It is not known. Under the image: the reason, and for a registry that has to be entered, a link to enter it |
| **Checking** | The registry is being asked; the page reads the answer when it comes |
| **Not covered** | None of the policy's images names it. It is neither signed nor unsigned to this policy |

**Bindings decide which namespaces the page is of.**

| The policy has | The page and the counts are of |
|---|---|
| No binding | Every namespace: what the policy would catch wherever it were bound. A policy can be written, looked at, and bound to nothing |
| One binding or more | The namespaces its bindings select, as they are labelled now, and no others. A binding without a selector selects every namespace |
| Only bindings that select no namespace | No image at all |
| A binding whose selector cannot be read | That binding is for no namespace. The page says so at the top, and the list says **Binding not read** in place of a signed count: what was found is not all there is |

An account limited to namespaces sees, of those, its own.

**The digest** is the one the node reports for the running container. Where
the node reports none of the image's own repository (the Pod has not started,
the image was loaded into the node, or pulled through a mirror), the answer
is about what the tag points to now, which is not necessarily what runs, and
the line says **by tag**. The digest is shown short; press it for the whole
of it, which is what `cosign verify registry/repository@sha256:…` takes. A multi-platform image whose tag has moved since
the Pod started reads not signed even if it was signed when it started: the
signed image is no longer reachable by the tag.

**Checked** is when the registry was last asked about the image.

**A registry entered with a login is asked only about what a node pulled.**
The login was entered by an Admin of the whole cluster, and whoever may write
a Pod chooses its image's name. So for an image of such a registry Sentinel
uses the login only when a node reports the digest it pulled for that Pod,
which the Pod's own namespace was allowed to pull. An image no node has
pulled (the Pod is waiting, the pull failed, the image was loaded into the
node) reads **Not checked: No node has pulled this image for the Pod**,
whatever the registry holds, for every account. Without this an account
limited to a namespace could name any image of the registry in a Pod and
read from this page whether it exists, its digest and who signed it. What it
still learns, of an image a node did pull for its Pod, is who signed it. A
registry entered without a login, and a public one, is asked by the tag too.

**A registry is asked only when someone opens this page**, and then no more
often than this for an image, however often the page is opened:

| | Asked again when the page is opened after | With Check Again, after |
|---|---|---|
| Signed | 24 hours | 24 hours |
| Not signed | 1 hour | 30 seconds |
| Not checked | 10 minutes | 30 seconds |

So Check Again is for what someone has just done something about: signed an
image, entered a registry, added a CA. It cannot be used to ask a registry
more often than once in 30 seconds about an image, and not at all about one
that is signed: while pressing it would ask nothing, the button cannot be
pressed. An answer that cost no registry anything (the registry was not
entered) does not make it wait, so Check Again works at once after a
registry is entered. A cluster with N images named by a policy costs their
registries about 5 N requests the first time the page is opened after
Sentinel starts (see below), spread out at no more than 10 a second to one
registry.

**The list of policies** shows what was found the last time (**12 signed**,
**3 not signed**, **1 not checked**) and asks no registry. **A policy without
any count has not been looked at** since Sentinel started, or covers no
running image where it is bound; one that was looked at and has nothing
wrong says how many are signed. An image that started after the last look is in no count until
the page is opened again.

**What of a policy cannot be read is said at the top of the page.** A policy
written with `kubectl` before the rules for patterns, or past them, may hold
an image pattern Sentinel does not read: it names no image. A key that is not
a public key signs none; with no key that can be read every image is **not
checked**, never **not signed**.

**An account limited to namespaces** sees the images of its own namespaces,
for its own policies, and a registry is asked about nothing else for it. It
cannot enter a registry: the reason is shown, the link is not.

**A reason names a registry as the image does**, never the address the name
leads to. For a name of the cluster's own (`registry.registry.svc`, a
Service) there is no link either: it can be entered under Registries like
any other, by whoever knows it should be.

## Installing and upgrading

There is nothing to switch on and nothing more to install: no installer flag,
no extra Deployment, no webhook, no image beside Sentinel's own. The check
runs inside Sentinel, and the two kinds the policies are kept in come with
`deploy/sentinel.yaml`, which every installer applies.

| Upgrading from v0.100.0 or earlier with | What it takes |
|---|---|
| `deploy/install.sh` | Run it again from the new version's clone |
| The installer Job | Delete the finished Job and apply `deploy/install-job.yaml` again |
| The offline bundle | The three steps of [Offline install](install.md#offline-install) with the new release's bundle. Its image list has no new image, and `mirror-images.sh` nothing more to carry |
| `kubectl apply -f deploy/sentinel.yaml` | Apply the new file, with [your edits](install.md#vulnerability-scanning) carried into it |
| The image alone (`kubectl set image`) | Sentinel runs as before. The Signed Images rule says the file has to be applied, and nothing else is affected |

Going back to v0.100.0 needs nothing. It does not read the two kinds; the
policies stay in the cluster and are there again after the next upgrade.

The Pod's requests and limits are unchanged: no more than 20000 answers are
kept for the Images page, the oldest dropped first.

## A cluster without a way out

Sentinel asks the registry an image comes from, and nothing else: no
transparency log, no certificate authority, no service of Sigstore's.

| The image is in | Result |
|---|---|
| A registry inside your network, entered under **Vulnerabilities → Registries** | Checked, as anywhere. Entered with a login, it is asked only about what a node has pulled |
| A registry inside your network, not entered | Could not be checked. The reason names the registry as the image does, and the Images page links to where it is entered (not for a name of the cluster's own) |
| A public registry the cluster cannot reach | Could not be checked, with the reason (a timeout, a refused connection). It is never "not signed" |
| A public registry reached through a proxy | Checked. Sentinel takes `HTTPS_PROXY` and `NO_PROXY` from its environment |

A registry that mirrors public images holds their signatures only if they
were copied with them (`cosign copy`, or a copy of the whole repository with
its `sha256-….sig` tags and referrers). An image whose signature was left
behind reads "not signed" there, because the registry Sentinel asked has
none.

The requests come from the Sentinel Pod, not from the nodes: a mirror
configured in the container runtime is not used, and the registry has to be
reachable from the Pod under the name the image is written with.

## What "signed" means

That the image's registry holds a signature, made with `cosign sign --key`,
by one of the policy's keys, over the digest of the image. Both ways cosign
leaves one are read: the bundle cosign 3 attaches to the image, and the
`sha256-….sig` tag cosign 2 writes.

It is what these commands mean:

```
cosign verify --key cosign.pub --insecure-ignore-tlog IMAGE    # cosign 2
cosign verify --key cosign.pub --rekor-threshold=0 IMAGE       # cosign 3
```

**The transparency log is not consulted.** Plain `cosign verify --key
cosign.pub IMAGE` asks for an entry in the log and refuses an image that was
signed without one; Sentinel calls the same image signed. A cluster without a
way out to the Internet could not ask the log, and a key of your own does not
need it to be trusted; but what the log adds, a public record of when a key
signed what, is not part of this check.

## What is not checked, compared with `cosign verify`

| | `cosign verify` | Sentinel |
|---|---|---|
| Transparency log entry | Required unless switched off | Not looked at |
| Signed timestamps, the time of signing | Checked when present | Not looked at |
| Keyless signing: certificate, identity, issuer | Yes | Not read. An image signed only this way is **not signed** |
| Annotations (`-a key=value`) | Can be required | Not supported |
| Attestations (`cosign attest`) | `verify-attestation` | Not read. An attestation is not a signature |
| The key's algorithm | The default of each kind of key | ECDSA with SHA-256 or the curve's own hash, RSA PKCS #1 v1.5 or PSS, Ed25519 plain or pre-hashed |

None of what is read more loosely lets anyone without the private key make a
signature.

There are images Sentinel calls signed and `cosign verify` refuses, apart
from the transparency log. In each a signature by the key over the image is
there:

- **Ed25519 keys.** cosign signs with the pre-hashed variant and does not
  verify its own signature with `--key`. Sentinel reads both variants.
- **P-384 and P-521 keys** with cosign 2, which needs
  `--signature-digest-algorithm` to verify them.
- **An image of several platforms known by one platform's digest.** cosign
  signs the multi-platform image a tag points to, and a node reports the
  digest of its own platform's image. Sentinel calls that digest signed when
  the tag in the Pod's image name points to a signed multi-platform image
  that lists it, and keeps that for the digest. A signature on one platform
  alone does not sign the multi-platform image.
- **An image with signatures of both kinds**, where the key signed only the
  older kind: cosign 3 stops at the first kind it finds.

## Signed, not signed, could not be checked

Three answers, never put together.

- **Signed**, with the name of the key.
- **Not signed**: the registry answered, it has the image, and no signature
  by one of the keys is there. The reason says which: no signature at all,
  signatures by other keys only, or a signature by one of the keys that is
  for another image and was copied here.
- **Could not be checked**, with the reason: the registry cannot be reached,
  did not answer in time, has a certificate that is not trusted, wants a
  login or refused the one it was given, limits how often it is asked,
  answered with an error or with something else than what was asked for, does
  not have the image, or holds more signatures than are read (10 of each
  kind, 5 pages of a list). Nothing is concluded from it.

## How long an answer is kept, and withdrawing a signature

**Signed** is kept for 24 hours in Sentinel's memory, **not signed** for 30
seconds, what a tag points to for 10 seconds. A restart forgets all of it.

So **a signature deleted from the registry is still read as signed for up to
24 hours**. To stop trusting what a key signed, **remove the key from the
policy**: that takes effect at the next check, because an answer is kept for
the key that signed and only the keys the policy has now are asked about.

A registry taken out of Registries is no longer asked, but an image of it
already known to be signed stays so for the rest of its 24 hours.

## What it asks of a registry

For the first check of an image, at most: one request for what the tag points
to, one or two for the list of what refers to the image, and two for each
signature read until one is by a key.

| | Registry with the referrers API | Without |
|---|---|---|
| Signed | 4 requests | 5 |
| Not signed | 3 | 4 |
| Not signed, and known by a digest only | 4 | 5 |
| A registry that hands out tokens | 2 more for each repository, and again when the token runs out |

Some of these count against a registry's limit on pulls where it has one
(Docker Hub's, for instance).

Whatever a registry answers, a check makes at most 50 requests and takes at
most 30 seconds; an answer is read for 10 seconds and up to 1 MiB. One image
of a registry is checked at a time and four over all registries, with no more
than 10 requests a second to one registry. A registry that fails, or says it
is asked too often, is left alone (30 seconds; for "too many requests" as
long as it asks, between a minute and an hour), and the checks of it in that
time are answered "could not be checked" without a request.

## Which registries are reached, and how

An image name is written by whoever deploys a Pod. So a registry that is
**not entered under Vulnerabilities → Registries** is reached only at a
public address and only over TLS, and the same holds for where it redirects
and for the token service it names. A name inside the cluster or the network
around it (`registry.registry.svc`, `harbor.internal`, a private address)
answers "could not be checked: … is not a public address, and the registry is
not one entered under Registries".

A registry **entered under Registries**, which only an Admin of the whole
cluster can do, is reached wherever it is, with what was entered for it: the
login, the CA certificate, plain HTTP. Its login goes to the registry and to
the token service the registry names, as a container runtime's does.

**To have the images of an internal registry checked, enter it under
Registries**, also when it needs no login.

The form there is the one of [registry scanning](features.md#registry-scanning): the
**URL** is the registry's host as the images name it, with `https://` (or
`http://` for a registry without TLS), and the **Filters** say which of its
images are scanned for vulnerabilities, which is a separate matter. Signatures
are checked for every image of the registry a policy covers, whatever the
filters are.
