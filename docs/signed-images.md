# Signed Images

A Signed Images policy names images and the public keys that may have signed
them ([features.md](features.md), *Admission Policy*). This page says what
Sentinel's check of a signature reads, what it does not, and what it asks of
a registry.

**Nothing is admitted or refused by it in this version.** The check only
tells.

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
