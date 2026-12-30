import { describe, it, expect } from 'vitest'
import yaml from 'js-yaml'
import {
  emptySignedImagesRule, signedImagesRuleValid, publicKeyProblem,
  generateSignedPolicyYaml, generateSignedBindingYaml,
  tryParseSignedPolicy, tryParseSignedBinding, isSignedImagesManifest,
  IMAGE_RULE, imageProblem, foundBadges, privateKeyInManifest, keysSummary,
} from './vapSignedImages'

// Made for this test and used nowhere: the public half of a throwaway P-256 key.
const PUBLIC = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0DAQcDQgAEq1x0JzZ1o8yqfX8S1p6f0bY9J8N3r5p1k2m7Qw4e
T6u9c0Zs1Yb2Vd3Xf4Hg5Ji6Kl7Mn8Op9Qr0St1Uv2Wx3Yz4A==
-----END PUBLIC KEY-----`
const PRIVATE = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTHISISNOTAREALKEY
-----END PRIVATE KEY-----`

const rule = () => ({
  images: ['harbor.example.com/shop/*', '  harbor.example.com/base/nginx  ', ''],
  keys: [{ name: 'release-2026', publicKey: PUBLIC + '\n' }],
})

// What the cluster hands back for an edit: the server's own annotations and
// the object's bookkeeping.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function fromCluster(rawYaml: string, more: (doc: any) => void = () => {}): string {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const doc = yaml.load(rawYaml) as any
  ;(doc.metadata.annotations ??= {})['sentinel.io/created-by'] = 'admin'
  doc.metadata.uid = '5e2f1a'
  doc.metadata.generation = 1
  more(doc)
  return yaml.dump(doc)
}

describe('Signed Images policy', () => {
  it('is written as an ImageSignaturePolicy with the images and keys of the form', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const doc = yaml.load(generateSignedPolicyYaml('signed-shop-images', rule())) as any
    expect(doc.apiVersion).toBe('sentinel.io/v1')
    expect(doc.kind).toBe('ImageSignaturePolicy')
    expect(doc.metadata.name).toBe('signed-shop-images')
    expect(doc.spec.images).toEqual(['harbor.example.com/shop/*', 'harbor.example.com/base/nginx'])
    expect(doc.spec.keys).toEqual([{ name: 'release-2026', publicKey: PUBLIC + '\n' }])
  })

  // This version stores the rule and shows it. Nothing in what it writes may
  // read as if an image were refused.
  it('says nothing of refusing', () => {
    const text = generateSignedPolicyYaml('p', rule()) + generateSignedBindingYaml('b', 'p', 'include', ['shop'])
    for (const word of ['failurePolicy', 'validationActions', 'Deny', 'Warn', 'Audit', 'exceptions']) {
      expect(text).not.toContain(word)
    }
  })

  it('needs a name, an image and a public key for every key', () => {
    expect(signedImagesRuleValid(rule())).toBe(true)
    expect(signedImagesRuleValid(emptySignedImagesRule())).toBe(false)
    expect(signedImagesRuleValid({ ...rule(), images: ['', ' '] })).toBe(false)
    expect(signedImagesRuleValid({ ...rule(), images: ['https://harbor.example.com/shop/*'] })).toBe(false)
    expect(signedImagesRuleValid({ ...rule(), keys: [{ name: '', publicKey: PUBLIC }] })).toBe(false)
    expect(signedImagesRuleValid({ ...rule(), keys: [{ name: 'a', publicKey: PUBLIC }, { name: 'a', publicKey: PUBLIC }] })).toBe(false)
    expect(signedImagesRuleValid({ ...rule(), keys: [{ name: 'a', publicKey: 'release' }] })).toBe(false)
  })

  it('never takes a private key, and never shows one in the YAML beside the form', () => {
    expect(publicKeyProblem(PUBLIC)).toBe('')
    expect(publicKeyProblem('')).toBe('')
    expect(publicKeyProblem(PRIVATE)).toMatch(/private key/)
    expect(publicKeyProblem(PUBLIC + '\n' + PRIVATE)).toMatch(/private key/)
    expect(publicKeyProblem('release-2026')).toMatch(/BEGIN PUBLIC KEY/)
    const leaking = { ...rule(), keys: [{ name: 'release', publicKey: PRIVATE }] }
    expect(signedImagesRuleValid(leaking)).toBe(false)
    const shown = generateSignedPolicyYaml('p', leaking)
    expect(shown).not.toContain('PRIVATE KEY')
    expect(shown).not.toContain('THISISNOTAREALKEY')
  })

  it('opens in the form again as it was saved', () => {
    const parsed = tryParseSignedPolicy(fromCluster(generateSignedPolicyYaml('signed-shop-images', rule())))
    expect(parsed).toEqual({
      name: 'signed-shop-images',
      rule: { images: ['harbor.example.com/shop/*', 'harbor.example.com/base/nginx'], keys: [{ name: 'release-2026', publicKey: PUBLIC + '\n' }] },
    })
    // One of a limited account carries the server's mark, which the server keeps.
    expect(tryParseSignedPolicy(fromCluster(generateSignedPolicyYaml('p', rule()), d => { d.metadata.annotations['sentinel.io/namespaces'] = 'shop' }))).not.toBeNull()
  })

  // Saving from the form writes the whole manifest again: what the form cannot
  // show would be lost, so such a policy stays in the YAML editor.
  it('stays in the YAML editor when it holds what the form cannot show', () => {
    const saved = generateSignedPolicyYaml('p', rule())
    expect(tryParseSignedPolicy(fromCluster(saved, d => { d.metadata.labels = { team: 'shop' } }))).toBeNull()
    expect(tryParseSignedPolicy(fromCluster(saved, d => { d.spec.somethingLater = true }))).toBeNull()
    expect(tryParseSignedPolicy(fromCluster(saved, d => { d.spec.keys[0].note = 'x' }))).toBeNull()
    expect(tryParseSignedPolicy('kind: ValidatingAdmissionPolicy\nmetadata:\n  name: p\n')).toBeNull()
    expect(tryParseSignedPolicy(': not yaml')).toBeNull()
  })

  it('is told from an admission policy by its kind', () => {
    expect(isSignedImagesManifest(generateSignedPolicyYaml('p', rule()))).toBe(true)
    expect(isSignedImagesManifest(generateSignedBindingYaml('b', 'p', 'all', []))).toBe(true)
    expect(isSignedImagesManifest('apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\n')).toBe(false)
    expect(isSignedImagesManifest('')).toBe(false)
  })
})

describe('Signed Images binding', () => {
  it('names its policy and its namespaces, and no action', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const all = yaml.load(generateSignedBindingYaml('b', 'signed-shop-images', 'all', [])) as any
    expect(all.kind).toBe('ImageSignaturePolicyBinding')
    expect(all.apiVersion).toBe('sentinel.io/v1')
    expect(all.spec).toEqual({ policyName: 'signed-shop-images' })
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const only = yaml.load(generateSignedBindingYaml('b', 'p', 'include', ['payments', 'shop'])) as any
    expect(only.spec.matchResources.namespaceSelector.matchExpressions).toEqual([
      { key: 'kubernetes.io/metadata.name', operator: 'In', values: ['payments', 'shop'] },
    ])
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const except = yaml.load(generateSignedBindingYaml('b', 'p', 'exclude', ['kube-system'])) as any
    expect(except.spec.matchResources.namespaceSelector.matchExpressions[0].operator).toBe('NotIn')
  })

  it('opens in the form again as it was saved', () => {
    for (const [mode, namespaces] of [['all', []], ['include', ['shop']], ['include', ['payments', 'shop']], ['exclude', ['kube-system']]] as const) {
      const parsed = tryParseSignedBinding(fromCluster(generateSignedBindingYaml('b', 'p', mode, [...namespaces])))
      expect(parsed).toEqual({ name: 'b', policyName: 'p', nsMode: mode, namespaces: [...namespaces] })
    }
    const saved = generateSignedBindingYaml('b', 'p', 'include', ['shop'])
    expect(tryParseSignedBinding(fromCluster(saved, d => { d.spec.matchResources.namespaceSelector.matchLabels = { team: 'a' } }))).toBeNull()
    expect(tryParseSignedBinding(fromCluster(saved, d => { d.metadata.labels = { a: 'b' } }))).toBeNull()
  })
})

describe('an image pattern', () => {
  it('is one repository, everything under a path, or every image', () => {
    for (const ok of ['', '*', 'nginx', 'bitnami/nginx', 'registry.example.com/team/app', 'registry.example.com:5000/team/*', 'registry.example.com/*', ' registry.example.com/team/* ']) {
      expect(imageProblem(ok), ok).toBe('')
    }
    for (const bad of ['**', '*/*', 'registry.example.com/team*', 'harbor.example.com*', 'r/x,y', 'r/x y', 'nginx:1.27',
      'registry.example.com/app@sha256:' + 'a'.repeat(64), 'Registry.example.com/app', 'https://registry.example.com/app']) {
      expect(imageProblem(bad), bad).toBe(IMAGE_RULE)
    }
    expect(imageProblem('registry.example.com')).toBe('To name every image of a registry, write registry.example.com/*. ' + IMAGE_RULE)
    expect(imageProblem('localhost')).toBe('To name every image of a registry, write localhost/*. ' + IMAGE_RULE)
    expect(imageProblem('localhost/app')).toBe('')
    expect(signedImagesRuleValid({ ...rule(), images: ['registry.example.com/team*'] })).toBe(false)
  })
})

describe('the YAML editor', () => {
  it('does not send a Signed Images manifest that holds a private key', () => {
    const withPrivate = generateSignedPolicyYaml('p', rule()).replace(PUBLIC.split('\n')[1], PRIVATE.split('\n')[1]).replace('BEGIN PUBLIC KEY', 'BEGIN PRIVATE KEY')
    expect(privateKeyInManifest(withPrivate)).toMatch(/private key/)
    expect(privateKeyInManifest(generateSignedBindingYaml('b', 'p', 'all', []) + '# -----BEGIN EC PRIVATE KEY-----\n')).toMatch(/private key/)
    expect(privateKeyInManifest(generateSignedPolicyYaml('p', rule()))).toBe('')
    // An admission policy is not this page's to judge by a word in it.
    expect(privateKeyInManifest('kind: ValidatingAdmissionPolicy\nmetadata:\n  name: no-PRIVATE KEY-mounts\n')).toBe('')
  })
})

describe('the list', () => {
  it('counts apart the keys that are not public keys', () => {
    expect(keysSummary([{ fingerprint: 'SHA256:aa' }])).toEqual({ count: '1 key', unusable: '' })
    expect(keysSummary([{ fingerprint: 'SHA256:aa' }, { fingerprint: '' }, { fingerprint: '' }])).toEqual({ count: '3 keys', unusable: '2 not a public key' })
  })
})

describe('what the list says of a policy\'s images', () => {
  const found = (signed: number, notSigned: number, notChecked: number) => ({ signed, notSigned, notChecked })
  it('says nothing of a policy nobody has looked at, or with nothing to say', () => {
    expect(foundBadges(undefined)).toEqual([])
    expect(foundBadges(found(0, 0, 0))).toEqual([])
  })
  it('tells a policy that was looked at and is all signed from one nobody looked at', () => {
    expect(foundBadges(found(12, 0, 0))).toEqual([{ text: '12 signed', tone: 'signed' }])
  })
  it('keeps signed, not signed and not checked apart', () => {
    expect(foundBadges(found(5, 3, 1))).toEqual([
      { text: '5 signed', tone: 'signed' },
      { text: '3 not signed', tone: 'not-signed' },
      { text: '1 not checked', tone: 'not-checked' },
    ])
    expect(foundBadges(found(0, 0, 2))).toEqual([{ text: '2 not checked', tone: 'not-checked' }])
  })
  it('counts nothing as clean while a binding cannot be read', () => {
    expect(foundBadges(found(12, 0, 0), true)).toEqual([{ text: 'Binding not read', tone: 'not-checked' }])
    expect(foundBadges(undefined, true)).toEqual([{ text: 'Binding not read', tone: 'not-checked' }])
    expect(foundBadges(found(4, 1, 0), true)).toEqual([
      { text: '1 not signed', tone: 'not-signed' },
      { text: 'Binding not read', tone: 'not-checked' },
    ])
  })
})
