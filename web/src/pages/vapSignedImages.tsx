// Signed Images: a rule type of the Admission Policy page that is not a
// ValidatingAdmissionPolicy. The API server cannot look into a registry, so
// the rule is kept in kinds of Sentinel's own (deploy/sentinel.yaml).
//
// This version stores the rule and shows it. Nothing is admitted or refused by
// it yet, and nothing written here may read as if it were: no failure policy,
// no validation action.
import { useEffect, useState } from 'react'
import yaml from 'js-yaml'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

export interface SignedKey { name: string; publicKey: string }
export interface SignedImagesRule { images: string[]; keys: SignedKey[] }
export type SignedNsMode = 'all' | 'include' | 'exclude'

export const SIGNED_API_VERSION = 'sentinel.io/v1'
export const SIGNED_POLICY_KIND = 'ImageSignaturePolicy'
export const SIGNED_BINDING_KIND = 'ImageSignaturePolicyBinding'

export const emptySignedImagesRule = (): SignedImagesRule => ({ images: [''], keys: [{ name: '', publicKey: '' }] })

const PEM = /^-----BEGIN PUBLIC KEY-----\s+[A-Za-z0-9+/=\s]+-----END PUBLIC KEY-----$/

const PRIVATE_KEY_PASTED = 'This is a private key. Paste the public key (cosign.pub).'

// What is wrong with a pasted key, or '' when it is a public key or nothing yet.
export function publicKeyProblem(text: string): string {
  if (text.includes('PRIVATE KEY')) return PRIVATE_KEY_PASTED
  const t = text.trim()
  if (t === '' || PEM.test(t)) return ''
  return 'One PEM public key: -----BEGIN PUBLIC KEY----- to -----END PUBLIC KEY-----'
}

// What an image pattern may be: the same expression, and the same sentence,
// as internal/imagesig/pattern.go and the resource kind hold.
export const IMAGE_PATTERN = /^(\*|([a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?\/)?([a-z0-9]+([._-]+[a-z0-9]+)*\/)*([a-z0-9]+([._-]+[a-z0-9]+)*|\*))$/
export const IMAGE_RULE = 'An image is one repository (registry.example.com/team/app) or everything under a path (registry.example.com/team/*); * alone is every image. Lower case, without tag or digest.'

// What is wrong with an image pattern, or '' when it is one or nothing yet.
export function imageProblem(text: string): string {
  const image = text.trim()
  if (image === '') return ''
  if (!IMAGE_PATTERN.test(image) || image.length > 512) return IMAGE_RULE
  // A container runtime would read a host alone as an image of Docker Hub.
  if (!image.includes('/') && (/[.:]/.test(image) || image === 'localhost')) return `To name every image of a registry, write ${image}/*. ${IMAGE_RULE}`
  return ''
}

const imageOk = (image: string) => imageProblem(image) === ''

// A manifest written in the YAML editor is refused here, before it is sent,
// when it holds a private key: Sentinel would refuse it too, but by then it
// has crossed the network.
export function privateKeyInManifest(rawYaml: string): string {
  return isSignedImagesManifest(rawYaml) && rawYaml.includes('PRIVATE KEY') ? PRIVATE_KEY_PASTED : ''
}

// What the list says of a policy's images, as they were the last time someone
// opened them: how many are signed, how many not, how many could not be
// checked. The three are never added together. A policy nobody has looked at
// says nothing, and so differs from one that was looked at and is all signed.
// With a binding that cannot be read, what was found is not all there is: the
// signed count is left out, and the list says why.
export type FoundTone = 'signed' | 'not-signed' | 'not-checked'
export function foundBadges(found?: { signed: number; notSigned: number; notChecked: number }, bindingUnread?: boolean): { text: string; tone: FoundTone }[] {
  const out: { text: string; tone: FoundTone }[] = []
  if (found?.signed && !bindingUnread) out.push({ text: `${found.signed} signed`, tone: 'signed' })
  if (found?.notSigned) out.push({ text: `${found.notSigned} not signed`, tone: 'not-signed' })
  if (found?.notChecked) out.push({ text: `${found.notChecked} not checked`, tone: 'not-checked' })
  if (bindingUnread) out.push({ text: 'Binding not read', tone: 'not-checked' })
  return out
}

// The keys of a policy as its row in the list says them. One written past
// Sentinel that is not a public key has no fingerprint, and is counted apart.
export function keysSummary(keys: { fingerprint: string }[]): { count: string; unusable: string } {
  const bad = keys.filter(k => !k.fingerprint).length
  return {
    count: `${keys.length} ${keys.length === 1 ? 'key' : 'keys'}`,
    unusable: bad === 0 ? '' : `${bad} not a public key`,
  }
}
const cleanImages = (rule: SignedImagesRule) => rule.images.map(i => i.trim()).filter(Boolean)

export function signedImagesRuleValid(rule: SignedImagesRule): boolean {
  const images = cleanImages(rule)
  const names = rule.keys.map(k => k.name.trim())
  return images.length > 0 && images.every(imageOk)
    && rule.keys.length > 0
    && names.every(Boolean) && new Set(names).size === names.length
    && rule.keys.every(k => k.publicKey.trim() !== '' && publicKeyProblem(k.publicKey) === '')
}

const quote = (s: string) => JSON.stringify(s)

export function generateSignedPolicyYaml(name: string, rule: SignedImagesRule): string {
  const images = cleanImages(rule)
  const lines = [
    `apiVersion: ${SIGNED_API_VERSION}`,
    `kind: ${SIGNED_POLICY_KIND}`,
    'metadata:',
    `  name: ${quote(name.trim() || 'my-policy')}`,
    '  annotations:',
    '    sentinel.io/builder: "true"',
    'spec:',
    '  images:',
    ...(images.length ? images : ['registry.example.com/team/*']).map(i => `    - ${quote(i)}`),
    '  keys:',
  ]
  for (const key of rule.keys) {
    lines.push(`    - name: ${quote(key.name.trim())}`)
    // What is not a public key is not shown: it may be a private one, and
    // this text is on the screen.
    const text = publicKeyProblem(key.publicKey) === '' ? key.publicKey.trim() : ''
    if (text === '') {
      lines.push('      publicKey: ""')
    } else {
      lines.push('      publicKey: |', ...text.split('\n').map(l => `        ${l.trim()}`))
    }
  }
  return lines.join('\n') + '\n'
}

export function generateSignedBindingYaml(name: string, policyName: string, nsMode: SignedNsMode, namespaces: string[]): string {
  const nsList = namespaces.map(n => n.trim()).filter(Boolean)
  const lines = [
    `apiVersion: ${SIGNED_API_VERSION}`,
    `kind: ${SIGNED_BINDING_KIND}`,
    'metadata:',
    `  name: ${quote(name.trim() || 'my-binding')}`,
    '  annotations:',
    '    sentinel.io/builder: "true"',
    'spec:',
    `  policyName: ${quote(policyName.trim() || 'my-policy')}`,
  ]
  if (nsMode !== 'all' && nsList.length > 0) {
    lines.push(
      '  matchResources:',
      '    namespaceSelector:',
      '      matchExpressions:',
      '        - key: kubernetes.io/metadata.name',
      `          operator: ${nsMode === 'include' ? 'In' : 'NotIn'}`,
      '          values:',
      ...nsList.map(n => `            - ${quote(n)}`),
    )
  }
  return lines.join('\n') + '\n'
}

type Doc = { apiVersion?: unknown; kind?: unknown; metadata?: { name?: unknown; labels?: object; annotations?: Record<string, unknown> }; spec?: Record<string, unknown> }

function load(rawYaml: string): Doc | null {
  try {
    const doc = yaml.load(rawYaml)
    return doc && typeof doc === 'object' ? doc as Doc : null
  } catch {
    return null
  }
}

// isSignedImagesManifest tells which routes a manifest is written through.
export function isSignedImagesManifest(rawYaml: string): boolean {
  const kind = load(rawYaml)?.kind
  return kind === SIGNED_POLICY_KIND || kind === SIGNED_BINDING_KIND
}

// The form writes the whole manifest again, so it opens only what it can
// show in full: no labels, no annotations but Sentinel's own, no other field.
const OWN_ANNOTATIONS = ['sentinel.io/builder', 'sentinel.io/created-by', 'sentinel.io/namespaces', 'kubectl.kubernetes.io/last-applied-configuration']
const only = (o: object | undefined, ...fields: string[]) => Object.keys(o ?? {}).every(k => fields.includes(k))

function opens(doc: Doc | null, kind: string): doc is Doc {
  return !!doc && doc.kind === kind && doc.apiVersion === SIGNED_API_VERSION
    && typeof doc.metadata?.name === 'string'
    && Object.keys(doc.metadata.labels ?? {}).length === 0
    && only(doc.metadata.annotations, ...OWN_ANNOTATIONS)
}

export function tryParseSignedPolicy(rawYaml: string): { name: string; rule: SignedImagesRule } | null {
  const doc = load(rawYaml)
  if (!opens(doc, SIGNED_POLICY_KIND) || !only(doc.spec, 'images', 'keys')) return null
  const images = doc.spec?.images
  const keys = doc.spec?.keys
  if (!Array.isArray(images) || !Array.isArray(keys)) return null
  if (!images.every(i => typeof i === 'string')) return null
  if (!keys.every(k => k && only(k, 'name', 'publicKey') && typeof k.name === 'string' && typeof k.publicKey === 'string')) return null
  return {
    name: doc.metadata!.name as string,
    rule: { images: images as string[], keys: (keys as SignedKey[]).map(k => ({ name: k.name, publicKey: k.publicKey })) },
  }
}

export function tryParseSignedBinding(rawYaml: string): { name: string; policyName: string; nsMode: SignedNsMode; namespaces: string[] } | null {
  const doc = load(rawYaml)
  if (!opens(doc, SIGNED_BINDING_KIND) || !only(doc.spec, 'policyName', 'matchResources')) return null
  const policyName = doc.spec?.policyName
  if (typeof policyName !== 'string') return null
  const base = { name: doc.metadata!.name as string, policyName }
  const match = doc.spec?.matchResources as { namespaceSelector?: { matchLabels?: Record<string, string>; matchExpressions?: { key: string; operator: string; values?: string[] }[] } } | undefined
  if (!only(match, 'namespaceSelector')) return null
  const sel = match?.namespaceSelector
  if (!sel || Object.keys(sel).length === 0) return { ...base, nsMode: 'all', namespaces: [] }
  if (!only(sel, 'matchLabels', 'matchExpressions')) return null
  const labels = Object.entries(sel.matchLabels ?? {})
  const exprs = sel.matchExpressions ?? []
  if (labels.length === 1 && exprs.length === 0 && labels[0][0] === 'kubernetes.io/metadata.name') {
    return { ...base, nsMode: 'include', namespaces: [labels[0][1]] }
  }
  if (labels.length === 0 && exprs.length === 1 && exprs[0].key === 'kubernetes.io/metadata.name'
    && (exprs[0].operator === 'In' || exprs[0].operator === 'NotIn') && (exprs[0].values ?? []).length > 0) {
    return { ...base, nsMode: exprs[0].operator === 'In' ? 'include' : 'exclude', namespaces: exprs[0].values! }
  }
  return null
}

// fingerprint is what names a key in the lists and in the Audit Log: the
// SHA-256 of the key, as `openssl pkey -pubin -outform DER | sha256sum` prints
// it. Only where the browser can compute one (a page served over HTTPS).
async function fingerprint(text: string): Promise<string> {
  if (!globalThis.crypto?.subtle || text.trim() === '' || publicKeyProblem(text) !== '') return ''
  try {
    const der = Uint8Array.from(atob(text.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '')), c => c.charCodeAt(0))
    const sum = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', der))
    return 'SHA256:' + Array.from(sum, b => b.toString(16).padStart(2, '0')).join('')
  } catch {
    return ''
  }
}

function KeyFingerprint({ text }: { text: string }) {
  const [value, setValue] = useState('')
  useEffect(() => {
    let current = true
    fingerprint(text).then(v => { if (current) setValue(v) })
    return () => { current = false }
  }, [text])
  return value ? <span className="truncate font-mono text-xs text-muted-foreground" title={value}>{value.slice(0, 23)}</span> : null
}

export function SignedImagesFields({ rule, onChange }: { rule: SignedImagesRule; onChange: (rule: SignedImagesRule) => void }) {
  const setImage = (i: number, v: string) => onChange({ ...rule, images: rule.images.map((x, idx) => idx === i ? v : x) })
  const setKey = (i: number, patch: Partial<SignedKey>) => onChange({ ...rule, keys: rule.keys.map((x, idx) => idx === i ? { ...x, ...patch } : x) })
  const names = rule.keys.map(k => k.name.trim())
  // A private key pasted by mistake is not kept, here or in the page: the box
  // is emptied and says why.
  const [refused, setRefused] = useState<number | null>(null)
  const paste = (i: number, text: string) => {
    const isPrivate = text.includes('PRIVATE KEY')
    setRefused(isPrivate ? i : null)
    setKey(i, { publicKey: isPrivate ? '' : text })
  }
  return (
    <>
      <div className="flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <Label>Images</Label>
          <Button variant="outline" size="sm" onClick={() => onChange({ ...rule, images: [...rule.images, ''] })}>+ Add Image</Button>
        </div>
        {rule.images.map((image, i) => (
          <div key={i} className="flex flex-col gap-1">
            <div className="flex items-center gap-2">
              <Input value={image} onChange={e => setImage(i, e.target.value)} aria-label={`Image ${i + 1}`}
                aria-invalid={!imageOk(image)} placeholder="registry.example.com/team/*" className="text-sm" />
              {rule.images.length > 1 && (
                <Button variant="ghost" size="sm" className="h-6 px-2 text-xs text-destructive hover:text-destructive"
                  onClick={() => onChange({ ...rule, images: rule.images.filter((_, idx) => idx !== i) })}>
                  Remove
                </Button>
              )}
            </div>
            {!imageOk(image) && <p className="text-xs text-destructive">{imageProblem(image)}</p>}
          </div>
        ))}
      </div>

      <div className="flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <Label>Trusted Keys</Label>
          <Button variant="outline" size="sm" onClick={() => onChange({ ...rule, keys: [...rule.keys, { name: '', publicKey: '' }] })}>+ Add Key</Button>
        </div>
        {rule.keys.map((key, i) => {
          const problem = refused === i ? publicKeyProblem('PRIVATE KEY') : publicKeyProblem(key.publicKey)
          const twice = key.name.trim() !== '' && names.indexOf(key.name.trim()) !== i
          return (
            <div key={i} className="flex flex-col gap-3 rounded-lg border p-4">
              <div className="flex items-center justify-between gap-3">
                <span className="shrink-0 text-xs font-medium text-muted-foreground">Key {i + 1}</span>
                <KeyFingerprint text={key.publicKey} />
                {rule.keys.length > 1 && (
                  <Button variant="ghost" size="sm" className="h-6 px-2 text-xs text-destructive hover:text-destructive"
                    onClick={() => onChange({ ...rule, keys: rule.keys.filter((_, idx) => idx !== i) })}>
                    Remove
                  </Button>
                )}
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">Name</span>
                <Input value={key.name} onChange={e => setKey(i, { name: e.target.value })} aria-label={`Key ${i + 1} name`}
                  aria-invalid={twice} className="h-8 text-sm" />
                {twice && <p className="text-xs text-destructive">Another key has this name.</p>}
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-xs text-muted-foreground">Public Key</span>
                <textarea
                  value={key.publicKey}
                  onChange={e => paste(i, e.target.value)}
                  aria-label={`Key ${i + 1} public key`} aria-invalid={problem !== ''}
                  rows={4} spellCheck={false} placeholder="-----BEGIN PUBLIC KEY-----"
                  className="w-full resize-none rounded-lg border border-input bg-transparent px-2.5 py-2 font-mono text-xs leading-relaxed outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20"
                />
                {problem && <p className="text-xs text-destructive">{problem}</p>}
              </div>
            </div>
          )
        })}
      </div>
    </>
  )
}
