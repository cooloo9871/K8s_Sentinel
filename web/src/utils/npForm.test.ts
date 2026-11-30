import { describe, expect, it } from 'vitest'
import yaml from 'js-yaml'
import { emptyRule } from './cnpForm'
import { emptyNPForm, npFormToYaml, tryParseNPForm, validateNPForm, type NPFormInput } from './npForm'

const spec = (f: NPFormInput) => (yaml.load(npFormToYaml(f)) as { spec: Record<string, unknown> }).spec

function base(): NPFormInput {
  return { ...emptyNPForm(), name: 'web', namespace: 'demo' }
}

describe('npFormToYaml', () => {
  it('writes a namespace-wide default deny: no labels, no rules, both directions named', () => {
    const f = base()
    f.ingress.denyAll = true
    f.egress.denyAll = true
    expect(spec(f)).toEqual({ podSelector: {}, policyTypes: ['Ingress', 'Egress'] })
  })

  it('leaves out a direction nobody filled in, so it stays unrestricted', () => {
    const f = base()
    f.subject = [{ key: 'app', value: 'web' }]
    f.ingress.rules = [{ ...emptyRule(), peerLabels: [{ key: 'app', value: 'client' }], ports: [{ port: '80', protocol: 'TCP' }] }]
    expect(spec(f)).toEqual({
      podSelector: { matchLabels: { app: 'web' } },
      policyTypes: ['Ingress'],
      ingress: [{
        from: [{ podSelector: { matchLabels: { app: 'client' } } }],
        ports: [{ port: 80, protocol: 'TCP' }],
      }],
    })
  })

  it('puts a peer namespace and its labels in one peer, which is "and" rather than "or"', () => {
    const f = base()
    f.egress.rules = [{ ...emptyRule(), peerLabels: [{ key: 'k8s-app', value: 'kube-dns' }], peerNamespace: 'kube-system', ports: [{ port: '53', protocol: 'UDP' }] }]
    expect(spec(f).egress).toEqual([{
      to: [{
        namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'kube-system' } },
        podSelector: { matchLabels: { 'k8s-app': 'kube-dns' } },
      }],
      ports: [{ port: 53, protocol: 'UDP' }],
    }])
  })

  it('writes a namespace alone, an address, and any peer', () => {
    const f = base()
    f.ingress.rules = [
      { ...emptyRule(), peerNamespace: 'ingress-nginx' },
      { ...emptyRule(), peerKind: 'cidr', peerCIDR: '10.0.0.5' },
      { ...emptyRule(), peerKind: 'any', ports: [{ port: '443', protocol: 'TCP' }] },
    ]
    expect(spec(f).ingress).toEqual([
      { from: [{ namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'ingress-nginx' } } }] },
      { from: [{ ipBlock: { cidr: '10.0.0.5/32' } }] },
      { ports: [{ port: 443, protocol: 'TCP' }] },
    ])
  })
})

describe('validateNPForm', () => {
  it('refuses a policy that restricts nothing', () => {
    expect(validateNPForm(base())).toContain('At least one direction needs a rule or Deny all.')
  })

  it('refuses a label peer with neither a label nor a namespace, and what only Cilium has', () => {
    const f = base()
    f.ingress.rules = [emptyRule(), { ...emptyRule(), peerKind: 'fqdn', peerFQDN: 'github.com' }]
    const errors = validateNPForm(f)
    expect(errors).toContain('Ingress rule 1: From needs a label or a namespace.')
    expect(errors).toContain('Ingress rule 2: A Kubernetes NetworkPolicy has no fqdn peer.')
  })
})

describe('tryParseNPForm', () => {
  it('reopens what the form wrote', () => {
    const f = base()
    f.subject = [{ key: 'app', value: 'web' }]
    f.ingress.rules = [
      { ...emptyRule(), peerLabels: [{ key: 'app', value: 'client' }], peerNamespace: 'other', ports: [{ port: '80', protocol: 'TCP' }] },
      { ...emptyRule(), peerKind: 'any' },
    ]
    f.egress.denyAll = true
    expect(tryParseNPForm(npFormToYaml(f))).toEqual(f)
  })

  const written = (specYaml: string) => `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web
  namespace: demo
  annotations:
    sentinel.io/builder: "true"
spec:
${specYaml}`

  it.each([
    ['matchExpressions on the subject', `  podSelector:
    matchExpressions:
      - key: app
        operator: Exists
  policyTypes:
    - Ingress
`],
    ['an ipBlock with an exception', `  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: 10.0.0.0/8
            except:
              - 10.1.0.0/16
`],
    ['a named port', `  podSelector: {}
  policyTypes:
    - Ingress
  ingress:
    - ports:
        - port: http
          protocol: TCP
`],
    ['two peers in one rule', `  podSelector: {}
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: a
        - podSelector:
            matchLabels:
              app: b
`],
    ['policyTypes left out', `  podSelector: {}
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: a
`],
  ])('sends %s to the YAML editor', (_what, specYaml) => {
    expect(tryParseNPForm(written(specYaml))).toBeNull()
  })

  it('does not open a policy it did not write, or one of another kind', () => {
    const f = base()
    f.ingress.denyAll = true
    const y = npFormToYaml(f)
    expect(tryParseNPForm(y.replace('sentinel.io/builder: \'true\'', 'other: x'))).toBeNull()
    expect(tryParseNPForm(y.replace('kind: NetworkPolicy', 'kind: CiliumNetworkPolicy'))).toBeNull()
  })
})
