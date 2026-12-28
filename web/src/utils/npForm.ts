import yaml from 'js-yaml'
import {
  BUILDER_ANNOTATION, DNS1123, FROM_TRAFFIC_ANNOTATION, PROTOCOLS,
  emptyLabel, formAnnotations, emptyRule, filledPorts, isV4CIDR, isV6CIDR, labelRowErrors, normalizeCIDR, peerLabel,
  type CNPDirection, type CNPRule, type LabelPair,
} from './cnpForm'

// Builds a Kubernetes NetworkPolicy from the rule form.
//
// It shares the shape of the Cilium form, one "Applies to" above a list of
// rules per direction, and is narrower where Kubernetes is: always namespaced,
// allow rules only, peers by label, namespace or address, and nothing above L4.

// How Kubernetes names a namespace in a selector: the label every namespace
// carries with its own name.
export const NAMESPACE_NAME_LABEL = 'kubernetes.io/metadata.name'

/**
 * One direction of the policy. Rules make the direction allow only what they
 * name. With no rules it is either left out of the policy, or shut entirely:
 * Kubernetes has no deny rule, so "deny all" is a direction that is restricted
 * and allows nothing.
 */
export interface NPSection {
  denyAll: boolean
  rules: CNPRule[]
}

export interface NPFormInput {
  name: string
  namespace: string
  // No label selects every pod in the namespace, which is how a namespace-wide
  // default deny is written.
  subject: LabelPair[]
  ingress: NPSection
  egress: NPSection
  // The stretch of traffic the policy was proposed from, where it was.
  fromTraffic?: string
}

export function emptyNPForm(): NPFormInput {
  return {
    name: '', namespace: '', subject: [emptyLabel()],
    ingress: { denyAll: false, rules: [] },
    egress: { denyAll: false, rules: [] },
  }
}

/** Whether the policy says anything about this direction. */
function restricted(section: NPSection): boolean {
  return section.denyAll || section.rules.length > 0
}

function sectionsOf(input: NPFormInput): { direction: CNPDirection; section: NPSection }[] {
  return [
    { direction: 'ingress', section: input.ingress },
    { direction: 'egress', section: input.egress },
  ]
}

/** Label rows as a matchLabels map, dropping rows left blank. */
export function plainMatchLabels(pairs: LabelPair[]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const p of pairs) {
    if (p.key.trim() && p.value.trim()) out[p.key.trim()] = p.value.trim()
  }
  return out
}

function labelPairs(labels: Record<string, string> | undefined): LabelPair[] {
  const pairs = Object.entries(labels ?? {}).map(([key, value]) => ({ key, value }))
  return pairs.length > 0 ? pairs : [emptyLabel()]
}

export function validateNPForm(input: NPFormInput): string[] {
  const errors: string[] = []
  if (!input.name.trim()) {
    errors.push('Name is required.')
  } else if (!DNS1123.test(input.name.trim())) {
    errors.push('Name must be lowercase alphanumeric or "-", starting and ending alphanumeric.')
  }
  if (!input.namespace.trim()) errors.push('Namespace is required.')
  errors.push(...labelRowErrors(input.subject, 'Applies to'))

  if (!restricted(input.ingress) && !restricted(input.egress)) {
    errors.push('At least one direction needs a rule or Deny all.')
  }

  for (const { direction, section } of sectionsOf(input)) {
    const side = peerLabel(direction)
    const where = direction === 'ingress' ? 'Ingress' : 'Egress'
    section.rules.forEach((r, i) => {
      const at = section.rules.length > 1 ? `${where} rule ${i + 1}: ` : `${where}: `
      if (r.peerKind === 'cidr') {
        const v = r.peerCIDR.trim()
        if (!v) errors.push(`${at}${side} needs an IP or CIDR.`)
        else if (!isV4CIDR(v) && !isV6CIDR(v)) errors.push(`${at}${v} is not an IP or CIDR.`)
      } else if (r.peerKind === 'labels') {
        if (Object.keys(plainMatchLabels(r.peerLabels)).length === 0 && !r.peerNamespace.trim()) {
          errors.push(`${at}${side} needs a label or a namespace.`)
        }
        errors.push(...labelRowErrors(r.peerLabels, `${at}${side}`))
      } else if (r.peerKind !== 'any') {
        errors.push(`${at}A Kubernetes NetworkPolicy has no ${r.peerKind} peer.`)
      }
      r.ports.forEach((p, pi) => {
        const port = p.port.trim()
        const label = r.ports.length > 1 ? ` ${pi + 1}` : ''
        if (!port) {
          errors.push(`${at}Port${label} is empty. Fill it in or remove it.`)
        } else if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
          errors.push(`${at}Port${label} must be a number between 1 and 65535.`)
        }
        if (!PROTOCOLS.includes(p.protocol)) errors.push(`${at}Port${label} has an unsupported protocol.`)
      })
    })
  }
  return errors
}

interface Selector { matchLabels?: Record<string, string>; matchExpressions?: unknown }
interface Peer {
  podSelector?: Selector
  namespaceSelector?: Selector
  ipBlock?: { cidr?: string; except?: unknown }
}
interface NativeRule {
  from?: Peer[]
  to?: Peer[]
  ports?: { port?: number | string; protocol?: string; endPort?: number }[]
}

function toNativeRule(r: CNPRule, direction: CNPDirection): NativeRule {
  const out: NativeRule = {}
  let peer: Peer | null = null
  if (r.peerKind === 'cidr') {
    peer = { ipBlock: { cidr: normalizeCIDR(r.peerCIDR) } }
  } else if (r.peerKind === 'labels') {
    peer = {}
    // A namespace beside labels narrows them to that namespace; without it the
    // labels match pods in the policy's own.
    if (r.peerNamespace.trim()) {
      peer.namespaceSelector = { matchLabels: { [NAMESPACE_NAME_LABEL]: r.peerNamespace.trim() } }
    }
    const labels = plainMatchLabels(r.peerLabels)
    if (Object.keys(labels).length > 0) peer.podSelector = { matchLabels: labels }
  }
  if (peer) out[direction === 'ingress' ? 'from' : 'to'] = [peer]
  const ports = filledPorts(r).map(p => ({ port: Number(p.port.trim()), protocol: p.protocol }))
  if (ports.length > 0) out.ports = ports
  return out
}

/** Generates the policy YAML, or '' while the form is not valid. */
export function npFormToYaml(input: NPFormInput): string {
  if (validateNPForm(input).length > 0) return ''

  const labels = plainMatchLabels(input.subject)
  const spec: Record<string, unknown> = {
    podSelector: Object.keys(labels).length > 0 ? { matchLabels: labels } : {},
  }
  // policyTypes is what restricts a direction; the rules only say what is then
  // let through. Naming it always is what lets "deny all" and "egress only" be
  // written at all.
  const policyTypes: string[] = []
  for (const { direction, section } of sectionsOf(input)) {
    if (!restricted(section)) continue
    policyTypes.push(direction === 'ingress' ? 'Ingress' : 'Egress')
    if (section.rules.length > 0) spec[direction] = section.rules.map(r => toNativeRule(r, direction))
  }
  spec.policyTypes = policyTypes

  return yaml.dump({
    apiVersion: 'networking.k8s.io/v1',
    kind: 'NetworkPolicy',
    metadata: {
      name: input.name.trim(),
      namespace: input.namespace.trim(),
      annotations: formAnnotations(input.fromTraffic),
    },
    spec,
  }, { noRefs: true, lineWidth: 120 })
}

interface ParsedDoc {
  kind?: string
  metadata?: {
    name?: string
    namespace?: string
    annotations?: Record<string, unknown>
    labels?: Record<string, unknown>
  }
  spec?: Record<string, unknown>
}

/**
 * Reads a policy this form generated back into form state. Null for anything
 * else: saving regenerates the whole manifest, so a policy the fields cannot
 * reproduce exactly would lose what they cannot show. The caller falls back to
 * the YAML editor.
 */
export function tryParseNPForm(rawYaml: string): NPFormInput | null {
  let doc: ParsedDoc
  try {
    doc = yaml.load(rawYaml) as ParsedDoc
  } catch {
    return null
  }
  if (doc?.kind !== 'NetworkPolicy' || !doc.spec) return null
  if (String(doc.metadata?.annotations?.[BUILDER_ANNOTATION]) !== 'true') return null
  if (Object.keys(doc.metadata?.labels ?? {}).length > 0) return null

  const spec = doc.spec
  const types = Array.isArray(spec.policyTypes) ? spec.policyTypes as string[] : []
  const result = emptyNPForm()
  result.name = doc.metadata?.name ?? ''
  result.namespace = doc.metadata?.namespace ?? ''
  result.subject = labelPairs((spec.podSelector as Selector | undefined)?.matchLabels)
  const fromTraffic = doc.metadata?.annotations?.[FROM_TRAFFIC_ANNOTATION]
  if (typeof fromTraffic === 'string') result.fromTraffic = fromTraffic

  for (const direction of ['ingress', 'egress'] as CNPDirection[]) {
    const raw = spec[direction]
    const rules: CNPRule[] = []
    for (const nr of (Array.isArray(raw) ? raw : []) as NativeRule[]) {
      const rule = emptyRule()
      const peers = direction === 'ingress' ? nr.from : nr.to
      if (!peers || peers.length === 0) {
        rule.peerKind = 'any'
      } else if (peers.length !== 1) {
        return null
      } else if (peers[0].ipBlock) {
        rule.peerKind = 'cidr'
        rule.peerCIDR = peers[0].ipBlock.cidr ?? ''
      } else {
        rule.peerKind = 'labels'
        rule.peerLabels = labelPairs(peers[0].podSelector?.matchLabels)
        rule.peerNamespace = peers[0].namespaceSelector?.matchLabels?.[NAMESPACE_NAME_LABEL] ?? ''
      }
      rule.ports = (nr.ports ?? []).map(p => ({ port: String(p.port ?? ''), protocol: p.protocol ?? 'TCP' }))
      rules.push(rule)
    }
    const named = types.includes(direction === 'ingress' ? 'Ingress' : 'Egress')
    result[direction] = { denyAll: named && rules.length === 0, rules }
  }

  // Everything the fields cannot show (matchExpressions, a namespace chosen by
  // other labels, ipBlock.except, a named port, a port range, policyTypes left
  // out) comes out different when regenerated, and sends the policy to YAML.
  const regen = yaml.load(npFormToYaml(result)) as ParsedDoc | undefined
  if (!regen || yaml.dump(regen.spec, { sortKeys: true }) !== yaml.dump(spec, { sortKeys: true })) {
    return null
  }
  return result
}
