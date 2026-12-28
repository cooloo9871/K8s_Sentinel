import type { NetworkPolicyKind, TrafficProposal, TrafficRow, TrafficRule } from '../api/client'
import {
  emptyForm, emptyLabel, emptyRule,
  type CNPFormInput, type CNPRule, type LabelPair,
} from './cnpForm'
import { emptyNPForm, type NPFormInput } from './npForm'
import { formatTWDate } from './time'

// What the page does with a proposal once it has it: which rows a kind of
// policy can write, what a selection would do to every connection that was
// seen, and the form the selection opens as.

/** The rules that allow a row in one kind of policy; none where it cannot. */
export function rulesOf(row: TrafficRow, kind: NetworkPolicyKind): TrafficRule[] {
  return (kind === 'cilium' ? row.cilium : row.native) ?? []
}

export function writable(row: TrafficRow, kind: NetworkPolicyKind): boolean {
  return !row.probe && rulesOf(row, kind).length > 0
}

/** The rows ticked to begin with. */
export function defaultSelection(rows: TrafficRow[], kind: NetworkPolicyKind): Set<string> {
  return new Set(rows.filter(r => r.selected && writable(r, kind)).map(r => r.id))
}

/**
 * What applying the selection does to a connection that was seen.
 *
 * - allowed: it got through the last time it was seen, and still would.
 * - blocked: it got through, and would not.
 * - denied: it was being denied already, and nothing here lets it through.
 * - unknown: there is no saying. A rule allows it, but it was being denied by
 *   something, or a policy that can deny it has changed since it was last
 *   seen getting through.
 *
 * A direction with no ticked row is left out of the policy and stays as it
 * is: nothing in it is blocked by this policy, ticked or not.
 */
export type Outcome = 'allowed' | 'blocked' | 'denied' | 'unknown'

export interface Preview {
  /** Per row, leaving out the kubelet's probes, which no policy stops. */
  rows: { row: TrafficRow; outcome: Outcome; untouched: boolean }[]
  count: Record<Outcome, number>
}

export function preview(rows: TrafficRow[], selected: Set<string>, kind: NetworkPolicyKind): Preview {
  const ticked = (r: TrafficRow) => selected.has(r.id) && writable(r, kind)
  const restricted = {
    ingress: rows.some(r => r.direction === 'ingress' && ticked(r)),
    egress: rows.some(r => r.direction === 'egress' && ticked(r)),
  }
  const out: Preview = { rows: [], count: { allowed: 0, blocked: 0, denied: 0, unknown: 0 } }
  for (const row of rows) {
    if (row.probe) continue
    const untouched = !restricted[row.direction]
    let outcome: Outcome
    if (row.blocked) outcome = ticked(row) ? 'unknown' : 'denied'
    else if (untouched) outcome = row.doubtUntouched ? 'unknown' : 'allowed'
    else if (ticked(row)) outcome = row.doubt ? 'unknown' : 'allowed'
    else outcome = 'blocked'
    out.rows.push({ row, outcome, untouched })
    out.count[outcome] += row.connections
  }
  return out
}

// The form takes "namespace" and "ns" for Cilium's namespace label. A pod label
// that really has one of those names is written with its source, which Cilium
// reads as the pod's own label and the form leaves alone.
function ciliumKey(key: string): string {
  return key === 'namespace' || key === 'ns' ? 'k8s:' + key : key
}

function pairs(labels: Record<string, string> | undefined, cilium: boolean): LabelPair[] {
  const out = Object.entries(labels ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => ({ key: cilium ? ciliumKey(key) : key, value }))
  return out.length > 0 ? out : [emptyLabel()]
}

function formRule(r: TrafficRule, cilium: boolean): CNPRule {
  return {
    ...emptyRule(),
    peerKind: r.peerKind,
    peerLabels: pairs(r.labels, cilium),
    peerNamespace: r.namespace ?? '',
    peerEntity: r.entity ?? 'world',
    peerCIDR: r.cidr ?? '',
    ports: (r.ports ?? []).map(p => ({ ...p })),
  }
}

/**
 * The rules of the ticked rows in one direction, one for each peer: the ports
 * of the same peer are gathered into one rule, and a peer allowed on every
 * port has no list of them.
 */
function sectionRules(rows: TrafficRow[], kind: NetworkPolicyKind): CNPRule[] {
  const byPeer = new Map<string, { rule: CNPRule; anyPort: boolean }>()
  for (const row of rows) {
    for (const r of rulesOf(row, kind)) {
      const { ports, ...peer } = r
      const key = JSON.stringify(peer, Object.keys(peer).sort())
        + JSON.stringify(Object.entries(r.labels ?? {}).sort())
      const got = byPeer.get(key)
      if (!got) {
        byPeer.set(key, { rule: formRule(r, kind === 'cilium'), anyPort: !ports?.length })
        continue
      }
      got.anyPort = got.anyPort || !ports?.length
      for (const p of ports ?? []) {
        if (!got.rule.ports.some(q => q.port === p.port && q.protocol === p.protocol)) got.rule.ports.push({ ...p })
      }
    }
  }
  return [...byPeer.values()].map(({ rule, anyPort }) => (anyPort ? { ...rule, ports: [] } : rule))
}

/** What the form is handed, and what it says above itself. */
export interface FromTraffic {
  kind: NetworkPolicyKind
  cilium?: CNPFormInput
  native?: NPFormInput
  workload: { namespace: string; kind: string; name: string }
  from: string
  to: string
  blocked: number
  unknown: number
}

/** The form the selection opens as. */
export function toForm(p: TrafficProposal, selected: Set<string>, kind: NetworkPolicyKind): FromTraffic {
  const ticked = p.rows.filter(r => selected.has(r.id) && writable(r, kind))
  const rules = (direction: 'ingress' | 'egress') =>
    sectionRules(ticked.filter(r => r.direction === direction), kind)
  const name = `${p.name}-from-traffic`
  const fromTraffic = `${p.from}/${p.to}`
  const seen = preview(p.rows, selected, kind)
  const out: FromTraffic = {
    kind,
    workload: { namespace: p.namespace, kind: p.kind, name: p.name },
    from: p.from, to: p.to,
    blocked: seen.count.blocked, unknown: seen.count.unknown,
  }
  if (kind === 'cilium') {
    out.cilium = {
      ...emptyForm(),
      name, namespace: p.namespace, fromTraffic,
      comment: `From traffic, ${formatTWDate(p.from)} to ${formatTWDate(p.to)}`,
      subject: pairs(p.selector, true),
      ingress: { mode: 'whitelist', rules: rules('ingress') },
      egress: { mode: 'whitelist', rules: rules('egress') },
    }
  } else {
    out.native = {
      ...emptyNPForm(),
      name, namespace: p.namespace, fromTraffic,
      subject: pairs(p.selector, false),
      ingress: { denyAll: false, rules: rules('ingress') },
      egress: { denyAll: false, rules: rules('egress') },
    }
  }
  return out
}
