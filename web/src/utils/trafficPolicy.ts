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
 *   something, or a policy that can stop it was written since it was last seen
 *   getting through; or a ticked rule is wide enough that it may reach it.
 *
 * A connection is judged against every ticked rule, not its own row's alone:
 * a rule for every port of a peer, or for every peer on a port, lets through
 * rows that are not ticked.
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

type Cover = 0 | 1 | 2 // no, there is no saying, yes

/** What a row's peer is: its own rule, of this kind or else of the other. */
function identity(row: TrafficRow, kind: NetworkPolicyKind): TrafficRule[] {
  const own = rulesOf(row, kind)
  return own.length > 0 ? own : (row.cilium ?? row.native ?? [])
}

const EVERYWHERE = new Set(['0.0.0.0/0', '::/0'])

function coversPeer(rule: TrafficRule, self: TrafficRule[]): Cover {
  if (rule.peerKind === 'any' || (rule.peerKind === 'entity' && rule.entity === 'all')) return 2
  // No rule says what the row's peer is: a pod whose workload is gone, an
  // address with no identity. A rule for one peer by name may or may not be it.
  if (self.length === 0) return 1
  const outside = (r: TrafficRule) => r.peerKind === 'cidr' || (r.peerKind === 'entity' && r.entity === 'world')
  const one = (me: TrafficRule): Cover => {
    switch (rule.peerKind) {
      case 'entity':
        if (rule.entity === 'cluster') return outside(me) ? 0 : 2
        if (rule.entity === 'world') return outside(me) ? 2 : 0
        return me.peerKind === 'entity' && me.entity === rule.entity ? 2 : 0
      case 'cidr':
        if (me.peerKind === 'cidr' && me.cidr === rule.cidr) return 2
        if (!EVERYWHERE.has(rule.cidr ?? '')) return 0
        // Every address is everything outside. Whether it is also the
        // cluster's own pods and nodes depends on the CNI.
        return outside(me) ? 2 : 1
      case 'labels':
        if (me.peerKind === 'any' || (me.peerKind === 'entity' && me.entity === 'cluster')) return 1
        if (me.peerKind !== 'labels' || (me.namespace ?? '') !== (rule.namespace ?? '')) return 0
        return Object.entries(rule.labels ?? {}).every(([k, v]) => me.labels?.[k] === v) ? 2 : 0
    }
    return 0
  }
  // A row written as several rules, a node as host and remote-node, is let
  // through only by all of them.
  return Math.min(...self.map(one)) as Cover
}

function coversPort(rule: TrafficRule, row: TrafficRow): Cover {
  if (!rule.ports?.length) return 2
  if (row.port === 'dynamic' || row.protocol.startsWith('ICMP')) return 0
  const protocols = row.protocol.split('+')
  const hit = protocols.filter(proto => rule.ports!.some(p => p.port === row.port && p.protocol === proto)).length
  return hit === protocols.length ? 2 : hit > 0 ? 1 : 0
}

/**
 * Why a row is not known to stay allowed, in a few words: what the policies
 * there are now say of it, else what marks the row out, else that a ticked
 * rule may reach it. Never empty.
 */
export function whyNotKnown(row: TrafficRow, untouched: boolean): string {
  const doubt = untouched ? row.doubtUntouched : row.doubt
  if (doubt) return doubt.replace(/ is not valid$/, ' was rejected by Cilium')
  return row.note || 'A ticked rule may allow it'
}

export function preview(rows: TrafficRow[], selected: Set<string>, kind: NetworkPolicyKind): Preview {
  const ticked = (r: TrafficRow) => selected.has(r.id) && writable(r, kind)
  const rules = { ingress: [] as TrafficRule[], egress: [] as TrafficRule[] }
  for (const r of rows) if (ticked(r)) rules[r.direction].push(...rulesOf(r, kind))
  const out: Preview = { rows: [], count: { allowed: 0, blocked: 0, denied: 0, unknown: 0 } }
  for (const row of rows) {
    if (row.probe) continue
    const untouched = rules[row.direction].length === 0
    const self = identity(row, kind)
    // A ticked row is let through by its own rules, also where it takes
    // several to say what its peer is (a node: host and remote-node).
    const cover = ticked(row) ? 2 : Math.max(0, ...rules[row.direction].map(r => Math.min(coversPeer(r, self), coversPort(r, row)))) as Cover
    let outcome: Outcome
    if (row.blocked) outcome = cover > 0 ? 'unknown' : 'denied'
    else if (untouched) outcome = row.doubtUntouched ? 'unknown' : 'allowed'
    else if (cover === 2) outcome = row.doubt ? 'unknown' : 'allowed'
    else outcome = cover === 1 ? 'unknown' : 'blocked'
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
