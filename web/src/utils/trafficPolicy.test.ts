import { describe, expect, it } from 'vitest'
import yaml from 'js-yaml'
import type { TrafficProposal, TrafficRow, TrafficRule } from '../api/client'
import { defaultSelection, preview, toForm, whyNotKnown, writable } from './trafficPolicy'
import { cnpFormToYaml, tryParseCNPForm, validateCNPForm } from './cnpForm'
import { npFormToYaml, tryParseNPForm, validateNPForm } from './npForm'

let n = 0
function row(over: Partial<TrafficRow>): TrafficRow {
  n++
  // A row is on the port its rule is for.
  const ruled = (over.cilium ?? over.native)?.[0]?.ports?.[0]
  if (ruled && !over.port) over = { ...over, port: ruled.port }
  return {
    id: `row-${n}`, direction: 'egress',
    peer: { kind: 'Deployment', namespace: 'shop', name: `peer-${n}` },
    port: '8080', protocol: 'TCP', connections: 1, flows: 10, hoursSeen: 5, spread: [],
    firstSeen: '2026-12-21T06:00:00Z', lastSeen: '2026-12-28T06:00:00Z', selected: true,
    ...over,
  }
}
const labels = (l: Record<string, string>, port = '8080', namespace?: string): TrafficRule[] =>
  [{ peerKind: 'labels', labels: l, namespace, ports: [{ port, protocol: 'TCP' }] }]
const both = (l: Record<string, string>, port?: string, namespace?: string) =>
  ({ cilium: labels(l, port, namespace), native: labels(l, port, namespace) })

function proposal(rows: TrafficRow[]): TrafficProposal {
  return {
    namespace: 'shop', kind: 'Deployment', name: 'checkout', selector: { app: 'checkout' }, alsoSelects: [],
    from: '2026-12-21T06:00:00Z', to: '2026-12-28T06:00:00Z', source: 'hubble', cilium: true, policies: [],
    hours: [], hoursRecorded: 0, hoursTotal: 0, connections: 0, peers: 0, podsSeen: 0, spreadHours: 24, rows,
  }
}
const ids = (...rows: TrafficRow[]) => new Set(rows.map(r => r.id))

describe('preview', () => {
  it('blocks what is seen and not ticked, once its direction has a rule', () => {
    const a = row(both({ app: 'a' }))
    const b = row({ ...both({ app: 'b' }), connections: 3 })
    const got = preview([a, b], ids(a), 'cilium')
    expect(got.rows.map(r => r.outcome)).toEqual(['allowed', 'blocked'])
    expect(got.count).toEqual({ allowed: 1, blocked: 3, denied: 0, unknown: 0 })
  })

  it('lets through a ticked row that takes several rules to say what its peer is', () => {
    const ports = [{ port: '8080', protocol: 'TCP' }]
    const node = row({
      direction: 'ingress', peer: { kind: 'Node', name: 'worker' },
      cilium: [{ peerKind: 'entity', entity: 'host', ports }, { peerKind: 'entity', entity: 'remote-node', ports }],
    })
    expect(preview([node], ids(node), 'cilium').rows.map(r => r.outcome)).toEqual(['allowed'])
    expect(preview([node], ids(), 'cilium').rows.map(r => r.outcome)).toEqual(['allowed'])
    const other = row({ direction: 'ingress', ...both({ app: 'a' }) })
    expect(preview([node, other], ids(other), 'cilium').rows.map(r => r.outcome)).toEqual(['blocked', 'allowed'])
  })

  it('leaves a direction with no ticked row as it is', () => {
    const out = row(both({ app: 'a' }))
    const inbound = row({ ...both({ app: 'b' }), direction: 'ingress' })
    const got = preview([out, inbound], ids(out), 'cilium')
    expect(got.rows[1]).toMatchObject({ outcome: 'allowed', untouched: true })
    // With one ingress row ticked, every other ingress row is blocked.
    const other = row({ ...both({ app: 'c' }), direction: 'ingress' })
    expect(preview([inbound, other], ids(other), 'cilium').rows[0]).toMatchObject({ outcome: 'blocked', untouched: false })
  })

  it('never calls allowed what was being denied when it was last seen', () => {
    const denied = row({ ...both({ app: 'a' }), denied: true, blocked: true })
    const peer = row(both({ app: 'b' }))
    expect(preview([denied, peer], ids(peer), 'cilium').rows[0].outcome).toBe('denied')
    // Ticked, a rule allows it, and whatever denied it may still.
    expect(preview([denied, peer], ids(denied, peer), 'cilium').rows[0].outcome).toBe('unknown')
    // Its direction left alone, it stays denied.
    expect(preview([denied], ids(), 'cilium').rows[0].outcome).toBe('denied')
  })

  it('does not vouch for what a changed policy may deny', () => {
    const doubted = row({ ...both({ app: 'a' }), doubt: 'lockdown', doubtUntouched: 'lockdown' })
    expect(preview([doubted], ids(doubted), 'cilium').rows[0].outcome).toBe('unknown')
    expect(preview([doubted], ids(), 'cilium').rows[0].outcome).toBe('unknown')
    // Only a deny rule outranks a new allow rule: a changed allow-only policy
    // matters where the new policy leaves the direction alone.
    const allowOnly = row({ ...both({ app: 'a' }), doubtUntouched: 'allowlist' })
    expect(preview([allowOnly], ids(allowOnly), 'cilium').rows[0].outcome).toBe('allowed')
    expect(preview([allowOnly], ids(), 'cilium').rows[0].outcome).toBe('unknown')
  })

  it('does not count a row the kind cannot write as ticked', () => {
    const api = row({ cilium: [{ peerKind: 'entity', entity: 'kube-apiserver', ports: [{ port: '6443', protocol: 'TCP' }] }] })
    const peer = row(both({ app: 'b' }))
    expect(writable(api, 'kubernetes')).toBe(false)
    expect(preview([api, peer], ids(api, peer), 'cilium').rows[0].outcome).toBe('allowed')
    expect(preview([api, peer], ids(api, peer), 'kubernetes').rows[0].outcome).toBe('blocked')
    expect([...defaultSelection([api, peer], 'kubernetes')]).toEqual([peer.id])
  })

  // The reviewer's S3: judged by the rules, not by the row.
  it('lets through what a wider ticked rule reaches, ticked or not', () => {
    const port = (p: string) => [{ port: p, protocol: 'TCP' }]
    const world = row({
      direction: 'ingress', peer: { kind: 'Entity', name: 'world' },
      cilium: [{ peerKind: 'entity', entity: 'world', ports: port('8080') }],
      native: [{ peerKind: 'cidr', cidr: '0.0.0.0/0', ports: port('8080') }],
    })
    const addr = (cidr: string, p = '8080') => row({
      direction: 'ingress', peer: { kind: 'CIDR', name: cidr }, port: p,
      cilium: [{ peerKind: 'cidr', cidr, ports: port(p) }], native: [{ peerKind: 'cidr', cidr, ports: port(p) }],
    })
    const seen = addr('10.89.0.1/32'), otherPort = addr('10.89.0.2/32', '9090')
    const pod = row({ ...both({ app: 'web' }), direction: 'ingress' })
    for (const kind of ['cilium', 'kubernetes'] as const) {
      const got = preview([world, seen, otherPort, pod], ids(world), kind)
      // An outside address on the port is let through; one on another port is not.
      expect(got.rows.slice(0, 3).map(r => r.outcome)).toEqual(['allowed', 'allowed', 'blocked'])
      // Cilium's world is no pod. Every address in a native policy may be one.
      expect(got.rows[3].outcome).toBe(kind === 'cilium' ? 'blocked' : 'unknown')
    }

    // Every port of a peer covers its other rows, and a selector covers a
    // workload whose pods have those labels and more.
    const anyPort = row({ cilium: [{ peerKind: 'labels', labels: { app: 'db' } }], port: 'dynamic', note: 'Any port' })
    const db = row(both({ app: 'db' }, '5432'))
    const admin = row(both({ app: 'db', role: 'admin' }, '5432'))
    const elsewhere = row(both({ app: 'db' }, '5432', 'bank'))
    expect(preview([anyPort, db, admin, elsewhere], ids(anyPort), 'cilium').rows.map(r => r.outcome))
      .toEqual(['allowed', 'allowed', 'allowed', 'blocked'])
    expect(preview([db, anyPort, admin], ids(db), 'cilium').rows.map(r => r.outcome))
      .toEqual(['allowed', 'blocked', 'allowed'])

    // Every peer on a port: what is in the cluster, whatever it is.
    const others = row({
      peer: { kind: 'Other', name: 'Other namespaces' }, note: 'Any peer', port: '53', protocol: 'UDP+TCP',
      cilium: [{ peerKind: 'entity', entity: 'cluster', ports: [{ port: '53', protocol: 'UDP' }, { port: '53', protocol: 'TCP' }] }],
    })
    const dns = row({ ...both({ 'k8s-app': 'kube-dns' }, '53', 'kube-system'), port: '53' })
    const gone = row({ peer: { kind: 'Deployment', namespace: 'shop', name: 'gone' }, port: '53', note: 'Gone' })
    const out = row({ port: '53', cilium: [{ peerKind: 'cidr', cidr: '8.8.8.8/32', ports: port('53') }] })
    expect(preview([others, dns, gone, out, db], ids(others), 'cilium').rows.map(r => r.outcome))
      .toEqual(['allowed', 'allowed', 'unknown', 'blocked', 'blocked'])
    // Half of what DNS needs is not DNS allowed.
    const udpOnly = row({ port: '53', cilium: [{ peerKind: 'entity', entity: 'cluster', ports: [{ port: '53', protocol: 'UDP' }] }] })
    expect(preview([udpOnly, others], ids(udpOnly), 'cilium').rows[1].outcome).toBe('unknown')
  })

  it('leaves the kubelet probe out', () => {
    const probe = row({ probe: true, selected: false })
    expect(preview([probe], ids(), 'cilium').rows).toEqual([])
    expect(defaultSelection([probe], 'cilium').size).toBe(0)
  })
})

describe('whyNotKnown', () => {
  // Every reason the API sends for a row, and every note.
  const reasons = [
    'web-egress denies it', 'web-egress may deny it', 'web-egress does not allow it', 'web-egress may not allow it',
    'a policy denies it', 't2 is not checked yet', 'Peer not running', 'Peer not known', 'Too many pods to check',
  ]
  const notes = ['Owner unknown', 'Unknown identity', 'Any peer', 'Gone', 'No stable label', 'Any port', 'ICMP']

  it('gives the reason the policies give, for the case the preview is in', () => {
    for (const reason of reasons) {
      expect(whyNotKnown(row({ doubt: reason, doubtUntouched: 'other' }), false)).toBe(reason)
      expect(whyNotKnown(row({ doubt: 'other', doubtUntouched: reason }), true)).toBe(reason)
    }
  })

  it('says of a policy Cilium rejected that it was, named or not', () => {
    expect(whyNotKnown(row({ doubt: 't2 is not valid' }), false)).toBe('t2 was rejected by Cilium')
    expect(whyNotKnown(row({ doubtUntouched: 'a policy is not valid' }), true)).toBe('a policy was rejected by Cilium')
  })

  it('falls back on what marks the row out, and is never empty', () => {
    for (const note of notes) expect(whyNotKnown(row({ note }), false)).toBe(note)
    expect(whyNotKnown(row({ note: 'Owner unknown', doubtUntouched: 'x denies it' }), false)).toBe('Owner unknown')
    expect(whyNotKnown(row({}), false)).toBe('A ticked rule may allow it')
    expect(whyNotKnown(row({}), true)).toBe('A ticked rule may allow it')
  })

  it('has words for every row the preview calls not known', () => {
    const web = row({ direction: 'ingress', ...both({ app: 'web' }) })
    const everywhere = row({ direction: 'ingress', cilium: [{ peerKind: 'cidr', cidr: '0.0.0.0/0' }] })
    const rows = [
      web, everywhere,
      row({ direction: 'ingress', peer: { kind: 'Pod', namespace: 'shop', name: 'lone' }, note: 'Owner unknown' }),
      row({ direction: 'ingress', peer: { kind: 'Address', name: '10.0.0.9' }, note: 'Unknown identity' }),
      row({ direction: 'ingress', ...both({ app: 'b' }) }),
      ...reasons.map(doubt => row({ direction: 'ingress', ...both({ app: 'c' }), doubt, doubtUntouched: doubt })),
    ]
    for (const selected of [ids(web), ids(web, everywhere), ids(...rows), ids()]) {
      for (const r of preview(rows, selected, 'cilium').rows) {
        if (r.outcome === 'unknown' && !r.row.blocked) expect(whyNotKnown(r.row, r.untouched)).not.toBe('')
      }
    }
    const lone = preview(rows, ids(web), 'cilium').rows[2]
    expect([lone.outcome, whyNotKnown(lone.row, lone.untouched)]).toEqual(['unknown', 'Owner unknown'])
  })
})

describe('toForm', () => {
  const db = row({ ...both({ app: 'orders-db' }, '5432') })
  const dbMetrics = row({ ...both({ app: 'orders-db' }, '9187') })
  const dns = row({
    peer: { kind: 'Deployment', namespace: 'kube-system', name: 'coredns' }, port: '53', protocol: 'UDP+TCP',
    cilium: [{ peerKind: 'labels', labels: { 'k8s-app': 'kube-dns' }, namespace: 'kube-system', ports: [{ port: '53', protocol: 'UDP' }, { port: '53', protocol: 'TCP' }] }],
    native: [{ peerKind: 'labels', labels: { 'k8s-app': 'kube-dns' }, namespace: 'kube-system', ports: [{ port: '53', protocol: 'UDP' }, { port: '53', protocol: 'TCP' }] }],
  })
  const api = row({ cilium: [{ peerKind: 'entity', entity: 'kube-apiserver', ports: [{ port: '6443', protocol: 'TCP' }] }] })
  const world = row({ cilium: [{ peerKind: 'cidr', cidr: '203.0.113.24/32', ports: [{ port: '443', protocol: 'TCP' }] }], native: [{ peerKind: 'cidr', cidr: '203.0.113.24/32', ports: [{ port: '443', protocol: 'TCP' }] }] })
  const frontend = row({ ...both({ app: 'frontend' }), direction: 'ingress' })
  const left = row({ ...both({ app: 'admin' }, '8443'), connections: 2 })
  const rows = [db, dbMetrics, dns, api, world, frontend, left]

  it('opens as a Cilium policy the form can write, apply and reopen', () => {
    const f = toForm(proposal(rows), ids(db, dbMetrics, dns, api, world, frontend), 'cilium')
    expect(f.blocked).toBe(2)
    expect(validateCNPForm(f.cilium!)).toEqual([])
    const text = cnpFormToYaml(f.cilium!)
    const doc = yaml.load(text) as any
    expect(doc.metadata).toEqual({
      name: 'checkout-from-traffic', namespace: 'shop',
      annotations: { 'sentinel.io/builder': 'true', 'sentinel.io/from-traffic': '2026-12-21T06:00:00Z/2026-12-28T06:00:00Z' },
    })
    expect(doc.spec.endpointSelector).toEqual({ matchLabels: { app: 'checkout' } })
    expect(doc.spec.ingress).toEqual([
      { fromEndpoints: [{ matchLabels: { app: 'frontend' } }], toPorts: [{ ports: [{ port: '8080', protocol: 'TCP' }] }] },
    ])
    // One rule for the database, with both its ports.
    expect(doc.spec.egress).toEqual([
      { toEndpoints: [{ matchLabels: { app: 'orders-db' } }], toPorts: [{ ports: [{ port: '5432', protocol: 'TCP' }, { port: '9187', protocol: 'TCP' }] }] },
      { toEndpoints: [{ matchLabels: { 'k8s-app': 'kube-dns', 'io.kubernetes.pod.namespace': 'kube-system' } }], toPorts: [{ ports: [{ port: '53', protocol: 'UDP' }, { port: '53', protocol: 'TCP' }] }] },
      { toEntities: ['kube-apiserver'], toPorts: [{ ports: [{ port: '6443', protocol: 'TCP' }] }] },
      { toCIDR: ['203.0.113.24/32'], toPorts: [{ ports: [{ port: '443', protocol: 'TCP' }] }] },
    ])
    // Nothing that would make a direction deny more than the preview said.
    expect(Object.keys(doc.spec).sort()).toEqual(['description', 'egress', 'endpointSelector', 'ingress'])
    expect(tryParseCNPForm(text)).toEqual(f.cilium)
  })

  it('opens as a native policy that names only the directions it has rules for', () => {
    const f = toForm(proposal(rows), ids(db, dns, world), 'kubernetes')
    expect(validateNPForm(f.native!)).toEqual([])
    const text = npFormToYaml(f.native!)
    const doc = yaml.load(text) as any
    expect(doc.spec).toEqual({
      podSelector: { matchLabels: { app: 'checkout' } },
      policyTypes: ['Egress'],
      egress: [
        { to: [{ podSelector: { matchLabels: { app: 'orders-db' } } }], ports: [{ port: 5432, protocol: 'TCP' }] },
        {
          to: [{ namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'kube-system' } }, podSelector: { matchLabels: { 'k8s-app': 'kube-dns' } } }],
          ports: [{ port: 53, protocol: 'UDP' }, { port: 53, protocol: 'TCP' }],
        },
        { to: [{ ipBlock: { cidr: '203.0.113.24/32' } }], ports: [{ port: 443, protocol: 'TCP' }] },
      ],
    })
    expect(doc.metadata.annotations['sentinel.io/from-traffic']).toBe('2026-12-21T06:00:00Z/2026-12-28T06:00:00Z')
    expect(tryParseNPForm(text)).toEqual(f.native)
  })

  it('allows a peer on every port where one of its rows has no port', () => {
    const anyPort = row({ cilium: [{ peerKind: 'labels', labels: { app: 'orders-db' } }], native: [{ peerKind: 'labels', labels: { app: 'orders-db' } }] })
    const f = toForm(proposal([db, anyPort]), ids(db, anyPort), 'cilium')
    expect(f.cilium!.egress.rules).toHaveLength(1)
    expect(f.cilium!.egress.rules[0].ports).toEqual([])
  })

  it('writes names from the cluster as data, whatever is in them', () => {
    // None of these can be a label or a name in Kubernetes; the form is not
    // what is relied on to know that.
    const hostile = { 'app': 'x"\n  evil: true\n#', 'namespace': 'kube-system', '{{k}}': '<img src=x onerror=alert(1)>' }
    const peer = row({ cilium: labels(hostile), native: labels(hostile) })
    const p = { ...proposal([peer]), selector: { app: 'a: b\n- c' } }
    const cilium = yaml.load(cnpFormToYaml(toForm(p, ids(peer), 'cilium').cilium!)) as any
    expect(cilium.spec.endpointSelector.matchLabels).toEqual({ app: 'a: b\n- c' })
    // A label called "namespace" stays that label, and is not taken for the
    // peer's namespace.
    expect(cilium.spec.egress[0].toEndpoints[0].matchLabels).toEqual({
      'app': 'x"\n  evil: true\n#', 'k8s:namespace': 'kube-system', '{{k}}': '<img src=x onerror=alert(1)>',
    })
    expect(Object.keys(cilium.spec).sort()).toEqual(['description', 'egress', 'endpointSelector'])
    const native = yaml.load(npFormToYaml(toForm(p, ids(peer), 'kubernetes').native!)) as any
    expect(native.spec.egress[0].to[0].podSelector.matchLabels).toEqual(hostile)
    expect(Object.keys(native.spec).sort()).toEqual(['egress', 'podSelector', 'policyTypes'])
  })
})
