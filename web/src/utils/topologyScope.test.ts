import { describe, it, expect } from 'vitest'
import { filterByTraffic, hideQuietDeleted, hideSystemNamespace, type TrafficFilter } from './topologyScope'

const pod = (namespace: string, name: string) => ({ id: `${namespace}/${name}`, kind: 'pod', namespace })
const node = (ip: string) => ({ id: `node:${ip}`, kind: 'node', namespace: '' })
const edge = (source: string, target: string, port: string, l7Type?: string) =>
  ({ source, target, ports: [{ port }], l7Type })

describe('hideSystemNamespace', () => {
  const nodes = [
    pod('shop', 'web'), pod('shop', 'api'),
    pod('kube-system', 'coredns-1'), pod('kube-system', 'coredns-2'), pod('kube-system', 'metrics-server'),
    node('10.0.0.5'),
  ]
  const edges = [
    edge('shop/web', 'shop/api', '8080'),
    edge('shop/web', 'kube-system/coredns-1', '53'),
    edge('shop/api', 'kube-system/metrics-server', '443'),
    edge('kube-system/coredns-1', 'node:10.0.0.5', '6443'),
    edge('kube-system/metrics-server', 'kube-system/coredns-2', '53'),
    edge('node:10.0.0.5', 'kube-system/coredns-1', '53'),
  ]
  const ids = (xs: { id: string }[]) => xs.map(x => x.id).sort()
  const pairs = (xs: { source: string; target: string }[]) => xs.map(e => `${e.source}>${e.target}`).sort()

  it("keeps a workload's lookups and the DNS pod they went to", () => {
    const out = hideSystemNamespace(nodes, edges)
    expect(pairs(out.edges)).toEqual(['shop/web>kube-system/coredns-1', 'shop/web>shop/api'])
    // coredns-2 answered only kube-system's own lookups, and stays hidden.
    expect(ids(out.nodes)).toEqual(['kube-system/coredns-1', 'node:10.0.0.5', 'shop/api', 'shop/web'])
  })

  // The DNS pod is shown for the lookups alone: what it does itself, and what
  // the node asks of it, are still the namespace's own business.
  it('shows nothing else of the DNS pod', () => {
    const out = pairs(hideSystemNamespace(nodes, edges).edges)
    expect(out).not.toContain('kube-system/coredns-1>node:10.0.0.5')
    expect(out).not.toContain('node:10.0.0.5>kube-system/coredns-1')
  })

  // Hubble names the protocol where Cilium's DNS proxy saw the lookup, and the
  // port may then be the proxy's rather than 53.
  it('knows a lookup by its protocol as well as its port', () => {
    const out = hideSystemNamespace(nodes, [edge('shop/web', 'kube-system/coredns-2', 'dynamic', 'DNS')])
    expect(pairs(out.edges)).toEqual(['shop/web>kube-system/coredns-2'])
  })
})

describe('hideQuietDeleted', () => {
  const nodes = [
    { id: 'shop/web' },
    { id: 'jobs/scan-1', gone: true }, { id: 'jobs/scan-2', gone: true }, { id: 'jobs/scan-3', gone: true },
    { id: 'ext:1.1.1.1' },
  ]
  const edges = [
    { source: 'jobs/scan-1', target: 'ext:1.1.1.1' },
    { source: 'jobs/scan-2', target: 'shop/web', blocked: true },
    { source: 'shop/web', target: 'jobs/scan-3', blocked: true },
    { source: 'shop/web', target: 'ext:1.1.1.1' },
  ]

  it('keeps a deleted pod only where a connection was refused', () => {
    const out = hideQuietDeleted(nodes, edges)
    expect(out.nodes.map(n => n.id)).toEqual(['shop/web', 'jobs/scan-2', 'jobs/scan-3', 'ext:1.1.1.1'])
    expect(out.edges).toEqual(edges.slice(1))
  })

  it('leaves a graph with no deleted pods as it is', () => {
    const liveNodes = nodes.filter(n => !n.gone)
    expect(hideQuietDeleted(liveNodes, [edges[3]])).toEqual({ nodes: liveNodes, edges: [edges[3]] })
  })
})

describe('filterByTraffic', () => {
  const nodes = [
    { id: 'shop/web', kind: 'pod' }, { id: 'shop/api', kind: 'pod' }, { id: 'node:10.0.0.5', kind: 'node' },
    { id: 'ext:8.8.8.8', kind: 'external' }, { id: 'ext:192.168.1.7', kind: 'external', network: 'Office' },
  ]
  const edges = [
    { source: 'ext:8.8.8.8', target: 'shop/web' },
    { source: 'ext:192.168.1.7', target: 'shop/web' },
    { source: 'shop/web', target: 'shop/api' },
    { source: 'node:10.0.0.5', target: 'shop/api' },
    { source: 'shop/api', target: 'ext:8.8.8.8' },
    { source: 'shop/api', target: 'ext:192.168.1.7' },
  ]
  const kept = (f: TrafficFilter) => filterByTraffic(nodes, edges, f).map(e => edges.indexOf(e))

  it('tells in from out from neither', () => {
    expect(kept('all')).toEqual([0, 1, 2, 3, 4, 5])
    expect(kept('inbound')).toEqual([0, 1])
    expect(kept('outbound')).toEqual([4, 5])
    expect(kept('cluster')).toEqual([2, 3])
  })

  it('tells the internet from the internal networks', () => {
    expect(kept('inbound-internet')).toEqual([0])
    expect(kept('inbound-internal')).toEqual([1])
    expect(kept('outbound-internet')).toEqual([4])
    expect(kept('outbound-internal')).toEqual([5])
  })
})
