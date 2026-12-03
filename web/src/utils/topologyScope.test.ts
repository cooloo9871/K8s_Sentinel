import { describe, it, expect } from 'vitest'
import { hideSystemNamespace } from './topologyScope'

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
