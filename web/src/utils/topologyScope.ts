// What "Hide kube-system" leaves on the Network Topology.
//
// kube-system is hidden because most of what is in it is the control plane
// talking to itself. One thing in it is every workload's business: the
// cluster's DNS. A pod's lookups are kept, with the DNS pod they went to, so
// what a workload resolves is on the graph without showing the rest of the
// namespace.

interface ScopedNode { id: string; kind: string; namespace: string }
interface ScopedEdge {
  source: string
  target: string
  l7Type?: string
  ports?: { port: string }[]
}

const SYSTEM_NAMESPACE = 'kube-system'

function isLookup(e: ScopedEdge): boolean {
  return e.l7Type === 'DNS' || (e.ports?.some(p => p.port === '53') ?? false)
}

export function hideSystemNamespace<N extends ScopedNode, E extends ScopedEdge>(
  nodes: N[], edges: E[],
): { nodes: N[]; edges: E[] } {
  const byId = new Map(nodes.map(n => [n.id, n]))
  const hidden = (id: string) => byId.get(id)?.namespace === SYSTEM_NAMESPACE
  // A lookup from a pod outside the namespace to one inside it.
  const lookup = (e: E) =>
    isLookup(e) && hidden(e.target) && !hidden(e.source) && byId.get(e.source)?.kind === 'pod'

  const keptEdges = edges.filter(e =>
    byId.has(e.source) && byId.has(e.target) &&
    ((!hidden(e.source) && !hidden(e.target)) || lookup(e)))
  const resolvers = new Set(edges.filter(lookup).map(e => e.target))
  return {
    nodes: nodes.filter(n => n.namespace !== SYSTEM_NAMESPACE || resolvers.has(n.id)),
    edges: keptEdges,
  }
}
