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

// What the history shows of pods that no longer exist, until asked for all of
// them: those a connection was refused to or from. Looking back for a refusal
// is what the history is for, and every other deleted pod, one per run of
// every Job, is what makes a week too much to draw.
export function hideQuietDeleted<
  N extends { id: string; gone?: boolean },
  E extends { source: string; target: string; blocked?: boolean },
>(nodes: N[], edges: E[]): { nodes: N[]; edges: E[] } {
  const refused = new Set(edges.filter(e => e.blocked).flatMap(e => [e.source, e.target]))
  const hidden = new Set(nodes.filter(n => n.gone && !refused.has(n.id)).map(n => n.id))
  if (hidden.size === 0) return { nodes, edges }
  return {
    nodes: nodes.filter(n => !hidden.has(n.id)),
    edges: edges.filter(e => !hidden.has(e.source) && !hidden.has(e.target)),
  }
}

// Which way a connection crosses the cluster's edge. An address outside the
// cluster is the internet's unless it is in one of the internal networks the
// settings list, and the two are asked for apart where that matters.
export type TrafficFilter =
  | 'all' | 'inbound' | 'inbound-internet' | 'inbound-internal'
  | 'outbound' | 'outbound-internet' | 'outbound-internal' | 'cluster'

// split: an entry that tells the internet from the internal networks.
export const TRAFFIC_FILTERS: { value: TrafficFilter; label: string; split?: boolean }[] = [
  { value: 'all', label: 'All traffic' },
  { value: 'inbound', label: 'Inbound' },
  { value: 'inbound-internet', label: 'Inbound from internet', split: true },
  { value: 'inbound-internal', label: 'Inbound from internal networks', split: true },
  { value: 'outbound', label: 'Outbound' },
  { value: 'outbound-internet', label: 'Outbound to internet', split: true },
  { value: 'outbound-internal', label: 'Outbound to internal networks', split: true },
  { value: 'cluster', label: 'Within the cluster' },
]

export function filterByTraffic<
  N extends { id: string; kind: string; network?: string },
  E extends { source: string; target: string },
>(nodes: N[], edges: E[], filter: TrafficFilter): E[] {
  if (filter === 'all') return edges
  const byId = new Map(nodes.map(n => [n.id, n]))
  const outside = (id: string) => byId.get(id)?.kind === 'external'
  const [direction, where] = filter.split('-')
  return edges.filter(e => {
    const from = outside(e.source), to = outside(e.target)
    if (direction === 'cluster') return !from && !to
    // The end that is outside the cluster, for a connection the right way.
    const far = direction === 'inbound' ? (from && !to && e.source) : (to && !from && e.target)
    if (!far) return false
    if (!where) return true
    return (where === 'internal') === !!byId.get(far)?.network
  })
}
