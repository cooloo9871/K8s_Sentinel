import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ReactFlow, Background, Controls, MiniMap,
  type Edge, type NodeTypes, MarkerType,
  Handle, Position, useNodesState, useEdgesState,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import dagre from 'dagre'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { IconRefresh, IconNetwork, IconAlertTriangle, IconSearch, IconLayoutGrid, IconWorld, IconAdjustmentsHorizontal, IconLock, IconBug,
} from '@tabler/icons-react'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { formatTWTime } from '../utils/time'
import { ScopeFilter } from '../components/ScopeFilter'
import { QuarantineAction } from '../components/QuarantineAction'
import { stillOnNetwork } from '../utils/quarantine'
import { filterByTraffic, hideQuietDeleted, hideSystemNamespace, TRAFFIC_FILTERS, type TrafficFilter } from '../utils/topologyScope'
import { matchesSearch } from '../utils/topologySearch'
import { missingNodesMessage } from '../utils/ingestion'
import { withBase } from '../utils/base'

// ── Types ──────────────────────────────────────────────────────────────────

interface TopologyNode {
  id: string
  label: string
  pod: string
  namespace: string
  kind: 'pod' | 'external' | 'node' | 'linklocal'
  ip?: string
  viaNode?: string
  // Static attack-surface paths (NodePort/LB/Ingress/hostNetwork), pod nodes only
  exposures?: {
    type: string
    address: string
    detail?: string
    hops?: { kind: string; name: string }[]
  }[]
  // What the pod belongs to; absent on a pod nothing owns
  workload?: { kind: string; name: string }
  // The Services that select the pod
  services?: string[]
  // Cut off from the network by Sentinel, container left running
  quarantined?: boolean
  // Whether Cilium has applied the quarantine yet; absent where unknown
  quarantineState?: 'isolating' | 'isolated' | 'stalled'
  // Critical findings in the images this pod runs, per Trivy Operator
  criticalVulns?: number
  // Derived client-side: this pod receives traffic from an ext: source
  extInbound?: boolean
  // Derived client-side: all of that traffic is from internal networks
  extInboundInternal?: boolean
  // On an address outside the cluster: the internal network it is in
  network?: string
  // In the history: a pod that no longer exists
  gone?: boolean
  // With gone: not deleted, but run to an end and still there
  finished?: boolean
}

interface TopologyEdge {
  id: string
  source: string
  target: string
  destIp?: string
  count: number
  blocked: boolean
  // The policy that denied the traffic, when one can be identified
  deniedBy?: string
  healthProbe?: boolean
  // Aggregated per-port breakdown (count-desc); ephemeral ports appear as "dynamic"
  ports?: { port: string; protocol?: string; count: number }[]
  // On a denied edge: the ports of the same pair that went through
  allowedPorts?: { port: string; protocol?: string; count: number }[]
  // On the live graph: when the count began
  since?: string
  // L7 (populated from Cilium/Hubble data)
  l7Type?: string
  httpMethod?: string
  httpURL?: string
  httpStatus?: number
  dnsQuery?: string
  // In the history: when the connection was last seen
  lastSeen?: string
}

// The stretches of the past the graph can be drawn for. Empty is the live graph.
// days is how much history a stretch needs: one the retention does not reach
// is not offered, since it would be drawn as if it were whole.
const RANGES = [
  { value: 'live', label: 'Live', days: 0 },
  { value: '1h', label: 'Last hour', days: 1 },
  { value: '6h', label: 'Last 6 hours', days: 1 },
  { value: '24h', label: 'Last 24 hours', days: 1 },
  { value: '3d', label: 'Last 3 days', days: 3 },
  { value: '7d', label: 'Last 7 days', days: 7 },
] as const

interface TopologyResponse {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
  hasNetworkEvents: boolean
  flowsEverSeen?: boolean
  dataSource?: string
  partialResolution?: boolean
  historyDays?: number
  unavailableNodes?: number
  unavailableNodeNames?: string[]
}

// ── Custom node: pod ───────────────────────────────────────────────────────

// What to call an endpoint. An external node's label is its address, so naming
// it twice says nothing; the kind is the useful half.
// "8080/TCP"; a port recorded before the protocol was kept has none to show.
function portLabel(p: { port: string; protocol?: string }) {
  const port = p.port === 'dynamic' ? 'dynamic (ephemeral)' : p.port
  return p.protocol ? `${port}/${p.protocol}` : port
}

function endpointName(node: TopologyNode | undefined, fallback: string): string {
  if (node?.kind === 'external' && node.label === node.ip) return node.network ?? 'External'
  return node?.label ?? fallback
}

function PodNode({ data }: { data: TopologyNode }) {
  const exposed = (data.exposures?.length ?? 0) > 0
  // External traffic arriving at a pod with no declared exposure path is a
  // security signal (config drift, hostPort bypass, or an active probe).
  const anomaly = !!data.extInbound && !exposed
  // Being exposed is a fact about most pods behind a Service, not an alert, so it
  // is said with the globe alone — recolouring the card made a normal state
  // compete for attention with the node cards and with the one state that is an
  // alert. That one keeps its border.
  // Quarantine outranks the anomaly border: a contained pod's edges are all
  // denials, and "this one is cut off" explains the whole picture where
  // "receiving unexplained external traffic" explains one edge. The lock says
  // which of the two red borders this is.
  // A pod of the past that no longer exists: dashed and faded, the way a
  // thing that is not there is drawn.
  const border = data.finished ? 'border-muted-foreground/50'
    : data.gone ? 'border-dashed border-muted-foreground/50'
    : data.quarantined ? 'border-red-500 border-2'
    : anomaly ? 'border-red-500/70'
    : 'border-primary/40'
  return (
    <div className={`relative rounded-lg border ${border} bg-background px-3 py-2 shadow-sm min-w-[120px] text-center ${data.gone ? 'text-muted-foreground' : ''}`}>
      <Handle type="target" position={Position.Left} className="!bg-primary" />
      {data.quarantined
        ? <IconLock size={12} className={`absolute right-1 top-1 ${stillOnNetwork(data.quarantineState) ? 'text-amber-500' : 'text-red-600'}`} />
        : anomaly
        ? <IconAlertTriangle size={12} className="absolute right-1 top-1 text-red-500" />
        : exposed && <IconWorld size={12} className="absolute right-1 top-1 text-amber-500" />}
      {/* Its own corner: a vulnerable image is a fact about the pod that holds
          alongside whichever network state the other corner is showing. */}
      {(data.criticalVulns ?? 0) > 0 && <IconBug size={12} className="absolute left-1 top-1 text-red-600" />}
      <div className="text-[10px] text-muted-foreground mb-0.5">{data.namespace}</div>
      <div className="text-xs font-medium truncate max-w-[140px]" title={data.pod}>{data.workload?.name ?? data.pod}</div>
      <Handle type="source" position={Position.Right} className="!bg-primary" />
    </div>
  )
}

// ── Custom node: Kubernetes node ──────────────────────────────────────────

function NodeHostNode({ data }: { data: TopologyNode }) {
  return (
    <div className="rounded-lg border border-blue-400 bg-blue-50 px-3 py-2 shadow-sm min-w-[120px] text-center">
      <Handle type="target" position={Position.Left} className="!bg-blue-500" />
      <div className="text-[10px] font-medium text-blue-600 mb-0.5">Node</div>
      <div className="text-xs font-medium truncate max-w-[140px]" title={data.label}>{data.label}</div>
      {data.ip && <div className="text-[10px] font-mono text-blue-500">{data.ip}</div>}
      <Handle type="source" position={Position.Right} className="!bg-blue-500" />
    </div>
  )
}

// ── Custom node: external IP ───────────────────────────────────────────────

// An address in one of the organisation's own networks is outside the cluster
// and is not the internet. It carries the network's name, in a colour of its
// own, so the two are told apart at a glance.
function ExternalNode({ data }: { data: TopologyNode }) {
  const c = data.network
    ? { card: 'border-teal-400 bg-teal-50', handle: '!bg-teal-500', kind: 'text-teal-700' }
    : { card: 'border-amber-400 bg-amber-50', handle: '!bg-amber-500', kind: 'text-amber-600' }
  return (
    <div className={`rounded-lg border ${c.card} px-3 py-2 shadow-sm min-w-[110px] text-center`}>
      {/* External can be both a connection target (pod→ext) and a source (ext→pod inbound) */}
      <Handle type="target" position={Position.Left} className={c.handle} />
      <div className={`text-[10px] ${c.kind} mb-0.5`}>{data.network ?? 'External'}</div>
      <div className="text-xs font-medium font-mono">{data.label}</div>
      <Handle type="source" position={Position.Right} className={c.handle} />
    </div>
  )
}

// ── Custom node: link-local address ────────────────────────────────────────

// Link-local traffic never crossed the cluster boundary. It is drawn plainly
// rather than in the external node's amber, which is what made a pod's own
// sidecar plumbing read as an intrusion.
function LinkLocalNode({ data }: { data: TopologyNode }) {
  return (
    <div className="rounded-lg border border-slate-400 bg-slate-100 px-3 py-2 shadow-sm min-w-[110px] text-center">
      <Handle type="target" position={Position.Left} className="!bg-slate-500" />
      <div className="text-[10px] text-slate-600 mb-0.5">Link-local</div>
      <div className="text-xs font-medium font-mono">{data.label}</div>
      <Handle type="source" position={Position.Right} className="!bg-slate-500" />
    </div>
  )
}

const nodeTypes: NodeTypes = {
  pod: PodNode as any,
  node: NodeHostNode as any,
  linklocal: LinkLocalNode as any,
  external: ExternalNode as any,
}

// ── Layout helper ──────────────────────────────────────────────────────────

// eslint-disable-next-line @typescript-eslint/no-explicit-any
// What each kind is called in the detail panel. A single map rather than a
// chain of conditionals ending in "Pod": that ending is what titled a
// link-local address "Pod Detail" and put a Pod badge on it, and it would do
// the same to the next kind added.
const KIND_LABEL: Record<TopologyNode['kind'], { title: string; badge: string }> = {
  pod: { title: 'Pod Detail', badge: 'Pod' },
  node: { title: 'Node Detail', badge: 'Node' },
  linklocal: { title: 'Link-local Detail', badge: 'Link-local' },
  external: { title: 'External IP', badge: 'External IP' },
}

// Where an edge to an internal network's address is going.
const INTERNAL_COLOUR = '#14b8a6'

// Minimap swatches, following the node cards rather than the edge colours.
const MINIMAP_COLOUR: Record<TopologyNode['kind'], string> = {
  pod: '#6366f1',
  node: '#3b82f6',
  linklocal: '#64748b',
  external: '#f59e0b',
}

// Which column each kind starts in, left to right: workloads, then what they
// reach through, then what is outside.
const KIND_COLUMN: Record<TopologyNode['kind'], number> = {
  pod: 80,
  node: 380,
  linklocal: 530,
  external: 680,
}

// layoutNodes places every node, whatever its kind.
//
// It used to filter into three hardcoded buckets, so a node of any other kind
// was dropped here — before dagre ever saw it. That is what made link-local
// invisible: the kind, its component and its legend entry all existed, but its
// nodes never reached the canvas, and the edges pointing at them went with them.
// Deriving the column from the kind means adding one cannot silently lose it.
function layoutNodes(apiNodes: TopologyNode[]): any[] {
  const rows: Record<string, number> = {}
  return apiNodes.map(n => {
    const row = rows[n.kind] = (rows[n.kind] ?? -1) + 1
    return {
      id: n.id,
      type: n.kind,
      position: { x: KIND_COLUMN[n.kind] ?? KIND_COLUMN.external, y: 80 + row * 100 },
      data: n,
    }
  })
}

interface EdgeVisualData {
  count: number
  blocked: boolean
  l7Type?: string
  color: string
}

// edgeVisuals derives an edge's visual props from its data payload and the
// current focus target. Labels are hidden by default (they dominate visual
// clutter on dense graphs) and appear only on the focused node's edges;
// blocked edges always keep their label. Unrelated edges dim under focus.
// hoverEdgeId lifts one line out of the picture: thicker, lit, and labelled. An
// edge hover deliberately does not dim everything else the way a node hover does
// — the point is to read one line among the others, not to hide them.
function edgeVisuals(e: Edge, focusId: string | null, hoverEdgeId: string | null): Edge {
  const d = (e.data ?? {}) as unknown as EdgeVisualData
  const hovered = e.id === hoverEdgeId
  const focused = !focusId || e.source === focusId || e.target === focusId
  const dimmed = !!focusId && !focused && !hovered
  const colour = d.blocked ? '#ef4444' : d.color
  const glow = hovered ? { filter: `drop-shadow(0 0 4px ${colour})` } : {}

  if (d.blocked) {
    return {
      ...e,
      label: `×${d.count} ✕`,
      animated: false,
      style: {
        stroke: colour,
        strokeWidth: hovered ? 3 : 1.5,
        strokeDasharray: '5 3',
        opacity: dimmed ? 0.12 : 1,
        ...glow,
      },
      labelStyle: { fontSize: 10, fill: colour, fontWeight: 600, opacity: dimmed ? 0.2 : 1 },
      labelBgStyle: { fill: '#fef2f2', borderRadius: 4 },
      markerEnd: { type: MarkerType.ArrowClosed, color: colour, width: 18, height: 18 },
    }
  }
  const showLabel = hovered || (!!focusId && focused)
  const l7badge = d.l7Type ? ` [${d.l7Type}]` : ''
  return {
    ...e,
    label: showLabel ? `×${d.count}${l7badge}` : undefined,
    animated: !dimmed,
    style: {
      stroke: colour,
      strokeWidth: hovered ? (d.l7Type ? 3.5 : 3) : d.l7Type ? 2 : 1.5,
      opacity: dimmed ? 0.12 : 1,
      ...glow,
    },
    labelStyle: { fontSize: 10, fill: d.l7Type ? '#3b82f6' : '#6b7280', fontWeight: d.l7Type ? 600 : 400 },
    labelBgStyle: { fill: d.l7Type ? '#eff6ff' : '#f9fafb', borderRadius: 4 },
    markerEnd: { type: MarkerType.ArrowClosed, color: colour, width: 18, height: 18 },
  }
}

function layoutEdges(apiEdges: TopologyEdge[], nodeMap: Record<string, TopologyNode>): Edge[] {
  return apiEdges.map(e => {
    const target = nodeMap[e.target]
    const targetKind = target?.kind ?? 'external'
    // Pod and node destinations share a colour: both are inside the cluster, and
    // telling them apart on the line said nothing the node cards do not already.
    // What the colour is for is the boundary — where the traffic is going.
    const color = targetKind === 'external' ? (target?.network ? INTERNAL_COLOUR : '#f59e0b')
      : targetKind === 'linklocal' ? '#64748b'
      : '#6366f1'
    const base: Edge = {
      id: e.id,
      source: e.source,
      target: e.target,
      data: { count: e.count, blocked: e.blocked, l7Type: e.l7Type, color },
    }
    return edgeVisuals(base, null, null)
  })
}

// ── Dagre auto-layout ──────────────────────────────────────────────────────

const NODE_WIDTH  = 160
const NODE_HEIGHT = 60

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function applyDagreLayout(nodes: any[], edges: any[]): any[] {
  try {
    return dagreLayout(nodes, edges)
  } catch {
    // The nodes come in already carrying column positions, which is a readable
    // graph — a layout engine hiccup must not take the whole page with it.
    return nodes
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function dagreLayout(nodes: any[], edges: any[]): any[] {
  const g = new dagre.graphlib.Graph()
  g.setDefaultEdgeLabel(() => ({}))
  g.setGraph({
    rankdir: 'LR',   // left → right flow
    nodesep: 50,     // vertical gap between nodes in the same rank
    ranksep: 120,    // horizontal gap between ranks
    marginx: 40,
    marginy: 40,
  })

  nodes.forEach(n => g.setNode(n.id, { width: NODE_WIDTH, height: NODE_HEIGHT }))
  edges.forEach(e => {
    // dagre ignores duplicate edges; just register source→target
    if (e.source !== e.target) g.setEdge(e.source, e.target)
  })

  dagre.layout(g)

  return nodes.map(n => {
    const pos = g.node(n.id)
    return {
      ...n,
      position: {
        x: pos.x - NODE_WIDTH  / 2,
        y: pos.y - NODE_HEIGHT / 2,
      },
    }
  })
}

// ── Page ───────────────────────────────────────────────────────────────────

export function NetworkTopologyPage() {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const [nodes, setNodes, onNodesChange] = useNodesState<any>([])
  const [edges, setEdges, onEdgesChange] = useEdgesState<any>([])
  const reactFlowRef = useRef<{ fitView: () => void } | null>(null)
  // What the last poll returned, so an unchanged one changes nothing.
  const lastPayload = useRef('')
  // The node ids the view was last fitted to. Re-fitting is right when the graph
  // gains or loses something, and wrong when only a count moved.
  const fittedTo = useRef('')
  const [hasNetworkEvents, setHasNetworkEvents] = useState<boolean | null>(null)
  const [flowsEverSeen, setFlowsEverSeen] = useState(false)
  // 0 until the server has said how many days it keeps: every stretch is offered.
  const [historyDays, setHistoryDays] = useState(0)
  const [partialResolution, setPartialResolution] = useState(false)
  const [missingNodes, setMissingNodes] = useState('')
  const [dataSource, setDataSource] = useState<string | undefined>()
  const [loading, setLoading] = useState(true)
  const [selectedNode, setSelectedNode] = useState<TopologyNode | null>(null)
  const [selectedEdge, setSelectedEdge] = useState<TopologyEdge | null>(null)
  const [nsFilter, setNsFilter] = useState<string[]>([])
  const [podSearch, setPodSearch] = useState('')
  // System namespaces are mostly control-plane noise (coredns, operators);
  // hidden by default, and auto-shown when kube-system is explicitly selected.
  const [hideSystem, setHideSystem] = useState(true)
  // The kubelet checking each pod is constant, uniform and says nothing about
  // how workloads talk to each other, so it is out of the way by default —
  // available because it is exactly what a whitelist ingress policy blocks.
  const [hideProbes, setHideProbes] = useState(true)
  // On, because a 15-minute window shown without refreshing goes stale silently.
  // Off is available for reading the graph undisturbed.
  const [autoRefresh, setAutoRefresh] = useState(true)
  // The live graph, or a stretch of the past read from what was kept.
  const [range, setRange] = useState<string>('live')
  const live = range === 'live'
  const ranges = RANGES.filter(r => !historyDays || r.days <= historyDays)
  // The retention was shortened under a stretch that is no longer kept.
  useEffect(() => {
    if (!ranges.some(r => r.value === range)) setRange('live')
  }, [ranges, range])
  // A week holds every pod a Job ever made, each a node of its own. The ones
  // that were refused something stay; the rest are a click away.
  const [showDeleted, setShowDeleted] = useState(false)
  // Which way across the cluster's edge: in, out, or neither.
  const [traffic, setTraffic] = useState<TrafficFilter>('all')
  // Shared by the graph and the detail panel, so the panel never lists a
  // connection the graph is not drawing.
  const isVisibleEdge = useCallback((e: TopologyEdge) =>
    !hideProbes || !e.healthProbe,
  [hideProbes])
  // Show only pods with a declared exposure path (attack-surface audit view)
  const [exposedOnly, setExposedOnly] = useState(false)
  // Hover focus: highlight the hovered node's edges, dim everything else
  const [hoverId, setHoverId] = useState<string | null>(null)
  const [hoverEdgeId, setHoverEdgeId] = useState<string | null>(null)
  const adjacencyRef = useRef<Record<string, Set<string>>>({})

  // Raw data from API — source of truth for filtering
  const [rawNodes, setRawNodes] = useState<TopologyNode[]>([])
  const [rawEdges, setRawEdges] = useState<TopologyEdge[]>([])

  // showSpinner is off for the background poll: replacing the graph with
  // "Loading topology..." unmounted and remounted it every minute, which is what
  // the refresh looked like even after it stopped moving the view.
  const load = useCallback(async (showSpinner = false) => {
    if (showSpinner) setLoading(true)
    try {
      const res = await fetch(withBase('/api/network-topology') + (range === 'live' ? '' : `?range=${range}`), { credentials: 'include', cache: 'no-store' })
      const data: TopologyResponse = await res.json()
      setHasNetworkEvents(data.hasNetworkEvents)
      setFlowsEverSeen(!!data.flowsEverSeen)
      setHistoryDays(data.historyDays ?? 0)
      setPartialResolution(!!data.partialResolution)
      setMissingNodes(missingNodesMessage(data))
      setDataSource(data.dataSource)
      // Only disturb the graph when the poll actually brings something new.
      // Replacing identical arrays re-ran the layout and reset pan and zoom
      // under whoever was reading it.
      const signature = JSON.stringify([data.nodes, data.edges])
      if (signature !== lastPayload.current) {
        lastPayload.current = signature
        setRawNodes(data.nodes)
        setRawEdges(data.edges)
      }
    } catch {
      setHasNetworkEvents(false)
      // The API is unreachable, so nothing is known about Hubble either — the
      // setup guidance is the more useful of the two messages.
      setFlowsEverSeen(false)
    } finally {
      if (showSpinner) setLoading(false)
    }
  }, [range])

  useEffect(() => {
    load(true) // first load, and a change of range, are the ones worth a spinner
    // The past does not change under the reader, and is read again only on
    // Refresh.
    if (!autoRefresh || !live) return
    const timer = setInterval(() => load(), 60_000)
    return () => clearInterval(timer)
  }, [load, autoRefresh, live])

  // Namespaces available for filter
  const namespaces = useMemo(() =>
    [...new Set(rawNodes.filter(n => n.kind === 'pod').map(n => n.namespace).filter(Boolean))].sort()
  , [rawNodes])

  // Telling the internet from the internal networks is offered where some
  // address on the graph is in one.
  const hasInternal = useMemo(() => rawNodes.some(n => n.network), [rawNodes])

  // Apply search filters and re-layout
  useEffect(() => {
    const podQ = podSearch.trim()

    const visibleEdges = rawEdges.filter(isVisibleEdge)

    // Hide kube-system unless the user explicitly filters to it. A workload's
    // DNS lookups stay, with the DNS pod they went to.
    const effectiveHide = hideSystem && !nsFilter.includes('kube-system')
    const { nodes: sysNodes, edges: sysEdges } = effectiveHide
      ? hideSystemNamespace(rawNodes, visibleEdges)
      : { nodes: rawNodes, edges: visibleEdges }
    const { nodes: scopedNodes, edges: scopedEdges } = showDeleted
      ? { nodes: sysNodes, edges: sysEdges }
      : hideQuietDeleted(sysNodes, sysEdges)

    // "Primary" nodes: pods matching the filter criteria.
    // Every other kind is pulled in by a connection to a primary node rather
    // than seeding the graph itself — none of them has a namespace to filter on.
    const isPrimary = (n: TopologyNode): boolean => {
      if (n.kind !== 'pod') return false
      if (nsFilter.length > 0 && !nsFilter.includes(n.namespace)) return false
      if (exposedOnly && !(n.exposures?.length)) return false
      return matchesSearch(n, podQ)
    }

    // When no filter is active, all pods are primary
    const noFilter = nsFilter.length === 0 && !podQ && !exposedOnly
    const primaryIds = new Set(
      noFilter
        ? scopedNodes.filter(n => n.kind === 'pod').map(n => n.id)
        : scopedNodes.filter(isPrimary).map(n => n.id)
    )

    // Include ALL edges where at least one end is a primary node.
    // This expands the view to show the complete connection path,
    // even if the other end is in a different namespace.
    const filteredEdges = filterByTraffic(scopedNodes, scopedEdges, traffic).filter(e =>
      primaryIds.has(e.source) || primaryIds.has(e.target)
    )

    // Collect every node referenced by the filtered edges
    const connectedIds = new Set(filteredEdges.flatMap(e => [e.source, e.target]))

    // Visible = anything reachable via filtered edges
    // (external nodes appear only when they have a connection)
    // Mark pods receiving traffic from an ext: source so PodNode can flag
    // undeclared exposure (ext traffic without any exposure path). Only traffic
    // that got through: a blocked attempt never reached the pod — that is the
    // policy working, already drawn red — so warning "receiving external
    // traffic" on it would report the defence as the intrusion.
    const extInbound = filteredEdges.filter(e => e.source.startsWith('ext:') && !e.blocked)
    const extInboundTargets = new Set(extInbound.map(e => e.target))
    const internal = new Set(scopedNodes.filter(n => n.network).map(n => n.id))
    const fromInternet = new Set(extInbound.filter(e => !internal.has(e.source)).map(e => e.target))
    const visibleNodes = scopedNodes
      .filter(n => connectedIds.has(n.id))
      .map(n => n.kind === 'pod' ? {
        ...n,
        extInbound: extInboundTargets.has(n.id),
        extInboundInternal: extInboundTargets.has(n.id) && !fromInternet.has(n.id),
      } : n)

    // Adjacency map for hover-focus dimming
    const adj: Record<string, Set<string>> = {}
    for (const e of filteredEdges) {
      ;(adj[e.source] ??= new Set()).add(e.target)
      ;(adj[e.target] ??= new Set()).add(e.source)
    }
    adjacencyRef.current = adj

    // Use dagre by default for proper edge routing; fall back to column layout if dagre fails
    const baseNodes = layoutNodes(visibleNodes)
    const laidOut = visibleNodes.length > 0 ? applyDagreLayout(baseNodes, filteredEdges) : baseNodes
    setNodes(laidOut)
    const nodeMap = Object.fromEntries(visibleNodes.map(n => [n.id, n]))
    setEdges(layoutEdges(filteredEdges, nodeMap))
    // Fit only when the set of nodes changed — on first load, on a filter, or
    // when traffic reveals something new. A connection count ticking up is not a
    // reason to move the camera.
    const shape = visibleNodes.map(n => n.id).sort().join('|')
    if (shape !== fittedTo.current) {
      fittedTo.current = shape
      setTimeout(() => reactFlowRef.current?.fitView(), 100)
    }
    // Clear selectedNode if it's no longer visible after filter change
    setSelectedNode(prev => (prev && nodeMap[prev.id]) ?? null)
    // The panel describes what the canvas draws now, not a snapshot from the
    // click. Same id → refreshed counts and ports; the id changes when the
    // verdict flips (a blocked edge is a different id), so fall back to the
    // pair before concluding the connection is gone.
    setSelectedEdge(prev => {
      if (!prev) return prev
      return filteredEdges.find(e => e.id === prev.id)
        ?? filteredEdges.find(e => e.source === prev.source && e.target === prev.target)
        ?? null
    })
  }, [rawNodes, rawEdges, nsFilter, podSearch, hideSystem, showDeleted, traffic, isVisibleEdge, exposedOnly, setNodes, setEdges])

  // The legend describes the canvas, so an entry appears only when something it
  // describes is on it. A fixed list put "Link-local" in front of a graph that
  // had none — and, in the other direction, left the colour of an edge pointing
  // at a node unexplained. Reading the rendered nodes and edges keeps both
  // honest without a list to remember to update.
  const legend = useMemo(() => {
    const shown = nodes.map(n => n.data as TopologyNode)
    const kinds = new Set<string>(shown.map(n => n.kind))
    // An address outside the cluster is one of two things in the legend.
    kinds.delete('external')
    if (shown.some(n => n.kind === 'external' && !n.network)) kinds.add('external')
    if (shown.some(n => n.network)) kinds.add('internal')
    const colours = new Set(
      edges.filter(e => !(e.data as EdgeVisualData | undefined)?.blocked)
        .map(e => (e.data as EdgeVisualData | undefined)?.color)
    )
    return {
      chips: ([
        { kind: 'pod', label: 'Pod', swatch: 'border-primary/40 bg-background' },
        { kind: 'node', label: 'Node', swatch: 'border-blue-400 bg-blue-50' },
        { kind: 'linklocal', label: 'Link-local', swatch: 'border-slate-400 bg-slate-100' },
        { kind: 'external', label: 'External', swatch: 'border-amber-400 bg-amber-50' },
        { kind: 'internal', label: 'Internal network', swatch: 'border-teal-400 bg-teal-50' },
      ] as const).filter(c => kinds.has(c.kind)),
      // An edge takes the colour of what it points at, so the label names the
      // destination — otherwise it reads as a second entry for the same thing.
      arrows: ([
        { colour: '#6366f1', label: 'to Pod / Node' },
        { colour: '#64748b', label: 'to Link-local' },
        { colour: '#f59e0b', label: 'to External' },
        { colour: INTERNAL_COLOUR, label: 'to Internal network' },
      ]).filter(a => colours.has(a.colour)),
      exposed: nodes.some(n => ((n.data as TopologyNode).exposures?.length ?? 0) > 0),
      quarantined: nodes.some(n => (n.data as TopologyNode).quarantined),
      vulnerable: nodes.some(n => ((n.data as TopologyNode).criticalVulns ?? 0) > 0),
      gone: nodes.some(n => (n.data as TopologyNode).gone && !(n.data as TopologyNode).finished),
      finished: nodes.some(n => (n.data as TopologyNode).finished),
      blocked: edges.some(e => (e.data as EdgeVisualData | undefined)?.blocked),
    }
  }, [nodes, edges])

  // Hover / selection focus: highlight the focused node's edges + neighbors,
  // dim everything else. Labels appear only on focused edges.
  useEffect(() => {
    const focusId = hoverId ?? selectedNode?.id ?? null
    setEdges(eds => eds.map(e => edgeVisuals(e, focusId, hoverEdgeId)))
    setNodes(nds => nds.map(n => {
      const dim = !!focusId && n.id !== focusId && !adjacencyRef.current[focusId]?.has(n.id)
      return { ...n, style: { ...(n.style ?? {}), opacity: dim ? 0.25 : 1 } }
    }))
  }, [hoverId, hoverEdgeId, selectedNode, setEdges, setNodes])

  const matchCount = useMemo(() => {
    const podQ = podSearch.trim()
    if (nsFilter.length === 0 && !podQ) return null
    return rawNodes.filter(n =>
      n.kind === 'pod' &&
      (nsFilter.length === 0 || nsFilter.includes(n.namespace)) &&
      matchesSearch(n, podQ)
    ).length
  }, [rawNodes, nsFilter, podSearch])

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const onNodeClick = useCallback((_: React.MouseEvent, node: any) => {
    setSelectedEdge(null)
    setSelectedNode(node.data as TopologyNode)
  }, [])

  const onEdgeClick = useCallback((_: React.MouseEvent, edge: any) => {
    setSelectedNode(null)
    const raw = rawEdges.find(e => e.id === edge.id)
    setSelectedEdge(raw ?? null)
  }, [rawEdges])

  const autoLayout = useCallback(() => {
    setNodes(prev => {
      const laid = applyDagreLayout(prev, edges)
      return laid
    })
    // fitView after layout settles
    setTimeout(() => reactFlowRef.current?.fitView(), 50)
  }, [edges, setNodes])

  return (
    <>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="text-xl font-semibold">Network Topology</h4>
        </div>
        <div className="flex items-center gap-2">
          {dataSource === 'cilium' && (
            <span className="rounded-full border border-blue-200 bg-blue-50 px-2.5 py-0.5 text-[11px] font-medium text-blue-700">
              Cilium · L7
            </span>
          )}
          <Button variant="outline" size="sm" onClick={autoLayout} disabled={nodes.length === 0}>
            <IconLayoutGrid size={14} className="mr-1.5" />
            Auto Layout
          </Button>
          <Button variant="outline" size="sm" onClick={() => load(true)} disabled={loading}>
            <IconRefresh size={14} className="mr-1.5" />
            Refresh
          </Button>
        </div>
      </div>

      {/* Filter bar */}
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <Select value={range} onValueChange={setRange}>
          <SelectTrigger className="h-8 w-40 text-sm" aria-label="Time range"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectGroup>
              {ranges.map(r => <SelectItem key={r.value} value={r.value}>{r.label}</SelectItem>)}
            </SelectGroup>
          </SelectContent>
        </Select>
        <Select value={traffic} onValueChange={v => setTraffic(v as TrafficFilter)}>
          <SelectTrigger className="h-8 w-56 text-sm" aria-label="Traffic"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectGroup>
              {TRAFFIC_FILTERS.filter(f => !f.split || hasInternal || f.value === traffic).map(f =>
                <SelectItem key={f.value} value={f.value}>{f.label}</SelectItem>)}
            </SelectGroup>
          </SelectContent>
        </Select>
        {/* Every node here has a namespace, so there is no cluster-scoped entry
            to offer — unlike the policy pages using the same control. */}
        <ScopeFilter
          value={nsFilter}
          onChange={setNsFilter}
          namespaces={namespaces}
          includeCluster={false}
          className="h-8 w-44 justify-between text-sm font-normal"
        />
        <div className="relative">
          <IconSearch size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder="Pod, workload, Service..."
            value={podSearch}
            onChange={e => setPodSearch(e.target.value)}
            className="h-8 w-52 pl-8 text-sm"
          />
        </div>
        {/* Four toggles took more of the bar than the filters they sit beside, so
            they live behind one control. The dot is not decoration: with them
            hidden, an empty-looking graph would otherwise give no hint that
            something is being filtered out. */}
        <Popover>
          <PopoverTrigger asChild>
            <Button variant="outline" size="sm" className="h-8 text-sm font-normal">
              <IconAdjustmentsHorizontal size={14} className="mr-1.5" />
              View
              {(hideSystem || hideProbes || exposedOnly || (!live && !showDeleted)) && (
                <span className="ml-1.5 size-1.5 rounded-full bg-primary" />
              )}
            </Button>
          </PopoverTrigger>
          <PopoverContent className="w-60 p-1">
            {([
              { label: 'Hide kube-system', checked: hideSystem, set: setHideSystem },
              { label: 'Hide health probes', checked: hideProbes, set: setHideProbes },
              { label: 'Exposed only', checked: exposedOnly, set: setExposedOnly },
              { label: 'Auto refresh', checked: autoRefresh, set: setAutoRefresh },
              ...(live ? [] : [{ label: 'Show deleted and completed pods', checked: showDeleted, set: setShowDeleted }]),
            ]).map(o => (
              <label
                key={o.label}
                className="flex cursor-pointer select-none items-center gap-2 rounded-sm px-2 py-1.5 text-sm hover:bg-accent"
              >
                <Checkbox
                  checked={o.checked}
                  onCheckedChange={v => o.set(v === true)}
                  className="size-3.5"
                />
                {o.label}
              </label>
            ))}
          </PopoverContent>
        </Popover>
        {matchCount !== null && (
          <span className="text-xs text-muted-foreground">
            {matchCount} match{matchCount !== 1 ? 'es' : ''}
          </span>
        )}
        <div className="ml-auto flex items-center gap-4 text-xs text-muted-foreground">
          {legend.chips.map(c => (
            <span key={c.label} className="flex items-center gap-1.5">
              <span className={`size-2.5 rounded border inline-block ${c.swatch}`} />
              {c.label}
            </span>
          ))}
          {legend.gone && (
            <span className="flex items-center gap-1.5">
              <span className="size-2.5 rounded border border-dashed border-muted-foreground/50 inline-block" />
              Deleted
            </span>
          )}
          {legend.finished && (
            <span className="flex items-center gap-1.5">
              <span className="size-2.5 rounded border border-muted-foreground/50 inline-block" />
              Completed
            </span>
          )}
          {legend.exposed && (
            <span className="flex items-center gap-1">
              <IconWorld size={12} className="text-amber-500" />
              Exposed
            </span>
          )}
          {legend.quarantined && (
            <span className="flex items-center gap-1">
              <IconLock size={12} className="text-red-600" />
              Quarantined
            </span>
          )}
          {legend.vulnerable && (
            <span className="flex items-center gap-1">
              <IconBug size={12} className="text-red-600" />
              Critical CVEs
            </span>
          )}
          {legend.arrows.map(a => (
            <span key={a.label} className="flex items-center gap-1">
              <svg width="28" height="8"><line x1="0" y1="4" x2="22" y2="4" stroke={a.colour} strokeWidth="1.5" /><polygon points="22,1 28,4 22,7" fill={a.colour} /></svg>
              {a.label}
            </span>
          ))}
          {legend.blocked && (
            <span className="flex items-center gap-1">
              <svg width="28" height="8"><line x1="0" y1="4" x2="22" y2="4" stroke="#ef4444" strokeWidth="1.5" strokeDasharray="5 3" /><polygon points="22,1 28,4 22,7" fill="#ef4444" /></svg>
              Blocked
            </span>
          )}
        </div>
      </div>

      {missingNodes && (
        <Card className="mb-4 border-yellow-500/30 bg-yellow-500/5">
          <CardContent className="flex items-center gap-3 p-3">
            <IconAlertTriangle size={16} className="shrink-0 text-yellow-600" />
            <p className="text-xs text-yellow-700">{missingNodes}</p>
          </CardContent>
        </Card>
      )}

      {/* No network events — guide user */}
      {partialResolution && (
        <Card className="mb-4 border-yellow-500/30 bg-yellow-500/5">
          <CardContent className="flex items-center gap-3 p-3">
            <IconAlertTriangle size={16} className="shrink-0 text-yellow-600" />
            <p className="text-xs text-yellow-700">
              IP name resolution is degraded: some cluster IPs could not be resolved to pod/service names and appear as External nodes. Check K8s Sentinel RBAC permissions (requires <code className="font-mono">services list</code>).
            </p>
          </CardContent>
        </Card>
      )}

      {!loading && hasNetworkEvents === false && flowsEverSeen && (
        <Card className="mb-4">
          <CardContent className="flex items-start gap-3 p-4">
            <IconNetwork size={18} className="mt-0.5 shrink-0 text-muted-foreground" />
            <p className="text-sm text-muted-foreground">
              {live
                ? 'No traffic in the last 15 minutes. The graph shows current connections, so it fills in again as soon as pods talk to each other.'
                : 'No connections were recorded in this period.'}
            </p>
          </CardContent>
        </Card>
      )}

      {!loading && hasNetworkEvents === false && !flowsEverSeen && dataSource === 'agent' && (
        <Card className="mb-4 border-amber-500/30 bg-amber-500/5">
          <CardContent className="flex items-start gap-3 p-4">
            <IconAlertTriangle size={18} className="mt-0.5 shrink-0 text-amber-600" />
            <div className="flex flex-col gap-1">
              <p className="text-sm font-medium text-amber-700">No network connections recorded yet</p>
              <p className="text-xs text-amber-600">
                On this cluster Network Topology is built from the flow agents. Confirm one runs on every node:
              </p>
              <pre className="mt-1 overflow-x-auto rounded bg-amber-500/10 px-2 py-1.5 font-mono text-[11px] text-amber-700">
{`kubectl -n sentinel-system get daemonset sentinel-flow-agent`}
              </pre>
            </div>
          </CardContent>
        </Card>
      )}

      {!loading && hasNetworkEvents === false && !flowsEverSeen && dataSource !== 'agent' && (
        <Card className="mb-4 border-amber-500/30 bg-amber-500/5">
          <CardContent className="flex items-start gap-3 p-4">
            <IconAlertTriangle size={18} className="mt-0.5 shrink-0 text-amber-600" />
            <div className="flex flex-col gap-1">
              <p className="text-sm font-medium text-amber-700">No network connections recorded yet</p>
              <p className="text-xs text-amber-600">
                Network Topology is built from Cilium Hubble flows, read from Hubble Relay. Confirm
                the cluster runs Cilium as its CNI with Hubble and Relay enabled:
              </p>
              <pre className="mt-1 overflow-x-auto rounded bg-amber-500/10 px-2 py-1.5 font-mono text-[11px] text-amber-700">
{`cilium install --version <version> \\
  --set kubeProxyReplacement=true \\
  --set k8sServiceHost=<api-server-ip> \\
  --set k8sServicePort=6443 \\
  --set hubble.enabled=true \\
  --set hubble.relay.enabled=true \\
  --set rollOutCiliumPods=true \\
  --set operator.rollOutPods=true`}
              </pre>
              <p className="mt-0.5 text-xs text-amber-600">
                <span className="font-medium">hubble.enabled</span> turns on flow observation and{' '}
                <span className="font-medium">hubble.relay.enabled</span> deploys the{' '}
                <span className="font-mono">hubble-relay</span> service this page reads over gRPC;
                both are required.{' '}
                From Cilium 1.18 Hubble names the policy that denied a connection without any
                setting; on an earlier version that name is inferred.{' '}
                <span className="font-medium">kubeProxyReplacement</span> is what rewrites a Service
                address to the backend pod before the flow is observed; left to kube-proxy the flow
                carries the ClusterIP, which is not an endpoint, and service traffic never reaches
                the graph. The two <span className="font-medium">rollOut</span> flags are unrelated
                to K8s Sentinel; they restart the agent and operator on a config change.
              </p>
            </div>
          </CardContent>
        </Card>
      )}

      <div className="flex gap-4" style={{ height: 'calc(100vh - 220px)' }}>
        {/* Graph */}
        <div className="flex-1 overflow-hidden rounded-lg border bg-background">
          {loading ? (
            <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
              <IconNetwork size={32} className="mr-2 opacity-30" />
              Loading topology...
            </div>
          ) : nodes.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center gap-2 text-muted-foreground">
              <IconNetwork size={40} strokeWidth={1.5} />
              <p className="text-sm">No connections to display</p>
            </div>
          ) : (
            <ReactFlow
              nodes={nodes}
              edges={edges}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={onNodeClick}
              onEdgeClick={onEdgeClick}
              onNodeMouseEnter={(_: React.MouseEvent, n: { id: string }) => setHoverId(n.id)}
              onNodeMouseLeave={() => setHoverId(null)}
              onEdgeMouseEnter={(_: React.MouseEvent, e: { id: string }) => setHoverEdgeId(e.id)}
              onEdgeMouseLeave={() => setHoverEdgeId(null)}
              onPaneClick={() => { setSelectedNode(null); setSelectedEdge(null); setHoverId(null) }}
              onInit={(instance: any) => { reactFlowRef.current = instance }}
              nodeTypes={nodeTypes}
              fitView
              fitViewOptions={{ padding: 0.2 }}
            >
              <Background gap={16} size={1} />
              <Controls />
              <MiniMap nodeColor={n => (n.data as { network?: string }).network ? INTERNAL_COLOUR : MINIMAP_COLOUR[n.type as TopologyNode['kind']] ?? MINIMAP_COLOUR.pod} />
            </ReactFlow>
          )}
        </div>

        {/* Side panel — node or edge detail */}
        {(selectedNode || selectedEdge) && (
          <div className="w-64 shrink-0">
            {/* The row's height is fixed, so a panel with several exposures and a
                list of connections has to scroll rather than run off the bottom
                with no way to reach it. */}
            <Card className="flex h-full flex-col overflow-hidden">
              <CardContent className="min-h-0 flex-1 overflow-y-auto p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold">
                    {selectedEdge ? 'Connection Detail'
                      : selectedNode ? KIND_LABEL[selectedNode.kind].title
                      : ''}
                  </span>
                  <button
                    type="button"
                    onClick={() => { setSelectedNode(null); setSelectedEdge(null) }}
                    className="text-xs text-muted-foreground hover:text-foreground"
                  >
                    ✕
                  </button>
                </div>

                {selectedNode && (
                  <div className="flex flex-col gap-2 text-xs">
                    <div>
                      <span className="text-muted-foreground">Type</span>
                      <div className="mt-0.5">
                        <Badge variant={selectedNode.kind === 'pod' ? 'default' : 'secondary'} className="text-[10px]">
                          {KIND_LABEL[selectedNode.kind].badge}
                        </Badge>
                      </div>
                    </div>
                  {selectedNode.kind === 'pod' && (
                      <>
                        <div>
                          <span className="text-muted-foreground">Pod</span>
                          <div className="mt-0.5 font-mono font-medium break-all">{selectedNode.label}</div>
                        </div>
                        {selectedNode.workload && (
                          <div>
                            <span className="text-muted-foreground">Workload</span>
                            <div className="mt-0.5 break-all">
                              {selectedNode.workload.kind}{' '}
                              <span className="font-mono font-medium">{selectedNode.workload.name}</span>
                            </div>
                          </div>
                        )}
                        <div>
                          <span className="text-muted-foreground">Namespace</span>
                          <div className="mt-0.5 font-mono">{selectedNode.namespace}</div>
                        </div>
                        {selectedNode.ip && (
                          <div>
                            <span className="text-muted-foreground">IP</span>
                            <div className="mt-0.5 font-mono">{selectedNode.ip}</div>
                          </div>
                        )}
                        {selectedNode.exposures && selectedNode.exposures.length > 0 && (
                          <div>
                            <span className="text-muted-foreground">
                              Exposure
                              {selectedNode.exposures.length > 1 && (
                                <span className="ml-1">· {selectedNode.exposures.length} ways in</span>
                              )}
                            </span>
                            <div className="mt-1.5 flex flex-col gap-1">
                              {/* The path as a chain, outermost first, each hop
                                  naming a Kubernetes object — those are what an
                                  operator edits to close the path, and a single
                                  joined-up line read as prose and could not be
                                  acted on. Two lines per hop rather than columns,
                                  so a long namespace/name is not squeezed. Every
                                  kind of way in ends the same way, on the
                                  workload this pod belongs to. */}
                              {selectedNode.exposures.map((x, i) => (
                                <div key={i} className="rounded border border-amber-500/30 bg-amber-500/5 px-2.5 py-2">
                                  <span className="rounded bg-amber-500/15 px-1 py-0.5 text-[9px] font-medium uppercase text-amber-700">
                                    {x.type}
                                  </span>
                                  <div className="mt-1.5 break-all font-mono text-[11px] font-medium">{x.address}</div>
                                  {x.detail && (
                                    <div className="font-mono text-[10px] text-muted-foreground">{x.detail}</div>
                                  )}
                                  {x.hops?.map((h, hi) => (
                                    <div key={hi}>
                                      <div className="py-0.5 text-[11px] leading-none text-amber-600/70">↓</div>
                                      <div className="text-[10px] text-muted-foreground">{h.kind}</div>
                                      <div className="break-all font-mono text-[11px]">{h.name}</div>
                                    </div>
                                  ))}
                                  {selectedNode.workload && (
                                    <div>
                                      <div className="py-0.5 text-[11px] leading-none text-amber-600/70">↓</div>
                                      <div className="text-[10px] text-muted-foreground">{selectedNode.workload.kind}</div>
                                      <div className="break-all font-mono text-[11px]">{selectedNode.workload.name}</div>
                                    </div>
                                  )}
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                        {!selectedNode.quarantined && !selectedNode.gone && (
                          <QuarantineAction
                            namespace={selectedNode.namespace}
                            pod={selectedNode.pod}
                            quarantined={false}
                            onChanged={() => load()}
                          />
                        )}
                        {selectedNode.quarantined && stillOnNetwork(selectedNode.quarantineState) && (
                          <div className="rounded bg-amber-50 px-2 py-1.5 text-[11px] leading-snug text-amber-800">
                            {selectedNode.quarantineState === 'stalled'
                              ? <><span className="font-medium">Not isolated.</span> Quarantined, but Cilium has not applied it and the pod is still on the network. See the Quarantine page.</>
                              : <><span className="font-medium">Isolating.</span> Still on the network until Cilium applies the quarantine, usually within a minute.</>}
                          </div>
                        )}
                        {selectedNode.quarantined && !stillOnNetwork(selectedNode.quarantineState) && (
                          <div className="rounded bg-red-50 px-2 py-1.5 text-[11px] leading-snug text-red-700">
                            <span className="font-medium">Quarantined.</span> Cut off from the network
                            but still running, so the process and its memory are intact. Only the
                            kubelet's probes still reach it. Release it from the Quarantine page.
                          </div>
                        )}
                        {(selectedNode.criticalVulns ?? 0) > 0 && (
                          <div className="rounded bg-red-50 px-2 py-1.5 text-[11px] leading-snug text-red-700">
                            <span className="font-medium">
                              {selectedNode.criticalVulns} critical vulnerabilit{selectedNode.criticalVulns === 1 ? 'y' : 'ies'}
                            </span>{' '}
                            in the images this pod runs
                            {(selectedNode.exposures?.length ?? 0) > 0 && ', and it is reachable from outside the cluster'}.
                            The findings are on the Vulnerabilities page.
                          </div>
                        )}
                        {selectedNode.extInbound && !(selectedNode.exposures?.length) && (
                          <div className="mt-1 rounded bg-red-50 px-2 py-1.5 text-[11px] font-medium text-red-600">
                            ⚠ Receiving {selectedNode.extInboundInternal ? 'traffic from an internal network' : 'external traffic'} without any declared exposure path
                          </div>
                        )}
                      </>
                    )}
                    {/* The address of an SNATed inbound connection belongs to the
                        ingress node, not the client — without saying so it reads
                        as the client's. */}
                    {selectedNode.viaNode && (
                      <div className="rounded bg-amber-50 px-2 py-1.5 text-[11px] text-amber-700">
                        Arrived through node <span className="font-mono">{selectedNode.viaNode}</span>,
                        which replaced the client address. Cilium reports the source as outside the
                        cluster, but the original IP is lost to SNAT. Set the Service to
                        <span className="font-mono"> externalTrafficPolicy: Local</span>, or run Cilium
                        in DSR mode, to keep it.
                      </div>
                    )}
                    {selectedNode.kind === 'external' && (
                      <div>
                        <span className="text-muted-foreground">IP Address</span>
                        <div className="mt-0.5 font-mono font-medium">{selectedNode.label}</div>
                      </div>
                    )}
                    {selectedNode.network && (
                      <div>
                        <span className="text-muted-foreground">Internal Network</span>
                        <div className="mt-0.5 font-medium">{selectedNode.network}</div>
                      </div>
                    )}
                    {selectedNode.kind === 'linklocal' && (
                      <>
                        <div>
                          <span className="text-muted-foreground">Address</span>
                          <div className="mt-0.5 font-mono font-medium break-all">{selectedNode.ip}</div>
                        </div>
                        <p className="text-[10px] leading-snug text-muted-foreground">
                          A link-local address is not routable beyond the local link (RFC 3927),
                          so this is not a client from outside the cluster.
                        </p>
                        {selectedNode.ip === '169.254.169.254' && (
                          <div className="rounded bg-amber-50 px-2 py-1.5 text-[11px] leading-snug text-amber-700">
                            The cloud instance metadata service. Reaching it is a known
                            credential-theft path, so it is worth knowing which workload asks and
                            why. On bare metal nothing answers, and an Istio sidecar probes it at
                            startup to detect the platform.
                          </div>
                        )}
                      </>
                    )}
                    {selectedNode.kind === 'node' && (
                      <>
                        <div>
                          <span className="text-muted-foreground">Node</span>
                          <div className="mt-0.5 font-mono font-medium break-all">{selectedNode.label}</div>
                        </div>
                        {selectedNode.ip && (
                          <div>
                            <span className="text-muted-foreground">IP Address</span>
                            <div className="mt-0.5 font-mono">{selectedNode.ip}</div>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}

                {selectedEdge && (() => {
                  const srcNode = rawNodes.find(n => n.id === selectedEdge.source)
                  const dstNode = rawNodes.find(n => n.id === selectedEdge.target)
                  // An external node's label is its address, so printing the label
                  // and then the IP said the same thing twice. Name what it is
                  // instead, and keep the address on the line below.
                  const endpoint = (node: TopologyNode | undefined, fallback: string) => {
                    const name = endpointName(node, fallback)
                    const ip = node?.ip && node.ip !== name ? node.ip : undefined
                    return { name, ip }
                  }
                  const from = endpoint(srcNode, selectedEdge.source)
                  const to = endpoint(dstNode, selectedEdge.destIp ?? selectedEdge.target)
                  return (
                    <div className="flex flex-col gap-2 text-xs">
                      <div>
                        <span className="text-muted-foreground">From</span>
                        <div className="mt-0.5 font-mono font-medium break-all">{from.name}</div>
                        {from.ip && <div className="font-mono text-muted-foreground">{from.ip}</div>}
                      </div>
                      <div>
                        <span className="text-muted-foreground">To</span>
                        <div className="mt-0.5 font-mono font-medium break-all">{to.name}</div>
                        {(to.ip ?? selectedEdge.destIp) && (
                          <div className="font-mono text-muted-foreground">{to.ip ?? selectedEdge.destIp}</div>
                        )}
                      </div>
                      <div>
                        <span className="text-muted-foreground">Count</span>
                        {/* Hubble reports every packet it traces, so on Cilium the
                            number is of flows, several to a connection. */}
                        <div className="mt-0.5">{selectedEdge.count} {dataSource === 'agent' ? 'connection' : 'flow'}{selectedEdge.count !== 1 ? 's' : ''}</div>
                      </div>
                      {selectedEdge.since && (
                        <div>
                          <span className="text-muted-foreground">Counted since</span>
                          <div className="mt-0.5">{formatTWTime(selectedEdge.since)}</div>
                        </div>
                      )}
                      {selectedEdge.lastSeen && (
                        <div>
                          <span className="text-muted-foreground">Last seen</span>
                          <div className="mt-0.5">{formatTWTime(selectedEdge.lastSeen)}</div>
                        </div>
                      )}
                      {selectedEdge.ports && selectedEdge.ports.length > 0 && (
                        <div>
                          {/* An edge is one verdict, so on a blocked edge these
                              are the ports that were dropped — not every port
                              the pair uses. Which is the difference between
                              "nothing gets through" and "one port does not". */}
                          <span className="text-muted-foreground">
                            {selectedEdge.blocked ? 'Blocked ports' : 'Ports'}
                          </span>
                          <div className="mt-1 flex flex-col gap-0.5">
                            {selectedEdge.ports.map(p => (
                              <div key={`${p.port}/${p.protocol ?? ''}`} className="flex justify-between font-mono text-[11px]">
                                <span>{portLabel(p)}</span>
                                <span className="text-muted-foreground">×{p.count}</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                      {selectedEdge.allowedPorts && selectedEdge.allowedPorts.length > 0 && (
                        <div>
                          <span className="text-muted-foreground">Allowed ports</span>
                          <div className="mt-1 flex flex-col gap-0.5">
                            {selectedEdge.allowedPorts.map(p => (
                              <div key={`${p.port}/${p.protocol ?? ''}`} className="flex justify-between font-mono text-[11px]">
                                <span>{portLabel(p)}</span>
                                <span className="text-muted-foreground">×{p.count}</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                      {selectedEdge.l7Type && (
                        <div>
                          <span className="text-muted-foreground">Protocol</span>
                          <div className="mt-0.5 flex items-center gap-1.5">
                            <span className="rounded bg-blue-500/10 px-1.5 py-0.5 text-[10px] font-medium text-blue-700">{selectedEdge.l7Type}</span>
                            {selectedEdge.httpMethod && <span className="font-mono font-medium">{selectedEdge.httpMethod}</span>}
                          </div>
                          {selectedEdge.httpURL && (
                            <div className="mt-0.5 font-mono text-[10px] text-muted-foreground truncate" title={selectedEdge.httpURL}>{selectedEdge.httpURL}</div>
                          )}
                          {selectedEdge.httpStatus !== undefined && selectedEdge.httpStatus > 0 && (
                            <div className={`mt-0.5 text-[10px] font-medium ${selectedEdge.httpStatus >= 400 ? 'text-red-600' : 'text-green-600'}`}>
                              HTTP {selectedEdge.httpStatus}
                            </div>
                          )}
                          {selectedEdge.dnsQuery && (
                            <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">{selectedEdge.dnsQuery}</div>
                          )}
                        </div>
                      )}
                      {selectedEdge.blocked && (
                        <div className="mt-1 rounded bg-red-50 px-2 py-1.5 text-[11px] text-red-600">
                          <div className="font-medium">✕ Blocked by policy</div>
                          {selectedEdge.deniedBy
                            ? <div className="mt-0.5 break-all font-mono">{selectedEdge.deniedBy}</div>
                            : <div className="mt-0.5 text-red-500/80">
                                No policy could be identified. Either the traffic was dropped by
                                default deny with no rule naming this pod, or the policy that
                                dropped it no longer exists.
                              </div>}
                        </div>
                      )}
                    </div>
                  )
                })()}
              </CardContent>
            </Card>
          </div>
        )}
      </div>
    </>
  )
}
