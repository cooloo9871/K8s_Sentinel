// Shared ingestion-health predicates, so the dashboard and the Event Sources
// page classify a source the same way and cannot drift apart.

export interface IngestSourceLike {
  connected: boolean
  consecutiveFailures: number
  lastError?: string
}

// "Cilium not detected" is a configuration fact, not a broken stream, so it is
// never an alarm — clusters without Cilium should not see a red banner.
export function isNotDetected(s: { lastError?: string }): boolean {
  return (s.lastError ?? '').toLowerCase().includes('not detected')
}

// A source is a problem worth surfacing only once a stream has actually failed
// (a real error or a failure streak), excluding the not-detected case. A source
// still coming up at startup — not connected yet, no failures, no error — is not
// a problem.
export function isIngestProblem(s: IngestSourceLike): boolean {
  return !s.connected && (s.consecutiveFailures > 0 || !!s.lastError) && !isNotDetected(s)
}

// A source that is connected can still be dropping events. It is losing them
// now when it last said so within these few minutes.
const LOSING_WINDOW_MS = 5 * 60 * 1000

export function isLosing(lastLostAt: string | undefined, now: number = Date.now()): boolean {
  if (!lastLostAt) return false
  const at = Date.parse(lastLostAt)
  return !Number.isNaN(at) && now - at < LOSING_WINDOW_MS
}

// The nodes Hubble Relay cannot reach. Its stream stays up without them, so
// nothing else says their flows are missing.
export interface RelayNodes {
  unavailableNodes?: number
  unavailableNodeNames?: string[]
}

// Relay names only the first few, so the rest are counted.
function missingNodes(s: RelayNodes): string {
  const count = s.unavailableNodes ?? 0
  const names = [...(s.unavailableNodeNames ?? [])].sort()
  if (names.length === 0) return `${count} node${count === 1 ? '' : 's'}`
  return names.join(', ') + (count > names.length ? ` and ${count - names.length} more` : '')
}

export function missingNodesMessage(s: RelayNodes): string {
  if (!s.unavailableNodes) return ''
  return `Hubble Relay cannot reach ${missingNodes(s)}. Network flows from there are missing. Check that the Cilium agent is running there and that TCP 4244 is open between nodes.`
}

// A Tetragon agent as /api/tetragon/agents gives it.
export interface SourceAgent {
  nodeName: string
  ready: boolean
  phase: string
  ingestObserved: boolean
  ingestConnected: boolean
  ingestLastLostAt?: string
}

// An agent Sentinel is receiving from: the pod is up and its stream, once
// tried, is connected.
export function isAgentHealthy(a: SourceAgent): boolean {
  return a.ready && a.phase === 'Running' && !(a.ingestObserved && !a.ingestConnected)
}

export interface SourcesSummary {
  reporting: number
  total: number
  problems: string[]
  // Sources the cluster may do without on purpose: not delivering, and not a
  // failure either.
  missing: string[]
}

// The audit log as /api/ingestion/health gives it: a forwarder on a node, or
// with a state the API server's own webhook, as a whole or, where the kind
// says so, of one API server.
export interface AuditSource {
  kind?: string
  name: string
  connected: boolean
  lastLostAt?: string
  lastError?: string
  state?: string
}

export const API_SERVER = 'audit-apiserver'

// The audit log among the sources /api/ingestion/health gives.
export function auditSources<T extends { kind: string }>(sources: T[] | undefined): T[] {
  return (sources ?? []).filter(s => s.kind === 'audit' || s.kind === 'audit-webhook' || s.kind === API_SERVER)
}

// Whether the audit log is not arriving, as Event Sources says it: a forwarder
// that is silent or, without forwarders, an API server that does not send, or
// the API server whose posts are refused, have stopped or never came. Nothing
// known about it is not a no.
export function auditLogMissing(audit: AuditSource[]): boolean {
  const forwarders = audit.filter(a => !a.state)
  if (forwarders.length > 0) return forwarders.some(a => !a.connected)
  const servers = audit.filter(a => a.kind === API_SERVER)
  if (servers.length > 0) return servers.some(a => !!a.lastError)
  return ['refused', 'stopped', 'none'].includes(audit.find(a => a.state)?.state ?? '')
}

// How many of the cluster's event sources are delivering, each kind counted
// once: Tetragon (every node's agent), the flow stream, the audit log, the
// vulnerability scanner. Tetragon and the audit log are always counted. The
// other two are counted only when the cluster has them, so a cluster without
// one is not short of a source.
export function summarizeSources(
  agents: SourceAgent[],
  flows: (IngestSourceLike & RelayNodes & { name?: string; lastLostAt?: string }) | null,
  scanner: 'ok' | 'warn' | 'down' | 'muted',
  now: number = Date.now(),
  audit: AuditSource[] = [],
): SourcesSummary {
  const problems: string[] = []
  const missing: string[] = []
  let total = 1
  const down = agents.filter(a => !isAgentHealthy(a)).map(a => a.nodeName).sort()
  if (agents.length === 0) problems.push('Tetragon')
  else if (down.length > 0) problems.push(`Tetragon on ${down.join(', ')}`)
  else {
    const losing = agents.filter(a => isLosing(a.ingestLastLostAt, now)).map(a => a.nodeName).sort()
    if (losing.length > 0) problems.push(`Tetragon losing events on ${losing.join(', ')}`)
  }

  if (flows && (flows.connected || isIngestProblem(flows))) {
    total++
    const name = flows.name === 'agent' ? 'Flow agents' : 'Hubble'
    if (!flows.connected) problems.push(name)
    else if (flows.unavailableNodes) problems.push(`${name} on ${missingNodes(flows)}`)
    else if (isLosing(flows.lastLostAt, now)) problems.push(`${name} losing flows`)
  }
  // The audit log: from the API server's webhook, or from the forwarders on a
  // cluster that has them.
  if (audit.length > 0) {
    total++
    const webhook = audit.find(a => a.state && a.kind !== API_SERVER)
    const forwarders = audit.filter(a => !a.state)
    const notSending = audit.filter(a => a.kind === API_SERVER && a.lastError).map(a => a.name).sort()
    const silent = forwarders.filter(a => !a.connected).map(a => a.name).sort()
    const losing = forwarders.filter(a => isLosing(a.lastLostAt, now)).map(a => a.name).sort()
    if (silent.length > 0) problems.push(`API Server on ${silent.join(', ')}`)
    else if (losing.length > 0) problems.push(`API Server losing events on ${losing.join(', ')}`)
    else if (forwarders.length > 0) { /* they deliver it, whatever is posted to the webhook */ }
    else if (notSending.length > 0) problems.push(`API Server on ${notSending.join(', ')}`)
    else if (webhook?.state === 'refused') problems.push('API Server refused')
    else if (webhook?.state === 'stopped') problems.push('API Server stopped')
    else if (webhook?.state === 'none') missing.push('No API server events')
  }
  if (scanner !== 'muted') {
    total++
    if (scanner !== 'ok') problems.push('Trivy Operator')
  }
  return { reporting: total - problems.length - missing.length, total, problems, missing }
}
