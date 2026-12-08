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

// A Tetragon agent as /api/tetragon/agents gives it.
export interface SourceAgent {
  nodeName: string
  ready: boolean
  phase: string
  ingestObserved: boolean
  ingestConnected: boolean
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
}

// How many of the cluster's event sources are delivering, each kind counted
// once: Tetragon (every node's agent), the flow stream, the vulnerability
// scanner. Tetragon is always counted. The other two are counted only when the
// cluster has them, so a cluster without one is not short of a source.
export function summarizeSources(
  agents: SourceAgent[],
  flows: (IngestSourceLike & { name?: string }) | null,
  scanner: 'ok' | 'warn' | 'down' | 'muted',
): SourcesSummary {
  const problems: string[] = []
  let total = 1
  const down = agents.filter(a => !isAgentHealthy(a)).map(a => a.nodeName).sort()
  if (agents.length === 0) problems.push('Tetragon')
  else if (down.length > 0) problems.push(`Tetragon on ${down.join(', ')}`)

  if (flows && (flows.connected || isIngestProblem(flows))) {
    total++
    if (!flows.connected) problems.push(flows.name === 'agent' ? 'Flow agents' : 'Hubble')
  }
  if (scanner !== 'muted') {
    total++
    if (scanner !== 'ok') problems.push('Trivy Operator')
  }
  return { reporting: total - problems.length, total, problems }
}
