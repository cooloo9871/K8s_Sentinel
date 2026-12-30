import { useEffect, useState, useCallback } from 'react'
import { IconRefresh, IconServer } from '@tabler/icons-react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { formatCount, formatTWTime } from '../utils/time'
import { API_SERVER, isLosing, isNotDetected, missingNodesMessage, type RelayNodes } from '../utils/ingestion'
import { periodText, type Unrecorded } from '../utils/unrecorded'
import { vulnApi, type VulnOverview } from '../api/client'
import { scannerState } from '../utils/vulnerabilities'
import { withBase } from '../utils/base'

interface TetragonAgent {
  podName: string
  nodeName: string
  phase: string
  ready: boolean
  restartCount: number
  startedAt?: string
  message?: string
  ingestObserved: boolean
  ingestConnected: boolean
  ingestFailures: number
  ingestLastEventAt?: string
  ingestLastError?: string
  ingestLost?: number
  ingestLastLostAt?: string
  unrecorded?: Unrecorded
}

// The pod is Ready but Sentinel's gRPC stream to it is not connected — the
// silent-blindness case this page exists to expose.
function streamDown(a: TetragonAgent): boolean {
  return a.phase === 'Running' && a.ready && a.ingestObserved && !a.ingestConnected
}

function isHealthy(a: TetragonAgent): boolean {
  return a.ready && a.phase === 'Running' && !streamDown(a) && !isLosing(a.ingestLastLostAt)
}

// Events a source had and did not deliver, and when it last dropped any.
function LostRows({ lost, lastLostAt, noun }: { lost?: number; lastLostAt?: string; noun: string }) {
  if (!lost) return null
  return (
    <>
      <div className="flex justify-between">
        <span className="text-muted-foreground">{noun} lost</span>
        <span className="text-amber-600 font-medium">{formatCount(lost)}</span>
      </div>
      {lastLostAt && (
        <div className="flex justify-between">
          <span className="text-muted-foreground">Last loss</span>
          <span>{formatTWTime(lastLostAt)}</span>
        </div>
      )}
    </>
  )
}

function StatusBadge({ agent }: { agent: TetragonAgent }) {
  if (agent.phase !== 'Running') {
    return <Badge variant="destructive" className="font-medium">{agent.phase || 'Unknown'}</Badge>
  }
  if (!agent.ready) {
    return <Badge className="bg-amber-500/15 text-amber-700 font-medium">Not Ready</Badge>
  }
  if (streamDown(agent)) {
    return <Badge className="bg-amber-500/15 text-amber-700 font-medium">Reconnecting</Badge>
  }
  if (isLosing(agent.ingestLastLostAt)) {
    return <Badge className="bg-amber-500/15 text-amber-700 font-medium">Losing Events</Badge>
  }
  return <Badge className="bg-green-500/15 text-green-700 font-medium">Healthy</Badge>
}

// One ingestion source from /api/ingestion/health. Used here for the Hubble
// entry, which has no per-node pods the way Tetragon does.
interface IngestSource extends RelayNodes {
  connectedNodes?: number
  kind: string
  name: string
  connected: boolean
  consecutiveFailures: number
  lastEventAt?: string
  lastError?: string
  lost?: number
  lastLostAt?: string
  // The API server's audit webhook only.
  state?: string
  lastRefusedAt?: string
}

// hubbleState maps the raw source into a display state. A "Cilium not detected"
// error is a configuration fact, not a broken stream, so it reads as muted
// rather than an alarm.
function hubbleState(h: IngestSource | null): { label: string; down: boolean; muted: boolean } {
  if (!h) return { label: 'Not measured', down: false, muted: true }
  if (h.connected) return { label: 'Connected', down: false, muted: false }
  if (isNotDetected(h)) {
    return { label: 'Not detected', down: false, muted: true }
  }
  if (h.consecutiveFailures > 0 || h.lastError) return { label: 'Stream down', down: true, muted: false }
  return { label: 'Not measured', down: false, muted: true }
}

export function TetragonStatusPage() {
  const [agents, setAgents] = useState<TetragonAgent[]>([])
  const [hubble, setHubble] = useState<IngestSource | null>(null)
  const [audit, setAudit] = useState<IngestSource[]>([])
  const [webhook, setWebhook] = useState<IngestSource | null>(null)
  const [apiServers, setApiServers] = useState<IngestSource[]>([])
  const [scan, setScan] = useState<VulnOverview | null>(null)
  const [loading, setLoading] = useState(true)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      const res = await fetch(withBase('/api/tetragon/agents'))
      if (!res.ok) throw new Error(await res.text())
      const data = await res.json()
      setAgents(data.agents ?? [])
      // Best-effort: the Hubble entry is separate from Tetragon agents and its
      // absence must not blank the whole page.
      try {
        const ing = await fetch(withBase('/api/ingestion/health')).then(r => r.json())
        setHubble((ing.sources ?? []).find((s: IngestSource) => s.kind === 'hubble') ?? null)
        setAudit((ing.sources ?? []).filter((s: IngestSource) => s.kind === 'audit'))
        setWebhook((ing.sources ?? []).find((s: IngestSource) => s.kind === 'audit-webhook') ?? null)
        setApiServers((ing.sources ?? []).filter((s: IngestSource) => s.kind === API_SERVER))
      } catch { /* leave hubble as-is */ }
      // Best-effort for the same reason.
      try { setScan(await vulnApi.overview()) } catch { /* leave as-is */ }
      setLastUpdated(new Date())
      setError('')
    } catch (e: any) {
      setError(e.message ?? 'Failed to load agent status')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
    const timer = setInterval(load, 30_000)
    return () => clearInterval(timer)
  }, [load])

  const healthy = agents.filter(isHealthy).length
  const total = agents.length
  const hb = hubbleState(hubble)
  const sc = scannerState(scan)
  const scanUnscanned = (scan?.workloads ?? []).filter(w => w.scan !== 'full').length

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="text-xl font-semibold">Event Sources</h4>
        </div>
        <div className="flex items-center gap-3">
          {lastUpdated && (
            <span className="text-xs text-muted-foreground">
              Updated {formatTWTime(lastUpdated.toISOString())}
            </span>
          )}
          <Button variant="outline" size="sm" onClick={load} disabled={loading}>
            <IconRefresh size={14} className={`mr-1.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        </div>
      </div>

      {error && (
        <div className="mb-4 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3 text-sm text-destructive">
          {error}
        </div>
      )}

      {!loading && agents.length > 0 && (
        <h5 className="mb-3 text-sm font-semibold text-muted-foreground">Tetragon agents</h5>
      )}

      {/* Summary — Tetragon agent health counts */}
      {!loading && agents.length > 0 && (
        <div className="mb-6 flex gap-4">
          <Card className="flex-1">
            <CardContent className="pt-5 pb-4">
              <p className="text-2xl font-bold text-green-600">{healthy}</p>
              <p className="text-xs text-muted-foreground mt-0.5">Healthy</p>
            </CardContent>
          </Card>
          <Card className="flex-1">
            <CardContent className="pt-5 pb-4">
              <p className={`text-2xl font-bold ${total - healthy > 0 ? 'text-destructive' : 'text-muted-foreground'}`}>
                {total - healthy}
              </p>
              <p className="text-xs text-muted-foreground mt-0.5">Unhealthy</p>
            </CardContent>
          </Card>
          <Card className="flex-1">
            <CardContent className="pt-5 pb-4">
              <p className="text-2xl font-bold">{total}</p>
              <p className="text-xs text-muted-foreground mt-0.5">Total Agents</p>
            </CardContent>
          </Card>
        </div>
      )}

      {loading ? (
        <div className="flex items-center justify-center py-24 text-muted-foreground">
          <IconRefresh size={20} className="mr-2 animate-spin" />
          Loading agent status...
        </div>
      ) : agents.length === 0 ? (
        <div className="flex flex-col items-center justify-center gap-3 py-24 text-muted-foreground">
          <IconServer size={48} strokeWidth={1.5} />
          <p className="text-base font-medium">No Tetragon agents found</p>
          <p className="text-sm">Make sure Tetragon is installed in the kube-system namespace</p>
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
          {agents
            .sort((a, b) => a.nodeName.localeCompare(b.nodeName))
            .map(agent => (
              <Card key={agent.podName} className={!agent.ready ? 'border-destructive/40 bg-destructive/5' : ''}>
                <CardHeader className="border-b pb-3">
                  <div className="flex items-center justify-between">
                    <CardTitle className="text-sm font-semibold truncate" title={agent.nodeName}>
                      {agent.nodeName}
                    </CardTitle>
                    <StatusBadge agent={agent} />
                  </div>
                </CardHeader>
                <CardContent className="pt-3 text-xs space-y-1.5">
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Pod</span>
                    <span className="font-mono truncate ml-2 max-w-[180px]" title={agent.podName}>
                      {agent.podName}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Restarts</span>
                    <span className={agent.restartCount > 0 ? 'text-amber-600 font-medium' : ''}>
                      {agent.restartCount}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Ingestion</span>
                    <span className={
                      !agent.ingestObserved ? 'text-muted-foreground'
                        : agent.ingestConnected ? 'text-green-700 font-medium'
                        : 'text-amber-600 font-medium'
                    }>
                      {!agent.ingestObserved ? 'Not measured'
                        : agent.ingestConnected ? 'Connected'
                        : 'Reconnecting'}
                    </span>
                  </div>
                  {agent.ingestObserved && (
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Last event</span>
                      <span>{agent.ingestLastEventAt ? formatTWTime(agent.ingestLastEventAt) : 'None yet'}</span>
                    </div>
                  )}
                  {agent.ingestFailures > 0 && (
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Consecutive failures</span>
                      <span className="text-destructive font-medium">{agent.ingestFailures}</span>
                    </div>
                  )}
                  <LostRows lost={agent.ingestLost} lastLostAt={agent.ingestLastLostAt} noun="Events" />
                  {agent.startedAt && (
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Started</span>
                      <span>{formatTWTime(agent.startedAt)}</span>
                    </div>
                  )}
                  {agent.unrecorded && (
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Not recorded</span>
                      <span className={agent.unrecorded.to ? '' : 'text-amber-600 font-medium'}>
                        {periodText(agent.unrecorded.from, agent.unrecorded.to)}
                      </span>
                    </div>
                  )}
                  {agent.message && (
                    <div className="mt-2 rounded bg-destructive/10 px-2 py-1 text-destructive">
                      {agent.message}
                    </div>
                  )}
                  {streamDown(agent) && agent.ingestLastError && (
                    <div className="mt-2 rounded bg-destructive/10 px-2 py-1 text-destructive break-words">
                      {agent.ingestLastError}
                    </div>
                  )}
                </CardContent>
              </Card>
            ))}
        </div>
      )}

      {/* Hubble — the aggregated relay stream, its own section below the
          per-node Tetragon agents rather than wedged between them. */}
      {!loading && (
        <>
          <h5 className="mb-3 mt-8 text-sm font-semibold text-muted-foreground">{hubble?.name === 'agent' ? 'Flow Agents' : 'Hubble'}</h5>
          <Card className={hb.down ? 'border-destructive/40 bg-destructive/5' : ''}>
            <CardHeader className="border-b pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-sm font-semibold">{hubble?.name === 'agent' ? 'Flow Collector' : 'Hubble Relay'}</CardTitle>
                {hb.down ? (
                  <Badge variant="destructive" className="font-medium">Stream Down</Badge>
                ) : hb.muted ? (
                  <Badge className="bg-muted text-muted-foreground font-medium">{hb.label}</Badge>
                ) : hubble?.unavailableNodes ? (
                  <Badge className="bg-amber-500/15 text-amber-700 font-medium">Nodes Missing</Badge>
                ) : isLosing(hubble?.lastLostAt) ? (
                  <Badge className="bg-amber-500/15 text-amber-700 font-medium">Losing Flows</Badge>
                ) : (
                  <Badge className="bg-green-500/15 text-green-700 font-medium">Connected</Badge>
                )}
              </div>
            </CardHeader>
            <CardContent className="pt-3 text-xs space-y-1.5">
              <div className="flex justify-between">
                <span className="text-muted-foreground">Source</span>
                <span>Cluster-wide flow stream</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Last flow</span>
                <span>{hubble?.lastEventAt ? formatTWTime(hubble.lastEventAt) : 'None yet'}</span>
              </div>
              {!!(hubble?.connectedNodes || hubble?.unavailableNodes) && (
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Nodes</span>
                  <span className={hubble.unavailableNodes ? 'text-amber-600 font-medium' : ''}>
                    {hubble.connectedNodes ?? 0} of {(hubble.connectedNodes ?? 0) + (hubble.unavailableNodes ?? 0)}
                  </span>
                </div>
              )}
              {(hubble?.consecutiveFailures ?? 0) > 0 && (
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Consecutive failures</span>
                  <span className="text-destructive font-medium">{hubble!.consecutiveFailures}</span>
                </div>
              )}
              <LostRows lost={hubble?.lost} lastLostAt={hubble?.lastLostAt} noun="Flows" />
              {!!hubble?.unavailableNodes && (
                <div className="mt-2 rounded bg-amber-500/10 px-2 py-1 text-amber-700 break-words">
                  {missingNodesMessage(hubble)}
                </div>
              )}
              {hb.down && hubble?.lastError && (
                <div className="mt-2 rounded bg-destructive/10 px-2 py-1 text-destructive break-words">
                  {hubble.lastError}
                </div>
              )}
            </CardContent>
          </Card>

          {/* The audit log: what the API server sends to the webhook, and the
              forwarders on a cluster that reads the log from its nodes. */}
          {(webhook || audit.length > 0 || apiServers.length > 0) && (
            <>
              <h5 className="mb-3 mt-8 text-sm font-semibold text-muted-foreground">API Server</h5>
              <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
                {/* Each API server by itself, where its batches say whose they are. */}
                {apiServers.map(a => (
                  <Card key={a.name} className={a.lastError ? 'border-destructive/40 bg-destructive/5' : ''}>
                    <CardHeader className="border-b pb-3">
                      <div className="flex items-center justify-between">
                        <CardTitle className="text-sm font-semibold truncate" title={a.name}>{a.name}</CardTitle>
                        {a.state === 'receiving' ? (
                          <Badge className="bg-green-500/15 text-green-700 font-medium">Receiving</Badge>
                        ) : a.state === 'stopped' ? (
                          <Badge variant="destructive" className="font-medium">Stopped</Badge>
                        ) : a.lastError ? (
                          <Badge variant="destructive" className="font-medium">Nothing Received</Badge>
                        ) : (
                          <Badge className="bg-muted text-muted-foreground font-medium">Nothing Received</Badge>
                        )}
                      </div>
                    </CardHeader>
                    <CardContent className="pt-3 text-xs space-y-1.5">
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Last batch</span>
                        <span>{a.lastEventAt ? formatTWTime(a.lastEventAt) : 'None yet'}</span>
                      </div>
                      {a.lastRefusedAt && (
                        <div className="flex justify-between">
                          <span className="text-muted-foreground">Last refused</span>
                          <span>{formatTWTime(a.lastRefusedAt)}</span>
                        </div>
                      )}
                    </CardContent>
                  </Card>
                ))}
                {webhook && (
                  <Card className={webhook.lastError ? 'border-destructive/40 bg-destructive/5' : ''}>
                    <CardHeader className="border-b pb-3">
                      <div className="flex items-center justify-between">
                        <CardTitle className="text-sm font-semibold">API server</CardTitle>
                        {webhook.state === 'refused' ? (
                          <Badge variant="destructive" className="font-medium">Refused</Badge>
                        ) : webhook.state === 'stopped' ? (
                          <Badge variant="destructive" className="font-medium">Stopped</Badge>
                        ) : webhook.state === 'receiving' ? (
                          <Badge className="bg-green-500/15 text-green-700 font-medium">Receiving</Badge>
                        ) : (
                          <Badge className="bg-muted text-muted-foreground font-medium">Nothing Received</Badge>
                        )}
                      </div>
                    </CardHeader>
                    <CardContent className="pt-3 text-xs space-y-1.5">
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Last batch</span>
                        <span>{webhook.lastEventAt ? formatTWTime(webhook.lastEventAt) : 'None yet'}</span>
                      </div>
                      {webhook.lastRefusedAt && (
                        <div className="flex justify-between">
                          <span className="text-muted-foreground">Last refused</span>
                          <span className={webhook.state === 'refused' ? 'text-destructive font-medium' : ''}>{formatTWTime(webhook.lastRefusedAt)}</span>
                        </div>
                      )}
                      {webhook.lastError && (
                        <div className="mt-2 rounded bg-destructive/10 px-2 py-1 text-destructive break-words">
                          {webhook.lastError}
                        </div>
                      )}
                    </CardContent>
                  </Card>
                )}
                {audit.map(a => (
                  <Card key={a.name} className={!a.connected ? 'border-destructive/40 bg-destructive/5' : ''}>
                    <CardHeader className="border-b pb-3">
                      <div className="flex items-center justify-between">
                        <CardTitle className="text-sm font-semibold truncate" title={a.name}>{a.name}</CardTitle>
                        {!a.connected ? (
                          <Badge variant="destructive" className="font-medium">Not Reporting</Badge>
                        ) : isLosing(a.lastLostAt) ? (
                          <Badge className="bg-amber-500/15 text-amber-700 font-medium">Losing Events</Badge>
                        ) : (
                          <Badge className="bg-green-500/15 text-green-700 font-medium">Reporting</Badge>
                        )}
                      </div>
                    </CardHeader>
                    <CardContent className="pt-3 text-xs space-y-1.5">
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Last heard</span>
                        <span>{a.lastEventAt ? formatTWTime(a.lastEventAt) : 'None yet'}</span>
                      </div>
                      <LostRows lost={a.lost} lastLostAt={a.lastLostAt} noun="Events" />
                    </CardContent>
                  </Card>
                ))}
              </div>
            </>
          )}

          {/* Trivy Operator is not a stream: its health is whether reports
              exist, can be read, and are still being written. */}
          <h5 className="mb-3 mt-8 text-sm font-semibold text-muted-foreground">Vulnerability scanner</h5>
          <Card className={sc.tone === 'down' ? 'border-destructive/40 bg-destructive/5' : ''}>
            <CardHeader className="border-b pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-sm font-semibold">Trivy Operator</CardTitle>
                {sc.tone === 'down' ? (
                  <Badge variant="destructive" className="font-medium">{sc.label}</Badge>
                ) : sc.tone === 'warn' ? (
                  <Badge className="bg-amber-500/15 text-amber-700 font-medium">{sc.label}</Badge>
                ) : sc.tone === 'muted' ? (
                  <Badge className="bg-muted text-muted-foreground font-medium">{sc.label}</Badge>
                ) : (
                  <Badge className="bg-green-500/15 text-green-700 font-medium">{sc.label}</Badge>
                )}
              </div>
            </CardHeader>
            <CardContent className="pt-3 text-xs space-y-1.5">
              <div className="flex justify-between">
                <span className="text-muted-foreground">Source</span>
                <span>VulnerabilityReport resources</span>
              </div>
              {scan?.status === 'ok' && (
                <>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Reports</span>
                    <span>{scan.reports}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Newest report</span>
                    <span>{scan.lastScanAt ? formatTWTime(scan.lastScanAt) : 'None yet'}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Workloads not fully scanned</span>
                    <span className={scanUnscanned > 0 ? 'text-amber-600 font-medium' : ''}>
                      {scanUnscanned} of {scan.workloads.length}
                    </span>
                  </div>
                </>
              )}
              {sc.tone === 'warn' && (
                <div className="mt-2 rounded bg-amber-500/10 px-2 py-1 text-amber-700">
                  No report has been written for over a week. Trivy Operator rescans daily by default, so check that it is running.
                </div>
              )}
              {sc.tone === 'down' && scan?.message && (
                <div className="mt-2 rounded bg-destructive/10 px-2 py-1 text-destructive break-words">
                  {scan.message}
                </div>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </>
  )
}
