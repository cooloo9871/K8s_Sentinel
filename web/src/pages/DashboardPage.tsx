import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  IconShieldCheck,
  IconBarrierBlock,
  IconAlertTriangle,
  IconShieldLock,
  IconLock,
  IconArrowRight,
  IconRefresh,
  IconBroadcast,
  IconBug,
  IconWorld,
} from '@tabler/icons-react'
import { Card, CardContent } from '@/components/ui/card'
import {
  Table, TableHeader, TableBody, TableRow, TableHead, TableCell,
} from '@/components/ui/table'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { policyApi, vapApi, cnpApi, type VAPRecord, type VAPBindingRecord, type CNPRecord, quarantineApi,
  type QuarantinedPod, vulnApi, type VulnOverview,
} from '../api/client'
import { useToast } from '../layout/AppToaster'
import { useAuth } from '../layout/AuthContext'
import { useSecurityEvents } from '../layout/SecurityEventsProvider'
import { useAdmissionEvents } from '../layout/AdmissionEventsProvider'
import { quarantineSummary } from '../utils/quarantine'
import { RelativeTime } from '../components/RelativeTime'
import { API_SERVER, isIngestProblem, missingNodesMessage, summarizeSources, type RelayNodes, type SourceAgent } from '../utils/ingestion'
import { scannerState, summarizeWorkloads, workloadKey } from '../utils/vulnerabilities'
import type { PolicyRecord } from '../api/types'
import type { Area } from '../api/client'
import { withBase } from '../utils/base'

interface StatProps {
  icon: React.ReactNode
  label: string
  value: string | number
  sub?: string
  accent?: string
}

function StatCard({ icon, label, value, sub, accent = '#2d7dd2' }: StatProps) {
  return (
    <Card className="overflow-hidden">
      <CardContent className="flex-1 p-0">
        <div className="flex h-full items-stretch">
          <div
            className="flex w-14 shrink-0 items-center justify-center"
            style={{ background: accent + '18' }}
          >
            <span style={{ color: accent }}>{icon}</span>
          </div>
          <div className="flex flex-col justify-center px-5 py-4">
            <p className="text-sm text-muted-foreground">{label}</p>
            <p className="mt-0.5 text-2xl font-bold leading-none">{value}</p>
            {sub && <p className="mt-1 text-xs text-muted-foreground">{sub}</p>}
          </div>
        </div>
      </CardContent>
    </Card>
  )
}

// One ingestion source's health, from /api/ingestion/health. A source counts
// as a problem only once an attempt has actually failed, so a stream still
// coming up at startup does not raise a false alarm.
interface IngestSource extends RelayNodes {
  kind: string
  name: string
  connected: boolean
  consecutiveFailures: number
  lastError?: string
  lastLostAt?: string
  state?: string
}

// A source that is missing without having failed is neither green nor red.
const TONE_ACCENT = { loading: '#6b7280', missing: '#6b7280', ok: '#28a745', down: '#dc3545' }

export function DashboardPage() {
  const navigate = useNavigate()
  const toast = useToast()
  const { limited, can } = useAuth()
  const isAdmin = can('tracing', 'manage')
  const { events: secEvents } = useSecurityEvents()
  const { events: admissionEvents } = useAdmissionEvents()
  const [policies, setPolicies] = useState<PolicyRecord[]>([])
  const [vapPolicies, setVapPolicies] = useState<VAPRecord[]>([])
  const [vapBindings, setVapBindings] = useState<VAPBindingRecord[]>([])
  const [cnps, setCnps] = useState<CNPRecord[]>([])
  const [quarantined, setQuarantined] = useState<QuarantinedPod[]>([])
  const [vulns, setVulns] = useState<VulnOverview | null>(null)
  // null until the first fetch; false on clusters without Cilium, where the
  // card is hidden rather than shown permanently empty.
  const [cnpAvailable, setCnpAvailable] = useState<boolean | null>(null)
  const [agents, setAgents] = useState<SourceAgent[] | null>(null)
  const [flowSource, setFlowSource] = useState<IngestSource | null>(null)
  const [auditSources, setAuditSources] = useState<IngestSource[]>([])
  // The Event Sources card waits for every answer it counts from: a source
  // still being asked about would read as one the cluster does not have.
  const [flowsAsked, setFlowsAsked] = useState(false)
  const [scannerAsked, setScannerAsked] = useState(!can('vulnerabilities', 'view'))
  const [ingestProblems, setIngestProblems] = useState<IngestSource[]>([])
  const hasLoaded = useRef(false)
  const [loading, setLoading] = useState(!hasLoaded.current)

  const load = (showSpinner = false) => {
    if (showSpinner) setLoading(true)
    // Each part is asked for only when the account's role shows it.
    const shows = (area: Area) => can(area, 'view')
    ;(shows('tracing') ? policyApi.list() : Promise.resolve([]))
      .then((p) => {
        setPolicies(p)
        hasLoaded.current = true
      })
      .catch(() => toast.error('Failed to load dashboard'))
      .finally(() => setLoading(false))
    if (shows('network')) cnpApi.list()
      .then(r => { setCnpAvailable(r.available); setCnps(r.policies ?? []) })
      .catch(() => setCnpAvailable(false))
    if (shows('quarantine')) quarantineApi.list()
      .then(setQuarantined)
      .catch(() => {})
    if (shows('vulnerabilities')) vulnApi.overview()
      .then(setVulns)
      .catch(() => {})
      .finally(() => setScannerAsked(true))
    if (shows('admission')) Promise.all([vapApi.listPolicies(), vapApi.listBindings()])
      .then(([vp, vb]) => { setVapPolicies(vp); setVapBindings(vb) })
      .catch(() => {})
    if (limited || !shows('events')) return
    fetch(withBase('/api/tetragon/agents'))
      .then(r => r.json())
      .then((d: { agents: SourceAgent[] }) => setAgents(d.agents ?? []))
      .catch(() => {})
    fetch(withBase('/api/ingestion/health'))
      .then(r => r.json())
      .then((d: { sources: IngestSource[] }) => {
        setIngestProblems((d.sources ?? []).filter(s => isIngestProblem(s) || !!s.unavailableNodes))
        setFlowSource((d.sources ?? []).find(s => s.kind === 'hubble') ?? null)
        setAuditSources((d.sources ?? []).filter(s => s.kind === 'audit' || s.kind === 'audit-webhook' || s.kind === API_SERVER))
      })
      .catch(() => {})
      .finally(() => setFlowsAsked(true))
  }

  useEffect(() => {
    load(!hasLoaded.current)
    // Refresh all dashboard data on the same 30s cadence for consistency
    const timer = setInterval(() => load(false), 30_000)
    return () => clearInterval(timer)
  }, [])

  const recent = policies.slice(0, 8)
  const secWarning = secEvents.filter(e => e.severity === 'warning').length
  const secCritical = secEvents.filter(e => e.severity === 'critical').length
  const admCritical = admissionEvents.filter(e => e.severity === 'critical').length
  const admWarning = admissionEvents.filter(e => e.severity === 'warning').length

  const vulnSummary = summarizeWorkloads(vulns?.workloads ?? [])
  // The server sorts by what to fix first, so the head of the list is the answer.
  const vulnTop = (vulns?.workloads ?? [])
    .filter(w => w.counts.critical > 0 || w.counts.high > 0)
    .slice(0, 5)

  const enforcing = policies.filter(p => p.mode !== 'Monitoring').length
  const sources = agents === null || !flowsAsked || !scannerAsked ? null : summarizeSources(agents, flowSource, scannerState(vulns).tone, Date.now(), auditSources)

  if (loading) {
    return (
      <div className="flex flex-col gap-8">
        <Skeleton className="h-8 w-48" />
        <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
          {Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-24 rounded-xl" />)}
        </div>
        <Skeleton className="h-72 rounded-xl" />
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-8">
      {/* Page header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold">Overview</h2>
        </div>
        <Button variant="outline" size="sm" onClick={() => load(true)}>
          <IconRefresh className="mr-2 size-4" />
          Refresh
        </Button>
      </div>

      {/* Ingestion problems: surfaced only when a stream has actually failed,
          because a security console going silently blind is the worst failure. */}
      {ingestProblems.length > 0 && (
        <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-4 py-3 text-destructive">
          <p className="text-sm font-semibold">Ingestion problem detected. Sentinel may be missing events.</p>
          <ul className="mt-1.5 space-y-0.5 text-xs">
            {ingestProblems.map(s => (
              <li key={`${s.kind}:${s.name}`}>
                {(s.connected && missingNodesMessage(s)) || `${s.kind === 'hubble' ? (s.name === 'agent' ? 'Flow agents' : 'Hubble') : s.kind === 'audit-webhook' ? 'API Server' : s.kind === 'audit' || s.kind === API_SERVER ? `API Server on ${s.name}` : `Tetragon ${s.name}`}: ${s.lastError || 'stream down'}`}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Stat cards */}
      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        {!limited && can('events', 'view') && <StatCard
          icon={<IconBroadcast size={26} />}
          label="Event Sources"
          value={sources ? `${sources.reporting} / ${sources.total}` : '—'}
          sub={!sources ? 'Loading…' : [...sources.problems, ...sources.missing].join(' · ') || 'All reporting'}
          accent={TONE_ACCENT[!sources ? 'loading' : sources.problems.length > 0 ? 'down' : sources.missing.length > 0 ? 'missing' : 'ok']}
        />}
        {can('events', 'view') && <StatCard
          icon={<IconAlertTriangle size={26} />}
          label="Security Events"
          value={secEvents.length}
          sub={`Critical: ${secCritical} / Warning: ${secWarning}`}
          accent="#f59e0b"
        />}
        {can('events', 'view') && <StatCard
          icon={<IconBarrierBlock size={26} />}
          label="Admission Events"
          value={admissionEvents.length}
          sub={`Critical: ${admCritical} / Warning: ${admWarning}`}
          accent="#8b5cf6"
        />}
        {!limited && can('tracing', 'view') && <StatCard
          icon={<IconShieldLock size={26} />}
          label="Policies in Protect"
          value={`${enforcing} / ${policies.length}`}
          accent={enforcing > 0 ? '#dc3545' : '#28a745'}
        />}
      </div>

      {/* Tracing Policy */}
      {can('tracing', 'view') && <Card>
        <div className="flex items-center justify-between border-b px-6 py-4">
          <div>
            <h3 className="text-base font-semibold">Tracing Policy</h3>
            <p className="text-sm text-muted-foreground">Latest {recent.length} of {policies.length} policies</p>
          </div>
          <Button variant="ghost" size="sm" className="gap-1 text-sm" onClick={() => navigate('/policies/tracing')}>
            View all <IconArrowRight size={14} />
          </Button>
        </div>
        <CardContent className="p-0">
          {policies.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-3 py-16 text-muted-foreground">
              <IconShieldCheck size={40} strokeWidth={1.5} />
              <p className="text-base">No policies yet</p>
              {isAdmin && (
                <Button size="sm" onClick={() => navigate('/policies/tracing/new')}>
                  Create your first policy
                </Button>
              )}
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Scope</TableHead>
                  <TableHead>Mode</TableHead>
                  <TableHead>Namespace</TableHead>
                  <TableHead>Created</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {recent.map((p) => (
                  <TableRow key={`${p.scope}-${p.namespace ?? ''}-${p.name}`}>
                    <TableCell className="font-medium">{p.name}</TableCell>
                    <TableCell>
                      <Badge variant="secondary">{p.scope}</Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant={p.mode === 'Protect' ? 'destructive' : p.mode === 'Mixed' ? 'outline' : 'secondary'}>{p.mode}</Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground">{p.namespace ?? '-'}</TableCell>
                    <TableCell className="text-muted-foreground"><RelativeTime iso={p.createdAt} /></TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>}

      {/* Admission Policy */}
      {can('admission', 'view') && <Card>
        <div className="flex items-center justify-between border-b px-6 py-4">
          <div>
            <h3 className="text-base font-semibold">Admission Policy</h3>
            <p className="text-sm text-muted-foreground">
              {vapPolicies.length} polic{vapPolicies.length !== 1 ? 'ies' : 'y'}, {vapBindings.length} binding{vapBindings.length !== 1 ? 's' : ''}
            </p>
          </div>
          <Button variant="ghost" size="sm" className="gap-1 text-sm" onClick={() => navigate('/policies/admission')}>
            View all <IconArrowRight size={14} />
          </Button>
        </div>
        <CardContent className="p-0">
          {vapPolicies.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-3 py-10 text-muted-foreground">
              <IconShieldCheck size={36} strokeWidth={1.5} />
              <p className="text-sm">No admission policies</p>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Policy</TableHead>
                  <TableHead>Failure Policy</TableHead>
                  <TableHead>Validations</TableHead>
                  <TableHead>Created By</TableHead>
                  <TableHead>Created</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {vapPolicies.slice(0, 8).map((p) => (
                  <TableRow key={p.name}>
                    <TableCell className="font-medium">{p.name}</TableCell>
                    <TableCell>
                      <Badge variant="secondary">{p.failurePolicy || '—'}</Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground">{p.validationCount}</TableCell>
                    <TableCell className="text-muted-foreground text-xs">{p.createdBy}</TableCell>
                    <TableCell className="text-muted-foreground"><RelativeTime iso={p.createdAt} /></TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>}

      {/* Network Policy — hidden entirely on clusters without Cilium, since the
          feature is unavailable there rather than merely empty */}
      {cnpAvailable && can('network', 'view') && (
        <Card>
          <div className="flex items-center justify-between border-b px-6 py-4">
            <div>
              <h3 className="text-base font-semibold">Network Policy</h3>
              <p className="text-sm text-muted-foreground">
                {cnps.length} polic{cnps.length !== 1 ? 'ies' : 'y'}
                {cnps.filter(p => p.defaultDeny).length > 0 &&
                  ` · ${cnps.filter(p => p.defaultDeny).length} enforcing default deny`}
              </p>
            </div>
            <Button variant="ghost" size="sm" className="gap-1 text-sm" onClick={() => navigate('/policies/network')}>
              View all <IconArrowRight size={14} />
            </Button>
          </div>
          <CardContent className="p-0">
            {cnps.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-3 py-10 text-muted-foreground">
                <IconShieldCheck size={36} strokeWidth={1.5} />
                <p className="text-sm">No network policies</p>
              </div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Policy</TableHead>
                    <TableHead>Scope</TableHead>
                    <TableHead>Applies to</TableHead>
                    <TableHead>Rules</TableHead>
                    <TableHead>Default Deny</TableHead>
                    <TableHead>Created</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {cnps.slice(0, 8).map((p) => (
                    <TableRow key={`${p.scope}-${p.namespace}-${p.name}`}>
                      <TableCell className="font-medium">
                        {p.name}
                        {p.hasL7 && (
                          <span className="ml-1.5 rounded bg-blue-500/10 px-1 py-0.5 text-[9px] font-medium text-blue-700">L7</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary">
                          {p.scope === 'cluster' ? 'cluster-wide' : p.namespace}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-[200px] truncate font-mono text-xs text-muted-foreground" title={p.selector}>
                        {p.selector}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {p.ingressRules === 0 && p.egressRules === 0
                          ? '—'
                          : [p.ingressRules > 0 && `in ${p.ingressRules}`, p.egressRules > 0 && `out ${p.egressRules}`]
                              .filter(Boolean).join(' · ')}
                      </TableCell>
                      <TableCell>
                        {p.defaultDeny
                          ? <Badge variant="secondary" className="text-[10px]">
                              {p.defaultDeny === 'both' ? 'Ingress + Egress' : p.defaultDeny === 'ingress' ? 'Ingress' : 'Egress'}
                            </Badge>
                          : <span className="text-muted-foreground text-xs">—</span>}
                      </TableCell>
                      <TableCell className="text-muted-foreground"><RelativeTime iso={p.createdAt} /></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      )}

      {/* Vulnerabilities — always shown, and never as an empty table: a cluster
          nothing is scanning must not read the same as a clean one. */}
      {can('vulnerabilities', 'view') && <Card>
        <div className="flex items-center justify-between border-b px-6 py-4">
          <div>
            <h3 className="text-base font-semibold">Vulnerabilities</h3>
            <p className={`text-sm ${vulnSummary.exposedCritical > 0 ? 'font-medium text-red-600' : 'text-muted-foreground'}`}>
              {vulns === null ? 'Loading…'
                : vulns.status === 'not-installed' ? 'Scanning is not enabled'
                : vulns.status === 'forbidden' ? 'Sentinel is not permitted to read scan reports'
                : vulns.status === 'error' ? 'Scan reports could not be read'
                : [
                    `${vulnSummary.critical} critical, ${vulnSummary.high} high`,
                    vulnSummary.exposedCritical > 0 &&
                      `${vulnSummary.exposedCritical} workload${vulnSummary.exposedCritical !== 1 ? 's' : ''} critical and exposed`,
                    vulnSummary.unscanned > 0 && `${vulnSummary.unscanned} not fully scanned`,
                  ].filter(Boolean).join(' · ')}
            </p>
          </div>
          <Button variant="ghost" size="sm" className="gap-1 text-sm" onClick={() => navigate('/vulnerabilities')}>
            View all <IconArrowRight size={14} />
          </Button>
        </div>
        <CardContent className="p-0">
          {vulnTop.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-3 py-10 text-muted-foreground">
              <IconBug size={36} strokeWidth={1.5} />
              <p className="text-sm">
                {vulns?.status !== 'ok' ? 'No scan results'
                  : vulnSummary.unscanned > 0 ? 'No critical or high findings in what was scanned'
                  : 'No critical or high findings'}
              </p>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Workload</TableHead>
                  <TableHead>Namespace</TableHead>
                  <TableHead className="text-right">Critical</TableHead>
                  <TableHead className="text-right">High</TableHead>
                  <TableHead className="text-right">Fixable</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {vulnTop.map(w => (
                  <TableRow key={workloadKey(w)}>
                    <TableCell className="font-medium">
                      {w.name}
                      <span className="ml-1.5 text-xs font-normal text-muted-foreground">{w.kind}</span>
                      {w.exposed && (
                        <span className="ml-2 inline-flex items-center gap-1 text-xs font-normal text-amber-600">
                          <IconWorld size={12} /> Exposed
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="text-muted-foreground">{w.namespace}</TableCell>
                    <TableCell className={`text-right ${w.counts.critical > 0 ? 'font-semibold text-red-600' : 'text-muted-foreground'}`}>
                      {w.counts.critical}
                    </TableCell>
                    <TableCell className="text-right">{w.counts.high}</TableCell>
                    <TableCell className="text-right text-muted-foreground">{w.fixable}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>}

      {/* Quarantine — always shown, unlike the Network Policy card above, because
          "nothing is contained" is a statement about the cluster worth making
          rather than an absence worth hiding. The count goes red when it is not
          zero: a contained pod is an incident in progress. */}
      {can('quarantine', 'view') && <Card>
        <div className="flex items-center justify-between border-b px-6 py-4">
          <div>
            <h3 className="text-base font-semibold">Quarantine</h3>
            <p className={`text-sm ${quarantined.length > 0 ? 'font-medium text-red-600' : 'text-muted-foreground'}`}>
              {quarantineSummary(quarantined)}
            </p>
          </div>
          <Button variant="ghost" size="sm" className="gap-1 text-sm" onClick={() => navigate('/policies/quarantine')}>
            View all <IconArrowRight size={14} />
          </Button>
        </div>
        <CardContent className="p-0">
          {quarantined.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-3 py-10 text-muted-foreground">
              <IconLock size={36} strokeWidth={1.5} />
              <p className="text-sm">Nothing is quarantined</p>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Namespace</TableHead>
                  <TableHead>Pod</TableHead>
                  <TableHead>Node</TableHead>
                  <TableHead>By</TableHead>
                  <TableHead>Quarantined</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {quarantined.slice(0, 8).map(p => (
                  <TableRow key={`${p.namespace}/${p.pod}`}>
                    <TableCell>{p.namespace}</TableCell>
                    <TableCell className="font-mono text-sm">
                      <IconLock size={11} className="mr-1 inline text-red-600" />
                      {p.pod}
                    </TableCell>
                    <TableCell className="text-muted-foreground">{p.node || '—'}</TableCell>
                    <TableCell className="text-muted-foreground">{p.by || '—'}</TableCell>
                    <TableCell className="text-muted-foreground">
                      {p.at ? <RelativeTime iso={p.at} /> : '—'}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>}
    </div>
  )
}
