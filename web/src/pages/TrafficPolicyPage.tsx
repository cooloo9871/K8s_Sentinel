import { useEffect, useMemo, useState } from 'react'
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select'
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table'
import {
  namespaceApi, trafficPolicyApi,
  type NetworkPolicyKind, type TrafficProposal, type TrafficRange, type TrafficRow,
} from '../api/client'
import { NamespaceSelect } from '../components/NamespaceSelect'
import { RelativeTime } from '../components/RelativeTime'
import { TrafficSteps } from '../components/TrafficSteps'
import { formatCount, formatTWDate, formatTWShort } from '../utils/time'
import { defaultSelection, preview, rulesOf, toForm, whyNotKnown, writable, type Outcome } from '../utils/trafficPolicy'

const RANGES: { value: TrafficRange; label: string }[] = [
  { value: '24h', label: 'Last 24 hours' },
  { value: '3d', label: 'Last 3 days' },
  { value: '7d', label: 'Last 7 days' },
]

const KIND_LABEL: Record<NetworkPolicyKind, string> = { cilium: 'Cilium', kubernetes: 'Native' }

function portLabel(r: TrafficRow): string {
  if (r.protocol.startsWith('ICMP')) return r.protocol
  // Only that it was above 32767 was kept, and a rule for it has no port.
  if (r.port === 'dynamic') return 'Any port'
  return `${r.port}/${r.protocol}`
}

function KindBadge({ kind }: { kind: string }) {
  return <Badge variant="secondary" className="font-mono text-[10px]">{kind}</Badge>
}

function Peer({ row, kind }: { row: TrafficRow; kind: NetworkPolicyKind }) {
  // The address the rule is written with, where the peer's name does not say it.
  const cidr = rulesOf(row, kind).find(r => r.peerKind === 'cidr')?.cidr
  const written = cidr && cidr !== row.peer.name && cidr !== row.peer.detail ? cidr : ''
  const under = [row.peer.namespace, row.peer.detail, written].filter(Boolean).join(' · ')
  return (
    <div className="flex min-w-0 items-start gap-2">
      <KindBadge kind={row.peer.kind} />
      <div className="min-w-0">
        <div className="truncate font-medium">{row.peer.name}</div>
        {under && <div className="max-w-[260px] truncate font-mono text-[11px] text-muted-foreground">{under}</div>}
      </div>
    </div>
  )
}

/** Flows over the period, one bar for each stretch of it. */
function Spread({ values }: { values: number[] }) {
  const max = Math.max(1, ...values)
  return (
    <div className="flex h-4 items-end gap-px" aria-hidden>
      {values.map((v, i) => (
        <span key={i} className={`w-1 rounded-[1px] ${v > 0 ? 'bg-blue-600' : 'bg-border'}`}
          style={{ height: v > 0 ? `${Math.max(20, Math.round((v / max) * 100))}%` : '1px' }} />
      ))}
    </div>
  )
}

const tone = {
  red: 'bg-destructive/10 text-destructive',
  amber: 'bg-amber-500/15 text-amber-700',
  blue: 'bg-blue-500/10 text-blue-700',
}

function Mark({ color, children }: { color: keyof typeof tone; children: React.ReactNode }) {
  return <Badge className={`text-[10px] ${tone[color]}`}>{children}</Badge>
}

/** What stands against a row, or marks it out. */
function Marks({ row, proposal, kind }: { row: TrafficRow; proposal: TrafficProposal; kind: NetworkPolicyKind }) {
  const ciliumOnly = proposal.cilium && rulesOf(row, 'cilium').length > 0 && rulesOf(row, 'kubernetes').length === 0
  return (
    <div className="flex flex-wrap gap-1">
      {row.probe && <Badge variant="secondary" className="text-[10px]">Probe</Badge>}
      {row.blocked && <Mark color="red">{row.deniedBy ? `Denied by ${row.deniedBy}` : 'Denied'}</Mark>}
      {row.denied && !row.blocked && (
        <Mark color="amber">Denied {row.deniedAt ? <RelativeTime iso={row.deniedAt} /> : 'earlier'}</Mark>
      )}
      {row.new && <Mark color="red">First seen <RelativeTime iso={row.firstSeen} /></Mark>}
      {row.note && row.note !== 'Any port' && <Mark color="amber">{row.note}</Mark>}
      {row.alsoMatches && row.alsoMatches.length > 0 && <Mark color="amber">Also {row.alsoMatches.join(', ')}</Mark>}
      {ciliumOnly && (kind === 'cilium' || !row.note) && <Mark color="blue">Cilium only</Mark>}
      {row.rare && !row.new && !row.denied && !row.probe && (
        <Mark color="amber">{row.hoursSeen} of {proposal.hoursRecorded} hours</Mark>
      )}
    </div>
  )
}

function Tile({ value, label, color }: { value: React.ReactNode; label: string; color?: string }) {
  return (
    <div className="rounded-lg border px-4 py-3">
      <div className={`text-2xl font-semibold tabular-nums ${color ?? ''}`}>{value}</div>
      <div className="text-xs text-muted-foreground">{label}</div>
    </div>
  )
}

const HATCH = 'repeating-linear-gradient(135deg, transparent 0 3px, rgba(120,120,120,.45) 3px 4px)'

/** Every hour of the period, a row for each day. */
function HourGrid({ proposal }: { proposal: TrafficProposal }) {
  const max = Math.max(1, ...proposal.hours.map(h => h.flows))
  const days = new Map<string, (typeof proposal.hours[number] | null)[]>()
  for (const h of proposal.hours) {
    // "2026/12/28 14:00:00" in the console's time: the day and the hour of it.
    const day = formatTWDate(h.hour)
    if (!days.has(day)) days.set(day, Array(24).fill(null))
    days.get(day)![Number(formatTWShort(h.hour).slice(6, 8))] = h
  }
  const shade = (flows: number) => {
    const share = Math.log1p(flows) / Math.log1p(max)
    return share > 0.75 ? 'bg-blue-700' : share > 0.5 ? 'bg-blue-500' : share > 0.25 ? 'bg-blue-400' : 'bg-blue-300'
  }
  const full = proposal.hours.some(h => h.state === 'part')
  return (
    <div className="flex flex-col gap-3">
      <div className="overflow-x-auto">
        <div className="grid min-w-[560px] gap-1" style={{ gridTemplateColumns: '5.5rem repeat(24, minmax(0, 1fr))' }}>
          <span />
          {Array.from({ length: 24 }, (_, i) => (
            <span key={i} className="text-[10px] text-muted-foreground">{i % 3 === 0 ? String(i).padStart(2, '0') : ''}</span>
          ))}
          {[...days.entries()].map(([day, hours]) => (
            <div key={day} className="contents">
              <span className="font-mono text-[11px] leading-4 text-muted-foreground">{day.slice(5)}</span>
              {hours.map((h, i) => (
                <span key={i} data-state={h?.state}
                  className={`h-4 rounded-[3px] ${!h ? '' : h.state === 'traffic' ? shade(h.flows)
                    : h.state === 'quiet' ? 'bg-blue-100' : h.state === 'part' ? 'bg-amber-200' : 'bg-muted'}`}
                  style={h && (h.state === 'missing' || h.state === 'part') ? { backgroundImage: HATCH } : undefined} />
              ))}
            </div>
          ))}
        </div>
      </div>
      <div className="flex flex-wrap gap-4 text-[11px] text-muted-foreground">
        <span className="flex items-center gap-1.5"><span className="size-3 rounded-[3px] bg-blue-100" />No traffic</span>
        <span className="flex items-center gap-1.5"><span className="size-3 rounded-[3px] bg-blue-500" />Traffic</span>
        <span className="flex items-center gap-1.5">
          <span className="size-3 rounded-[3px] bg-muted" style={{ backgroundImage: HATCH }} />Not recorded
        </span>
        {full && (
          <span className="flex items-center gap-1.5">
            <span className="size-3 rounded-[3px] bg-amber-200" style={{ backgroundImage: HATCH }} />Recorded in part
          </span>
        )}
      </div>
    </div>
  )
}

/** The workload, the stretch of traffic and how much of it was recorded. */
function Summary({ proposal, children }: { proposal: TrafficProposal; children?: React.ReactNode }) {
  return (
    <Card className="mb-4 py-3">
      <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm">
        <KindBadge kind={proposal.kind} />
        <span className="font-medium">{proposal.namespace} / {proposal.name}</span>
        {proposal.alsoSelects.length > 0 && (
          <Mark color="amber">Also selects {proposal.alsoSelects.map(w => w.name).join(', ')}</Mark>
        )}
        <span className="text-muted-foreground">{formatTWShort(proposal.from)} – {formatTWShort(proposal.to)}</span>
        <span className={proposal.hoursRecorded < 24 ? 'text-amber-600' : 'text-muted-foreground'}>
          {proposal.hoursRecorded} / {proposal.hoursTotal} hours
        </span>
        <span className="ml-auto flex items-center gap-2 text-muted-foreground">{children}</span>
      </CardContent>
    </Card>
  )
}

function DirectionBadge({ direction }: { direction: string }) {
  return <Badge variant="outline" className="text-[10px]">{direction === 'ingress' ? 'Ingress' : 'Egress'}</Badge>
}

/** What is kept in the browser's history when the form is opened, to come back to. */
interface Kept { key: string; selected: string[]; kind: NetworkPolicyKind }

export function TrafficPolicyPage() {
  const navigate = useNavigate()
  const location = useLocation()
  const [params, setParams] = useSearchParams()
  const namespace = params.get('namespace') ?? ''
  const workload = params.get('kind') && params.get('name') ? `${params.get('kind')}/${params.get('name')}` : ''
  const range = (RANGES.find(r => r.value === params.get('range'))?.value ?? '7d') as TrafficRange
  const step = params.get('step') === '3' ? 3 : params.get('step') === '2' ? 2 : 1
  const set = (next: Record<string, string>, replace = false) => {
    const merged = new URLSearchParams(params)
    Object.entries(next).forEach(([k, v]) => (v ? merged.set(k, v) : merged.delete(k)))
    setParams(merged, { replace, state: location.state })
  }

  const [namespaces, setNamespaces] = useState<string[]>([])
  const [workloads, setWorkloads] = useState<{ kind: string; name: string }[]>([])
  const [proposal, setProposal] = useState<TrafficProposal | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [kind, setKind] = useState<NetworkPolicyKind>('cilium')

  useEffect(() => { namespaceApi.list().then(setNamespaces).catch(() => {}) }, [])
  useEffect(() => {
    setWorkloads([])
    if (!namespace) return
    let stale = false
    trafficPolicyApi.workloads(namespace).then(w => { if (!stale) setWorkloads(w) }).catch(e => {
      if (!stale) setError((e as { response?: { data?: { error?: string } } })?.response?.data?.error || '')
    })
    return () => { stale = true }
  }, [namespace])

  const key = `${namespace}/${workload}/${range}`
  useEffect(() => {
    setProposal(null)
    setError('')
    if (!namespace || !workload) return
    // Leaving for another workload or period ends the request, here and in
    // Sentinel, which works one proposal out at a time. The one just ended may
    // not have let go yet: a refusal for that is asked again.
    const leaving = new AbortController()
    let again: ReturnType<typeof setTimeout> | undefined
    const asked = Date.now()
    setLoading(true)
    const [wKind, wName] = workload.split('/')
    const ask = () => {
      trafficPolicyApi.propose(namespace, wKind, wName, range, leaving.signal)
        .then(p => {
          // Back from the form: the rows as they were ticked.
          const kept = location.state as Kept | null
          const policyKind: NetworkPolicyKind = kept?.key === key ? kept.kind : p.cilium ? 'cilium' : 'kubernetes'
          setKind(policyKind)
          setSelected(kept?.key === key ? new Set(kept.selected) : defaultSelection(p.rows, policyKind))
          setProposal(p)
          setLoading(false)
        })
        .catch(e => {
          if (leaving.signal.aborted) return
          const response = (e as { response?: { status?: number; data?: { error?: string } } })?.response
          // For as long as the proposal ahead of this one can take, no longer.
          if (response?.status === 429 && Date.now() - asked < 100_000) {
            again = setTimeout(ask, 2000)
            return
          }
          setError(response?.data?.error || 'Failed to read the traffic.')
          setLoading(false)
        })
    }
    ask()
    return () => {
      leaving.abort()
      clearTimeout(again)
      setLoading(false)
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])

  const seen = useMemo(
    () => (proposal ? preview(proposal.rows, selected, kind) : null),
    [proposal, selected, kind],
  )

  const toggle = (id: string, on: boolean) => setSelected(prev => {
    const next = new Set(prev)
    if (on) next.add(id); else next.delete(id)
    return next
  })

  const openForm = () => {
    if (!proposal) return
    const kept: Kept = { key, selected: [...selected], kind }
    // Left behind on this page's own entry, so that Back from the form finds it.
    navigate(location.pathname + location.search, { replace: true, state: kept })
    navigate('/policies/network/new', { state: { fromTraffic: toForm(proposal, selected, kind) } })
  }

  const title = step === 1 ? 'New Network Policy from Traffic' : step === 2 ? 'Proposed Rules' : 'Preview'
  const ticked = proposal ? proposal.rows.filter(r => selected.has(r.id) && writable(r, kind)) : []
  const offered = proposal ? proposal.rows.filter(r => !r.probe) : []
  // Native only while every ticked row can be written natively.
  const nativeBlocked = proposal ? proposal.rows.some(r => selected.has(r.id) && rulesOf(r, 'kubernetes').length === 0) : true

  return (
    <>
      <TrafficSteps step={step} />
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-xl font-semibold">{title}</h4>
        <div className="flex flex-wrap items-center gap-2">
          {step === 2 && proposal?.cilium && (
            <div className="flex overflow-hidden rounded-md border">
              {(['cilium', 'kubernetes'] as NetworkPolicyKind[]).map(k => (
                <button key={k} type="button" aria-pressed={kind === k}
                  disabled={k === 'kubernetes' && nativeBlocked}
                  onClick={() => setKind(k)}
                  className={`px-3 py-1.5 text-sm disabled:cursor-not-allowed disabled:opacity-40 ${kind === k
                    ? 'bg-primary text-primary-foreground' : 'bg-background'}`}>
                  {KIND_LABEL[k]}
                </button>
              ))}
            </div>
          )}
          {step === 1
            ? <Button variant="outline" size="sm" onClick={() => navigate('/policies/network')}>Cancel</Button>
            : <Button variant="outline" size="sm" onClick={() => set({ step: String(step - 1) })}>Back</Button>}
          {step === 1 && <Button size="sm" disabled={!proposal} onClick={() => set({ step: '2' })}>Propose Rules</Button>}
          {step === 2 && <Button size="sm" disabled={!proposal} onClick={() => set({ step: '3' })}>Preview</Button>}
          {step === 3 && <Button size="sm" disabled={ticked.length === 0} onClick={openForm}>Open in Form</Button>}
        </div>
      </div>

      {step === 1 && (
        <>
          <Card className="mb-4">
            <CardContent className="flex flex-col gap-3">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <div className="flex flex-col gap-1.5">
                  <Label className="text-xs">Namespace</Label>
                  <NamespaceSelect value={namespace} namespaces={namespaces}
                    onChange={v => set({ namespace: v, kind: '', name: '' }, true)} />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label className="text-xs">Workload</Label>
                  <Select value={workload} disabled={!namespace}
                    onValueChange={v => { const [k, ...rest] = v.split('/'); set({ kind: k, name: rest.join('/') }, true) }}>
                    <SelectTrigger className="h-9 w-full"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {workloads.map(w => (
                          <SelectItem key={`${w.kind}/${w.name}`} value={`${w.kind}/${w.name}`}>
                            <span className="mr-2 font-mono text-[10px] text-muted-foreground">{w.kind}</span>{w.name}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label className="text-xs">Period</Label>
                  <Select value={range} onValueChange={v => set({ range: v }, true)}>
                    <SelectTrigger className="h-9 w-full"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {RANGES.map(r => <SelectItem key={r.value} value={r.value}>{r.label}</SelectItem>)}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              {error && <p className="text-xs text-destructive">{error}</p>}
            </CardContent>
          </Card>

          {loading && <Skeleton className="h-64 w-full" />}
          {proposal && (
            <>
              <Card className="mb-4 gap-0 py-0">
                <div className="flex items-center justify-between border-b px-4 py-3">
                  <span className="text-sm font-medium">Traffic Seen</span>
                  {proposal.source !== 'none' && (
                    <Badge variant="secondary" className="text-[10px]">
                      {proposal.source === 'agent' ? 'Flow agent' : 'Hubble'}
                    </Badge>
                  )}
                </div>
                <CardContent className="flex flex-col gap-5 p-4">
                  <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                    <Tile value={`${proposal.hoursRecorded} / ${proposal.hoursTotal}`} label="Hours recorded"
                      color={proposal.hoursRecorded < 24 ? 'text-amber-600' : undefined} />
                    <Tile value={formatCount(proposal.connections)} label="Connections" />
                    <Tile value={formatCount(proposal.peers)} label="Peers" />
                    <Tile value={formatCount(proposal.podsSeen)} label="Pods seen" />
                  </div>
                  <HourGrid proposal={proposal} />
                </CardContent>
              </Card>

              {proposal.alsoSelects.length > 0 && (
                <Card className="mb-4 gap-0 border-amber-500/50 py-0">
                  <div className="flex flex-wrap items-center gap-2 border-b px-4 py-3">
                    <span className="text-sm font-medium">Also Selected</span>
                    <span className="font-mono text-xs text-muted-foreground">
                      {Object.entries(proposal.selector).map(([k, v]) => `${k}=${v}`).join(', ')}
                    </span>
                  </div>
                  <CardContent className="flex flex-wrap gap-x-5 gap-y-2 p-4 text-sm">
                    {proposal.alsoSelects.map(w => (
                      <span key={`${w.kind}/${w.name}`} className="flex items-center gap-2">
                        <KindBadge kind={w.kind} /><span className="font-medium">{w.name}</span>
                      </span>
                    ))}
                  </CardContent>
                </Card>
              )}

              <Card className="gap-0 py-0">
                <div className="border-b px-4 py-3 text-sm font-medium">Policies on This Workload</div>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Name</TableHead>
                      <TableHead>Kind</TableHead>
                      <TableHead>Applies to</TableHead>
                      <TableHead>Rules</TableHead>
                      <TableHead>Default Deny</TableHead>
                      <TableHead>Created By</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {proposal.policies.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">No policies</TableCell>
                      </TableRow>
                    ) : proposal.policies.map(p => (
                      <TableRow key={`${p.kind}/${p.scope}/${p.name}`}>
                        <TableCell className="font-medium">
                          {p.name}
                          {p.rejected
                            ? <Badge className={`ml-2 text-[10px] whitespace-normal ${tone.red}`}>Rejected by Cilium: {p.rejected}</Badge>
                            : p.maybe && <Badge className={`ml-2 text-[10px] ${tone.amber}`}>May apply</Badge>}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className="text-[10px]">
                            {KIND_LABEL[p.kind]}{p.scope === 'cluster' ? ' cluster-wide' : ''}
                          </Badge>
                        </TableCell>
                        <TableCell className="max-w-[220px] truncate font-mono text-xs text-muted-foreground">{p.selector}</TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {[p.ingressRules > 0 && `in ${p.ingressRules}`, p.egressRules > 0 && `out ${p.egressRules}`]
                            .filter(Boolean).join(' · ') || '—'}
                        </TableCell>
                        <TableCell>
                          {p.defaultDeny
                            ? <Badge variant="secondary" className="text-[10px]">
                                {p.defaultDeny === 'both' ? 'Ingress + Egress' : p.defaultDeny === 'ingress' ? 'Ingress' : 'Egress'}
                              </Badge>
                            : <span className="text-xs text-muted-foreground">—</span>}
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">{p.createdBy}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Card>
            </>
          )}
        </>
      )}

      {step > 1 && !proposal && (error
        ? <p className="text-sm text-destructive">{error}</p>
        : <Skeleton className="h-64 w-full" />)}

      {step === 2 && proposal && (
        <>
          <Summary proposal={proposal}>
            {ticked.length} selected · {offered.length - ticked.length} left out
          </Summary>
          {(['ingress', 'egress'] as const).map(direction => {
            const rows = proposal.rows.filter(r => r.direction === direction)
            return (
              <Card key={direction} className="mb-4 gap-0 py-0">
                <div className="flex items-center justify-between border-b px-4 py-3">
                  <span className="text-sm font-medium">{direction === 'ingress' ? 'Ingress' : 'Egress'}</span>
                  <span className="text-xs text-muted-foreground">
                    {rows.filter(r => selected.has(r.id) && writable(r, kind)).length} of {rows.filter(r => !r.probe).length}
                  </span>
                </div>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-10" />
                      <TableHead>{direction === 'ingress' ? 'From' : 'To'}</TableHead>
                      <TableHead>Port</TableHead>
                      <TableHead className="text-right">Flows</TableHead>
                      <TableHead>{proposal.spreadHours === 1 ? 'Hours' : 'Days'}</TableHead>
                      <TableHead>First Seen</TableHead>
                      <TableHead>Last Seen</TableHead>
                      <TableHead />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rows.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={8} className="py-8 text-center text-muted-foreground">No traffic seen</TableCell>
                      </TableRow>
                    ) : rows.map(r => {
                      const can = writable(r, kind)
                      const on = can && selected.has(r.id)
                      return (
                        <TableRow key={r.id} className={on ? '' : 'bg-muted/30 text-muted-foreground'}>
                          <TableCell>
                            <Checkbox checked={on} disabled={!can} aria-label={`${r.peer.name} ${portLabel(r)}`}
                              onCheckedChange={v => toggle(r.id, v === true)} />
                          </TableCell>
                          <TableCell><Peer row={r} kind={kind} /></TableCell>
                          <TableCell className="font-mono text-xs">{portLabel(r)}</TableCell>
                          <TableCell className="text-right tabular-nums">{formatCount(r.flows)}</TableCell>
                          <TableCell><Spread values={r.spread} /></TableCell>
                          <TableCell className="whitespace-nowrap text-xs">{formatTWShort(r.firstSeen)}</TableCell>
                          <TableCell><RelativeTime iso={r.lastSeen} /></TableCell>
                          <TableCell><Marks row={r} proposal={proposal} kind={kind} /></TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </Card>
            )
          })}
        </>
      )}

      {step === 3 && proposal && seen && (
        <>
          <Summary proposal={proposal}>
            <Badge variant="outline" className="text-[10px]">{KIND_LABEL[kind]}</Badge>
          </Summary>
          <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
            <Tile value={formatCount(seen.count.allowed)} label="Connections stay allowed" />
            <Tile value={formatCount(seen.count.blocked)} label="Would be blocked"
              color={seen.count.blocked > 0 ? 'text-destructive' : undefined} />
            <Tile value={formatCount(seen.count.unknown)} label="Not known"
              color={seen.count.unknown > 0 ? 'text-amber-600' : undefined} />
            <Tile value={formatCount(seen.count.denied)} label="Blocked today, stays blocked" />
            <Tile value={formatCount(proposal.hoursTotal - proposal.hoursRecorded)} label="Hours not recorded"
              color={proposal.hoursTotal - proposal.hoursRecorded > 0 ? 'text-amber-600' : undefined} />
          </div>
          {([
            ['blocked', 'Would Be Blocked'],
            ['unknown', 'Not Known'],
            ['denied', 'Blocked Today, Stays Blocked'],
            ['allowed', 'Stays Allowed'],
          ] as [Outcome, string][]).map(([outcome, heading]) => {
            const rows = seen.rows.filter(r => r.outcome === outcome)
            if (rows.length === 0 && outcome !== 'blocked' && outcome !== 'allowed') return null
            return (
              <Card key={outcome} className="mb-4 gap-0 py-0">
                <div className="border-b px-4 py-3 text-sm font-medium">{heading}</div>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-24">Direction</TableHead>
                      <TableHead>Peer</TableHead>
                      <TableHead>Port</TableHead>
                      <TableHead className="text-right">Connections</TableHead>
                      <TableHead className="text-right">Flows</TableHead>
                      <TableHead>Last Seen</TableHead>
                      <TableHead />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rows.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={7} className="py-8 text-center text-muted-foreground">None</TableCell>
                      </TableRow>
                    ) : rows.map(({ row: r, untouched }) => (
                      <TableRow key={r.id}>
                        <TableCell><DirectionBadge direction={r.direction} /></TableCell>
                        <TableCell><Peer row={r} kind={kind} /></TableCell>
                        <TableCell className="font-mono text-xs">{portLabel(r)}</TableCell>
                        <TableCell className="text-right tabular-nums">{formatCount(r.connections)}</TableCell>
                        <TableCell className="text-right tabular-nums">{formatCount(r.flows)}</TableCell>
                        <TableCell><RelativeTime iso={r.lastSeen} /></TableCell>
                        <TableCell>
                          {outcome === 'allowed'
                            ? untouched && (
                              <Badge variant="secondary" className="text-[10px]">
                                {r.direction === 'ingress' ? 'Ingress' : 'Egress'} not restricted
                              </Badge>
                            )
                            : outcome === 'unknown' && !r.blocked
                              ? <Mark color="amber">{whyNotKnown(r, untouched)}</Mark>
                              : <Marks row={r} proposal={proposal} kind={kind} />}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Card>
            )
          })}
        </>
      )}
    </>
  )
}
