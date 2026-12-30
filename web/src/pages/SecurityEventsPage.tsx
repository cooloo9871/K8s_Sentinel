import React, { useCallback, useEffect, useRef, useState } from 'react'
import { IconActivity, IconChevronDown, IconChevronRight, IconLock, IconWifi, IconWifiOff } from '@tabler/icons-react'
import { Card, CardContent } from '@/components/ui/card'
import {
  Table, TableHeader, TableBody, TableRow, TableHead, TableCell,
} from '@/components/ui/table'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { ScopeFilter, matchesScopeFilter } from '../components/ScopeFilter'
import { FilterPopover, matchesFilter } from '../components/FilterPopover'
import { useSecurityEvents, type DisplayEvent, type Severity } from '../layout/SecurityEventsProvider'
import { quarantineApi, unrecordedApi } from '../api/client'
import { protectionApi, rolloutApi } from '../api/client'
import { useNavigate } from 'react-router-dom'
import { useAuth } from '../layout/AuthContext'
import { useToast } from '../layout/AppToaster'
import type { LostWorkload, ProtectionLost, RolloutBlocked, RolloutDetail } from '../api/types'
import { QuarantineAction } from '../components/QuarantineAction'
import { formatTWTime } from '../utils/time'
import { exportCSV } from '../utils/exportEvents'
import { RelativeTime } from '../components/RelativeTime'
import { LostEvents } from '../components/LostEvents'
import { ruleType } from '../utils/ruleType'
import { unrecordedLabel, withUnrecorded, type Unrecorded } from '../utils/unrecorded'

function RuleTypeBadge({ fn }: { fn: string }) {
  const type = ruleType(fn)
  if (!type) return null
  const styles: Record<string, string> = {
    File: 'bg-orange-500/15 text-orange-700',
    Network: 'bg-blue-500/15 text-blue-700',
    Process: 'bg-purple-500/15 text-purple-700',
    Kernel: 'bg-slate-500/15 text-slate-700',
    'Protection lost': 'bg-destructive/10 text-destructive',
    'Rollout blocked': 'bg-destructive/10 text-destructive',
  }
  return (
    <Badge className={`${styles[type]} text-[10px] font-medium`}>{type === 'Protection lost' || type === 'Rollout blocked' ? type : `${type} Rule`}</Badge>
  )
}

// A Protection lost event is of a workload, not of a pod: "Kind/name" is where
// an event has its pod. So is a Rollout blocked event.
const isLost = (e: DisplayEvent) => e.function === 'protection-lost'
const isRollout = (e: DisplayEvent) => e.function === 'rollout-blocked'
const workloadOf = (e: DisplayEvent) => {
  const [kind, ...name] = e.pod.split('/')
  return { kind: (e.lost ?? e.rollout)?.kind ?? kind, name: (e.lost ?? e.rollout)?.name ?? name.join('/') }
}
// What ties an event to the rollout that is still blocked: the policy, the
// workload and its version.
const rolloutKey = (policyNamespace: string | undefined, policy: string | undefined, namespace: string, kind: string, name: string, version: string | undefined) =>
  [policyNamespace ?? '', policy ?? '', namespace, kind, name, version ?? ''].join('\u0000')
const pods = (n: number) => `${n} pod${n === 1 ? '' : 's'}`
// "registry/web:2.4.0 → 2.5.0" for two tags of one repository.
const imageChange = (from: string | undefined, to: string) => {
  if (!from) return to
  const cut = (image: string) => {
    const i = image.lastIndexOf(':')
    return i > image.lastIndexOf('/') ? [image.slice(0, i), image.slice(i + 1)] : [image, '']
  }
  const [a, was] = cut(from), [b, is] = cut(to)
  return a === b && was && is ? `${from} → ${is}` : `${from} → ${to}`
}

// The lines of such an event's detail, and what can be done about it.
function WorkloadDetail({ items, children }: { items: { label: string; value: string }[]; children?: React.ReactNode }) {
  return (
    <TableRow className="bg-muted/30 hover:bg-muted/30">
      <TableCell colSpan={7} className="py-3 pl-10 pr-6">
        <div className="sticky left-10 w-[calc(100cqw-4rem)]">
          <div className="flex flex-col gap-1 text-xs">
            {items.map(({ label, value }) => (
              <div key={label} className="flex min-w-0 gap-1.5">
                <span className="shrink-0 whitespace-nowrap text-muted-foreground">{label}:</span>
                <span className="font-mono min-w-0 flex-1" style={{ wordBreak: 'break-all', overflowWrap: 'break-word', whiteSpace: 'pre-wrap' }}>{value}</span>
              </div>
            ))}
          </div>
          {children}
        </div>
      </TableCell>
    </TableRow>
  )
}

// The detail of a Rollout blocked event. r is the rollout as it is now while
// it is still blocked, and as the event said after that. The policy is for a
// person to change: there is nothing here that changes it.
function RolloutDetailRow({ e, r }: { e: DisplayEvent; r?: RolloutDetail }) {
  const navigate = useNavigate()
  const { user, can } = useAuth()
  const w = workloadOf(e)
  const items: { label: string; value: string }[] = [{ label: 'Workload', value: `${w.kind} ${w.name}` }]
  if (r?.newImage) items.push({ label: 'Image', value: imageChange(r.oldImage, r.newImage) })
  if (e.policyName) items.push({ label: 'Policy', value: r ? `${e.policyName} (${r.mode})` : e.policyName })
  if (r) {
    items.push(
      { label: 'Killed in new pods', value: r.stopped.map(s => `${s.name} ×${s.count}`).join(', ') },
      { label: 'New pods', value: `${r.restarting} restarting` },
      { label: 'Old pods', value: `${r.serving} running` },
      { label: 'Since', value: formatTWTime(r.since) },
    )
  } else {
    items.push({ label: 'Time', value: formatTWTime(e.time) })
  }
  const canEdit = !!r && can('tracing', 'view') &&
    (!user?.namespaces?.length || (!!r.policyNamespace && user.namespaces.includes(r.policyNamespace)))
  return (
    <WorkloadDetail items={items}>
      {canEdit && (
        <div className="mt-3 flex gap-2">
          <Button variant="outline" size="sm" onClick={() => navigate(`/policies/tracing/${e.policyName}/edit?namespace=${r?.policyNamespace ?? ''}`)}>
            Edit policy
          </Button>
        </div>
      )}
    </WorkloadDetail>
  )
}
// What ties an event to the loss that still stands: the policy, the workload,
// and when it began, since the same workload may be lost again later.
const lossKey = (policyNamespace: string | undefined, policy: string | undefined, namespace: string, kind: string, name: string, since: string | undefined) =>
  [policyNamespace ?? '', policy ?? '', namespace, kind, name, since ?? ''].join('\u0000')
const podsNotSelected = (l: { notSelected: number; of: number }) =>
  l.notSelected === l.of ? `${l.of} pod${l.of === 1 ? '' : 's'}` : `${l.notSelected} of ${l.of} pods`
// The workloads an event tells of, one or several, each with the loss that
// still stands of it.
const lossesOf = (e: DisplayEvent, standing: Map<string, ProtectionLost>) => {
  const l = e.lost
  const workloads: LostWorkload[] = l?.count
    ? l.workloads ?? []
    : [{ ...workloadOf(e), namespace: e.namespace, notSelected: l?.notSelected ?? 0, of: l?.of ?? 0, since: l?.since }]
  return workloads.map(w => ({ ...w, standing: standing.get(lossKey(l?.policyNamespace, e.policyName, w.namespace, w.kind, w.name, w.since)) }))
}
type Loss = ReturnType<typeof lossesOf>[number]
// How many pods an event's row says: as they are now, of what still stands.
const podsOf = (e: DisplayEvent, losses: Loss[]) => {
  if (!e.lost) return '—'
  if (!losses.some(w => w.standing)) return podsNotSelected(e.lost)
  const now = losses.map(w => w.standing ?? w)
  return podsNotSelected({ notSelected: now.reduce((n, w) => n + w.notSelected, 0), of: now.reduce((n, w) => n + w.of, 0) })
}

// The detail of a Protection lost event. Each of its workloads has the loss
// as it is now, when it has not ended: its numbers, and Dismiss.
function LostDetailRow({ e, losses, onDismissed }: {
  e: DisplayEvent
  losses: Loss[]
  onDismissed: () => void
}) {
  const navigate = useNavigate()
  const toast = useToast()
  const { user, can } = useAuth()
  const [busy, setBusy] = useState(false)
  const w = workloadOf(e)
  const l = e.lost
  const standing = losses[0]?.standing
  const items: { label: string; value: string }[] = []
  if (l?.count) {
    const names = losses.map(w => `${w.kind} ${w.namespace}/${w.name}, ${podsNotSelected(w.standing ?? w)}`)
    if (l.count > losses.length) names.push(`and ${l.count - losses.length} more`)
    items.push({ label: 'Workloads', value: names.join('\n') })
  } else {
    items.push({ label: 'Workload', value: `${w.kind} ${w.name}` })
  }
  if (e.policyName) {
    items.push({ label: 'Policy', value: l ? `${e.policyName} (${l.policyGone ? 'deleted' : l.mode})` : e.policyName })
  }
  if (l) {
    if (!l.count) items.push({ label: 'Not selected', value: `${(standing ?? l).notSelected} of ${(standing ?? l).of} pods` })
    if (l.selector) items.push({ label: 'Selector', value: l.selector })
    if (l.podLabels) items.push({ label: 'Pod labels', value: l.podLabels })
    if (l.containers?.length) items.push({ label: 'Pod containers', value: l.containers.join(', ') })
    items.push({ label: 'Since', value: formatTWTime(l.since) })
  } else {
    items.push({ label: 'Time', value: formatTWTime(e.time) })
  }
  const mine = (namespace: string | undefined) => !user?.namespaces?.length || (!!namespace && user.namespaces.includes(namespace))
  const mayDismiss = can('tracing', 'manage') ? losses.flatMap(w => w.standing && mine(w.namespace) ? [w.standing] : []) : []
  const dismiss = async () => {
    setBusy(true)
    try {
      for (const one of mayDismiss) await protectionApi.dismiss(one)
      toast.success('Warning dismissed')
      onDismissed()
    } catch (err) {
      toast.error(err instanceof Error && err.message ? err.message : 'Failed to dismiss')
    } finally {
      setBusy(false)
    }
  }
  const canEdit = !!l && !l.policyGone && can('tracing', 'view') && mine(l.policyNamespace)
  const canDismiss = mayDismiss.length > 0
  return (
    <WorkloadDetail items={items}>
      {(canEdit || canDismiss) && (
        <div className="mt-3 flex gap-2">
          {canEdit && (
            <Button variant="outline" size="sm" onClick={() => navigate(`/policies/tracing/${e.policyName}/edit?namespace=${l?.policyNamespace ?? ''}`)}>
              Edit policy
            </Button>
          )}
          {canDismiss && (
            <Button variant="outline" size="sm" disabled={busy} onClick={dismiss}>Dismiss</Button>
          )}
        </div>
      )}
    </WorkloadDetail>
  )
}

function SeverityBadge({ severity }: { severity: Severity }) {
  if (severity === 'critical') {
    return <Badge variant="destructive" className="font-medium">Critical</Badge>
  }
  return (
    <Badge className="bg-amber-500/15 text-amber-700 hover:bg-amber-500/15 font-medium">
      Warning
    </Badge>
  )
}


function DetailRow({ e, quarantined, onChanged }: {
  e: DisplayEvent
  quarantined: boolean
  onChanged: () => void
}) {
  const items: { label: string; value: string }[] = []

  if (e.filePath) {
    const opLabel = e.fileOp ? `File (${e.fileOp})` : 'File'
    items.push({ label: opLabel, value: e.filePath })
  }
  const isInbound = e.function === 'inet_csk_accept'
  if (e.netDest)   items.push({ label: isInbound ? 'Inbound From' : 'Destination', value: e.netDest })
  if (e.netSrc)    items.push({ label: isInbound ? 'Service Port' : 'Source',      value: e.netSrc })
  if (e.binary)    items.push({ label: 'Binary',  value: e.binary })
  // When the parent is runc, the "arguments" belong to runc (not to the
  // binary being exec'd), so merge them into the Parent line to avoid confusion.
  if (e.parentBin) {
    const isRuncParent = e.parentBin.includes('runc')
    const parentValue = isRuncParent && e.arguments
      ? `${e.parentBin} ${e.arguments}`
      : e.parentBin
    items.push({ label: 'Parent', value: parentValue })
    if (!isRuncParent && e.arguments) {
      items.push({ label: 'Arguments', value: e.arguments })
    }
  } else if (e.arguments) {
    items.push({ label: 'Arguments', value: e.arguments })
  }
  if (e.processUid !== undefined) {
    const user = e.processUid === 0 ? 'root (uid=0)' : `uid=${e.processUid}`
    items.push({ label: 'User', value: user })
  }
  if (e.namespace)  items.push({ label: 'Namespace', value: e.namespace })
  if (e.pod) {
    const podValue = e.container ? `${e.pod} / ${e.container}` : e.pod
    items.push({ label: 'Pod / Container', value: podValue })
    // A network denial lists every container of the pod, because they share one
    // network namespace and one IP — the flow cannot say which opened the
    // connection. Say so, otherwise the list reads as "all of them did it".
    if ((e.container ?? '').includes(', ') && (e.function ?? '').includes('deny')) {
      items.push({
        label: 'Container',
        value: 'cannot be narrowed: all containers in a pod share one network namespace',
      })
    }
  }
  if (e.policyName) items.push({ label: 'Policy',    value: e.policyName })
  if (e.function)   items.push({ label: 'Function',  value: e.function })
  // Which hook kind the policy attached to — kprobe, tracepoint, uprobe, lsm.
  // What the rule governs is the badge's job; this is the how.
  if (e.hook)       items.push({ label: 'Hook',      value: e.hook })
  if (e.dropReason) items.push({ label: 'Drop Reason', value: e.dropReason })
  if (e.nodeName)   items.push({ label: 'Node',      value: e.nodeName })
  items.push({ label: 'Time', value: formatTWTime(e.time) })

  return (
    <TableRow className="bg-muted/30 hover:bg-muted/30">
      <TableCell colSpan={7} className="py-3 pl-10 pr-6">
        {/* As wide as what is visible, not as the table: on a narrow window the
            table scrolls sideways, and the detail should not have to. */}
        <div className="sticky left-10 w-[calc(100cqw-4rem)]">
        <div className="flex flex-col gap-1 text-xs">
          {items.map(({ label, value }) => (
            <div key={label} className="flex min-w-0 gap-1.5">
              <span className="shrink-0 whitespace-nowrap text-muted-foreground">{label}:</span>
              <span className="font-mono min-w-0 flex-1" style={{ wordBreak: 'break-all', overflowWrap: 'break-word', whiteSpace: 'pre-wrap' }}>{value}</span>
            </div>
          ))}
        </div>
        <QuarantineAction namespace={e.namespace} pod={e.pod} quarantined={quarantined} onChanged={onChanged} />
        </div>
      </TableCell>
    </TableRow>
  )
}

export function SecurityEventsPage() {
  // Use the shared SSE provider — single connection for all consumers
  const { events: allEvents, connected, reconnect } = useSecurityEvents()

  // Pause/Resume: buffer incoming events locally while paused
  const [paused, setPaused] = useState(false)
  const [pendingCount, setPendingCount] = useState(0)
  const pendingRef = useRef<DisplayEvent[]>([])
  const prevLengthRef = useRef(allEvents.length)
  const [displayEvents, setDisplayEvents] = useState<DisplayEvent[]>([])
  const error = ''

  useEffect(() => {
    if (paused) {
      // Accumulate new events as pending
      // Counted afresh each time. Adding the not-yet-shown events onto the
      // previous tally counted the same ones again on every arrival (1, 3, 6,
      // 10), and gating on the list's length missed arrivals once it was full.
      const shown = new Set(displayEvents.map(d => d.id))
      pendingRef.current = allEvents.filter(e => !shown.has(e.id))
      setPendingCount(pendingRef.current.length)
      prevLengthRef.current = allEvents.length
    } else {
      setDisplayEvents(allEvents)
      prevLengthRef.current = allEvents.length
    }
  }, [allEvents, paused])

  const events = paused ? displayEvents : allEvents

  const togglePause = () => {
    const nowPaused = !paused
    setPaused(nowPaused)
    if (!nowPaused) {
      pendingRef.current = []
      setPendingCount(0)
      setDisplayEvents(allEvents)
    }
  }
  // Empty means no filter, for both — see matchesFilter.
  const [severities, setSeverities] = useState<string[]>([])
  const [ruleTypes, setRuleTypes] = useState<string[]>([])
  const [namespaceFilter, setNamespaceFilter] = useState<string[]>([])
  const [podSearch, setPodSearch] = useState('')
  // Which pods are contained, keyed "namespace/pod". Held once for the page
  // rather than per row: quarantine is a property of the pod, and every event
  // that pod produced has to agree about it.
  const [quarantined, setQuarantined] = useState<Set<string>>(new Set())
  const loadQuarantined = useCallback(async () => {
    try {
      const list = await quarantineApi.list()
      setQuarantined(new Set(list.map(p => `${p.namespace}/${p.pod}`)))
    } catch {
      // Leave the last known set: claiming nothing is contained would offer to
      // quarantine pods that already are.
    }
  }, [])
  useEffect(() => { loadQuarantined() }, [loadQuarantined])
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  // When a node's agent was not being read: rows among the events, not events.
  const [unrecorded, setUnrecorded] = useState<Unrecorded[]>([])
  useEffect(() => {
    let gone = false
    const read = () => unrecordedApi.list().then(p => { if (!gone) setUnrecorded(p) }).catch(() => {})
    read()
    const timer = setInterval(read, 10_000)
    return () => { gone = true; clearInterval(timer) }
  }, [])

  // What is lost now, for the Protection lost events: read while the list
  // has such an event, and after a Dismiss.
  const [standing, setStanding] = useState<Map<string, ProtectionLost>>(new Map())
  const anyLost = events.some(isLost)
  const readStanding = useCallback(() =>
    protectionApi.list()
      .then(list => setStanding(new Map(list.map(l => [lossKey(l.policyNamespace, l.policy, l.namespace, l.kind, l.name, l.since), l]))))
      .catch(() => {}), [])
  useEffect(() => {
    if (!anyLost) return
    readStanding()
    const timer = setInterval(readStanding, 10_000)
    return () => clearInterval(timer)
  }, [anyLost, readStanding])

  // The rollouts that are blocked now, for the Rollout blocked events: read
  // while the list has such an event.
  const [blocked, setBlocked] = useState<Map<string, RolloutBlocked>>(new Map())
  const anyRollout = events.some(isRollout)
  useEffect(() => {
    if (!anyRollout) return
    const read = () => rolloutApi.list()
      .then(list => setBlocked(new Map(list.map(b => [rolloutKey(b.policyNamespace, b.policy, b.namespace, b.kind, b.name, b.version), b]))))
      .catch(() => {})
    read()
    const timer = setInterval(read, 10_000)
    return () => clearInterval(timer)
  }, [anyRollout])

  const namespaces = [...new Set(events.map(e => e.namespace).filter(Boolean))].sort()

  // Stable key derived from event content so expansions survive new events prepending.
  // Use the stable unique ID assigned on event creation.
  // This ensures each event row is independently expandable even when multiple
  // events share the same pod/binary/policy/function combination.
  const eventKey = (e: DisplayEvent) => e.id

  const filtered = events.filter((e) => {
    if (!matchesFilter(severities, e.severity)) return false
    if (!matchesFilter(ruleTypes, ruleType(e.function ?? ''))) return false
    if (!matchesScopeFilter('namespaced', e.namespace, namespaceFilter)) return false
    if (podSearch.trim() && !e.pod.toLowerCase().includes(podSearch.trim().toLowerCase())) return false
    return true
  })

  const rows = withUnrecorded(filtered, unrecorded)

  const warningCount = filtered.filter(e => e.severity === 'warning').length
  const criticalCount = filtered.filter(e => e.severity === 'critical').length
  const isFiltered = severities.length > 0 || ruleTypes.length > 0 ||
    namespaceFilter.length > 0 || podSearch.trim() !== ''

  const isQuarantined = (e: DisplayEvent) =>
    !!e.pod && quarantined.has(`${e.namespace}/${e.pod}`)

  const toggle = (key: string) =>
    setExpanded(prev => {
      const next = new Set(prev)
      next.has(key) ? next.delete(key) : next.add(key)
      return next
    })

  return (
    <>
      {/* Row 1: title + actions */}
      <div className="mb-4 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="text-xl font-semibold">Security Events</h4>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5 text-sm">
            {connected ? (
              <><IconWifi size={16} className="text-green-500" /><span className="text-green-600">Live</span></>
            ) : (
              <><IconWifiOff size={16} className="text-muted-foreground" /><span className="text-muted-foreground">Disconnected</span></>
            )}
          </div>

          <Button
            variant={paused ? 'default' : 'outline'}
            size="sm"
            className="h-8 gap-1.5"
            onClick={togglePause}
          >
            {paused ? '▶ Resume' : '⏸ Pause'}
            {paused && pendingCount > 0 && (
              <span className="rounded-full bg-primary-foreground/20 px-1.5 py-0.5 text-[10px] font-bold">
                +{pendingCount}
              </span>
            )}
          </Button>

          <Button variant="outline" size="sm" className="h-8"
            onClick={() => exportCSV(filtered)}>
            Export CSV
          </Button>
        </div>
      </div>

      {/* Row 2: filters — pod search leftmost */}
      <div className="mb-4 flex items-center gap-2">
        <Input
          placeholder="Search pod name..."
          value={podSearch}
          onChange={(e) => setPodSearch(e.target.value)}
          className="h-8 w-56 text-sm"
        />
        <ScopeFilter
          value={namespaceFilter}
          onChange={setNamespaceFilter}
          namespaces={namespaces}
          includeCluster={false}
        />
        <FilterPopover sections={[
          {
            label: 'Severity',
            value: severities,
            onChange: setSeverities,
            options: [
              { key: 'warning', label: 'Warning' },
              { key: 'critical', label: 'Critical' },
            ],
          },
          {
            label: 'Rule',
            value: ruleTypes,
            onChange: setRuleTypes,
            options: [
              { key: 'Process', label: 'Process' },
              { key: 'File', label: 'File' },
              { key: 'Network', label: 'Network' },
              { key: 'Kernel', label: 'Kernel' },
              { key: 'Protection lost', label: 'Protection lost' },
              { key: 'Rollout blocked', label: 'Rollout blocked' },
            ],
          },
        ]} />
      </div>

      {error && (
        <div className="mb-4 flex items-center gap-3 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3">
          <span className="text-sm text-destructive">{error}</span>
          <Button size="sm" variant="outline" className="ml-auto" onClick={reconnect}>
            Reconnect
          </Button>
        </div>
      )}

      <Card className="overflow-x-hidden">
        <div className="flex items-center gap-6 border-b px-5 py-3 text-sm">
          <span className="text-muted-foreground">
            {filtered.length} events{isFiltered ? ' (filtered)' : ''}
          </span>
          <div className="flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-amber-400" />
            <span className="text-amber-700">{warningCount} warning</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-destructive" />
            <span className="text-destructive">{criticalCount} critical</span>
          </div>
          <LostEvents list="security" />
        </div>

        <CardContent className="p-0">
          {rows.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-3 py-16 text-muted-foreground">
              <IconActivity size={40} strokeWidth={1.5} />
              <p className="text-base">
                {connected
                  ? podSearch ? `No events for pod "${podSearch}"` : 'Waiting for events...'
                  : 'Not connected'}
              </p>
              <p className="text-sm">Events will appear here as Tetragon detects runtime activity</p>
            </div>
          ) : (
            <Table className="table-fixed">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8" />
                  <TableHead className="w-24">Severity</TableHead>
                  <TableHead className="w-40">Rule / Detail</TableHead>
                  <TableHead className="w-28">Namespace</TableHead>
                  <TableHead className="w-52">Pod / Container</TableHead>
                  <TableHead className="w-36">Policy</TableHead>
                  <TableHead className="w-24">Time</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((row) => {
                  if ('gap' in row) {
                    const key = unrecordedLabel(row.gap)
                    const label = unrecordedLabel(row.gap, expanded.has(key))
                    return (
                      <TableRow key={key} className="hover:bg-transparent">
                        <TableCell
                          colSpan={7}
                          className="h-10 p-0 text-[13px] text-muted-foreground"
                          style={{ background: 'repeating-linear-gradient(135deg, #fafafa 0 8px, #f3f3f3 8px 16px)' }}
                        >
                          {/* In the middle of what is visible, as the detail
                              of an event is: the table scrolls sideways on a
                              narrow window. */}
                          <div className="sticky left-0 w-[100cqw] px-4 text-center whitespace-normal">
                            {row.gap.nodes.length > 3
                              ? <button type="button" onClick={() => toggle(key)}>{label}</button>
                              : label}
                          </div>
                        </TableCell>
                      </TableRow>
                    )
                  }
                  const e = row.event
                  const key = eventKey(e)
                  if (isLost(e) || isRollout(e)) {
                    const losses = isLost(e) ? lossesOf(e, standing) : []
                    const w = workloadOf(e)
                    // Several: the count stands with the pods, where it is not cut.
                    const name = e.lost?.count ? '' : w.name
                    const rollout = isRollout(e)
                      ? blocked.get(rolloutKey(e.rollout?.policyNamespace, e.policyName, e.namespace, w.kind, w.name, e.rollout?.version)) ?? e.rollout
                      : undefined
                    return (
                      <React.Fragment key={key}>
                        <TableRow
                          className={`cursor-pointer ${e.severity === 'critical' ? 'bg-destructive/5 hover:bg-destructive/10' : 'hover:bg-muted/50'}`}
                          onClick={() => toggle(key)}
                        >
                          <TableCell className="py-2 pl-3 pr-0">
                            {expanded.has(key)
                              ? <IconChevronDown size={14} className="text-muted-foreground" />
                              : <IconChevronRight size={14} className="text-muted-foreground" />}
                          </TableCell>
                          <TableCell>
                            <SeverityBadge severity={e.severity} />
                          </TableCell>
                          <TableCell className="overflow-hidden">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <RuleTypeBadge fn={e.function ?? ''} />
                              {name && <span className="font-mono text-sm font-medium truncate" title={name}>{name}</span>}
                            </div>
                          </TableCell>
                          <TableCell className="text-sm truncate" title={e.namespace}>{e.namespace || '—'}</TableCell>
                          <TableCell className="text-sm">{rollout ? pods(rollout.restarting) : `${e.lost?.count ? `${e.lost.count} workloads, ` : ''}${podsOf(e, losses)}`}</TableCell>
                          <TableCell className="max-w-[180px]">
                            {e.policyName
                              ? <Badge variant="outline" className="font-mono text-xs max-w-full truncate block" title={e.policyName}>{e.policyName}</Badge>
                              : '—'}
                          </TableCell>
                          <TableCell>
                            <RelativeTime iso={e.time} />
                          </TableCell>
                        </TableRow>
                        {expanded.has(key) && (isRollout(e)
                          ? <RolloutDetailRow e={e} r={rollout} />
                          : <LostDetailRow e={e} losses={losses} onDismissed={readStanding} />)}
                      </React.Fragment>
                    )
                  }
                  return (
                  <React.Fragment key={key}>
                    <TableRow
                      className={`cursor-pointer ${e.severity === 'critical' ? 'bg-destructive/5 hover:bg-destructive/10' : 'hover:bg-muted/50'}`}
                      onClick={() => toggle(key)}
                    >
                      <TableCell className="py-2 pl-3 pr-0">
                        {expanded.has(key)
                          ? <IconChevronDown size={14} className="text-muted-foreground" />
                          : <IconChevronRight size={14} className="text-muted-foreground" />}
                      </TableCell>
                      <TableCell>
                        <SeverityBadge severity={e.severity} />
                      </TableCell>
                      <TableCell className="overflow-hidden">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <RuleTypeBadge fn={e.function ?? ''} />
                          <span className="font-mono text-sm font-medium truncate" title={e.binary ?? ''}>
                            {e.binary ? e.binary.split('/').pop() : '—'}
                          </span>
                        </div>
                        {e.filePath && (
                          <p className="truncate font-mono text-xs text-muted-foreground" title={e.filePath}>
                            {e.filePath}
                          </p>
                        )}
                        {e.netDest && (
                          <p className="truncate font-mono text-xs text-muted-foreground"
                            title={e.function === 'inet_csk_accept' ? `← ${e.netDest}` : `→ ${e.netDest}`}>
                            {e.function === 'inet_csk_accept' ? '←' : '→'} {e.netDest}
                          </p>
                        )}
                      </TableCell>
                      <TableCell className="text-sm truncate" title={e.namespace}>{e.namespace || '—'}</TableCell>
                      <TableCell className="text-sm">
                        <div className="truncate" title={e.pod + (e.container ? ' / ' + e.container : '')}>
                          {isQuarantined(e) && (
                            <IconLock size={11} className="mr-1 inline text-red-600" aria-label="Quarantined" />
                          )}
                          {e.pod || '—'}
                          {e.container && (
                            <span className="text-xs text-muted-foreground"> / {e.container}</span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="max-w-[180px]">
                        {e.policyName
                          ? <Badge variant="outline" className="font-mono text-xs max-w-full truncate block" title={e.policyName}>{e.policyName}</Badge>
                          : '—'}
                      </TableCell>
                      <TableCell>
                        <RelativeTime iso={e.time} />
                      </TableCell>
                    </TableRow>
                    {expanded.has(key) && (
                      <DetailRow
                        key={`detail-${key}`}
                        e={e}
                        quarantined={isQuarantined(e)}
                        onChanged={loadQuarantined}
                      />
                    )}
                  </React.Fragment>
                  )
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </>
  )
}
