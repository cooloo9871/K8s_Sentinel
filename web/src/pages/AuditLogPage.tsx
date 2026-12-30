import React, { useCallback, useEffect, useRef, useState } from 'react'
import { Card, CardContent } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table'
import { IconChevronDown, IconChevronRight, IconDownload, IconRefresh } from '@tabler/icons-react'
import { auditApi, directoryBadge, namespaceApi, type AuditChange, type AuditEntry, type AuditList } from '../api/client'
import { FilterPopover } from '../components/FilterPopover'
import { ScopeFilter } from '../components/ScopeFilter'
import { CELL_WRAP } from '../components/SettingsLayout'
import { formatTWTime, parseTWTime } from '../utils/time'
import {
  auditParams, changeValue, entryIP, entryName, formatBytes, lowSpace, noFilter, statusText, type AuditFilter,
} from '../utils/audit'

function StatusBadge({ status }: { status: number }) {
  return (
    <Badge variant={status >= 200 && status < 300 && status !== 207 ? 'secondary' : 'destructive'} className="text-[10px]" title={String(status)}>
      {statusText(status)}
    </Badge>
  )
}

// The range is typed, not picked: a date field of the browser's own is drawn in
// the browser's language.
const RANGE_FORMAT = 'YYYY/MM/DD HH:mm'
const notATime = (text: string) => text.trim() !== '' && isNaN(parseTWTime(text))

const mono = { wordBreak: 'break-all', overflowWrap: 'break-word', whiteSpace: 'pre-wrap' } as const

// One side of a change. A secret is never here to show: only what happened to
// it, beside whatever of it is not secret (the host of a webhook URL).
function Side({ kind, c, side }: { kind?: string; c: AuditChange; side: 'before' | 'after' }) {
  const value = changeValue(kind, c, side)
  return (
    <TableCell className="py-1.5 align-top font-mono text-xs" style={mono}>
      {value ?? (c.secret && side === 'after' ? '' : '—')}
      {c.secret && side === 'after' && (
        <Badge variant="outline" className={`text-[10px] font-sans ${value ? 'ml-2' : ''}`}>secret {c.secret}</Badge>
      )}
    </TableCell>
  )
}

// What an entry changed is not in the list: it is asked for when the row is
// opened. Until it is here, what the row itself knows is shown.
function Detail({ row }: { row: AuditEntry }) {
  const [full, setFull] = useState<AuditEntry | null>(null)
  const [failed, setFailed] = useState('')
  const [open, setOpen] = useState(false)
  useEffect(() => {
    let current = true
    auditApi.get(row.id)
      .then(e => { if (current) setFull(e) })
      .catch((err: Error) => { if (current) setFailed(err.message || 'failed') })
    return () => { current = false }
  }, [row.id])
  const e = full ?? row

  const items: { label: string; value: string }[] = []
  // What the row does not already say.
  if (e.reason) items.push({ label: 'Reason', value: e.reason })
  if (e.count && e.count > 1) items.push({ label: 'Times', value: `${e.count}, until ${formatTWTime(e.until)}` })
  if (e.kind) items.push({ label: 'Kind', value: e.kind })
  if (e.method) items.push({ label: 'Request', value: `${e.method} ${e.path}` })
  if (e.resourceVersion) items.push({ label: 'Resource version', value: e.resourceVersion })
  if (e.bridge) {
    items.push({ label: 'Bridged', value: `${e.bridge.seconds} s` })
    if (e.bridge.nodes?.length) items.push({ label: 'Nodes', value: e.bridge.nodes.join(', ') })
    if (e.bridge.notReady?.length) items.push({ label: 'Not ready', value: e.bridge.notReady.join(', ') })
    if (e.bridge.notConfirmed?.length) items.push({ label: 'Not confirmed', value: e.bridge.notConfirmed.join(', ') })
  }

  const changes = e.changes ?? []
  return (
    <TableRow className="bg-muted/30 hover:bg-muted/30">
      <TableCell colSpan={7} className="py-3 pl-10 pr-6">
        <div className="flex flex-col gap-1 text-xs">
          {items.map(({ label, value }) => (
            <div key={label} className="flex min-w-0 gap-1.5">
              <span className="shrink-0 whitespace-nowrap text-muted-foreground">{label}:</span>
              <span className="min-w-0 flex-1 font-mono" style={mono}>{value}</span>
            </div>
          ))}
        </div>
        {failed && <p className="mt-2 text-xs text-destructive">What it changed could not be loaded: {failed}</p>}
        {changes.length > 0 && (
          <div className="mt-3 rounded-md border bg-background">
            <Table className="table-fixed">
              <TableHeader>
                <TableRow>
                  <TableHead className="h-8 w-2/5 text-xs">Field</TableHead>
                  <TableHead className="h-8 text-xs">Before</TableHead>
                  <TableHead className="h-8 text-xs">After</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {changes.map((c, i) => (
                  <TableRow key={i} className="hover:bg-transparent">
                    <TableCell className="py-1.5 align-top font-mono text-xs" style={mono}>{c.path}</TableCell>
                    <Side kind={e.kind} c={c} side="before" />
                    <Side kind={e.kind} c={c} side="after" />
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
        {!!e.changesOmitted && (
          <p className="mt-2 text-xs text-muted-foreground">{e.changesOmitted} more changed fields are not listed.</p>
        )}
        {e.objects === 'too large' && (
          <p className="mt-2 text-xs text-muted-foreground">The object is larger than 16 KB and was not kept whole.</p>
        )}

        {e.objects === 'not read' && (
          <p className="mt-2 text-xs text-muted-foreground">It was changed, but could not be read afterwards to list the fields.</p>
        )}

        {e.objects === 'kept' && (
          <div className="mt-2">
            <Button variant="ghost" size="sm" className="h-7 px-2 text-xs" aria-expanded={open} onClick={() => setOpen(o => !o)}>
              {open ? <IconChevronDown size={13} className="mr-1" /> : <IconChevronRight size={13} className="mr-1" />}
              Full object
            </Button>
            {open && (
              <div className="mt-1 grid gap-3 md:grid-cols-2">
                {([['Before', e.before], ['After', e.after]] as const).map(([label, text]) => (
                  <div key={label} className="min-w-0">
                    <p className="mb-1 text-xs font-medium text-muted-foreground">{label}</p>
                    <pre className="max-h-96 overflow-auto rounded-md border bg-background p-2 font-mono text-xs">{text || '—'}</pre>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </TableCell>
    </TableRow>
  )
}

export function AuditLogPage() {
  const [list, setList] = useState<AuditList | null>(null)
  const [entries, setEntries] = useState<AuditEntry[]>([])
  const [next, setNext] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [exportError, setExportError] = useState('')
  const [filter, setFilter] = useState<AuditFilter>(noFilter)
  const [namespaces, setNamespaces] = useState<string[]>([])
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  // Only the answer to what was asked last is shown.
  const asked = useRef(0)

  // The newest entries the filter lets through, or with a cursor the ones
  // after those on the page.
  const load = useCallback(async (f: AuditFilter, cursor = '') => {
    const more = cursor !== ''
    const mine = ++asked.current
    setLoading(true)
    try {
      let got: AuditEntry[] = []
      let page: AuditList
      // A page comes back short, even empty, when the server has read far
      // without finding enough: it is asked to go on from where it stopped.
      do {
        const params = auditParams(f)
        if (cursor) params.set('cursor', cursor)
        page = await auditApi.list(params)
        if (mine !== asked.current) return
        got = got.concat(page.entries ?? [])
        cursor = page.next ?? ''
      } while (cursor && got.length === 0)
      setList(page)
      setNext(cursor)
      setEntries(prev => (more ? prev.concat(got) : got))
      setError('')
    } catch (err) {
      if (mine === asked.current) setError((err as Error).message || 'failed')
    } finally {
      if (mine === asked.current) setLoading(false)
    }
  }, [])

  // What is typed is asked for once the typing pauses.
  useEffect(() => {
    const t = setTimeout(() => { setExpanded(new Set()); load(filter) }, 250)
    return () => clearTimeout(t)
  }, [filter, load])
  useEffect(() => { namespaceApi.list().then(setNamespaces).catch(() => { /* the filter offers none */ }) }, [])

  // The server is asked first whether it would start an export, so that a
  // refusal is said here and not saved as the file.
  const exportCSV = async () => {
    const params = auditParams(filter)
    try {
      await auditApi.exportCheck(params)
      setExportError('')
      const a = document.createElement('a')
      a.href = auditApi.exportURL(params)
      a.download = 'audit-log.csv'
      a.click()
    } catch (err) {
      setExportError((err as Error).message || 'The export could not be started.')
    }
  }

  const set = <K extends keyof AuditFilter>(key: K) => (value: AuditFilter[K]) =>
    setFilter(f => ({ ...f, [key]: value }))
  const toggle = (id: string) => setExpanded(prev => {
    const next = new Set(prev)
    if (!next.delete(id)) next.add(id)
    return next
  })
  const options = (values: string[] | undefined) => (values ?? []).map(v => ({ key: v, label: v }))
  const usage = list?.usage
  const filtering = auditParams(filter).toString() !== ''

  return (
    <>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="text-xl font-semibold">Audit Log</h4>
        </div>
        <div className="flex items-center gap-2">
          {usage && usage.total > 0 && (
            <span className="text-xs text-muted-foreground">
              Log {formatBytes(usage.bytes)}, {formatBytes(usage.free)} free of {formatBytes(usage.total)}
            </span>
          )}
          {usage && !usage.blocked && lowSpace(usage) && <Badge variant="destructive" className="text-[10px]">Low space</Badge>}
          {!!usage?.unreadable && (
            <Badge variant="destructive" className="text-[10px]">
              {usage.unreadable} unreadable {usage.unreadable === 1 ? 'line' : 'lines'} skipped
            </Badge>
          )}
          {/* The file is what the filter shows, all of it, written by the server as it reads. */}
          <Button variant="outline" size="sm" onClick={exportCSV}>
            <IconDownload size={14} className="mr-1" /> Export CSV
          </Button>
          <Button variant="outline" size="sm" onClick={() => load(filter)}>
            <IconRefresh size={14} className="mr-1" /> Refresh
          </Button>
        </div>
      </div>

      {exportError && (
        <p role="alert" className="mb-3 rounded-md border border-destructive/50 px-3 py-2 text-sm text-destructive">{exportError}</p>
      )}
      {usage?.ceiling && (
        <p role="alert" className="mb-3 rounded-md border border-destructive/50 px-3 py-2 text-sm text-destructive">
          More has been written to the audit log than it takes in so short a time. Changes are refused for a few minutes, except to quarantine and release a pod, and for an administrator to delete a user or set the role or password of one.
        </p>
      )}
      {usage?.apart && (
        <p role="alert" className="mb-3 rounded-md border border-destructive/50 px-3 py-2 text-sm text-destructive">
          More users have been deleted or given a role or a password than the audit log takes in so short a time. These are refused for a few minutes.
        </p>
      )}
      {usage?.blocked && (
        <p role="alert" className="mb-3 rounded-md border border-destructive/50 px-3 py-2 text-sm text-destructive">
          The audit log cannot be written ({usage.blocked}). Changes are refused until space is freed on Sentinel&apos;s data volume.
        </p>
      )}

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Input
          className="h-8 w-64 text-sm"
          placeholder="Search account, action, name..."
          value={filter.search}
          onChange={e => set('search')(e.target.value)}
        />
        <ScopeFilter
          value={filter.namespaces}
          onChange={set('namespaces')}
          namespaces={namespaces}
          includeCluster={false}
        />
        <FilterPopover label="Account" sections={[
          { label: 'Account', value: filter.users, onChange: set('users'), options: options(list?.accounts) },
        ]} />
        <FilterPopover sections={[
          { label: 'Kind', value: filter.kinds, onChange: set('kinds'), options: options(list?.kinds) },
          { label: 'Action', value: filter.verbs, onChange: set('verbs'), options: options(list?.verbs) },
          {
            label: 'Result', value: filter.results, onChange: set('results'),
            options: [{ key: 'success', label: 'Success' }, { key: 'failed', label: 'Failed' }],
          },
        ]} />
        <div className="flex items-center gap-1.5">
          <Input
            aria-label="From" className="h-8 w-44 text-sm" placeholder={RANGE_FORMAT}
            value={filter.from} aria-invalid={notATime(filter.from)}
            onChange={e => set('from')(e.target.value)}
          />
          <span className="text-muted-foreground">–</span>
          <Input
            aria-label="To" className="h-8 w-44 text-sm" placeholder={RANGE_FORMAT}
            value={filter.to} aria-invalid={notATime(filter.to)}
            onChange={e => set('to')(e.target.value)}
          />
        </div>
      </div>

      {error && <p className="py-3 text-sm text-destructive">The audit log could not be loaded: {error}</p>}

      {!loading && !error && entries.length === 0 && (
        <p className="py-10 text-center text-sm text-muted-foreground">
          {filtering ? 'No entries match the filter.' : 'No actions recorded yet.'}
        </p>
      )}

      {entries.length > 0 && (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8" />
                  <TableHead className="w-44">Time</TableHead>
                  <TableHead className="w-40">User</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Target</TableHead>
                  <TableHead className="w-36">From</TableHead>
                  <TableHead className="w-24">Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {entries.map(e => (
                  <React.Fragment key={e.id}>
                    <TableRow className="cursor-pointer" onClick={() => toggle(e.id)}>
                      <TableCell className="py-2 pl-3 pr-0">
                        <button
                          type="button" aria-label="Details" aria-expanded={expanded.has(e.id)}
                          className="flex rounded-sm text-muted-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          onClick={ev => { ev.stopPropagation(); toggle(e.id) }}
                        >
                          {expanded.has(e.id) ? <IconChevronDown size={14} /> : <IconChevronRight size={14} />}
                        </button>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">{formatTWTime(e.time)}</TableCell>
                      <TableCell className={`text-sm font-medium ${CELL_WRAP}`}>
                        {e.user || '—'}
                        {directoryBadge(e.source) && <Badge variant="outline" className="ml-2 text-[10px]">{directoryBadge(e.source)}</Badge>}
                      </TableCell>
                      <TableCell className="text-sm">
                        {e.action}
                        {!!e.count && e.count > 1 && <Badge variant="outline" className="ml-2 text-[10px]">×{e.count}</Badge>}
                      </TableCell>
                      <TableCell className={`font-mono text-xs ${CELL_WRAP}`}>
                        {e.namespace && <span className="text-muted-foreground">{e.namespace} / </span>}
                        {entryName(e) || '—'}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">{entryIP(e) || '—'}</TableCell>
                      <TableCell><StatusBadge status={e.status} /></TableCell>
                    </TableRow>
                    {expanded.has(e.id) && <Detail row={e} />}
                  </React.Fragment>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {next && (
        <div className="mt-3 flex justify-center">
          <Button variant="outline" size="sm" disabled={loading} onClick={() => load(filter, next)}>Older entries</Button>
        </div>
      )}
    </>
  )
}
