import { useEffect, useRef, useState } from 'react'
import { IconLoader2, IconRefresh } from '@tabler/icons-react'
import { ScopeFilter, matchesScopeFilter } from '../components/ScopeFilter'
import { useLocation, useNavigate } from 'react-router-dom'
import { formatTWTime } from '../utils/time'
import {
  Table, TableHeader, TableBody, TableRow, TableHead, TableCell,
} from '@/components/ui/table'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select'
import { Card, CardContent } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Label } from '@/components/ui/label'
import { NamespaceSelect } from '../components/NamespaceSelect'
import { policyApi, modeApi, namespaceApi, protectionApi } from '../api/client'
import { useToast } from '../layout/AppToaster'
import { useAuth } from '../layout/AuthContext'
import type { PolicyRecord } from '../api/types'

// The list does not wait for Tetragon, which takes seconds to load a policy
// and one policy at a time. After a change, and while a policy's state is not
// known, the page reads again by itself: after each of these waits, less and
// less often, for some five minutes in all.
const READ_AGAIN = [5, 3, 4, 6, 8, 10, 15, 20, 30, 30, 30, 60, 60].map(s => s * 1000)
// While a policy is being changed, which is seconds, every second.
const READ_CHANGING = 1000
// Set all to Monitoring with no answer: asked again this often, for this long.
const STOP_AGAIN = 3000
const STOP_FOR = 10 * 60_000
const changing = (list: PolicyRecord[]) => list.some(p => p.change)

const COUNT_AGAIN = 15_000

const rowKey = (p: Pick<PolicyRecord, 'scope' | 'namespace' | 'name'>) => `${p.scope}-${p.namespace ?? ''}-${p.name}`

// The workloads a policy no longer selects, as its row names them.
const lostNames = (p: PolicyRecord) => (p.lost ?? []).map(l => (p.scope === 'cluster' ? `${l.namespace}/${l.name}` : l.name))
const blockedNames = (p: PolicyRecord) => (p.blocks ?? []).map(b => (p.scope === 'cluster' ? `${b.namespace}/${b.name}` : b.name))
const sameLost = (a: unknown[] | undefined, b: unknown[] | undefined) => JSON.stringify(a ?? []) === JSON.stringify(b ?? [])

const MODE_VARIANT: Record<string, 'destructive' | 'secondary' | 'outline'> = {
  Protect: 'destructive',
  Monitoring: 'secondary',
  Mixed: 'outline',
}

export function PolicyListPage() {
  const navigate = useNavigate()
  const saved = !!(useLocation().state as { saved?: boolean } | null)?.saved
  const { limited, can } = useAuth()
  const isAdmin = can('tracing', 'manage')
  const toast = useToast()
  // The answer that what a policy no longer selects was meant to go.
  const [dismissing, setDismissing] = useState('')
  const dismissLost = async (p: PolicyRecord) => {
    setDismissing(rowKey(p))
    try {
      for (const l of p.lost ?? []) {
        await protectionApi.dismiss({ policy: p.name, policyNamespace: p.namespace, kind: l.kind, name: l.name, namespace: l.namespace })
      }
      toast.success('Warning dismissed')
      setPolicies(prev => prev.map(q => rowKey(q) === rowKey(p) ? { ...q, lost: undefined } : q))
    } catch (err) {
      toast.error(err instanceof Error && err.message ? err.message : 'Failed to dismiss')
    } finally {
      setDismissing('')
    }
  }
  const hasLoaded = useRef(false)
  const [policies, setPolicies] = useState<PolicyRecord[]>([])
  const [loading, setLoading] = useState(!hasLoaded.current)
  const [search, setSearch] = useState('')
  const [nsFilter, setNsFilter] = useState<string[]>([])
  const [deleteTarget, setDeleteTarget] = useState<PolicyRecord | null>(null)
  const [applyTarget, setApplyTarget] = useState<PolicyRecord | null>(null)
  const [pendingModeChange, setPendingModeChange] = useState<{
    policy: PolicyRecord
    mode: 'Monitoring' | 'Protect'
  } | null>(null)

  const [modeModal, setModeModal] = useState(false)
  const [stopping, setStopping] = useState(false)

  // Image Lockdown
  const [lockOpen, setLockOpen] = useState(false)
  const [lockNamespaces, setLockNamespaces] = useState<string[]>([])
  const [lockNs, setLockNs] = useState('')
  const [lockWorkloads, setLockWorkloads] = useState<{ kind: string; name: string }[]>([])
  const [lockWorkload, setLockWorkload] = useState('')
  const [lockMode, setLockMode] = useState<'Monitoring' | 'Protect'>('Monitoring')
  const [locking, setLocking] = useState(false)

  const openLock = () => {
    setLockNs('')
    setLockWorkloads([])
    setLockWorkload('')
    setLockMode('Monitoring')
    setLockOpen(true)
    namespaceApi.list().then(setLockNamespaces).catch(() => setLockNamespaces([]))
  }

  const chooseLockNs = (ns: string) => {
    setLockNs(ns)
    setLockWorkload('')
    setLockWorkloads([])
    policyApi.workloads(ns).then(setLockWorkloads).catch(() => toast.error('Failed to load workloads'))
  }

  const handleLock = async () => {
    const [kind, name] = lockWorkload.split('/')
    setLocking(true)
    try {
      const r = await policyApi.lockToImage(lockNs, kind, name, lockMode)
      toast.success(r.blocksOutside
        ? `${name} locked to its image`
        : `${name} locked to its image. kubectl exec is not stopped for this workload.`)
      setLockOpen(false)
      fetchPolicies(false, true)
    } catch (e) {
      toast.error(e instanceof Error && e.message ? e.message : 'Failed to lock the workload')
    } finally {
      setLocking(false)
    }
  }

  const again = useRef<ReturnType<typeof setTimeout>>(undefined)
  const left = useRef(false)
  // The number of the newest read. An answer to an older one is dropped: it
  // may come after the newer one's, with a list from before a change.
  const reads = useRef(0)

  // A read of the page's own: no skeleton, and nothing said if it fails.
  const readAgain = (n = 0, soon = false) => {
    clearTimeout(again.current)
    if (!soon && n >= READ_AGAIN.length) return
    again.current = setTimeout(async () => {
      const read = ++reads.current
      let list: PolicyRecord[] | undefined
      try {
        list = await policyApi.list()
      } catch { /* the list stays as it is */ }
      if (left.current || read !== reads.current) return
      if (list) setPolicies(list)
      if (list ? changing(list) : soon) readAgain(0, true)
      else if (!list || list.some(p => p.pending)) readAgain(n + 1)
    }, soon ? READ_CHANGING : READ_AGAIN[n])
  }

  const fetchPolicies = async (showSpinner = false, changed = false) => {
    if (showSpinner) setLoading(true)
    const read = ++reads.current
    try {
      const list = await policyApi.list()
      if (read !== reads.current) return
      setPolicies(list)
      hasLoaded.current = true
      if (changing(list)) readAgain(0, true)
      else if (changed || list.some(p => p.pending)) readAgain()
    } catch {
      if (read !== reads.current) return
      toast.error('Failed to load policies')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    left.current = false
    fetchPolicies(!hasLoaded.current, saved)
    return () => {
      left.current = true
      clearTimeout(again.current)
    }
  }, [])

  // Pods come and go by themselves, so their numbers are read again while
  // the page is looked at: every quarter of a minute, and at once when it is
  // come back to. Only the numbers: the server works them out once for
  // everyone, and the reads of the list itself stay what they are.
  const shown = useRef(0)
  useEffect(() => { shown.current = Date.now() }, [policies])
  useEffect(() => {
    let counting = false
    const count = async () => {
      if (document.hidden || counting) return
      counting = true
      const asked = Date.now()
      try {
        const { age, counts } = await policyApi.pods()
        // Counted for the policies as they were before what is on the page
        // was read: one changed since would get the number of its old selector.
        if (left.current || asked - age < shown.current) return
        const now = new Map(counts.map(c => [rowKey(c), c]))
        const changed = (p: PolicyRecord) => {
          const c = now.get(rowKey(p))
          return !!c && (c.pods !== p.pods || !sameLost(c.lost, p.lost) || !sameLost(c.blocks, p.blocks))
        }
        setPolicies(prev => prev.some(changed)
          ? prev.map(p => changed(p) ? { ...p, pods: now.get(rowKey(p))!.pods, lost: now.get(rowKey(p))!.lost, blocks: now.get(rowKey(p))!.blocks } : p)
          : prev)
      } catch (e) {
        // The server says it cannot read the pods: no number is known, as on
        // a list opened now. Any other failure leaves the numbers as they are.
        const refused = e as { response?: { status?: number }; message?: string }
        if (!left.current && refused?.response?.status === 503 && refused.message === 'failed to count pods') {
          setPolicies(prev => prev.some(p => p.pods !== undefined) ? prev.map(p => ({ ...p, pods: undefined })) : prev)
        }
      } finally {
        counting = false
      }
    }
    const timer = setInterval(count, COUNT_AGAIN)
    document.addEventListener('visibilitychange', count)
    window.addEventListener('focus', count)
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange', count)
      window.removeEventListener('focus', count)
    }
  }, [])

  const enforcing = policies.filter(p => p.mode !== 'Monitoring').length

  // The switch is carried out on the server whether or not its answer arrives.
  // When none does (a proxy that cut the request, a connection lost), asking
  // again joins the one under way and is answered when that is done.
  const handleStopEnforcing = async () => {
    setStopping(true)
    for (const until = Date.now() + STOP_FOR; ;) {
      try {
        const { left: kept } = await modeApi.stop()
        if (kept?.length) toast.error(`All policies set to Monitoring. Could not be removed: ${kept.join(', ')}`)
        else toast.success('All policies set to Monitoring')
        break
      } catch (e) {
        const msg = (e as { response?: { data?: { error?: string } } })?.response?.data?.error
        if (!msg && Date.now() < until && !left.current) {
          await new Promise(r => setTimeout(r, STOP_AGAIN))
          continue
        }
        toast.error(msg || 'Failed to set all policies to Monitoring')
        break
      }
    }
    setStopping(false)
    fetchPolicies(false, true)
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    try {
      const res = await policyApi.delete(deleteTarget.name, deleteTarget.namespace)
      // 202: the cluster keeps it, and the list still has it.
      if (res?.status === 202) toast.error(`${deleteTarget.name} is not deleted yet: ${res.data?.held ?? 'the cluster keeps it'}`)
      else toast.success('Policy deleted')
      fetchPolicies(false, true)
    } catch {
      toast.error('Failed to delete policy')
    }
  }

  const handleApply = async () => {
    if (!applyTarget) return
    try {
      await policyApi.applyWithoutBridge(applyTarget.name, applyTarget.namespace)
      toast.success(`${applyTarget.name}: applied`)
    } catch (e) {
      const msg = (e as { response?: { data?: { error?: string } } })?.response?.data?.error
      toast.error(msg || `Failed to apply ${applyTarget.name}`)
    }
    fetchPolicies(false, true)
  }

  const handleModeChange = async (p: PolicyRecord, mode: 'Monitoring' | 'Protect') => {
    try {
      const res = await policyApi.setMode(p.name, p.namespace, mode)
      // 202: started, and the row says how far it is.
      if (res?.status !== 202) toast.success(`${p.name}: mode set to ${mode}`)
      fetchPolicies(false, true)
    } catch (e) {
      const msg = (e as { response?: { data?: { error?: string } } })?.response?.data?.error
      toast.error(msg || `Failed to update mode for ${p.name}`)
      fetchPolicies()
    }
  }

  const namespaces = [...new Set(policies.map(p => p.namespace).filter(Boolean))].sort() as string[]

  const filtered = policies.filter((p) => {
    const matchName = p.name.toLowerCase().includes(search.toLowerCase())
    const matchNs = matchesScopeFilter(p.scope, p.namespace, nsFilter)
    return matchName && matchNs
  })

  return (
    <>
      {/* Page header */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h4 className="text-xl font-semibold">Tracing Policy</h4>
        </div>
      </div>

      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            placeholder="Search by name..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="h-8 w-56 text-sm"
          />
          <ScopeFilter value={nsFilter} onChange={setNsFilter} namespaces={namespaces} />
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" onClick={() => fetchPolicies(true)} disabled={loading}>
            <IconRefresh size={14} className="mr-1.5" />
            Refresh
          </Button>
          {isAdmin && !limited && enforcing > 0 && (
            <Button variant="outline" size="sm" onClick={() => setModeModal(true)} disabled={stopping}>
              {stopping ? 'Setting all to Monitoring…' : 'Set all to Monitoring'}
            </Button>
          )}
          {isAdmin && (
            <>
              <Button size="sm" onClick={() => navigate('/policies/tracing/new')}>+ New Policy</Button>
              <Button size="sm" variant="outline" onClick={() => navigate('/policies/tracing/new?mode=yaml')}>
                + New YAML
              </Button>
              <Button size="sm" variant="outline" onClick={openLock}>
                + Image Lockdown
              </Button>
            </>
          )}
        </div>
      </div>

      <Card>
        <CardContent className="p-0">
          {loading ? (
            <div className="flex flex-col gap-2 p-4">
              {Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)}
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Scope</TableHead>
                  <TableHead>Mode</TableHead>
                  <TableHead>Namespace</TableHead>
                  <TableHead className="text-right">Pods</TableHead>
                  <TableHead>Created By</TableHead>
                  <TableHead>Created Time</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={8} className="py-10 text-center text-muted-foreground">
                      No policies found
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered.map((p) => (
                    <TableRow key={`${p.scope}-${p.namespace ?? ''}-${p.name}`}>
                      <TableCell className="w-full max-w-0 min-w-38 font-medium">
                        <div className="flex items-center gap-2">
                          <span className="truncate" title={p.name}>{p.name}</span>
                          {p.inactive && (
                            <Badge variant="destructive" className="shrink-0" title={p.inactive}>Not active</Badge>
                          )}
                        </div>
                        {!!p.blocks?.length && p.mode !== 'Monitoring' && (
                          <Badge variant="destructive" className="mt-1 h-auto max-w-full whitespace-normal break-words text-left" title={blockedNames(p).join(', ')}>
                            Blocks rollout of {p.blocks.length === 1 ? blockedNames(p)[0] : `${p.blocks.length} workloads`}
                          </Badge>
                        )}
                        {p.notChanged && (
                          <div>
                            {/* A node's name can be long: it wraps, and stays in its column. */}
                            <Badge variant="destructive" className="mt-1 h-auto max-w-full justify-start rounded-xl text-left whitespace-normal">Not changed: {p.notChanged}</Badge>
                          </div>
                        )}
                        {p.canApply && isAdmin && (
                          <Button variant="outline" size="xs" className="mt-1.5" onClick={() => setApplyTarget(p)}>
                            Apply without bridge
                          </Button>
                        )}
                        {p.ownLog && (
                          <Badge variant="destructive" className="mt-1" title="Tetragon writes every event to /var/log/tetragon and this policy records that write, so events never stop and real ones are lost. Exclude /usr/bin/tetragon or that directory.">Records Tetragon's own log</Badge>
                        )}
                        {!!p.lost?.length && (
                          <div className="mt-1 flex flex-wrap items-center gap-1.5">
                            <Badge
                              variant={p.mode === 'Monitoring' ? 'default' : 'destructive'}
                              className={`h-auto max-w-full whitespace-normal break-words text-left ${p.mode === 'Monitoring' ? 'bg-amber-500/15 text-amber-700' : ''}`}
                              title={lostNames(p).join(', ')}
                            >
                              No longer selects {p.lost.length === 1 ? lostNames(p)[0] : `${p.lost.length} workloads`}
                            </Badge>
                            {isAdmin && (
                              <Button variant="outline" size="xs" disabled={dismissing === rowKey(p)} onClick={() => dismissLost(p)}>Dismiss</Button>
                            )}
                          </div>
                        )}
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary">
                          {p.scope}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        {p.change ? (
                          <div className="flex items-center gap-2 whitespace-nowrap">
                            <Badge variant={MODE_VARIANT[p.change.mode ?? ''] ?? 'outline'}>{p.change.mode}</Badge>
                            <IconLoader2 size={14} className="animate-spin text-muted-foreground" />
                            <span className="text-xs text-muted-foreground">{p.change.loaded} / {p.change.of} nodes</span>
                          </div>
                        ) : isAdmin ? (
                          <Select
                            value={p.mode === 'Mixed' ? 'Mixed' : p.mode}
                            onValueChange={(v) =>
                              setPendingModeChange({ policy: p, mode: v as 'Monitoring' | 'Protect' })
                            }
                          >
                            <SelectTrigger className="h-7 w-32 text-xs">
                              <SelectValue>
                                <Badge variant={MODE_VARIANT[p.mode] ?? 'outline'}>
                                  {p.mode}
                                </Badge>
                              </SelectValue>
                            </SelectTrigger>
                            <SelectContent>
                              <SelectGroup>
                                <SelectItem value="Monitoring">Monitoring</SelectItem>
                                {/* The server refuses Protect for a policy with no
                                    conditions: it would kill every process it sees. */}
                                <SelectItem value="Protect" disabled={!!p.unconditional}>
                                  {p.unconditional ? 'Protect (no conditions)' : 'Protect'}
                                </SelectItem>
                              </SelectGroup>
                            </SelectContent>
                          </Select>
                        ) : (
                          <Badge variant={MODE_VARIANT[p.mode] ?? 'outline'}>{p.mode}</Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-muted-foreground">
                        {p.namespace ?? '-'}
                      </TableCell>
                      <TableCell className={`text-right tabular-nums ${p.lost?.length ? 'text-destructive' : p.pods === 0 ? 'text-muted-foreground' : ''}`}>
                        {p.pods}
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs">{p.createdBy}</TableCell>
                      <TableCell className="text-muted-foreground">{formatTWTime(p.createdAt)}</TableCell>
                      <TableCell className="text-right">
                        {isAdmin ? (
                          <div className="flex justify-end gap-2">
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={!!p.change}
                              onClick={() =>
                                navigate(`/policies/tracing/${p.name}/edit?namespace=${p.namespace ?? ''}`)
                              }
                            >
                              {p.imageLock ? 'View' : 'Edit'}
                            </Button>
                            <Button
                              variant="destructive"
                              size="sm"
                              disabled={!!p.change}
                              onClick={() => setDeleteTarget(p)}
                            >
                              Delete
                            </Button>
                          </div>
                        ) : (
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() =>
                              navigate(`/policies/tracing/${p.name}/edit?namespace=${p.namespace ?? ''}`)
                            }
                          >
                            View YAML
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <AlertDialog open={lockOpen} onOpenChange={(open) => { if (!locking) setLockOpen(open) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Image Lockdown</AlertDialogTitle>
          </AlertDialogHeader>
          <div className="flex min-w-0 flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <Label className="text-xs">Namespace</Label>
              <NamespaceSelect value={lockNs} onChange={chooseLockNs} namespaces={lockNamespaces} />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label className="text-xs">Workload</Label>
              <Select value={lockWorkload} onValueChange={setLockWorkload} disabled={!lockNs}>
                <SelectTrigger className="h-9 w-full *:data-[slot=select-value]:block *:data-[slot=select-value]:min-w-0 *:data-[slot=select-value]:truncate">
                  <SelectValue placeholder={lockNs && lockWorkloads.length === 0 ? 'No workloads' : 'Select a workload'} />
                </SelectTrigger>
                <SelectContent className="max-w-[calc(100vw-2rem)]">
                  <SelectGroup>
                    {lockWorkloads.map(w => (
                      <SelectItem key={`${w.kind}/${w.name}`} value={`${w.kind}/${w.name}`}>
                        {w.name} <span className="text-muted-foreground">{w.kind}</span>
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label className="text-xs">Mode</Label>
              <Select value={lockMode} onValueChange={(v) => setLockMode(v as 'Monitoring' | 'Protect')}>
                <SelectTrigger className="h-9 w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="Monitoring">Monitoring</SelectItem>
                    <SelectItem value="Protect">Protect</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
            </div>
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={locking}>Cancel</AlertDialogCancel>
            <Button onClick={handleLock} disabled={!lockWorkload || locking}>
              {locking ? 'Reading the image...' : 'Lock'}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={!!applyTarget} onOpenChange={(open) => { if (!open) setApplyTarget(null) }}>
        <AlertDialogContent className="data-[size=default]:sm:max-w-2xl">
          <AlertDialogHeader>
            <AlertDialogTitle>Apply without bridge?</AlertDialogTitle>
            <AlertDialogDescription>
              {applyTarget?.offer?.by ? `${applyTarget.offer.by}'s change of ` : ''}<strong>{applyTarget?.name}</strong> is
              made at once. Each node stops nothing and records nothing under it for about a second while it loads it again.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {!!applyTarget?.offer?.changes?.length && (
            <div className="max-h-80 overflow-y-auto rounded-md border">
              <Table className="table-fixed">
                <TableHeader>
                  <TableRow>
                    <TableHead className="h-8 w-2/5 text-xs">Field</TableHead>
                    <TableHead className="h-8 text-xs">Before</TableHead>
                    <TableHead className="h-8 text-xs">After</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {applyTarget.offer.changes.map((c) => (
                    <TableRow key={c.path} className="hover:bg-transparent">
                      {[c.path, c.before ?? '—', c.after ?? '—'].map((text, i) => (
                        <TableCell key={i} className="py-1.5 align-top font-mono text-xs break-all whitespace-pre-wrap">{text}</TableCell>
                      ))}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
          {!!applyTarget?.offer?.more && (
            <div className="text-xs text-muted-foreground">{applyTarget.offer.more} more changed fields are not listed.</div>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={handleApply}>Apply without bridge</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Every policy back to Monitoring */}
      <AlertDialog open={modeModal} onOpenChange={setModeModal}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Set all policies to Monitoring?</AlertDialogTitle>
            <AlertDialogDescription>
              {enforcing} polic{enforcing === 1 ? 'y stops' : 'ies stop'} blocking. Violations are still recorded.
              Protect is turned back on one policy at a time.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={handleStopEnforcing}>Set all to Monitoring</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={!!pendingModeChange}
        onOpenChange={(open) => { if (!open) setPendingModeChange(null) }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Change Policy Mode</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div>
                Switch <strong>{pendingModeChange?.policy.name}</strong> to{' '}
                <strong>{pendingModeChange?.mode.toUpperCase()}</strong>?
                {pendingModeChange?.mode === 'Protect' && (
                  <p className="mt-2 text-destructive">
                    ⚠ Protect mode will actively kill violating processes for this policy.
                  </p>
                )}
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant={pendingModeChange?.mode === 'Protect' ? 'destructive' : 'default'}
              onClick={() => {
                if (pendingModeChange) {
                  handleModeChange(pendingModeChange.policy, pendingModeChange.mode)
                }
              }}
            >
              Switch to {pendingModeChange?.mode}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete dialog */}
      <AlertDialog
        open={!!deleteTarget}
        onOpenChange={(open) => { if (!open) setDeleteTarget(null) }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete Policy</AlertDialogTitle>
            <AlertDialogDescription>
              Are you sure you want to delete <strong>{deleteTarget?.name}</strong>?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={handleDelete}>
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
