import { useCallback, useEffect, useState } from 'react'
import { CommaListInput } from '@/components/CommaListInput'
import { useMatch, useNavigate, useParams } from 'react-router-dom'
import { Card, CardHeader, CardContent } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { DeliveryBadge } from '../components/DeliveryBadge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { rsyslogApi, type RsyslogConfig } from '../api/client'
import { useAuth } from '../layout/AuthContext'
import { useToast } from '../layout/AppToaster'


const EMPTY: Omit<RsyslogConfig, 'id'> = {
  name: '', host: '', port: 514, protocol: 'udp',
  facility: 16, // fixed: local0
  eventTypes: ['security', 'admission'], severities: ['warning', 'critical'], namespaces: [], policies: [], enabled: true,
}

function ConfigForm({
  initial, onSave, onCancel, saving,
}: {
  initial: Omit<RsyslogConfig, 'id'>
  onSave: (c: Omit<RsyslogConfig, 'id'>) => void
  onCancel: () => void
  saving: boolean
}) {
  const [form, setForm] = useState(initial)
  const set = <K extends keyof typeof form>(k: K, v: (typeof form)[K]) =>
    setForm(f => ({ ...f, [k]: v }))

  const toggleSeverity = (s: string) =>
    set('severities', form.severities.includes(s)
      ? form.severities.filter(x => x !== s)
      : [...form.severities, s])

  const toggleEventType = (t: string) =>
    set('eventTypes', form.eventTypes.includes(t)
      ? form.eventTypes.filter(x => x !== t)
      : [...form.eventTypes, t])

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-col gap-1">
        <Label className="text-xs">Name <span className="text-destructive">*</span></Label>
        <Input className="h-8 text-sm" value={form.name} onChange={e => set('name', e.target.value)} placeholder="My Syslog" />
      </div>

      <div className="grid grid-cols-3 gap-3">
        <div className="col-span-2 flex flex-col gap-1">
          <Label className="text-xs">Host <span className="text-destructive">*</span></Label>
          <Input className="h-8 text-sm font-mono" value={form.host}
            onChange={e => set('host', e.target.value)} placeholder="192.168.1.1" />
        </div>
        <div className="flex flex-col gap-1">
          <Label className="text-xs">Port</Label>
          <Input className="h-8 text-sm" type="number" min={1} max={65535} value={form.port}
            onChange={e => set('port', parseInt(e.target.value) || 514)} />
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div className="flex flex-col gap-1">
          <Label className="text-xs">Protocol</Label>
          <div className="flex gap-2">
            {(['udp', 'tcp'] as const).map(p => (
              <Button key={p} size="sm" variant={form.protocol === p ? 'default' : 'outline'}
                className="h-7 text-xs uppercase" onClick={() => set('protocol', p)}>{p}</Button>
            ))}
          </div>
        </div>
        <div className="flex flex-col gap-1">
          <Label className="text-xs">Event Type</Label>
          <div className="flex gap-3">
            {(['security', 'admission'] as const).map(t => (
              <label key={t} className="flex items-center gap-1.5 cursor-pointer text-xs">
                <input type="checkbox" className="h-4 w-4 accent-primary cursor-pointer"
                  checked={form.eventTypes.includes(t)} onChange={() => toggleEventType(t)} />
                {t === 'security' ? 'Security' : 'Admission'}
              </label>
            ))}
          </div>
        </div>
        <div className="flex flex-col gap-1">
          <Label className="text-xs">Severity</Label>
          <div className="flex gap-4">
            {(['warning', 'critical'] as const).map(s => (
              <label key={s} className="flex items-center gap-1.5 cursor-pointer text-sm capitalize">
                <input type="checkbox" className="h-4 w-4 accent-primary cursor-pointer"
                  checked={form.severities.includes(s)} onChange={() => toggleSeverity(s)} />
                {s}
              </label>
            ))}
          </div>
        </div>
      </div>

      <div className="flex flex-col gap-1">
        <Label className="text-xs">Namespaces <span className="text-muted-foreground font-normal">(comma-separated, empty = all)</span></Label>
        <CommaListInput className="h-8 text-sm" value={form.namespaces}
          onChange={list => set('namespaces', list)}
          placeholder="default, kube-system" />
      </div>

      <div className="flex flex-col gap-1">
        <Label className="text-xs">Policies <span className="text-muted-foreground font-normal">(comma-separated, empty = all)</span></Label>
        <CommaListInput className="h-8 text-sm" value={form.policies}
          onChange={list => set('policies', list)}
          placeholder="monitor-all-exec, monitor-all-file" />
      </div>

      <div className="flex justify-end gap-2 pt-1">
        <Button variant="outline" size="sm" onClick={onCancel} disabled={saving}>Cancel</Button>
        <Button size="sm" onClick={() => onSave(form)}
          disabled={saving || !form.name.trim() || !form.host.trim() || form.eventTypes.length === 0 || form.severities.length === 0}>
          {saving ? 'Saving...' : 'Save'}
        </Button>
      </div>
    </div>
  )
}

export function RsyslogPage() {
  const { can } = useAuth()
  const isAdmin = can('notifications', 'manage')
  const toast = useToast()

  const navigate = useNavigate()
  // Which screen is up lives in the URL: the list, /new, or /:id/edit. Back
  // returns to the list, F5 stays on the form, and an edit has an address.
  const isNew = !!useMatch('/security/rsyslog/new')
  const { id: editId } = useParams<{ id: string }>()
  const [configs, setConfigs] = useState<RsyslogConfig[]>([])
  const [loaded, setLoaded] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<RsyslogConfig | null>(null)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      setConfigs(await rsyslogApi.list())
      setLoaded(true)
    } catch { }
  }, [])

  useEffect(() => { load() }, [load])

  // A deep link may name a config that no longer exists; once the list has
  // loaded, an unresolvable id goes back.
  const editTarget = editId ? configs.find(c => c.id === editId) ?? null : null
  useEffect(() => {
    if (editId && loaded && !editTarget) {
      toast.error('That syslog config no longer exists.')
      navigate('/security/rsyslog', { replace: true })
    }
  }, [editId, loaded, editTarget, navigate, toast])

  const handleCreate = async (form: Omit<RsyslogConfig, 'id'>) => {
    setSaving(true)
    try {
      await rsyslogApi.create(form)
      toast.success('Syslog config created.')
      load()
      navigate('/security/rsyslog')
    } catch (e) { toast.error(e instanceof Error && e.message ? e.message : 'Failed to create syslog config') }
    finally { setSaving(false) }
  }

  const handleUpdate = async (form: Omit<RsyslogConfig, 'id'>) => {
    if (!editTarget) return
    setSaving(true)
    try {
      await rsyslogApi.update(editTarget.id, { ...form, id: editTarget.id })
      toast.success('Syslog config updated.')
      load()
      navigate('/security/rsyslog')
    } catch (e) { toast.error(e instanceof Error && e.message ? e.message : 'Failed to update syslog config') }
    finally { setSaving(false) }
  }

  const handleToggle = async (cfg: RsyslogConfig) => {
    try {
      await rsyslogApi.update(cfg.id, { ...cfg, enabled: !cfg.enabled })
      load()
    } catch (e) { toast.error(e instanceof Error && e.message ? e.message : 'Failed to toggle config') }
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    try {
      await rsyslogApi.delete(deleteTarget.id)
      toast.success('Syslog config deleted.')
      setDeleteTarget(null); load()
    } catch { toast.error('Failed to delete syslog config') }
  }

  const handleTest = async (cfg: RsyslogConfig) => {
    setTesting(cfg.id)
    try {
      const { message } = await rsyslogApi.test({ host: cfg.host, port: cfg.port, protocol: cfg.protocol, facility: cfg.facility })
      toast.success(message)
    } catch (e: unknown) {
      const msg =
        (e as { response?: { data?: string } })?.response?.data?.trim() ||
        (e instanceof Error ? e.message : 'Connection failed')
      toast.error(msg)
    } finally { setTesting(null) }
  }

  // Creating and editing are routes of their own; the list comes back on save
  // or cancel.
  if (isAdmin && (isNew || editId)) {
    if (editId && !editTarget) return null
    return (
      <>
        <div className="mb-6">
          <h4 className="text-xl font-semibold">
            {editTarget ? `Edit ${editTarget.name}` : 'New Syslog Config'}
          </h4>
        </div>
        <Card className="max-w-2xl">
          <CardContent className="pt-4">
            <ConfigForm
              key={editTarget?.id ?? 'new'}
              initial={editTarget ?? EMPTY}
              onSave={editTarget ? handleUpdate : handleCreate}
              onCancel={() => navigate('/security/rsyslog')}
              saving={saving}
            />
          </CardContent>
        </Card>
      </>
    )
  }

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="text-xl font-semibold">Syslog</h4>
        </div>
        {isAdmin && (
          <Button onClick={() => navigate('/security/rsyslog/new')}>+ New Config</Button>
        )}
      </div>

      {configs.length === 0 && (
        <p className="py-10 text-center text-sm text-muted-foreground">No syslog configs configured.</p>
      )}

      <div className="flex flex-col gap-3">
        {configs.map(cfg => (
          <Card key={cfg.id} className={cfg.enabled ? '' : 'opacity-60'}>
            <CardHeader className="border-b pb-3">
              <div className="flex items-center gap-2 min-w-0">
                <span className="font-medium text-sm">{cfg.name}</span>
                <Badge variant={cfg.enabled ? 'default' : 'secondary'} className="text-[10px]">
                  {cfg.enabled ? 'Enabled' : 'Disabled'}
                </Badge>
                <DeliveryBadge delivery={cfg.delivery} />
                <Badge variant="outline" className="text-[10px] uppercase">{cfg.protocol}</Badge>
                {cfg.severities.map(s => (
                  <Badge key={s} variant={s === 'critical' ? 'destructive' : 'outline'} className="text-[10px] capitalize">{s}</Badge>
                ))}
              </div>
              {isAdmin && (
                <div className="ml-auto flex items-center gap-2 shrink-0">
                  <Button variant="ghost" size="sm" className="h-7 text-xs"
                    onClick={() => handleTest(cfg)} disabled={testing === cfg.id}>
                    {testing === cfg.id ? 'Sending...' : 'Test'}
                  </Button>
                  <Button variant="ghost" size="sm" className="h-7 text-xs"
                    onClick={() => navigate(`/security/rsyslog/${cfg.id}/edit`)}>Edit</Button>
                  <Button variant="ghost" size="sm" className="h-7 text-xs"
                    onClick={() => handleToggle(cfg)}>
                    {cfg.enabled ? 'Disable' : 'Enable'}
                  </Button>
                  <Button variant="ghost" size="sm" className="h-7 text-xs text-destructive hover:text-destructive"
                    onClick={() => setDeleteTarget(cfg)}>Delete</Button>
                </div>
              )}
            </CardHeader>
            <CardContent className="pt-3 text-xs text-muted-foreground flex flex-col gap-1">
              <p className="font-mono">{cfg.host}:{cfg.port}</p>
              <div className="flex gap-4">
                <span>Namespaces: {cfg.namespaces.length ? cfg.namespaces.join(', ') : 'all'}</span>
                <span>Policies: {cfg.policies.length ? cfg.policies.join(', ') : 'all'}</span>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <AlertDialog open={!!deleteTarget} onOpenChange={open => !open && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete Syslog Config</AlertDialogTitle>
            <AlertDialogDescription>
              Are you sure you want to delete <strong>{deleteTarget?.name}</strong>?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={handleDelete}>Delete</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
