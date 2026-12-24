import { useCallback, useEffect, useState } from 'react'
import { useMatch, useNavigate, useParams } from 'react-router-dom'
import { Card, CardContent } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { EventFilterFields, CELL_WRAP, Field, FormActions, FORM_WIDTH, RowAction, RowActions, SeverityBadges, StatusBadges } from '../components/SettingsLayout'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { rsyslogApi, type RsyslogConfig } from '../api/client'
import { useAuth } from '../layout/AuthContext'
import { useToast } from '../layout/AppToaster'
import { formatTWTime } from '../utils/time'


const EMPTY: Omit<RsyslogConfig, 'id'> = {
  name: '', host: '', port: 514, protocol: 'udp',
  facility: 16, // fixed: local0
  eventTypes: ['security', 'admission'], severities: ['warning', 'critical'], namespaces: [], policies: [], enabled: true,
}

const EVENT_TYPES: Record<string, string> = { security: 'Security Events', admission: 'Admission Events', audit: 'Audit Log' }

function ConfigForm({
  initial, onSave, onCancel, saving,
}: {
  initial: Omit<RsyslogConfig, 'id'>
  onSave: (c: Omit<RsyslogConfig, 'id'>) => void
  onCancel: () => void
  saving: boolean
}) {
  const [form, setForm] = useState(initial)
  const set = (patch: Partial<typeof form>) => setForm(f => ({ ...f, ...patch }))
  // The Audit Log has no severity: one is needed only for the events.
  const eventsChosen = form.eventTypes.some(t => t !== 'audit')

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-4 gap-3">
        <Field label="Name" required className="col-span-2">
          <Input className="h-8 text-sm" value={form.name} onChange={e => set({ name: e.target.value })} />
        </Field>
        <Field label="Host" required className="col-span-2 col-start-1">
          <Input className="h-8 font-mono text-sm" value={form.host} onChange={e => set({ host: e.target.value })} />
        </Field>
        <Field label="Port">
          <Input className="h-8 text-sm" type="number" min={1} max={65535} value={form.port}
            onChange={e => set({ port: parseInt(e.target.value) || 514 })} />
        </Field>
        <Field label="Protocol">
          <div className="flex gap-2">
            {(['udp', 'tcp'] as const).map(p => (
              <Button key={p} size="sm" variant={form.protocol === p ? 'default' : 'outline'}
                className="uppercase" onClick={() => set({ protocol: p })}>{p}</Button>
            ))}
          </div>
        </Field>
        <EventFilterFields audit value={form} onChange={set} />
      </div>
      <FormActions>
        <Button variant="outline" size="sm" onClick={onCancel} disabled={saving}>Cancel</Button>
        <Button size="sm" onClick={() => onSave(form)}
          disabled={saving || !form.name.trim() || !form.host.trim() || form.eventTypes.length === 0 || (eventsChosen && form.severities.length === 0)}>
          {saving ? 'Saving…' : 'Save'}
        </Button>
      </FormActions>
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
        <Card className={FORM_WIDTH}>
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

      {configs.length === 0 ? (
        <p className="py-10 text-center text-sm text-muted-foreground">No syslog configs.</p>
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Host</TableHead>
                  <TableHead>Event type</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Namespaces</TableHead>
                  <TableHead>Policies</TableHead>
                  <TableHead>Status</TableHead>
                  {isAdmin && <TableHead className="text-right">Actions</TableHead>}
                </TableRow>
              </TableHeader>
              <TableBody>
                {configs.map(cfg => {
                  // The Audit Log is sent whole: the three columns are for events.
                  const events = cfg.eventTypes.some(t => t !== 'audit')
                  const list = (names?: string[]) => !events ? '' : names?.length ? names.join(', ') : 'All'
                  return (
                  <TableRow key={cfg.id} className={cfg.enabled ? '' : 'opacity-60'}>
                    <TableCell className={`font-medium ${CELL_WRAP}`}>{cfg.name}</TableCell>
                    <TableCell className={`font-mono text-xs text-muted-foreground ${CELL_WRAP}`}>
                      {cfg.host}:{cfg.port}
                      <Badge variant="outline" className="ml-2 font-sans text-[10px] uppercase">{cfg.protocol}</Badge>
                    </TableCell>
                    <TableCell className={`text-muted-foreground ${CELL_WRAP}`}>{cfg.eventTypes.map(t => EVENT_TYPES[t] ?? t).join(', ')}</TableCell>
                    <TableCell><SeverityBadges severities={events ? cfg.severities ?? [] : []} /></TableCell>
                    <TableCell className={`text-muted-foreground ${CELL_WRAP}`}>{list(cfg.namespaces)}</TableCell>
                    <TableCell className={`text-muted-foreground ${CELL_WRAP}`}>{list(cfg.policies)}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1">
                        <StatusBadges enabled={cfg.enabled} delivery={cfg.delivery} />
                        {cfg.auditLog && (
                          <Badge variant="destructive" className="text-[10px]" title={cfg.auditLog.error}>
                            Audit Log behind since {formatTWTime(cfg.auditLog.behindSince)}
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                    {isAdmin && (
                      <TableCell className="text-right">
                        <RowActions>
                          <RowAction onClick={() => handleTest(cfg)} disabled={testing === cfg.id}>
                            {testing === cfg.id ? 'Sending…' : 'Test'}
                          </RowAction>
                          <RowAction onClick={() => navigate(`/security/rsyslog/${cfg.id}/edit`)}>Edit</RowAction>
                          <RowAction onClick={() => handleToggle(cfg)}>{cfg.enabled ? 'Disable' : 'Enable'}</RowAction>
                          <RowAction destructive onClick={() => setDeleteTarget(cfg)}>Delete</RowAction>
                        </RowActions>
                      </TableCell>
                    )}
                  </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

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
