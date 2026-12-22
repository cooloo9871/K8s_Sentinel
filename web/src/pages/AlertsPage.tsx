import { useCallback, useEffect, useState } from 'react'
import { useMatch, useNavigate, useParams } from 'react-router-dom'
import { Card, CardContent } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { EventFilterFields, CELL_WRAP, Field, FormActions, FORM_WIDTH, RowAction, RowActions, SeverityBadges, StatusBadges } from '../components/SettingsLayout'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { alertsApi, type AlertRule } from '../api/client'
import { useAuth } from '../layout/AuthContext'
import { useToast } from '../layout/AppToaster'

const EMPTY_RULE: Omit<AlertRule, 'id'> = {
  name: '',
  webhookURL: '',
  eventTypes: ['security', 'admission'],
  severities: ['warning', 'critical'],
  namespaces: [],
  policies: [],
  cooldownMin: 5,
  enabled: true,
}

function RuleForm({
  initial, onSave, onCancel, saving,
}: {
  initial: Omit<AlertRule, 'id'>
  onSave: (r: Omit<AlertRule, 'id'>) => void
  onCancel: () => void
  saving: boolean
}) {
  const [form, setForm] = useState(initial)
  const set = (patch: Partial<typeof form>) => setForm(f => ({ ...f, ...patch }))

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-4 gap-3">
        <Field label="Name" required className="col-span-2">
          <Input className="h-8 text-sm" value={form.name} onChange={e => set({ name: e.target.value })} />
        </Field>
        <Field label="Webhook URL" required className="col-span-4">
          <Input className="h-8 font-mono text-sm" value={form.webhookURL} onChange={e => set({ webhookURL: e.target.value })} />
        </Field>
        <EventFilterFields value={form} onChange={set} />
        <Field label="Cooldown (minutes)">
          <Input className="h-8 text-sm" type="number" min="0" value={form.cooldownMin}
            onChange={e => set({ cooldownMin: parseInt(e.target.value) || 0 })} />
        </Field>
      </div>
      <FormActions>
        <Button variant="outline" size="sm" onClick={onCancel} disabled={saving}>Cancel</Button>
        <Button size="sm" onClick={() => onSave(form)} disabled={saving || !form.name.trim() || !form.webhookURL.trim() || form.eventTypes.length === 0 || form.severities.length === 0}>
          {saving ? 'Saving…' : 'Save'}
        </Button>
      </FormActions>
    </div>
  )
}

export function AlertsPage() {
  const { can } = useAuth()
  const isAdmin = can('notifications', 'manage')
  const toast = useToast()

  const navigate = useNavigate()
  // Which screen is up lives in the URL: the list, /new, or /:id/edit. Back
  // returns to the list, F5 stays on the form, and an edit has an address.
  const isNew = !!useMatch('/security/alerts/new')
  const { id: editId } = useParams<{ id: string }>()
  const [rules, setRules] = useState<AlertRule[]>([])
  const [loaded, setLoaded] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<AlertRule | null>(null)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      setRules(await alertsApi.list())
      setLoaded(true)
    } catch { /* ignore */ }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  // The rule an /:id/edit deep link names may not exist (deleted, or a typo in
  // a pasted URL); once the list has loaded, an unresolvable id goes back.
  const editTarget = editId ? rules.find(r => r.id === editId) ?? null : null
  useEffect(() => {
    if (editId && loaded && !editTarget) {
      toast.error('That alert rule no longer exists.')
      navigate('/security/alerts', { replace: true })
    }
  }, [editId, loaded, editTarget, navigate, toast])

  const handleCreate = async (form: Omit<AlertRule, 'id'>) => {
    setSaving(true)
    try {
      await alertsApi.create(form)
      toast.success('Alert rule created.')
      load()
      navigate('/security/alerts')
    } catch (e) { toast.error(e instanceof Error && e.message ? e.message : 'Failed to create alert rule') }
    finally { setSaving(false) }
  }

  const handleUpdate = async (form: Omit<AlertRule, 'id'>) => {
    if (!editTarget) return
    setSaving(true)
    try {
      await alertsApi.update(editTarget.id, { ...form, id: editTarget.id })
      toast.success('Alert rule updated.')
      load()
      navigate('/security/alerts')
    } catch (e) { toast.error(e instanceof Error && e.message ? e.message : 'Failed to update alert rule') }
    finally { setSaving(false) }
  }

  const handleToggle = async (rule: AlertRule) => {
    try {
      await alertsApi.update(rule.id, { ...rule, enabled: !rule.enabled })
      load()
    } catch (e) { toast.error(e instanceof Error && e.message ? e.message : 'Failed to toggle rule') }
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    try {
      await alertsApi.delete(deleteTarget.id)
      toast.success('Alert rule deleted.')
      setDeleteTarget(null)
      load()
    } catch { toast.error('Failed to delete alert rule') }
  }

  const handleTest = async (rule: AlertRule) => {
    setTesting(rule.id)
    try {
      await alertsApi.test(rule.webhookURL)
      toast.success('Test payload sent successfully.')
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Test failed'
      toast.error(msg)
    } finally { setTesting(null) }
  }

  // Creating and editing are routes of their own; the list comes back on save
  // or cancel.
  if (isAdmin && (isNew || editId)) {
    // A deep-linked edit needs the list before it can show the rule.
    if (editId && !editTarget) return null
    return (
      <>
        <div className="mb-6">
          <h4 className="text-xl font-semibold">
            {editTarget ? `Edit ${editTarget.name}` : 'New Alert Rule'}
          </h4>
        </div>
        <Card className={FORM_WIDTH}>
          <CardContent className="pt-4">
            <RuleForm
              key={editTarget?.id ?? 'new'}
              initial={editTarget ?? EMPTY_RULE}
              onSave={editTarget ? handleUpdate : handleCreate}
              onCancel={() => navigate('/security/alerts')}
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
          <h4 className="text-xl font-semibold">Alerts</h4>
        </div>
        {isAdmin && (
          <Button onClick={() => navigate('/security/alerts/new')}>+ New Rule</Button>
        )}
      </div>

      {rules.length === 0 ? (
        <p className="py-10 text-center text-sm text-muted-foreground">No alert rules.</p>
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Webhook URL</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Namespaces</TableHead>
                  <TableHead>Policies</TableHead>
                  <TableHead>Cooldown</TableHead>
                  <TableHead>Status</TableHead>
                  {isAdmin && <TableHead className="text-right">Actions</TableHead>}
                </TableRow>
              </TableHeader>
              <TableBody>
                {rules.map(rule => (
                  <TableRow key={rule.id} className={rule.enabled ? '' : 'opacity-60'}>
                    <TableCell className={`font-medium ${CELL_WRAP}`}>{rule.name}</TableCell>
                    <TableCell className={`font-mono text-xs text-muted-foreground ${CELL_WRAP}`}>{rule.webhookURL}</TableCell>
                    <TableCell><SeverityBadges severities={rule.severities} /></TableCell>
                    <TableCell className={`text-muted-foreground ${CELL_WRAP}`}>{rule.namespaces.length ? rule.namespaces.join(', ') : 'All'}</TableCell>
                    <TableCell className={`text-muted-foreground ${CELL_WRAP}`}>{rule.policies.length ? rule.policies.join(', ') : 'All'}</TableCell>
                    <TableCell className="text-muted-foreground">{rule.cooldownMin ? `${rule.cooldownMin} min` : 'None'}</TableCell>
                    <TableCell><StatusBadges enabled={rule.enabled} delivery={rule.delivery} /></TableCell>
                    {isAdmin && (
                      <TableCell className="text-right">
                        <RowActions>
                          <RowAction onClick={() => handleTest(rule)} disabled={testing === rule.id}>
                            {testing === rule.id ? 'Sending…' : 'Test'}
                          </RowAction>
                          <RowAction onClick={() => navigate(`/security/alerts/${rule.id}/edit`)}>Edit</RowAction>
                          <RowAction onClick={() => handleToggle(rule)}>{rule.enabled ? 'Disable' : 'Enable'}</RowAction>
                          <RowAction destructive onClick={() => setDeleteTarget(rule)}>Delete</RowAction>
                        </RowActions>
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      <AlertDialog open={!!deleteTarget} onOpenChange={open => !open && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete Alert Rule</AlertDialogTitle>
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
