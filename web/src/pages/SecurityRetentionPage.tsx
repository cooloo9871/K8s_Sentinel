import { useEffect, useState } from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  securityRetentionApi, type SecurityRetention,
  admissionRetentionApi, type AdmissionRetention,
  topologyRetentionApi, type TopologyRetention,
} from '../api/client'
import { useAuth } from '../layout/AuthContext'
import { useToast } from '../layout/AppToaster'
import { useSecurityEvents } from '../layout/SecurityEventsProvider'
import { useAdmissionEvents } from '../layout/AdmissionEventsProvider'
import { Field, FormActions, FORM_WIDTH } from '../components/SettingsLayout'

// A whole number within its range. The range is in the label, the units too.
function NumberField({ label, value, min, max, disabled, onChange }: {
  label: string; value: number; min: number; max: number; disabled: boolean; onChange: (n: number) => void
}) {
  return (
    <Field label={label}>
      <Input type="number" min={min} max={max} value={value} disabled={disabled} className="h-8 text-sm"
        onChange={e => onChange(Math.max(min, parseInt(e.target.value) || min))} />
    </Field>
  )
}

function Section({ title, failed, loading, onRetry, children }: {
  title: string; failed: boolean; loading: boolean; onRetry: () => void; children: React.ReactNode
}) {
  return (
    <Card>
      <CardHeader className="border-b pb-3">
        <CardTitle className="text-sm font-medium">{title}</CardTitle>
      </CardHeader>
      <CardContent className="pt-4">
        {failed ? (
          <div className="flex flex-col gap-3">
            <p className="text-sm text-destructive">Failed to load retention settings.</p>
            <Button size="sm" variant="outline" className="w-fit" onClick={onRetry}>Retry</Button>
          </div>
        ) : loading ? (
          <div className="text-sm text-muted-foreground">Loading…</div>
        ) : (
          <div className="grid grid-cols-3 gap-3">{children}</div>
        )}
      </CardContent>
    </Card>
  )
}

export function SecurityRetentionPage() {
  const { can } = useAuth()
  const isAdmin = can('system', 'manage')
  const toast = useToast()
  const { applyRetention } = useSecurityEvents()
  const { applyRetention: applyAdmissionRetention } = useAdmissionEvents()

  const [security, setSecurity] = useState<SecurityRetention | null>(null)
  const [admission, setAdmission] = useState<AdmissionRetention | null>(null)
  const [topology, setTopology] = useState<TopologyRetention | null>(null)
  const [secError, setSecError] = useState(false)
  const [admError, setAdmError] = useState(false)
  const [topoError, setTopoError] = useState(false)
  const [saving, setSaving] = useState(false)

  const fetchAll = () => {
    setSecError(false); setAdmError(false); setTopoError(false)
    securityRetentionApi.get().then(setSecurity).catch(() => setSecError(true))
    admissionRetentionApi.get().then(setAdmission).catch(() => setAdmError(true))
    topologyRetentionApi.get().then(setTopology).catch(() => setTopoError(true))
  }

  useEffect(() => { fetchAll() }, []) // eslint-disable-line react-hooks/exhaustive-deps

  // One Save for the page. Each kind is its own request, so one can be refused
  // while the others are kept; the refusal names which.
  const save = async () => {
    setSaving(true)
    const failed: string[] = []
    const attempt = async (name: string, run: () => Promise<void>) => {
      try { await run() } catch (e) { failed.push(e instanceof Error && e.message ? `${name}: ${e.message}` : name) }
    }
    await Promise.all([
      security && attempt('Security Events', async () => {
        const updated = await securityRetentionApi.set(security)
        setSecurity(updated); applyRetention(updated.maxWarnings, updated.maxCriticals)
      }),
      admission && attempt('Admission Events', async () => {
        const updated = await admissionRetentionApi.set(admission)
        setAdmission(updated); applyAdmissionRetention(updated.maxEvents, updated.ttlDays)
      }),
      topology && attempt('Network Topology', async () => { setTopology(await topologyRetentionApi.set(topology)) }),
    ])
    setSaving(false)
    if (failed.length) toast.error(`Failed to update retention. ${failed.join('; ')}`)
    else toast.success('Retention updated.')
  }

  return (
    <>
      <div className="mb-6">
        <h4 className="text-xl font-semibold">Event Retention</h4>
      </div>

      <div className={`flex flex-col gap-4 ${FORM_WIDTH}`}>
        <Section title="Security Events" failed={secError} loading={!security} onRetry={fetchAll}>
          {security && (<>
            <NumberField label="Keep for (1–90 days)" min={1} max={90} disabled={!isAdmin}
              value={security.ttlDays} onChange={ttlDays => setSecurity({ ...security, ttlDays })} />
            <NumberField label="Max warning events (1–5000)" min={1} max={5000} disabled={!isAdmin}
              value={security.maxWarnings} onChange={maxWarnings => setSecurity({ ...security, maxWarnings })} />
            <NumberField label="Max critical events (1–2000)" min={1} max={2000} disabled={!isAdmin}
              value={security.maxCriticals} onChange={maxCriticals => setSecurity({ ...security, maxCriticals })} />
          </>)}
        </Section>

        <Section title="Admission Events" failed={admError} loading={!admission} onRetry={fetchAll}>
          {admission && (<>
            <NumberField label="Keep for (1–365 days)" min={1} max={365} disabled={!isAdmin}
              value={admission.ttlDays} onChange={ttlDays => setAdmission({ ...admission, ttlDays })} />
            <NumberField label="Max events (1–5000)" min={1} max={5000} disabled={!isAdmin}
              value={admission.maxEvents} onChange={maxEvents => setAdmission({ ...admission, maxEvents })} />
          </>)}
        </Section>

        <Section title="Network Topology" failed={topoError} loading={!topology} onRetry={fetchAll}>
          {topology && (<>
            <NumberField label="Keep for (1–7 days)" min={1} max={7} disabled={!isAdmin}
              value={topology.days} onChange={days => setTopology({ days })} />
          </>)}
        </Section>

        {isAdmin && (
          <FormActions>
            <Button size="sm" onClick={save} disabled={saving}>{saving ? 'Saving…' : 'Save'}</Button>
          </FormActions>
        )}
      </div>
    </>
  )
}
