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
import { changed, saveChanged, summary, type Part } from '../utils/retentionSave'

const SECURITY = 'Security Events', ADMISSION = 'Admission Events', TOPOLOGY = 'Network Topology'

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

function Section({ title, failed, loading, error, onRetry, children }: {
  title: string; failed: boolean; loading: boolean; error?: string; onRetry: () => void; children: React.ReactNode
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
          <div className="flex flex-col gap-3">
            <div className="grid grid-cols-3 gap-3">{children}</div>
            {error && <p role="alert" className="text-sm text-destructive">Not saved: {error}</p>}
          </div>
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

  // For each kind: what the form holds, and what the server last said it holds.
  const [security, setSecurity] = useState<SecurityRetention | null>(null)
  const [admission, setAdmission] = useState<AdmissionRetention | null>(null)
  const [topology, setTopology] = useState<TopologyRetention | null>(null)
  const [saved, setSaved] = useState<{ security: SecurityRetention | null; admission: AdmissionRetention | null; topology: TopologyRetention | null }>({ security: null, admission: null, topology: null })
  const [secError, setSecError] = useState(false)
  const [admError, setAdmError] = useState(false)
  const [topoError, setTopoError] = useState(false)
  const [notSaved, setNotSaved] = useState<Record<string, string>>({})
  const [saving, setSaving] = useState(false)

  const fetchAll = () => {
    setSecError(false); setAdmError(false); setTopoError(false); setNotSaved({})
    securityRetentionApi.get().then(v => { setSecurity(v); setSaved(s => ({ ...s, security: v })) }).catch(() => setSecError(true))
    admissionRetentionApi.get().then(v => { setAdmission(v); setSaved(s => ({ ...s, admission: v })) }).catch(() => setAdmError(true))
    topologyRetentionApi.get().then(v => { setTopology(v); setSaved(s => ({ ...s, topology: v })) }).catch(() => setTopoError(true))
  }

  useEffect(() => { fetchAll() }, []) // eslint-disable-line react-hooks/exhaustive-deps

  // One Save for the page; see retentionSave.ts for which requests go out.
  // What was kept shows what the server returned; what was not keeps what was
  // typed and says so in its own card until it is saved.
  const parts: Part[] = [
    { name: SECURITY, value: security, saved: saved.security, set: v => securityRetentionApi.set(v as SecurityRetention) },
    { name: ADMISSION, value: admission, saved: saved.admission, set: v => admissionRetentionApi.set(v as AdmissionRetention) },
    { name: TOPOLOGY, value: topology, saved: saved.topology, set: v => topologyRetentionApi.set(v as TopologyRetention) },
  ]
  const save = async () => {
    setSaving(true)
    const outcomes = await saveChanged(parts)
    const errors = { ...notSaved }
    for (const o of outcomes) {
      if (!o.ok) { errors[o.name] = o.error; continue }
      delete errors[o.name]
      if (o.name === SECURITY) {
        const v = o.saved as SecurityRetention
        setSecurity(v); setSaved(s => ({ ...s, security: v })); applyRetention(v.maxWarnings, v.maxCriticals)
      } else if (o.name === ADMISSION) {
        const v = o.saved as AdmissionRetention
        setAdmission(v); setSaved(s => ({ ...s, admission: v })); applyAdmissionRetention(v.maxEvents, v.ttlDays)
      } else {
        const v = o.saved as TopologyRetention
        setTopology(v); setSaved(s => ({ ...s, topology: v }))
      }
    }
    setNotSaved(errors)
    setSaving(false)
    const result = summary(outcomes)
    if (result.ok) toast.success(result.text)
    else toast.error(result.text)
  }

  return (
    <>
      <div className="mb-6">
        <h4 className="text-xl font-semibold">Event Retention</h4>
      </div>

      <div className={`flex flex-col gap-4 ${FORM_WIDTH}`}>
        <Section title={SECURITY} error={notSaved[SECURITY]} failed={secError} loading={!security} onRetry={fetchAll}>
          {security && (<>
            <NumberField label="Keep for (1–90 days)" min={1} max={90} disabled={!isAdmin}
              value={security.ttlDays} onChange={ttlDays => setSecurity({ ...security, ttlDays })} />
            <NumberField label="Max warning events (1–5000)" min={1} max={5000} disabled={!isAdmin}
              value={security.maxWarnings} onChange={maxWarnings => setSecurity({ ...security, maxWarnings })} />
            <NumberField label="Max critical events (1–2000)" min={1} max={2000} disabled={!isAdmin}
              value={security.maxCriticals} onChange={maxCriticals => setSecurity({ ...security, maxCriticals })} />
          </>)}
        </Section>

        <Section title={ADMISSION} error={notSaved[ADMISSION]} failed={admError} loading={!admission} onRetry={fetchAll}>
          {admission && (<>
            <NumberField label="Keep for (1–365 days)" min={1} max={365} disabled={!isAdmin}
              value={admission.ttlDays} onChange={ttlDays => setAdmission({ ...admission, ttlDays })} />
            <NumberField label="Max events (1–5000)" min={1} max={5000} disabled={!isAdmin}
              value={admission.maxEvents} onChange={maxEvents => setAdmission({ ...admission, maxEvents })} />
          </>)}
        </Section>

        <Section title={TOPOLOGY} error={notSaved[TOPOLOGY]} failed={topoError} loading={!topology} onRetry={fetchAll}>
          {topology && (<>
            <NumberField label="Keep for (1–7 days)" min={1} max={7} disabled={!isAdmin}
              value={topology.days} onChange={days => setTopology({ days })} />
          </>)}
        </Section>

        {isAdmin && (
          <FormActions>
            <Button size="sm" onClick={save} disabled={saving || !parts.some(changed)}>{saving ? 'Saving…' : 'Save'}</Button>
          </FormActions>
        )}
      </div>
    </>
  )
}
