import { useEffect, useId, useState } from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  securityRetentionApi, type SecurityRetention,
  admissionRetentionApi, type AdmissionRetention,
  topologyRetentionApi, type TopologyRetention,
  auditRetentionApi, type AuditRetention,
} from '../api/client'
import { useAuth } from '../layout/AuthContext'
import { useToast } from '../layout/AppToaster'
import { useSecurityEvents } from '../layout/SecurityEventsProvider'
import { useAdmissionEvents } from '../layout/AdmissionEventsProvider'
import { Field, FormActions, FORM_WIDTH } from '../components/SettingsLayout'
import { changed, same, saveChanged, summary, type Part } from '../utils/retentionSave'

const SECURITY = 'Security Events', ADMISSION = 'Admission Events', TOPOLOGY = 'Network Topology', AUDIT = 'Audit Log'

// A whole number within its range. The range is in the label, the units too.
function NumberField({ label, value, min, max, disabled, onChange }: {
  label: string; value: number; min: number; max: number; disabled: boolean; onChange: (n: number) => void
}) {
  const id = useId()
  return (
    <Field label={label} htmlFor={id}>
      <Input id={id} type="number" min={min} max={max} value={value} disabled={disabled} className="h-8 text-sm"
        onChange={e => onChange(Math.max(min, parseInt(e.target.value) || min))} />
    </Field>
  )
}

// Days, or nothing for ever. What is typed is not corrected: 2 on the way to
// 200 is under the minimum, and the server is the one that refuses.
function DaysOrForever({ label, value, min, disabled, onChange }: {
  label: string; value: number; min: number; disabled: boolean; onChange: (n: number) => void
}) {
  const id = useId()
  return (
    <Field label={label} htmlFor={id}>
      <Input id={id} type="number" min={min} placeholder="Forever" value={value || ''} disabled={disabled} className="h-8 text-sm"
        onChange={e => onChange(Math.max(0, parseInt(e.target.value) || 0))} />
    </Field>
  )
}

// note: what the last Save left open for this card, if anything.
function Section({ title, failed, loading, note, onRetry, children }: {
  title: string; failed: boolean; loading: boolean; note?: string; onRetry: () => void; children: React.ReactNode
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
            <div className="grid grid-cols-3 items-end gap-3">{children}</div>
            {note && <p role="alert" className="text-sm text-destructive">{note}</p>}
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
  const [audit, setAudit] = useState<AuditRetention | null>(null)
  const [saved, setSaved] = useState<{ security: SecurityRetention | null; admission: AdmissionRetention | null; topology: TopologyRetention | null; audit: AuditRetention | null }>({ security: null, admission: null, topology: null, audit: null })
  const [secError, setSecError] = useState(false)
  const [admError, setAdmError] = useState(false)
  const [topoError, setTopoError] = useState(false)
  const [auditError, setAuditError] = useState(false)
  // What the last Save left open. refused: the server answered and did not
  // take the value named here. unconfirmed: nobody answered, neither the save
  // nor the reload after it.
  const [refused, setRefused] = useState<Record<string, { error: string; value: unknown }>>({})
  const [unconfirmed, setUnconfirmed] = useState<Record<string, string>>({})
  const [saving, setSaving] = useState(false)

  // Each card loads on its own, so Retry on one leaves what is typed in the others.
  const loadSecurity = () => { setSecError(false); securityRetentionApi.get().then(v => { setSecurity(v); setSaved(s => ({ ...s, security: v })) }).catch(() => setSecError(true)) }
  const loadAdmission = () => { setAdmError(false); admissionRetentionApi.get().then(v => { setAdmission(v); setSaved(s => ({ ...s, admission: v })) }).catch(() => setAdmError(true)) }
  const loadTopology = () => { setTopoError(false); topologyRetentionApi.get().then(v => { setTopology(v); setSaved(s => ({ ...s, topology: v })) }).catch(() => setTopoError(true)) }
  const loadAudit = () => { setAuditError(false); auditRetentionApi.get().then(v => { setAudit(v); setSaved(s => ({ ...s, audit: v })) }).catch(() => setAuditError(true)) }

  useEffect(() => { loadSecurity(); loadAdmission(); loadTopology(); loadAudit() }, []) // eslint-disable-line react-hooks/exhaustive-deps

  // One Save for the page; see retentionSave.ts for which requests go out and
  // how a failed one is settled.
  const parts: Part[] = [
    { name: SECURITY, value: security, saved: saved.security, set: (v: unknown) => securityRetentionApi.set(v as SecurityRetention), get: securityRetentionApi.get },
    { name: ADMISSION, value: admission, saved: saved.admission, set: (v: unknown) => admissionRetentionApi.set(v as AdmissionRetention), get: admissionRetentionApi.get },
    { name: TOPOLOGY, value: topology, saved: saved.topology, set: (v: unknown) => topologyRetentionApi.set(v as TopologyRetention), get: topologyRetentionApi.get },
    { name: AUDIT, value: audit, saved: saved.audit, set: (v: unknown) => auditRetentionApi.set(v as AuditRetention), get: auditRetentionApi.get },
  ].map(p => ({ ...p, unconfirmed: p.name in unconfirmed }))

  // The fields are closed while this runs: an edit made between a request
  // going out and its answer would be overwritten by the answer.
  const save = async () => {
    setSaving(true)
    const outcomes = await saveChanged(parts)
    const nowRefused = { ...refused }, nowUnconfirmed = { ...unconfirmed }
    for (const o of outcomes) {
      delete nowRefused[o.name]
      delete nowUnconfirmed[o.name]
      if (o.state === 'unknown') { nowUnconfirmed[o.name] = o.error; continue }
      // The server answered: this is what it holds. Saved, the form shows it;
      // not saved, the form keeps what was typed.
      const kept = o.state === 'saved'
      if (!kept) nowRefused[o.name] = { error: o.error, value: parts.find(p => p.name === o.name)?.value }
      if (o.name === SECURITY) {
        const v = o.saved as SecurityRetention
        setSaved(s => ({ ...s, security: v }))
        if (kept) { setSecurity(v); applyRetention(v.maxWarnings, v.maxCriticals) }
      } else if (o.name === ADMISSION) {
        const v = o.saved as AdmissionRetention
        setSaved(s => ({ ...s, admission: v }))
        if (kept) { setAdmission(v); applyAdmissionRetention(v.maxWarnings, v.maxCriticals) }
      } else if (o.name === TOPOLOGY) {
        const v = o.saved as TopologyRetention
        setSaved(s => ({ ...s, topology: v }))
        if (kept) setTopology(v)
      } else {
        const v = o.saved as AuditRetention
        setSaved(s => ({ ...s, audit: v }))
        if (kept) setAudit(v)
      }
    }
    setRefused(nowRefused)
    setUnconfirmed(nowUnconfirmed)
    setSaving(false)
    const result = summary(outcomes)
    if (result.ok) toast.success(result.text)
    else toast.error(result.text)
  }

  // "Not saved" is about the value that was sent: it goes when the field holds
  // something else. "Not confirmed" is about the server, and stays until it answers.
  const note = (p: Part) => {
    if (p.unconfirmed) return `Not confirmed: ${unconfirmed[p.name]}`
    const r = refused[p.name]
    return r && same(r.value, p.value) ? `Not saved: ${r.error}` : undefined
  }
  const locked = !isAdmin || saving

  return (
    <>
      <div className="mb-6">
        <h4 className="text-xl font-semibold">Event Retention</h4>
      </div>

      <div className={`flex flex-col gap-4 ${FORM_WIDTH}`}>
        <Section title={SECURITY} note={note(parts[0])} failed={secError} loading={!security} onRetry={loadSecurity}>
          {security && (<>
            <NumberField label="Keep for (1–90 days)" min={1} max={90} disabled={locked}
              value={security.ttlDays} onChange={ttlDays => setSecurity({ ...security, ttlDays })} />
            <NumberField label="Max warning events (1–5000)" min={1} max={5000} disabled={locked}
              value={security.maxWarnings} onChange={maxWarnings => setSecurity({ ...security, maxWarnings })} />
            <NumberField label="Max critical events (1–2000)" min={1} max={2000} disabled={locked}
              value={security.maxCriticals} onChange={maxCriticals => setSecurity({ ...security, maxCriticals })} />
          </>)}
        </Section>

        <Section title={ADMISSION} note={note(parts[1])} failed={admError} loading={!admission} onRetry={loadAdmission}>
          {admission && (<>
            <NumberField label="Keep for (1–365 days)" min={1} max={365} disabled={locked}
              value={admission.ttlDays} onChange={ttlDays => setAdmission({ ...admission, ttlDays })} />
            <NumberField label="Max warning events (1–5000)" min={1} max={5000} disabled={locked}
              value={admission.maxWarnings} onChange={maxWarnings => setAdmission({ ...admission, maxWarnings })} />
            <NumberField label="Max critical events (1–5000)" min={1} max={5000} disabled={locked}
              value={admission.maxCriticals} onChange={maxCriticals => setAdmission({ ...admission, maxCriticals })} />
          </>)}
        </Section>

        <Section title={TOPOLOGY} note={note(parts[2])} failed={topoError} loading={!topology} onRetry={loadTopology}>
          {topology && (<>
            <NumberField label="Keep for (1–7 days)" min={1} max={7} disabled={locked}
              value={topology.days} onChange={days => setTopology({ days })} />
          </>)}
        </Section>

        <Section title={AUDIT} note={note(parts[3])} failed={auditError} loading={!audit} onRetry={loadAudit}>
          {audit && (
            <DaysOrForever label="Keep for (days, 180 or more)" min={180} disabled={locked}
              value={audit.days} onChange={days => setAudit({ days })} />
          )}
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
