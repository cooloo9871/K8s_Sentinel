import { useEffect, useState } from 'react'
import { useNavigate, useParams, useSearchParams, useLocation } from 'react-router-dom'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { policyApi, namespaceApi } from '../api/client'
import { protectionApi, rolloutApi } from '../api/client'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import type { LostWorkload, RolloutBlocked } from '../api/types'
import { Badge } from '@/components/ui/badge'
import { useToast } from '../layout/AppToaster'
import { useAuth } from '../layout/AuthContext'
import { PolicyForm } from '../components/PolicyForm/PolicyForm'
import { YamlEditor } from '../components/YamlEditor'
import { yamlToForm } from '../utils/yamlToForm'
import type { PolicyFormInput } from '../api/types'

const EMPTY_FORM: PolicyFormInput = {
  name: '',
  namespace: 'default',
  processMode: 'whitelist',
  process: [],
  file: [],
}

// "3 pods", or "1 of 3 pods" when the policy would still select the others.
const podsOf = (w: LostWorkload) =>
  w.notSelected === w.of ? `${w.of} pod${w.of === 1 ? '' : 's'}` : `${w.notSelected} of ${w.of} pods`

export function PolicyEditPage() {
  const { user, can } = useAuth()
  const { name } = useParams<{ name: string }>()
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()
  const location = useLocation()
  const toast = useToast()
  const namespace = searchParams.get('namespace') || undefined
  const isNew = !name
  const isAdmin = can('tracing', 'manage')

  // Pre-fill from Behavior Discovery "Create Policy" navigation.
  // Read prefill once from location.state, then immediately clear the history
  // entry so that navigating back to /new again doesn't re-apply stale data.
  const prefill = (location.state as { prefill?: PolicyFormInput } | null)?.prefill

  // All hooks must be declared before any conditional return (React Rules of Hooks).
  const [namespaces, setNamespaces] = useState<string[]>([])
  const [policyMode, setPolicyMode] = useState<'Monitoring' | 'Protect'>('Monitoring')
  // An account limited to namespaces starts in one of its own: "default" is
  // seldom among them, and would be refused on save.
  const [formValues, setFormValues] = useState<PolicyFormInput>(() => {
    const empty = user?.namespaces?.length ? { ...EMPTY_FORM, namespace: user.namespaces[0] } : EMPTY_FORM
    return isNew && prefill ? { ...empty, ...prefill } : empty
  })
  const [readAt, setReadAt] = useState<string | undefined>()
  const [yamlContent, setYamlContent] = useState('')
  const [yamlValid, setYamlValid] = useState(true)
  // Which editor this page opened in. "+ New YAML" on the list asks for the raw
  // editor; everything else starts on the form. An existing policy the form
  // cannot represent is switched over once that is known, below.
  const [mode, setMode] = useState<'form' | 'yaml'>(
    searchParams.get('mode') === 'yaml' ? 'yaml' : 'form'
  )
  const [loading, setLoading] = useState(false)
  // What the builder refuses in the form as it stands, which Apply would
  // only be refused for as well.
  const [formError, setFormError] = useState('')
  const [pageLoading, setPageLoading] = useState(!isNew)
  // Whether the YAML on screen could open in the form — decides if the header
  // offers the switch.
  const [formCapable, setFormCapable] = useState(false)
  // An image lock's list is written by Sentinel, so it opens to be read.
  const [managed, setManaged] = useState(false)
  // The workloads the save being asked about would stop selecting.
  const [stops, setStops] = useState<LostWorkload[] | null>(null)
  // The rollouts this policy blocks now: what it stopped is what its author
  // has to decide about.
  const [blocked, setBlocked] = useState<RolloutBlocked[]>([])
  const action = policyMode === 'Protect' ? 'Sigkill' : 'Post'

  // Clear the prefill from browser history after consuming it once.
  useEffect(() => {
    if (isNew && prefill) {
      window.history.replaceState(null, '')
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Viewers cannot create new policies — redirect via effect to preserve hook order.
  useEffect(() => {
    if (!isAdmin && isNew) {
      navigate('/policies/tracing', { replace: true })
    }
  }, [isAdmin, isNew, navigate])

  useEffect(() => {
    const work: Promise<void>[] = [namespaceApi.list().then(setNamespaces)]
    if (!isNew && name) {
      work.push(
        policyApi.get(name, namespace).then((r) => {
          setYamlContent(r.rawYaml)
          setReadAt(r.resourceVersion)
          setPolicyMode(r.mode === 'Protect' ? 'Protect' : 'Monitoring')
          setManaged(!!r.imageLock)
          // A manifest applied with kubectl opens as the YAML its author wrote,
          // the same way Admission Policy and Network Policy treat anything not
          // built here — even when the form could show it, a save from the form
          // would rewrite an externally managed file into the builder's shape.
          if (r.createdBy === 'k8s-apply') {
            setMode('yaml')
            // Representable is worth remembering: policies created in Sentinel
            // before the created-by annotation existed also read as k8s-apply,
            // and for those — or a kubectl manifest whose owner accepts the
            // rewrite — the header offers to open the form anyway.
            setFormCapable(yamlToForm(r.rawYaml) !== null)
            return
          }
          // Pre-populate form from existing policy YAML
          const parsed = yamlToForm(r.rawYaml)
          if (parsed) {
            setFormValues(parsed)
          } else {
            // The form cannot represent every policy — a network kprobe, or an
            // execve rule matching everything. Opening as YAML is how a save is
            // kept from writing back only the part the form could show.
            setMode('yaml')
          }
        })
      )
    }
    Promise.all(work).finally(() => setPageLoading(false))
    if (!isNew) {
      rolloutApi.list()
        .then(list => setBlocked(list.filter(b => b.policy === name && (b.policyNamespace ?? '') === (namespace ?? ''))))
        .catch(() => {})
    }
  }, [name, namespace, isNew])

  if (!isAdmin && isNew) return null

  const handleSave = async () => {
    if (mode === 'form') {
      if (!formValues.name.trim()) {
        toast.error('Policy name is required')
        return
      }
      setLoading(true)
      try {
        const payload = { source: 'form' as const, form: formValues, action, resourceVersion: readAt }
        // 202: started, and the list says how far it is.
        const res = isNew ? await policyApi.create(payload) : await policyApi.update(name!, payload, namespace)
        if (res?.status !== 202) toast.success('Policy applied')
        navigate('/policies/tracing', { state: { saved: true } })
      } catch (e) {
        // The builder refuses some forms — no rules, a relative binary path —
        // and says which. The interceptor puts that on the error; reporting a
        // fixed string instead leaves the reason on the floor.
        toast.error(e instanceof Error && e.message ? e.message : 'Failed to apply policy')
      } finally {
        setLoading(false)
      }
    } else {
      // An empty document parses cleanly, so validity alone would let a blank
      // editor be submitted. The other two policy pages guard on content too.
      if (!yamlContent.trim()) {
        toast.error('Write or paste a manifest before saving')
        return
      }
      if (!yamlValid) {
        toast.error('Fix YAML errors before saving')
        return
      }
      setLoading(true)
      try {
        const payload = { source: 'yaml' as const, rawYaml: yamlContent, resourceVersion: readAt }
        const res = isNew ? await policyApi.create(payload) : await policyApi.update(name!, payload, namespace)
        if (res?.status !== 202) toast.success('Policy applied')
        navigate('/policies/tracing', { state: { saved: true } })
      } catch (e) {
        toast.error(e instanceof Error && e.message ? e.message : 'Failed to apply YAML')
      } finally {
        setLoading(false)
      }
    }
  }

  // A save that would make the policy stop selecting a workload it selects
  // now is asked about first. What the server cannot tell is not asked about,
  // and what the save itself refuses, it says.
  const apply = async () => {
    const ready = mode === 'form' ? !!formValues.name.trim() : !!yamlContent.trim() && yamlValid
    if (!isNew && ready) {
      setLoading(true)
      try {
        const found = await protectionApi.check(name!, namespace, mode === 'form'
          ? { source: 'form', form: formValues, action }
          : { source: 'yaml', rawYaml: yamlContent })
        if (found.length > 0) {
          setStops(found)
          return
        }
      } catch { /* the save goes on */ } finally {
        setLoading(false)
      }
    }
    handleSave()
  }

  if (pageLoading) {
    return (
      <div className="flex flex-col gap-4">
        <Skeleton className="h-10 w-64" />
        <Skeleton className="h-[600px] w-full rounded-xl" />
      </div>
    )
  }

  const stopped = blocked.length > 0 && (
    <div className="mb-4 flex flex-col gap-1" data-testid="rollouts-blocked">
      {blocked.map(b => (
        <div key={`${b.namespace}/${b.kind}/${b.name}`} className="flex flex-wrap items-center gap-2">
          <Badge variant="destructive">Blocks rollout of {namespace ? b.name : `${b.namespace}/${b.name}`}</Badge>
          <span className="text-xs text-muted-foreground">Killed in new pods:</span>
          <span className="font-mono text-xs">{b.stopped.map(s => `${s.name} ×${s.count}`).join(', ')}</span>
        </div>
      ))}
    </div>
  )

  // Viewer: read-only YAML view
  if (!isAdmin || managed) {
    return (
      <>
        <div className="mb-6 flex flex-wrap items-start justify-between gap-2">
          <div>
            <h4 className="text-xl font-semibold">View Policy</h4>
            <p className="text-sm text-muted-foreground">{name}</p>
          </div>
          <Button variant="outline" onClick={() => navigate('/policies/tracing')}>
            ← Back
          </Button>
        </div>
        {stopped}
        <YamlEditor initialValue={yamlContent} readOnly />
      </>
    )
  }

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="text-xl font-semibold">
            {isNew ? 'New Policy' : `Edit ${name}`}
          </h4>
        </div>
        <div className="flex items-center gap-3">
          {/* Per-policy mode selector. The form writes it into every rule; a
              manifest carries its own actions, so in the YAML editor it would
              be a control that changes nothing. */}
          {mode === 'form' && <div className="flex items-center gap-2">
            <Label className="text-sm text-muted-foreground">Mode</Label>
            <Select
              value={policyMode}
              onValueChange={(v) => setPolicyMode(v as 'Monitoring' | 'Protect')}
            >
              <SelectTrigger className="h-9 w-36">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="Monitoring">Monitoring</SelectItem>
                  <SelectItem value="Protect">Protect</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>}
          {mode === 'yaml' && formCapable && (
            <Button
              variant="outline"
              onClick={() => {
                // Parse what is on screen now, not what was loaded — the YAML
                // may have been edited. Saving from the form regenerates the
                // manifest in the builder's shape, which is the trade the
                // click accepts.
                const parsed = yamlToForm(yamlContent)
                if (!parsed) {
                  toast.error('The current YAML holds rules the form cannot show. Fix it or save as YAML.')
                  return
                }
                setFormValues(parsed)
                setMode('form')
              }}
            >
              Open in form
            </Button>
          )}
          <Button variant="outline" onClick={() => navigate('/policies/tracing')}>
            Cancel
          </Button>
          <Button onClick={apply} disabled={loading || (mode === 'form' && (!formValues.name.trim() || !!formError))}>
            {loading ? 'Applying...' : 'Apply'}
          </Button>
        </div>
      </div>

      <AlertDialog open={!!stops} onOpenChange={(open) => { if (!open) setStops(null) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Stop selecting {stops?.length === 1 ? stops[0].name : `${stops?.length} workloads`}?
            </AlertDialogTitle>
            <AlertDialogDescription>
              <span className="font-mono text-xs">{namespace ? `${namespace}/` : ''}{name}</span> will no longer select{' '}
              {(stops ?? []).map(w => `${w.kind} ${namespace ? '' : `${w.namespace}/`}${w.name} (${podsOf(w)})`).join(', ')}.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={handleSave}>Apply</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {stopped}
      {mode === 'form' ? (
        <PolicyForm
          namespaces={namespaces}
          action={action}
          value={formValues}
          onChange={setFormValues}
          onPreviewError={setFormError}
        />
      ) : (
        <YamlEditor
          key={name ?? 'new'}
          initialValue={yamlContent}
          onValueChange={(v, valid) => {
            setYamlContent(v)
            setYamlValid(valid)
          }}
        />
      )}
    </>
  )
}
