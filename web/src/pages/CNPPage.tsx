import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useLocation, useMatch, useNavigate, useSearchParams } from 'react-router-dom'
import {
  IconAlertTriangle, IconRefresh,
} from '@tabler/icons-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { ScopeFilter, matchesScopeFilter } from '../components/ScopeFilter'
import {
  Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select'
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { YamlEditor } from '../components/YamlEditor'
import { formatTWTime } from '../utils/time'
import { cnpApi, namespaceApi, type CNPRecord, type NetworkPolicyKind } from '../api/client'
import { NamespaceSelect } from '../components/NamespaceSelect'
import { SelectorPreview } from '../components/SelectorPreview'
import {
  cnpFormToYaml, validateCNPForm, tryParseCNPForm, peerLabel, subjectMatchLabels, NAMESPACE_KEY,
  emptyForm, emptyRule, emptyLabel, emptyPort, emptyHttp,
  HTTP_METHODS, PROTOCOLS, ENTITIES,
  type CNPFormInput, type CNPRule, type CNPSection, type CNPDirection, type CNPMode, type CNPScope,
  type PeerKind, type LabelPair,
} from '../utils/cnpForm'
import {
  emptyNPForm, npFormToYaml, plainMatchLabels, tryParseNPForm, validateNPForm,
  type NPFormInput, type NPSection,
} from '../utils/npForm'
import { useToast } from '../layout/AppToaster'
import { useAuth } from '../layout/AuthContext'
import { TrafficSteps } from '../components/TrafficSteps'
import { formatTWShort } from '../utils/time'
import type { FromTraffic } from '../utils/trafficPolicy'

function DenyBadge({ deny }: { deny: CNPRecord['defaultDeny'] }) {
  if (!deny) return <span className="text-muted-foreground text-xs">—</span>
  const label = deny === 'both' ? 'Ingress + Egress' : deny === 'ingress' ? 'Ingress' : 'Egress'
  return <Badge variant="secondary" className="text-[10px]">{label}</Badge>
}

function LabelRows({ title, required, hint, pairs, onChange }: {
  title: string
  required?: boolean
  hint?: string
  pairs: LabelPair[]
  onChange: (pairs: LabelPair[]) => void
}) {
  const set = (i: number, key: keyof LabelPair, value: string) =>
    onChange(pairs.map((p, pi) => (pi === i ? { ...p, [key]: value } : p)))

  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center justify-between">
        <Label className="text-xs">
          {title}
          {required && <span className="text-destructive">*</span>}
        </Label>
        <Button variant="outline" size="sm" className="h-7 text-xs"
          onClick={() => onChange([...pairs, emptyLabel()])}>
          + Add label
        </Button>
      </div>
      {pairs.map((p, i) => (
        <div key={i} className="flex items-end gap-2">
          <div className="flex flex-1 flex-col gap-1">
            <span className="text-[11px] text-muted-foreground">Key</span>
            <Input value={p.key} onChange={e => set(i, 'key', e.target.value)}
              className="h-8 font-mono text-sm" />
          </div>
          <div className="flex flex-1 flex-col gap-1">
            <span className="text-[11px] text-muted-foreground">Value</span>
            <Input value={p.value} onChange={e => set(i, 'value', e.target.value)}
              className="h-8 font-mono text-sm" />
          </div>
          {pairs.length > 1 && (
            <Button variant="ghost" size="sm" className="h-8 px-2 text-xs text-destructive hover:text-destructive"
              onClick={() => onChange(pairs.filter((_, pi) => pi !== i))}>
              Remove
            </Button>
          )}
        </div>
      ))}
      {hint && <p className="text-[11px] text-muted-foreground">{hint}</p>}
    </div>
  )
}

function Field({ label, required, hint, className, children }: {
  label: string
  required?: boolean
  hint?: string
  className?: string
  children: React.ReactNode
}) {
  return (
    <div className={`flex flex-col gap-1.5 ${className ?? ''}`}>
      <Label className="text-xs">
        {label}
        {required && <span className="text-destructive">*</span>}
      </Label>
      {children}
      {hint && <p className="text-[11px] text-muted-foreground">{hint}</p>}
    </div>
  )
}


/**
 * One direction of the policy. Both are rendered, and either may be left empty —
 * an empty one is left out of the manifest, so filling in just ingress produces
 * exactly what the form produced when it could only express one direction.
 *
 * Mode lives here rather than on the policy because it decides whether this
 * direction goes default-deny, and the two directions can differ.
 *
 * A Kubernetes NetworkPolicy has allow rules only, so it has no mode. What it
 * has instead, passed as `native`, is a direction with no rules that is either
 * left out or shut: its "deny all".
 */
function RuleSection({ direction, section, onChange, clusterNamespaces, native }: {
  direction: CNPDirection
  section: CNPSection
  onChange: (next: CNPSection) => void
  clusterNamespaces: string[]
  native?: { denyAll: boolean; onDenyAll: (denyAll: boolean) => void }
}) {
  const setRules = (next: (rules: CNPRule[]) => CNPRule[]) =>
    onChange({ ...section, rules: next(section.rules) })
  const updateRule = (index: number, next: (r: CNPRule) => CNPRule) =>
    setRules(rules => rules.map((r, i) => (i === index ? next(r) : r)))
  const addRule = () => setRules(rules => [...rules, emptyRule()])
  const removeRule = (index: number) => setRules(rules => rules.filter((_, i) => i !== index))

  return (
    <div className="flex flex-col gap-3 rounded-lg border p-4">
      <div className="flex items-center justify-between">
        <Label className="text-sm font-medium">
          {direction === 'ingress' ? 'Ingress' : 'Egress'}
        </Label>
        {native && section.rules.length === 0 && (
          <Select value={native.denyAll ? 'deny' : 'open'} onValueChange={v => native.onDenyAll(v === 'deny')}>
            <SelectTrigger className="h-8 w-36 text-sm"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="open">Unrestricted</SelectItem>
                <SelectItem value="deny">Deny all</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>
        )}
        {!native && section.rules.length > 0 && (
          <div className="flex items-center gap-2">
            <Label className="text-xs text-muted-foreground">Mode</Label>
            <Select value={section.mode} onValueChange={v => onChange({ ...section, mode: v as CNPMode })}>
              <SelectTrigger className="h-8 w-32 text-sm"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="blacklist">Blacklist</SelectItem>
                  <SelectItem value="whitelist">Whitelist</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
        )}
      </div>

      {section.rules.length === 0 ? (
        <div className="flex items-center justify-between">
          <p className="text-[11px] text-muted-foreground">
            {native?.denyAll
              ? `No rules. All ${direction} is denied.`
              : 'No rules. This direction is left out of the policy.'}
          </p>
          <Button variant="outline" size="sm" onClick={addRule}>+ Add rule</Button>
        </div>
      ) : (
        <div className="flex flex-col gap-3 border-t pt-4">
          <div className="flex items-center justify-between">
            <Label className="text-xs">Rules</Label>
            <Button variant="outline" size="sm" onClick={addRule}>+ Add rule</Button>
          </div>

          {section.rules.map((r: CNPRule, i: number) => (
            <div key={i} className="flex flex-col gap-3 rounded-md border p-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-muted-foreground">Rule {i + 1}</span>
                {/* The last rule can go too: emptying a direction is how
                    it is left out of the policy. */}
                <Button variant="ghost" size="sm" className="h-6 px-2 text-xs text-destructive hover:text-destructive"
                  onClick={() => removeRule(i)}>
                  Remove
                </Button>
              </div>

              <Field
                label={`${peerLabel(direction)} kind`}
                hint={r.peerKind === 'entity'
                  ? 'A reserved Cilium identity, which has no labels to select.'
                  : undefined}
              >
                {native ? (
                <Select value={r.peerKind}
                  onValueChange={v => updateRule(i, r => ({ ...r, peerKind: v as PeerKind }))}>
                  <SelectTrigger className="h-9 w-full"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="labels">Labels</SelectItem>
                      <SelectItem value="cidr">IP / CIDR</SelectItem>
                      <SelectItem value="any">Any</SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
                ) : (
                <Select value={r.peerKind}
                  onValueChange={v => updateRule(i, r => ({ ...r, peerKind: v as PeerKind }))}>
                  <SelectTrigger className="h-9 w-full"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="labels">Labels</SelectItem>
                      <SelectItem value="entity">Entity</SelectItem>
                      <SelectItem value="cidr">IP / CIDR</SelectItem>
                      {/* Cilium learns a name's addresses from the DNS answers
                          the pod receives, so FQDN exists on the egress allow
                          side only. Rendered even when not selectable: a rule
                          that IS an FQDN peer keeps its name in the trigger
                          when the mode flips, instead of going blank while the
                          validation error explains. */}
                      <SelectItem value="fqdn"
                        disabled={direction !== 'egress' || section.mode !== 'whitelist'}>
                        FQDN
                      </SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
                )}
              </Field>

              {r.peerKind === 'any' ? null : r.peerKind === 'entity' ? (
                <Field label={peerLabel(direction)} required>
                  <Select value={r.peerEntity}
                    onValueChange={v => updateRule(i, r => ({ ...r, peerEntity: v }))}>
                    <SelectTrigger className="h-9 w-full"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {ENTITIES.map(e => <SelectItem key={e} value={e}>{e}</SelectItem>)}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>
              ) : r.peerKind === 'cidr' ? (
                <Field label={peerLabel(direction)} required
                  hint="An IP or CIDR. A bare IP means that one host.">
                  <Input value={r.peerCIDR} placeholder="10.0.0.0/8"
                    onChange={e => updateRule(i, r => ({ ...r, peerCIDR: e.target.value }))}
                    className="h-9 font-mono text-sm" />
                </Field>
              ) : r.peerKind === 'fqdn' ? (
                <Field label={peerLabel(direction)} required
                  hint="A domain name; * is a wildcard. A DNS rule to kube-dns is included automatically, because FQDN matching needs the DNS answers to be observed; it shows as an extra egress rule with L7 on the policy list.">
                  <Input value={r.peerFQDN} placeholder="github.com"
                    onChange={e => updateRule(i, r => ({ ...r, peerFQDN: e.target.value }))}
                    className="h-9 font-mono text-sm" />
                </Field>
              ) : (
                <>
                  <LabelRows
                    title={peerLabel(direction)}
                    required
                    pairs={r.peerLabels}
                    onChange={pairs => updateRule(i, r => ({ ...r, peerLabels: pairs }))}
                  />
                  {/* A namespaced policy's selector matches only its own
                      namespace, so reaching CoreDNS or anything else
                      elsewhere needs this. It writes the namespace as a
                      label, which is how Cilium expresses it. */}
                  <Field label="Peer namespace">
                    <NamespaceSelect
                      // The cluster's namespaces, not the ones that
                      // happen to hold a policy: the peer is usually
                      // somewhere without one — kube-system for CoreDNS.
                      namespaces={clusterNamespaces}
                      value={r.peerNamespace}
                      onChange={v => updateRule(i, r => ({ ...r, peerNamespace: v }))}
                      clearLabel="Leave unset"
                    />
                  </Field>
                </>
              )}

              <div className="flex flex-col gap-2">
                <div className="flex items-center justify-between">
                  <Label className="text-xs">Ports</Label>
                  <Button variant="outline" size="sm" className="h-7 text-xs"
                    onClick={() => updateRule(i, r => ({ ...r, ports: [...r.ports, emptyPort()] }))}>
                    + Add port
                  </Button>
                </div>
                {r.ports.length === 0 ? (
                  <p className="text-[11px] text-muted-foreground">No port restriction.</p>
                ) : r.ports.map((p, pi) => (
                  <div key={pi} className="flex items-center gap-2">
                    <Input value={p.port} className="h-8 flex-1 font-mono text-sm"
                      onChange={e => updateRule(i, r => ({
                        ...r,
                        ports: r.ports.map((q, qi) => qi === pi ? { ...q, port: e.target.value } : q),
                      }))} />
                    <Select value={p.protocol}
                      onValueChange={v => updateRule(i, r => ({
                        ...r,
                        ports: r.ports.map((q, qi) => qi === pi ? { ...q, protocol: v } : q),
                      }))}>
                      <SelectTrigger className="h-8 w-24 text-sm"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {PROTOCOLS.map(pr => <SelectItem key={pr} value={pr}>{pr}</SelectItem>)}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    <Button variant="ghost" size="sm" className="h-8 px-2 text-xs text-destructive hover:text-destructive"
                      onClick={() => updateRule(i, r => ({
                        ...r, ports: r.ports.filter((_, qi) => qi !== pi),
                      }))}>
                      Remove
                    </Button>
                  </div>
                ))}
              </div>

              {!native && <div className="flex flex-col gap-2 border-t pt-3">
                <div className="flex items-center justify-between">
                  <Label className="text-xs">
                    L7 HTTP rules
                    {/* Kept only on a blacklist, where it says why the
                        controls below are disabled. */}
                    {section.mode === 'blacklist' && (
                      <span className="font-normal text-muted-foreground"> (whitelist only)</span>
                    )}
                  </Label>
                  <Button variant="outline" size="sm" className="h-7 text-xs"
                    disabled={section.mode === 'blacklist'}
                    onClick={() => updateRule(i, r => ({ ...r, http: [...r.http, emptyHttp()] }))}>
                    + Add HTTP rule
                  </Button>
                </div>
                {r.http.length === 0 ? (
                  <p className="text-[11px] text-muted-foreground">No HTTP rule.</p>
                ) : r.http.map((h, hi) => (
                  <div key={hi} className="flex items-end gap-2">
                    <div className="flex flex-1 flex-col gap-1">
                      <span className="text-[11px] text-muted-foreground">Method</span>
                      <Select value={h.method || 'any'}
                        onValueChange={v => updateRule(i, r => ({
                          ...r,
                          http: r.http.map((q, qi) => qi === hi ? { ...q, method: v === 'any' ? '' : v } : q),
                        }))}
                        disabled={section.mode === 'blacklist'}>
                        <SelectTrigger className="h-8 text-sm"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectGroup>
                            <SelectItem value="any">Any method</SelectItem>
                            {HTTP_METHODS.map(m => <SelectItem key={m} value={m}>{m}</SelectItem>)}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="flex flex-1 flex-col gap-1">
                      <span className="text-[11px] text-muted-foreground">Path</span>
                      <Input value={h.path}
                        onChange={e => updateRule(i, r => ({
                          ...r,
                          http: r.http.map((q, qi) => qi === hi ? { ...q, path: e.target.value } : q),
                        }))}
                        disabled={section.mode === 'blacklist'}
                        className="h-8 font-mono text-sm" />
                    </div>
                    <Button variant="ghost" size="sm"
                      className="h-8 px-2 text-xs text-destructive hover:text-destructive"
                      onClick={() => updateRule(i, r => ({
                        ...r, http: r.http.filter((_, qi) => qi !== hi),
                      }))}>
                      Remove
                    </Button>
                  </div>
                ))}
                {r.http.length > 1 && (
                  <p className="text-[11px] text-muted-foreground">
                    Alternatives: a request matching any of them matches the rule.
                  </p>
                )}
              </div>}
            </div>
          ))}

        </div>
      )}
    </div>
  )
}

// The policy that isolates quarantined pods is Sentinel's to write: it is shown
// and not edited or deleted here. The server refuses both.
const managed = (p: { name: string; scope: string }) => p.scope === 'cluster' && p.name === 'sentinel-quarantine'

export function CNPPage() {
  const toast = useToast()
  const { limited, can } = useAuth()
  const isAdmin = can('network', 'manage')
  // Sentinel's own quarantine policy, and every policy for an account that
  // cannot manage them, open to be read and not changed.
  const viewOnly = (p: { name: string; scope: string }) => !isAdmin || managed(p)

  const [policies, setPolicies] = useState<CNPRecord[]>([])
  const [available, setAvailable] = useState<boolean | null>(null)
  // Which families the cluster has. Kubernetes' own is always there; Cilium's
  // needs Cilium as the CNI.
  const [kinds, setKinds] = useState<Record<NetworkPolicyKind, boolean>>({ cilium: true, kubernetes: true })
  const [unavailableMsg, setUnavailableMsg] = useState('')
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [nsFilter, setNsFilter] = useState<string[]>([])
  const [kindFilter, setKindFilter] = useState<'all' | NetworkPolicyKind>('all')
  // Every namespace in the cluster, for the form. The filter's list comes from
  // the loaded policies instead, since filtering to an empty one is a dead end —
  // but creating a policy in a namespace that has none yet is the normal case.
  const [clusterNamespaces, setClusterNamespaces] = useState<string[]>([])

  // Editor state — open for create (editing=null) or edit (editing=record)
  const [editorOpen, setEditorOpen] = useState(false)
  const [editing, setEditing] = useState<CNPRecord | null>(null)
  const [yamlText, setYamlText] = useState('')
  const [yamlValid, setYamlValid] = useState(true)
  // Create flow only: build a simple rule in the form, or write YAML directly.
  const [mode, setMode] = useState<'form' | 'yaml'>('form')
  const [form, setForm] = useState<CNPFormInput>(emptyForm)
  // Which family the form is writing, and the form for Kubernetes' own.
  const [kind, setKind] = useState<NetworkPolicyKind>('cilium')
  const [npForm, setNpForm] = useState<NPFormInput>(emptyNPForm)
  const [saving, setSaving] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<CNPRecord | null>(null)
  // A latch that flips once, unlike `loading` which toggles on every load. The
  // route effect below keys on it to resolve a deep-linked edit after the list
  // arrives; keying on `loading` would re-run openEdit — and overwrite what the
  // user is typing — the moment anything refreshes the list.
  const [policiesLoaded, setPoliciesLoaded] = useState(false)
  // The list was refused by Sentinel itself, not by the cluster.
  const [refused, setRefused] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await cnpApi.list()
      setRefused(false)
      setAvailable(res.available)
      if (res.kinds) setKinds(res.kinds)
      setUnavailableMsg(res.message ?? '')
      setPolicies(res.policies ?? [])
      setPoliciesLoaded(true)
    } catch (e) {
      // What the server said, when it answered: busy is not a matter of RBAC.
      const answered = !!(e as { response?: unknown })?.response
      setAvailable(false)
      setRefused(answered)
      setUnavailableMsg(answered && e instanceof Error && e.message ? e.message : 'Failed to reach the Sentinel API.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  // Which screen is up lives in the URL: the list, /new (?mode=yaml for the
  // raw editor), or /:name/edit with scope and namespace pinned in the query,
  // since a name alone is ambiguous across namespaces. Back returns to the
  // list, F5 stays on the editor, and an edit has an address.
  const navigate = useNavigate()
  const { pathname, search: routeSearch, state: routeState } = useLocation()
  // Arriving from a template: the YAML editor opens on the template's text.
  const templateYaml = (routeState as { templateYaml?: string } | null)?.templateYaml ?? ''
  // Arriving from traffic: the form opens filled in with the rules that were
  // ticked, in the kind they were proposed in.
  const fromTraffic = (isAdmin && (routeState as { fromTraffic?: FromTraffic } | null)?.fromTraffic) || null
  const [searchParams] = useSearchParams()
  const isNew = !!useMatch('/policies/network/new')
  const openedNewRef = useRef('')
  const editParam = useMatch('/policies/network/:name/edit')?.params.name

  useEffect(() => {
    if (isNew) {
      if (!isAdmin) {
        navigate('/policies/network', { replace: true })
        return
      }
      // Once per visit: this effect also runs when the policy list finishes
      // loading, and opening the form again then wiped what had been typed.
      const visit = pathname + routeSearch
      if (openedNewRef.current !== visit) {
        openedNewRef.current = visit
        openCreate(searchParams.get('mode') === 'yaml' ? 'yaml' : 'form')
      }
      return
    }
    openedNewRef.current = ''
    if (editParam) {
      if (!policiesLoaded) return
      const scope = searchParams.get('scope') ?? 'namespace'
      const ns = searchParams.get('namespace') ?? ''
      const editKind = searchParams.get('kind') === 'kubernetes' ? 'kubernetes' : 'cilium'
      const rec = policies.find(x =>
        x.name === editParam && x.kind === editKind && x.scope === scope && (scope === 'cluster' || x.namespace === ns))
      if (!rec) {
        toast.error(`Policy ${editParam} no longer exists.`)
        navigate('/policies/network', { replace: true })
        return
      }
      openEdit(rec)
      return
    }
    setEditorOpen(false)
    setEditing(null)
  // Deliberately keyed on the load latch, not the policy list or `loading`:
  // re-running openEdit on a background refresh would overwrite what the user
  // is typing, and `policiesLoaded` flips once rather than toggling.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pathname, routeSearch, policiesLoaded])
  useEffect(() => { namespaceApi.list().then(setClusterNamespaces).catch(() => {}) }, [])

  // A new policy opened before the list answered starts as Cilium's; on a
  // cluster without Cilium that is a kind that cannot be applied.
  useEffect(() => {
    if (!editing && !kinds.cilium) setKind('kubernetes')
  }, [kinds, editing])
  const native = kind === 'kubernetes'
  const formErrors = useMemo(() => native ? validateNPForm(npForm) : validateCNPForm(form), [native, form, npForm])
  const formYaml = useMemo(() => native ? npFormToYaml(npForm) : cnpFormToYaml(form), [native, form, npForm])
  // Whether what came from traffic has had its rules changed since: what the
  // preview counted is then no longer about this policy.
  const trafficEdited = useMemo(() => {
    if (!fromTraffic) return false
    const rules = (f?: object) => JSON.stringify({ ...f, name: '', comment: '' })
    return native ? rules(npForm) !== rules(fromTraffic.native) : rules(form) !== rules(fromTraffic.cilium)
  }, [fromTraffic, native, form, npForm])
  const setNpSection = (direction: CNPDirection, next: Partial<NPSection>) =>
    setNpForm(f => ({ ...f, [direction]: { ...f[direction], ...next } }))
  const setField = <K extends keyof CNPFormInput>(key: K, value: CNPFormInput[K]) =>
    setForm(prev => ({ ...prev, [key]: value }))

  const openCreate = (as: 'form' | 'yaml') => {
    setEditing(null)
    setMode(as)
    const filled = as === 'form' ? fromTraffic : null
    setForm(filled?.cilium ?? emptyForm())
    setNpForm(filled?.native ?? emptyNPForm())
    setKind(filled?.kind ?? (kinds.cilium ? 'cilium' : 'kubernetes'))
    setYamlText(as === 'yaml' ? templateYaml : '')
    setYamlValid(true)
    setEditorOpen(true)
  }

  // A policy this form generated reopens in the form; anything else opens in the
  // YAML editor, because arbitrary rules can hold what these fields cannot show
  // and saving would silently drop the rest.
  const openEdit = (p: CNPRecord) => {
    setEditing(p)
    setKind(p.kind)
    const parsed = p.kind === 'kubernetes' ? null : tryParseCNPForm(p.rawYaml)
    const parsedNative = p.kind === 'kubernetes' ? tryParseNPForm(p.rawYaml) : null
    setForm(parsed ?? emptyForm())
    setNpForm(parsedNative ?? emptyNPForm())
    setMode(isAdmin && (parsed || parsedNative) ? 'form' : 'yaml')
    setYamlText(p.rawYaml)
    setYamlValid(true)
    setEditorOpen(true)
  }

  const usingForm = mode === 'form'
  const outgoingYaml = usingForm ? formYaml : yamlText
  const canApply = usingForm
    ? formErrors.length === 0 && !!formYaml
    : !!yamlText.trim() && yamlValid

  const save = async () => {
    if (!canApply) return
    setSaving(true)
    try {
      if (editing) await cnpApi.update(editing, outgoingYaml)
      else await cnpApi.apply(outgoingYaml)
      toast.success(editing ? 'Network policy updated.' : 'Network policy created.')
      load()
      navigate('/policies/network')
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { error?: string } } })?.response?.data?.error
      toast.error(msg || 'Failed to apply network policy.')
    } finally {
      setSaving(false)
    }
  }

  const confirmDelete = async () => {
    if (!deleteTarget) return
    try {
      await cnpApi.delete(deleteTarget)
      toast.success(`Deleted ${deleteTarget.name}.`)
      load()
    } catch {
      toast.error('Failed to delete network policy.')
    } finally {
      setDeleteTarget(null)
    }
  }

  // Offer only namespaces that actually hold a policy — an empty option is a
  // dead end.
  const namespaces = [...new Set(policies.map(p => p.namespace).filter(Boolean))].sort()

  const filtered = policies.filter(p => {
    if (!matchesScopeFilter(p.scope, p.namespace, nsFilter)) return false
    if (kindFilter !== 'all' && p.kind !== kindFilter) return false
    if (search) {
      const q = search.toLowerCase()
      if (!p.name.toLowerCase().includes(q) &&
          !p.namespace.toLowerCase().includes(q) &&
          !p.selector.toLowerCase().includes(q)) return false
    }
    return true
  })

  // ── Nothing could be listed ──────────────────────────────────────────────
  if (available === false && !editorOpen) {
    return (
      <>
        <div className="mb-6">
          <h4 className="text-xl font-semibold">Network Policy</h4>
        </div>
        <Card className="border-amber-500/30 bg-amber-500/5">
          <CardContent className="flex items-start gap-3 p-5">
            <IconAlertTriangle size={20} className="mt-0.5 shrink-0 text-amber-600" />
            <div className="flex flex-col gap-1.5">
              <p className="text-sm font-medium text-amber-700">Network policies could not be listed</p>
              {unavailableMsg && (
                <p className="font-mono text-[11px] text-amber-600/80">{unavailableMsg}</p>
              )}
              {!refused && (
                <p className="text-xs text-amber-600">
                  Confirm K8s Sentinel&apos;s RBAC grants access to{' '}
                  <code className="font-mono">networkpolicies</code> and, on a Cilium cluster,{' '}
                  <code className="font-mono">ciliumnetworkpolicies</code>.
                </p>
              )}
            </div>
          </CardContent>
        </Card>
      </>
    )
  }

  // ── Editor view ──────────────────────────────────────────────────────────
  if (editorOpen) {
    const proposed = !editing && usingForm ? fromTraffic : null
    return (
      <>
        {proposed && <TrafficSteps step={4} />}
        <div className="mb-4 flex flex-wrap items-start justify-between gap-2">
          <div>
            <h4 className="text-xl font-semibold">
              {editing ? `${viewOnly(editing) ? 'View' : 'Edit'} ${editing.name}` : 'New Network Policy'}
            </h4>
          </div>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" onClick={() => navigate('/policies/network')}>
              {editing && viewOnly(editing) ? 'Back' : 'Cancel'}
            </Button>
            {!(editing && viewOnly(editing)) && (
              <Button size="sm" onClick={save} disabled={saving || !canApply}>
                {saving ? 'Applying...' : 'Apply'}
              </Button>
            )}
          </div>
        </div>

        {proposed && (
          <Card className="mb-4 py-3">
            <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm">
              <Badge variant="secondary" className="text-[10px]">From traffic</Badge>
              <Badge variant="secondary" className="font-mono text-[10px]">{proposed.workload.kind}</Badge>
              <span className="font-medium">{proposed.workload.namespace} / {proposed.workload.name}</span>
              <span className="text-muted-foreground">{formatTWShort(proposed.from)} – {formatTWShort(proposed.to)}</span>
              {trafficEdited && <Badge className="bg-amber-500/15 text-[10px] text-amber-700">Edited since preview</Badge>}
              {!trafficEdited && proposed.blocked > 0 && (
                <Badge className="bg-destructive/10 text-[10px] text-destructive">{proposed.blocked} would be blocked</Badge>
              )}
              {!trafficEdited && proposed.unknown > 0 && (
                <Badge className="bg-amber-500/15 text-[10px] text-amber-700">{proposed.unknown} not known</Badge>
              )}
              <Button variant="outline" size="sm" className="ml-auto" onClick={() => navigate(-1)}>Preview</Button>
            </CardContent>
          </Card>
        )}
        {usingForm ? (
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
            {/* Left: form */}
            <Card>
              <CardContent className="flex flex-col gap-5 p-6">
                <Field label="Kind">
                  {/* From traffic the kind was chosen with the rules: the other
                      kind writes them differently, or cannot. */}
                  <Select value={kind} onValueChange={v => setKind(v as NetworkPolicyKind)} disabled={!!editing || !!proposed}>
                    <SelectTrigger className="h-9 w-full"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        <SelectItem value="cilium" disabled={!kinds.cilium}>
                          {kinds.cilium ? 'Cilium' : 'Cilium (not installed)'}
                        </SelectItem>
                        <SelectItem value="kubernetes" disabled={!kinds.kubernetes}>
                          {kinds.kubernetes ? 'Native' : 'Native (no access)'}
                        </SelectItem>
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                {native ? (
                  <>
                    <div className="grid grid-cols-2 gap-4">
                      <Field label="Name" required>
                        <Input value={npForm.name} onChange={e => setNpForm(f => ({ ...f, name: e.target.value }))}
                          readOnly={!!editing}
                          className={`h-9 ${editing ? 'cursor-default opacity-60' : ''}`} />
                      </Field>
                      <Field label="Namespace" required>
                        <NamespaceSelect
                          value={npForm.namespace}
                          onChange={v => setNpForm(f => ({ ...f, namespace: v }))}
                          namespaces={clusterNamespaces}
                          disabled={!!editing}
                        />
                      </Field>
                    </div>
                    <LabelRows
                      title="Applies to"
                      pairs={npForm.subject}
                      onChange={pairs => setNpForm(f => ({ ...f, subject: pairs }))}
                    />
                    {npForm.namespace && (
                      <SelectorPreview namespace={npForm.namespace} matchLabels={plainMatchLabels(npForm.subject)} />
                    )}
                    {(['ingress', 'egress'] as CNPDirection[]).map(direction => (
                      <RuleSection
                        key={direction}
                        direction={direction}
                        section={{ mode: 'whitelist', rules: npForm[direction].rules }}
                        onChange={next => setNpSection(direction, { rules: next.rules })}
                        clusterNamespaces={clusterNamespaces}
                        native={{
                          denyAll: npForm[direction].denyAll,
                          onDenyAll: denyAll => setNpSection(direction, { denyAll }),
                        }}
                      />
                    ))}
                  </>
                ) : (
                <>
                <div className="grid grid-cols-2 gap-4">
                  <Field label="Name" required>
                    <Input value={form.name} onChange={e => setField('name', e.target.value)}
                      readOnly={!!editing}
                      className={`h-9 ${editing ? 'cursor-default opacity-60' : ''}`} />
                  </Field>
                  <Field
                    label="Scope"
                    hint={form.scope === 'cluster'
                      ? 'The selector can reach pods in any namespace.'
                      : 'The selector only matches pods in this namespace.'}
                  >
                    <Select
                      value={form.scope}
                      // The subject's namespace is only asked for cluster-wide.
                      // Left behind on the way back, it would stay in the
                      // selector with no field showing it.
                      onValueChange={v => setForm(f => ({
                        ...f,
                        scope: v as CNPScope,
                        subjectNamespace: v === 'cluster' ? f.subjectNamespace : '',
                      }))}
                      disabled={!!editing}>
                      <SelectTrigger className="h-9 w-full"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          <SelectItem value="namespaced">Namespaced</SelectItem>
                          {!limited && <SelectItem value="cluster">Cluster-wide</SelectItem>}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </Field>
                </div>

                {form.scope === 'namespaced' && (
                  <Field label="Namespace" required>
                    <NamespaceSelect
                      value={form.namespace}
                      onChange={v => setField('namespace', v)}
                      namespaces={clusterNamespaces}
                      disabled={!!editing}
                    />
                  </Field>
                )}

                <Field label="Comment">
                  <Input value={form.comment} onChange={e => setField('comment', e.target.value)} className="h-9" />
                </Field>

                {/* A Cilium policy has one endpointSelector, so the subject is
                    set once here and every rule below shares it. */}
                <LabelRows
                  title="Applies to"
                  required
                  hint={form.scope === 'cluster'
                    ? 'The endpoints this policy governs, in any namespace.'
                    : 'The endpoints this policy governs, within this namespace.'}
                  pairs={form.subject}
                  onChange={pairs => setField('subject', pairs)}
                />

                {/* Only cluster-wide. A namespaced policy's endpointSelector
                    already matches nothing outside its own namespace, so the
                    Namespace field above has said this — while a cluster-wide
                    policy has no Namespace field, and "everything in
                    ingress-nginx" is a policy shape of its own. With no labels
                    beside it, the namespace is the entire selector. */}
                {form.scope === 'cluster' && (
                  <Field label="Applies to namespace">
                    <NamespaceSelect
                      namespaces={clusterNamespaces}
                      value={form.subjectNamespace}
                      onChange={v => setField('subjectNamespace', v)}
                      clearLabel="Leave unset"
                    />
                  </Field>
                )}

                {(() => {
                  // io.kubernetes.pod.namespace is Cilium's derived label, not
                  // one that exists on pods, so it becomes the namespace filter
                  // and the rest are matched as real labels.
                  const { [NAMESPACE_KEY]: nsLabel, ...labels } = subjectMatchLabels(form)
                  // A namespaced policy naming a different namespace selects
                  // nothing at all in Cilium; say that rather than previewing a
                  // set the policy will not govern.
                  // Without a namespace chosen there is nothing truthful to
                  // preview: the policy can only ever govern one namespace,
                  // and querying with "" would endorse a cluster-wide set.
                  if (form.scope === 'namespaced' && !form.namespace) {
                    return null
                  }
                  if (form.scope === 'namespaced' && nsLabel && nsLabel !== form.namespace) {
                    return (
                      <p className="text-[11px] text-destructive">
                        Selects no pods: a namespaced policy only ever matches its own
                        namespace, and this selector names {nsLabel}.
                      </p>
                    )
                  }
                  const ns = form.scope === 'namespaced' ? form.namespace : (nsLabel ?? '')
                  // Cilium selectors may carry source prefixes; k8s:app names
                  // the plain pod label, while other sources (cilium:,
                  // reserved:) are not pod labels at all and cannot be
                  // previewed against the pod list.
                  const podLabels: Record<string, string> = {}
                  for (const [k, v] of Object.entries(labels)) {
                    if (k.startsWith('k8s:')) podLabels[k.slice(4)] = v
                    else if (!k.includes(':')) podLabels[k] = v
                    else return null
                  }
                  return <SelectorPreview namespace={ns} matchLabels={podLabels} />
                })()}

                <RuleSection
                  direction="ingress"
                  section={form.ingress}
                  onChange={next => setField('ingress', next)}
                  clusterNamespaces={clusterNamespaces}
                />
                <RuleSection
                  direction="egress"
                  section={form.egress}
                  onChange={next => setField('egress', next)}
                  clusterNamespaces={clusterNamespaces}
                />
                </>
                )}

                {formErrors.length > 0 && (
                  <ul className="flex flex-col gap-1 border-t pt-4">
                    {formErrors.map(err => (
                      <li key={err} className="flex items-start gap-1.5 text-xs text-destructive">
                        <IconAlertTriangle size={13} className="mt-0.5 shrink-0" />
                        {err}
                      </li>
                    ))}
                  </ul>
                )}
              </CardContent>
            </Card>

            {/* Right: YAML preview. gap-0 py-0 so the code surface meets the frame:
                Card adds py-4 and gap-4 otherwise, insetting it. */}
            <Card className="gap-0 overflow-hidden py-0">
              <div className="flex items-center justify-between border-b px-4 py-3">
                <span className="text-sm font-medium">Generated YAML</span>
                <Badge variant="secondary" className="font-mono text-[10px]">
                  {native ? 'NetworkPolicy' : form.scope === 'cluster' ? 'CiliumClusterwideNetworkPolicy' : 'CiliumNetworkPolicy'}
                </Badge>
              </div>
              <CardContent className="min-h-0 flex-1 p-0">
                <pre className="h-full min-h-[420px] overflow-auto rounded-b-xl bg-[#1e1e1e] p-4 font-mono text-xs leading-relaxed text-[#d4d4d4]">
                  {formYaml}
                </pre>
              </CardContent>
            </Card>
          </div>
        ) : (
          <YamlEditor
            key={editing?.name ?? 'new'}
            initialValue={yamlText}
            onValueChange={(v, valid) => { setYamlText(v); setYamlValid(valid) }}
            readOnly={!!editing && viewOnly(editing)}
          />
        )}
      </>
    )
  }

  // ── List view ────────────────────────────────────────────────────────────
  return (
    <>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="text-xl font-semibold">Network Policy</h4>
        </div>
      </div>

      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            placeholder="Search by name..."
            value={search}
            onChange={e => setSearch(e.target.value)}
            className="h-8 w-56 text-sm"
          />
          <ScopeFilter value={nsFilter} onChange={setNsFilter} namespaces={namespaces} />
          {/* With one kind on the cluster there is nothing to choose between. */}
          {kinds.cilium && kinds.kubernetes && <Select value={kindFilter} onValueChange={v => setKindFilter(v as 'all' | NetworkPolicyKind)}>
            <SelectTrigger className="h-8 w-32 text-sm"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="all">All kinds</SelectItem>
                <SelectItem value="cilium">Cilium</SelectItem>
                <SelectItem value="kubernetes">Native</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>}
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={load} disabled={loading}>
            <IconRefresh size={14} className="mr-1.5" />
            Refresh
          </Button>
          {isAdmin && (
            <>
              <Button size="sm" onClick={() => navigate('/policies/network/new')}>+ New Policy</Button>
              <Button size="sm" variant="outline" disabled={!kinds.cilium}
                onClick={() => navigate('/policies/network/from-traffic')}>
                + From Traffic{kinds.cilium ? '' : ' (Cilium not installed)'}
              </Button>
              <Button size="sm" variant="outline" onClick={() => navigate('/policies/network/new?mode=yaml')}>+ New YAML</Button>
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
                  <TableHead>Kind</TableHead>
                  <TableHead>Scope</TableHead>
                  <TableHead>Applies to</TableHead>
                  <TableHead className="w-24">Rules</TableHead>
                  <TableHead className="w-32">Default Deny</TableHead>
                  <TableHead>Created By</TableHead>
                  <TableHead>Created Time</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={9} className="py-10 text-center text-muted-foreground">
                      No policies found
                    </TableCell>
                  </TableRow>
                ) : filtered.map(p => (
                  <TableRow key={`${p.kind}-${p.scope}-${p.namespace}-${p.name}`}>
                    <TableCell className="font-medium">
                      {p.name}
                      {p.hasL7 && (
                        <span className="ml-1.5 rounded bg-blue-500/10 px-1 py-0.5 text-[9px] font-medium text-blue-700">L7</span>
                      )}
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="text-[10px]">
                        {p.kind === 'kubernetes' ? 'Native' : 'Cilium'}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant="secondary" className="text-[10px]">
                        {p.scope === 'cluster' ? 'cluster-wide' : p.namespace}
                      </Badge>
                    </TableCell>
                    <TableCell className="max-w-[150px] truncate font-mono text-xs text-muted-foreground" title={p.selector}>
                      {p.selector}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {p.ingressRules > 0 && <span>in {p.ingressRules}</span>}
                      {p.ingressRules > 0 && p.egressRules > 0 && <span> · </span>}
                      {p.egressRules > 0 && <span>out {p.egressRules}</span>}
                      {p.ingressRules === 0 && p.egressRules === 0 && <span>—</span>}
                    </TableCell>
                    <TableCell><DenyBadge deny={p.defaultDeny} /></TableCell>
                    <TableCell className="text-xs text-muted-foreground">{p.createdBy}</TableCell>
                    <TableCell className="text-muted-foreground">{formatTWTime(p.createdAt)}</TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-2">
                        <Button variant="outline" size="sm"
                          onClick={() => navigate(`/policies/network/${p.name}/edit?kind=${p.kind}&scope=${p.scope}&namespace=${encodeURIComponent(p.namespace)}`)}>
                          {viewOnly(p) ? 'View' : 'Edit'}
                        </Button>
                        {!viewOnly(p) && <Button variant="destructive" size="sm" onClick={() => setDeleteTarget(p)}>Delete</Button>}
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <AlertDialog open={!!deleteTarget} onOpenChange={open => !open && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete Policy</AlertDialogTitle>
            <AlertDialogDescription>
              Are you sure you want to delete <strong>{deleteTarget?.name}</strong>?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={confirmDelete}>Delete</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
