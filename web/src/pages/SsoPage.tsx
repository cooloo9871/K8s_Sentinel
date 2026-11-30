import { useEffect, useState } from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  ldapApi, roleApi, namespaceApi,
  type LdapSettings, type LdapMapping, type LdapTestResult,
} from '../api/client'
import { useAuth } from '../layout/AuthContext'
import { useToast } from '../layout/AppToaster'
import { RoleSelect, AccessPicker } from './UsersPage'

// What a directory that has never been set up starts as. The filters are the
// ones Active Directory answers to; another directory has its own.
const EMPTY: LdapSettings = {
  enabled: false, url: '', startTLS: false, skipVerify: false, caCert: '',
  bindDN: '', userBaseDN: '', userFilter: '(sAMAccountName=%s)',
  groupBaseDN: '', groupFilter: '(member=%s)', mappings: [],
}

const AREA = 'rounded-md border border-input bg-transparent px-3 py-2 font-mono text-xs shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50'

function Field({ label, required, children }: { label: string; required?: boolean; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-1">
      <Label className="text-xs">{label}{required && <span className="text-destructive"> *</span>}</Label>
      {children}
    </div>
  )
}

function said(err: unknown, fallback: string): string {
  const data = (err as { response?: { data?: unknown } }).response?.data
  if (typeof data === 'string' && data.trim()) return data.trim()
  const msg = (data as { error?: unknown } | undefined)?.error
  return typeof msg === 'string' && msg ? msg : fallback
}

export function SsoPage() {
  const { can } = useAuth()
  const canManage = can('system', 'manage')
  const toast = useToast()

  const [cfg, setCfg] = useState<LdapSettings | null>(null)
  const [failed, setFailed] = useState(false)
  // Typed here and nowhere shown again. Untouched, the kept one stays.
  const [password, setPassword] = useState<string | null>(null)
  // Groups are read from memberOf, or looked for with a search.
  const [bySearch, setBySearch] = useState(false)
  const [roles, setRoles] = useState<string[]>([])
  const [namespaces, setNamespaces] = useState<string[]>([])
  const [saving, setSaving] = useState(false)

  const [testUser, setTestUser] = useState('')
  const [testPass, setTestPass] = useState('')
  const [testing, setTesting] = useState(false)
  const [result, setResult] = useState<LdapTestResult | null>(null)

  const load = () => {
    setFailed(false)
    ldapApi.get().then((c) => {
      // A directory never set up comes back blank: it starts from the defaults.
      const fresh = !c.url && !c.userBaseDN && c.mappings.length === 0
      const next = fresh ? { ...EMPTY, ...c, userFilter: EMPTY.userFilter, groupFilter: EMPTY.groupFilter } : c
      setCfg(next)
      setBySearch(!!next.groupBaseDN)
      setPassword(null)
    }).catch(() => setFailed(true))
  }

  useEffect(() => {
    load()
    roleApi.list().then(r => setRoles(r.map(x => x.name))).catch(() => {})
    namespaceApi.list().then(setNamespaces).catch(() => {})
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  if (failed) {
    return (
      <>
        <div className="mb-6"><h4 className="text-xl font-semibold">Single Sign-On</h4></div>
        <p className="text-sm text-destructive">Failed to load the settings. <button className="underline" onClick={load}>Retry</button></p>
      </>
    )
  }
  if (!cfg) return null

  const set = (patch: Partial<LdapSettings>) => { setCfg({ ...cfg, ...patch }); setResult(null) }
  const setMapping = (i: number, patch: Partial<LdapMapping>) =>
    set({ mappings: cfg.mappings.map((m, j) => (j === i ? { ...m, ...patch } : m)) })

  // What is sent: the search fields only when groups are searched for, and the
  // password only when one was typed.
  const payload = (): LdapSettings => ({
    ...cfg,
    groupBaseDN: bySearch ? cfg.groupBaseDN : '',
    hasBindPassword: undefined,
    ...(password !== null ? { bindPassword: password } : {}),
  })

  const plain = cfg.url.trim().toLowerCase().startsWith('ldap://') && !cfg.startTLS
  const secure = cfg.url.trim().toLowerCase().startsWith('ldaps://')

  // Limited to namespaces with none chosen would be saved as the whole cluster.
  const unfinished = cfg.mappings.some(m => m.namespaces !== undefined && m.namespaces.length === 0)

  const handleSave = async () => {
    setSaving(true)
    try {
      await ldapApi.set(payload())
      toast.success('Single Sign-On settings saved.')
      load()
    } catch (err) {
      toast.error(said(err, 'Failed to save the settings.'))
    } finally {
      setSaving(false)
    }
  }

  const handleTest = async () => {
    setTesting(true)
    setResult(null)
    try {
      setResult(await ldapApi.test(payload(), testUser.trim(), testPass))
    } catch (err) {
      setResult({ ok: false, error: said(err, 'The test could not be run.') })
    } finally {
      setTesting(false)
    }
  }

  return (
    <>
      <div className="mb-6 flex items-center justify-between">
        <h4 className="text-xl font-semibold">Single Sign-On</h4>
        {canManage && (
          <Button onClick={handleSave} disabled={saving || unfinished}>{saving ? 'Saving...' : 'Save'}</Button>
        )}
      </div>

      <fieldset disabled={!canManage} className="flex max-w-3xl flex-col gap-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between border-b pb-3">
            <CardTitle className="text-sm font-medium">LDAP Server</CardTitle>
            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <Checkbox checked={cfg.enabled} onCheckedChange={(on) => set({ enabled: !!on })} />
              Enabled
            </label>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 pt-4">
            <Field label="Server URL" required>
              <Input className="h-8 font-mono text-sm" value={cfg.url} onChange={e => set({ url: e.target.value })} />
            </Field>
            <div className="flex flex-wrap gap-x-6 gap-y-2">
              <label className={`flex items-center gap-2 text-sm ${secure ? 'opacity-50' : 'cursor-pointer'}`}>
                <Checkbox checked={cfg.startTLS && !secure} disabled={secure} onCheckedChange={(on) => set({ startTLS: !!on })} />
                StartTLS
              </label>
              <label className="flex cursor-pointer items-center gap-2 text-sm">
                <Checkbox checked={cfg.skipVerify} onCheckedChange={(on) => set({ skipVerify: !!on })} />
                Skip certificate verification
              </label>
            </div>
            {plain && (
              <p className="text-xs text-amber-600">Passwords are sent to this server unencrypted.</p>
            )}
            <Field label="CA Certificate (PEM)">
              <textarea className={`min-h-20 ${AREA}`} value={cfg.caCert} onChange={e => set({ caCert: e.target.value })} />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Bind DN">
                <Input className="h-8 font-mono text-sm" value={cfg.bindDN} onChange={e => set({ bindDN: e.target.value })} />
              </Field>
              <Field label="Bind Password">
                <Input className="h-8 text-sm" type="password" autoComplete="new-password"
                  placeholder={cfg.hasBindPassword && password === null ? 'Saved' : undefined}
                  value={password ?? ''} onChange={e => { setPassword(e.target.value); setResult(null) }} />
              </Field>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="border-b pb-3">
            <CardTitle className="text-sm font-medium">Users</CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 pt-4">
            <Field label="Base DN" required>
              <Input className="h-8 font-mono text-sm" value={cfg.userBaseDN} onChange={e => set({ userBaseDN: e.target.value })} />
            </Field>
            <Field label="Filter (%s is the username)" required>
              <Input className="h-8 font-mono text-sm" value={cfg.userFilter} onChange={e => set({ userFilter: e.target.value })} />
            </Field>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="border-b pb-3">
            <CardTitle className="text-sm font-medium">Groups</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 pt-4">
            <div className="flex gap-2">
              <Button size="sm" variant={!bySearch ? 'default' : 'outline'} onClick={() => { setBySearch(false); setResult(null) }}>memberOf attribute</Button>
              <Button size="sm" variant={bySearch ? 'default' : 'outline'} onClick={() => { setBySearch(true); setResult(null) }}>Group search</Button>
            </div>
            {bySearch && (
              <div className="grid grid-cols-2 gap-3">
                <Field label="Base DN" required>
                  <Input className="h-8 font-mono text-sm" value={cfg.groupBaseDN} onChange={e => set({ groupBaseDN: e.target.value })} />
                </Field>
                <Field label="Filter (%s is the user's DN, %u the username)" required>
                  <Input className="h-8 font-mono text-sm" value={cfg.groupFilter} onChange={e => set({ groupFilter: e.target.value })} />
                </Field>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="border-b pb-3">
            <CardTitle className="text-sm font-medium">Group Mapping</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 pt-4">
            {cfg.mappings.map((m, i) => (
              <div key={i} className="flex flex-col gap-3 rounded-md border p-3">
                <div className="flex items-end gap-3">
                  <span className="pb-1.5 text-xs text-muted-foreground">{i + 1}</span>
                  <div className="flex-1">
                    <Field label="Group (DN or name)" required>
                      <Input aria-label="Group" className="h-8 font-mono text-sm" value={m.group} onChange={e => setMapping(i, { group: e.target.value })} />
                    </Field>
                  </div>
                  <Field label="Role">
                    <RoleSelect value={m.role} onChange={(role) => setMapping(i, { role })} roles={roles} />
                  </Field>
                  <Button variant="ghost" size="sm" className="h-8 px-2 text-xs text-destructive hover:text-destructive"
                    onClick={() => set({ mappings: cfg.mappings.filter((_, j) => j !== i) })}>
                    Remove
                  </Button>
                </div>
                <AccessPicker
                  limited={m.namespaces !== undefined}
                  onLimited={(on) => setMapping(i, { namespaces: on ? (m.namespaces ?? []) : undefined })}
                  chosen={m.namespaces ?? []}
                  onChosen={(ns) => setMapping(i, { namespaces: ns })}
                  namespaces={namespaces}
                />
              </div>
            ))}
            <div className="flex items-center gap-3">
              <Button variant="outline" size="sm"
                onClick={() => set({ mappings: [...cfg.mappings, { group: '', role: roles.includes('viewer') ? 'viewer' : (roles[0] ?? '') }] })}>
                + Add Mapping
              </Button>
              {cfg.mappings.length > 1 && (
                <span className="text-xs text-muted-foreground">In more than one group, the first mapping applies.</span>
              )}
            </div>
          </CardContent>
        </Card>

        {canManage && (
          <Card>
            <CardHeader className="border-b pb-3">
              <CardTitle className="text-sm font-medium">Test</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-3 pt-4">
              <div className="flex items-end gap-3">
                <Field label="Username">
                  <Input className="h-8 w-56 text-sm" autoComplete="off" value={testUser} onChange={e => setTestUser(e.target.value)} />
                </Field>
                <Field label="Password">
                  <Input className="h-8 w-56 text-sm" type="password" autoComplete="new-password" value={testPass} onChange={e => setTestPass(e.target.value)} />
                </Field>
                <Button variant="outline" size="sm" className="h-8" onClick={handleTest} disabled={testing || unfinished}>
                  {testing ? 'Testing...' : 'Test'}
                </Button>
              </div>
              {result && (
                <div className="flex flex-col gap-2 text-sm" role="status">
                  <div className="flex items-center gap-2">
                    <Badge variant={result.ok ? 'secondary' : 'destructive'}>{result.ok ? 'OK' : 'Failed'}</Badge>
                    {result.error && <span className="text-destructive">{result.error}</span>}
                    {result.ok && !result.user && <span>Connected and bound.</span>}
                  </div>
                  {result.user && (
                    <dl className="grid grid-cols-[6rem_1fr] gap-x-3 gap-y-1">
                      <dt className="text-xs text-muted-foreground">DN</dt>
                      <dd className="break-all font-mono text-xs">{result.user.dn}</dd>
                      <dt className="text-xs text-muted-foreground">Groups</dt>
                      <dd className="flex flex-col gap-0.5 font-mono text-xs">
                        {result.user.groups.length === 0 ? <span className="font-sans text-muted-foreground">None</span>
                          : result.user.groups.map(g => <span key={g} className="break-all">{g}</span>)}
                      </dd>
                      <dt className="text-xs text-muted-foreground">Role</dt>
                      <dd className="text-xs">
                        {result.user.role
                          ? <>{result.user.role}{result.user.namespaces?.length ? `, in ${result.user.namespaces.join(', ')}` : ', whole cluster'}</>
                          : <span className="text-destructive">No mapping matches: this account could not sign in.</span>}
                      </dd>
                    </dl>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        )}
      </fieldset>
    </>
  )
}
