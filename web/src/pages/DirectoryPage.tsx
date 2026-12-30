import { useEffect, useState } from 'react'
import { IconArrowDown, IconArrowUp, IconTrash } from '@tabler/icons-react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select'
import { AccessPicker } from '../components/AccessPicker'
import {
  DIRECTORIES, directoryApi, namespaceApi, roleApi,
  type DirectoryKind, type DirectoryMapping, type DirectorySettings, type DirectoryTestResult, type ServerCertificate,
} from '../api/client'
import { useAuth } from '../layout/AuthContext'
import { useToast } from '../layout/AppToaster'
import { FormActions, FORM_WIDTH } from '../components/SettingsLayout'
import { formatTWTime } from '../utils/time'

const said = (err: unknown, fallback: string) =>
  err instanceof Error && err.message ? err.message : fallback

// A group, its role, and what moves or removes it.
const MAPPING_ROW = 'grid grid-cols-[1fr_10rem_6rem] items-center gap-2'

// How LDAP's groups say who is in them.
const GROUPS_BY = [
  { value: 'member', label: 'Members by DN (groupOfNames, groupOfUniqueNames)' },
  { value: 'memberUid', label: 'Members by name (posixGroup)' },
  { value: 'memberOf', label: 'memberOf on the account' },
]

// What a certificate that was fetched would have trusted.
const trusted = (c: ServerCertificate) => ({
  ca: `${c.trustedSubject} (CA)`,
  server: 'This certificate',
  system: 'Nothing added: a CA of the system issued it',
}[c.trusts ?? 'server'])

// The settings as they are sent: a group with the whole cluster has no
// namespaces, whatever was ticked before that was chosen.
const outgoing = (form: DirectorySettings): DirectorySettings => ({
  ...form,
  mappings: form.mappings.map(m => ({ ...m, namespaces: m.wholeCluster ? [] : m.namespaces })),
})

// How a directory is reached, and which of its groups get which role: Active
// Directory, or LDAP, which has more to say about itself. One account at a
// time is given a role on the Users page; that wins over what is here.
export function DirectoryPage({ kind }: { kind: DirectoryKind }) {
  const { name, badge } = DIRECTORIES[kind]
  const ldap = kind === 'ldap'
  const api = directoryApi(kind)
  const { can } = useAuth()
  const canManage = can('system', 'manage')
  const toast = useToast()
  const [form, setForm] = useState<DirectorySettings | null>(null)
  const [failed, setFailed] = useState(false)
  const [roles, setRoles] = useState<string[]>(['admin', 'viewer'])
  const [saving, setSaving] = useState(false)
  // A mapping row keeps its place: reordering or removing a row gives the
  // rows new keys.
  const [rowsVersion, setRowsVersion] = useState(0)
  // The settings as they were read. Their namespaces stay listed when they
  // are unticked, also those the cluster no longer has; and the saved bind
  // password goes with their server and certificate, and no other.
  const [saved, setSaved] = useState<DirectorySettings | null>(null)
  const [namespaces, setNamespaces] = useState<string[]>([])
  const [namespacesFailed, setNamespacesFailed] = useState(false)
  // The certificate fetched from a server URL, or why none was.
  const [fetching, setFetching] = useState(false)
  const [certificate, setCertificate] = useState<{ url: string; cert?: ServerCertificate; error?: string } | null>(null)

  const [testName, setTestName] = useState('')
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<DirectoryTestResult | null>(null)
  const [testError, setTestError] = useState('')
  const [tested, setTested] = useState('')

  const load = () => {
    setFailed(false)
    api.get().then(s => { setForm({ ...s, bindPassword: '' }); setSaved(s); setRowsVersion(v => v + 1) }).catch(() => setFailed(true))
  }
  const loadNamespaces = () => {
    setNamespacesFailed(false)
    namespaceApi.list().then(setNamespaces).catch(() => setNamespacesFailed(true))
  }
  useEffect(() => {
    setForm(null); setTestResult(null); setTestError(''); setTestName(''); setCertificate(null)
    load()
    loadNamespaces()
    roleApi.list().then(rs => setRoles(rs.map(r => r.name))).catch(() => {})
  }, [kind])

  const set = (patch: Partial<DirectorySettings>) => setForm(f => f && { ...f, ...patch })
  const setMappings = (change: (ms: DirectoryMapping[]) => DirectoryMapping[], reorder = false) => {
    setForm(f => f && { ...f, mappings: change(f.mappings) })
    if (reorder) setRowsVersion(v => v + 1)
  }
  const editMapping = (i: number, patch: Partial<DirectoryMapping>) =>
    setMappings(ms => ms.map((m, j) => (j === i ? { ...m, ...patch } : m)))
  const move = (i: number, by: number) => setMappings(ms => {
    const out = [...ms]
    ;[out[i], out[i + by]] = [out[i + by], out[i]]
    return out
  }, true)

  const save = async () => {
    if (!form) return
    setSaving(true)
    try {
      await api.save(outgoing(form))
      toast.success(`${name} settings saved. ${name} accounts sign in again.`)
      load()
    } catch (err) {
      toast.error(said(err, `Failed to save the ${name} settings.`))
    } finally {
      setSaving(false)
    }
  }

  const test = async () => {
    if (!form) return
    setTesting(true); setTestResult(null); setTestError('')
    try {
      setTestResult(await api.test(outgoing(form), testName.trim()))
      setTested(testName.trim())
    } catch (err) {
      setTestError(said(err, 'The test failed.'))
    } finally {
      setTesting(false)
    }
  }

  const getCertificate = async () => {
    if (!form) return
    const url = form.url
    setFetching(true); setCertificate(null)
    try {
      setCertificate({ url, cert: await api.certificate(url) })
    } catch (err) {
      setCertificate({ url, error: said(err, 'The certificate could not be fetched.') })
    } finally {
      setFetching(false)
    }
  }

  if (failed) {
    return (
      <div className="flex flex-col gap-3">
        <p className="text-sm text-destructive">Failed to load the {name} settings.</p>
        <Button size="sm" variant="outline" className="w-fit" onClick={load}>Retry</Button>
      </div>
    )
  }
  if (!form) return <div className="text-sm text-muted-foreground">Loading…</div>

  const account = testResult?.account
  // What was fetched is the certificate of that URL and of no other.
  const presented = certificate?.url === form.url ? certificate : null
  const passwordKept = !!form.bindPasswordSet && !!saved && saved.url === form.url
    && saved.tlsServerName === form.tlsServerName && saved.caCert.trim() === form.caCert.trim()
  const known = [...namespaces, ...(saved?.mappings ?? []).flatMap(m => m.namespaces)]
  const unticked = form.mappings.some(m => !m.wholeCluster && m.namespaces.length === 0)
  return (
    <>
      <div className={`flex flex-col gap-4 ${FORM_WIDTH}`}>
        <Card>
          <CardHeader className="border-b pb-3">
            <CardTitle className="text-sm font-medium">Connection</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 pt-4">
            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <Checkbox aria-label={`Enable ${name}`} checked={form.enabled} disabled={!canManage}
                onCheckedChange={on => set({ enabled: on === true })} />
              Enable
            </label>
            <div className={`grid gap-3 ${ldap ? 'grid-cols-[10rem_1fr_1fr]' : 'grid-cols-2'}`}>
              {ldap && (
                <div className="flex flex-col gap-1">
                  <Label htmlFor={`${kind}-encryption`} className="text-xs">Encryption</Label>
                  {/* The URL's scheme says which: ldap:// is StartTLS. */}
                  <Select value={form.url.startsWith('ldap://') ? 'ldap' : 'ldaps'} disabled={!canManage}
                    onValueChange={scheme => set({ url: `${scheme}://${form.url.replace(/^[a-z]*:\/\//i, '')}` })}>
                    <SelectTrigger id={`${kind}-encryption`} className="h-8 w-full text-sm"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        <SelectItem value="ldaps">LDAPS</SelectItem>
                        <SelectItem value="ldap">StartTLS</SelectItem>
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </div>
              )}
              <div className="flex flex-col gap-1">
                <Label htmlFor={`${kind}-url`} className="text-xs">Server URL</Label>
                <Input id={`${kind}-url`} className="h-8 font-mono text-sm"
                  value={form.url} disabled={!canManage} onChange={e => set({ url: e.target.value })} />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor={`${kind}-tls-name`} className="text-xs">Certificate name (optional)</Label>
                <Input id={`${kind}-tls-name`} className="h-8 font-mono text-sm"
                  value={form.tlsServerName} disabled={!canManage} onChange={e => set({ tlsServerName: e.target.value })} />
              </div>
            </div>
            <div className="flex flex-col gap-1">
              <div className="flex items-end justify-between">
                <Label htmlFor={`${kind}-ca`} className="text-xs">CA certificate (PEM)</Label>
                {canManage && (
                  <Button size="sm" variant="outline" onClick={getCertificate} disabled={fetching || !form.url.trim()}>
                    {fetching ? 'Getting…' : 'Get from server'}
                  </Button>
                )}
              </div>
              <textarea id={`${kind}-ca`} rows={5} spellCheck={false} disabled={!canManage}
                className="rounded-md border bg-transparent px-3 py-2 font-mono text-xs shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:opacity-50"
                placeholder="-----BEGIN CERTIFICATE-----"
                value={form.caCert} onChange={e => set({ caCert: e.target.value })} />
              {presented?.error && <p role="alert" className="text-sm text-destructive">{presented.error}</p>}
              {presented?.cert && (
                <div role="group" aria-label="Certificate of the server" className="mt-1 rounded-md border p-3 text-sm">
                  <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
                    <dt className="text-xs text-muted-foreground">Names</dt>
                    <dd className="max-h-20 overflow-y-auto break-all font-mono text-xs">{presented.cert.names.join(', ') || presented.cert.subject}</dd>
                    <dt className="text-xs text-muted-foreground">Issuer</dt>
                    <dd className="max-h-20 overflow-y-auto break-all font-mono text-xs">{presented.cert.issuer}</dd>
                    <dt className="text-xs text-muted-foreground">Expires</dt>
                    <dd className="font-mono text-xs">{formatTWTime(presented.cert.notAfter)}</dd>
                    <dt className="text-xs text-muted-foreground">SHA-256</dt>
                    <dd className="break-all font-mono text-xs">{presented.cert.fingerprint}</dd>
                    {!presented.cert.problem && (
                      <>
                        <dt className="text-xs text-muted-foreground">Certificate name</dt>
                        <dd className="break-all font-mono text-xs">
                          {presented.cert.tlsServerName || presented.cert.host}
                          {presented.cert.tlsServerName && (
                            <span className="ml-2 rounded-sm bg-amber-500/15 px-1.5 py-0.5 font-sans text-amber-700">Server URL has {presented.cert.host}</span>
                          )}
                        </dd>
                        <dt className="text-xs text-muted-foreground">Trusts</dt>
                        <dd className="break-all text-xs">{trusted(presented.cert)}</dd>
                        {presented.cert.trusts === 'ca' && (
                          <>
                            <dt className="text-xs text-muted-foreground">CA SHA-256</dt>
                            <dd className="break-all font-mono text-xs">{presented.cert.trustedFingerprint}</dd>
                          </>
                        )}
                      </>
                    )}
                  </dl>
                  {presented.cert.problem ? (
                    <p role="alert" className="mt-2 text-destructive">{presented.cert.problem}</p>
                  ) : (
                    <div className="mt-3 flex gap-2">
                      <Button size="sm" onClick={() => {
                        set({ caCert: presented.cert!.caCert, tlsServerName: presented.cert!.tlsServerName })
                        setCertificate(null)
                      }}>Trust</Button>
                      <Button size="sm" variant="outline" onClick={() => setCertificate(null)}>Cancel</Button>
                    </div>
                  )}
                </div>
              )}
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="flex flex-col gap-1">
                <Label htmlFor={`${kind}-bind`} className="text-xs">Bind account</Label>
                <Input id={`${kind}-bind`} className="h-8 font-mono text-sm"
                  value={form.bindDN} disabled={!canManage} onChange={e => set({ bindDN: e.target.value })} />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor={`${kind}-bind-password`} className="text-xs">Bind password</Label>
                <Input id={`${kind}-bind-password`} className="h-8 text-sm" type="password" autoComplete="new-password"
                  placeholder={passwordKept ? 'Saved. Leave empty to keep it.' : ''}
                  value={form.bindPassword ?? ''} disabled={!canManage} onChange={e => set({ bindPassword: e.target.value })} />
              </div>
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor={`${kind}-base`} className="text-xs">Base DN</Label>
              <Input id={`${kind}-base`} className="h-8 font-mono text-sm"
                value={form.baseDN} disabled={!canManage} onChange={e => set({ baseDN: e.target.value })} />
            </div>
          </CardContent>
        </Card>

        {ldap && (
          <Card>
            <CardHeader className="border-b pb-3">
              <CardTitle className="text-sm font-medium">Accounts and groups</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-3 pt-4">
              <div className="grid grid-cols-2 gap-3">
                <div className="flex flex-col gap-1">
                  <Label htmlFor={`${kind}-user-attribute`} className="text-xs">User name attribute</Label>
                  <Input id={`${kind}-user-attribute`} className="h-8 font-mono text-sm"
                    value={form.userAttribute ?? ''} disabled={!canManage} onChange={e => set({ userAttribute: e.target.value })} />
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor={`${kind}-user-filter`} className="text-xs">User filter</Label>
                  <Input id={`${kind}-user-filter`} className="h-8 font-mono text-sm"
                    value={form.userFilter ?? ''} disabled={!canManage} onChange={e => set({ userFilter: e.target.value })} />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="flex flex-col gap-1">
                  <Label htmlFor={`${kind}-groups`} className="text-xs">Groups</Label>
                  <Select value={form.groups ?? 'member'} disabled={!canManage}
                    onValueChange={groups => set({ groups: groups as DirectorySettings['groups'] })}>
                    <SelectTrigger id={`${kind}-groups`} className="h-8 w-full text-sm"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {GROUPS_BY.map(g => <SelectItem key={g.value} value={g.value}>{g.label}</SelectItem>)}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor={`${kind}-group-base-dn`} className="text-xs">Group base DN</Label>
                  <Input id={`${kind}-group-base-dn`} className="h-8 font-mono text-sm" placeholder={form.baseDN}
                    value={form.groupBaseDN ?? ''} disabled={!canManage} onChange={e => set({ groupBaseDN: e.target.value })} />
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        <Card>
          <CardHeader className="border-b pb-3">
            <CardTitle className="text-sm font-medium">Group access</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 pt-4">
            {canManage && namespacesFailed && (
              <div className="flex flex-col gap-3">
                <p className="text-sm text-destructive">Failed to load namespaces.</p>
                <Button size="sm" variant="outline" className="w-fit" onClick={loadNamespaces}>Retry</Button>
              </div>
            )}
            {form.mappings.length > 0 && (
              <div className="flex flex-col divide-y">
                <div className={`${MAPPING_ROW} pb-2`}>
                  <span className="text-xs text-muted-foreground">{badge} group (name or DN)</span>
                  <span className="text-xs text-muted-foreground">Role</span>
                </div>
                {form.mappings.map((m, i) => (
                  // Rows have no identity but their place, and are edited in place.
                  // eslint-disable-next-line react/no-array-index-key
                  <div key={`${rowsVersion}-${i}`} className={`${MAPPING_ROW} py-3 last:pb-0`}>
                    <Input aria-label={`Group ${i + 1}`} className="h-8 text-sm" value={m.group}
                      disabled={!canManage} onChange={e => editMapping(i, { group: e.target.value })} />
                    <Select value={m.role} onValueChange={role => editMapping(i, { role })} disabled={!canManage}>
                      <SelectTrigger aria-label={`Role ${i + 1}`} className="h-8 w-full text-sm"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {[...new Set([...roles, m.role])].map(r => <SelectItem key={r} value={r}>{r}</SelectItem>)}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    {canManage ? (
                      <div className="flex">
                        <Button variant="ghost" size="icon" className="size-8" aria-label={`Move group ${i + 1} up`}
                          disabled={i === 0} onClick={() => move(i, -1)}><IconArrowUp size={14} /></Button>
                        <Button variant="ghost" size="icon" className="size-8" aria-label={`Move group ${i + 1} down`}
                          disabled={i === form.mappings.length - 1} onClick={() => move(i, 1)}><IconArrowDown size={14} /></Button>
                        <Button variant="ghost" size="icon" className="size-8" aria-label={`Remove group ${i + 1}`}
                          onClick={() => setMappings(ms => ms.filter((_, j) => j !== i), true)}><IconTrash size={14} /></Button>
                      </div>
                    ) : <span />}
                    <div className="col-span-3">
                      {canManage ? (
                        <AccessPicker label={`Access of group ${i + 1}`} namespaces={known}
                          limited={!m.wholeCluster} onLimited={limited => editMapping(i, { wholeCluster: !limited })}
                          chosen={m.namespaces} onChosen={chosen => editMapping(i, { namespaces: chosen })} />
                      ) : (
                        <span className="font-mono text-xs">{m.wholeCluster ? 'Whole cluster' : m.namespaces.join(', ')}</span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
            {form.mappings.length === 0 && (
              <p className="text-sm text-muted-foreground">No groups.</p>
            )}
            {canManage && (
              <Button size="sm" variant="outline" className="w-fit"
                onClick={() => setMappings(ms => [...ms, { group: '', role: 'viewer', namespaces: [], wholeCluster: true }])}>
                + Add Group
              </Button>
            )}
          </CardContent>
        </Card>

        {canManage && (
          <Card>
            <CardHeader className="border-b pb-3">
              <CardTitle className="text-sm font-medium">Test</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-3 pt-4">
              <div className="flex items-end gap-2">
                <div className="flex flex-col gap-1">
                  <Label htmlFor={`${kind}-test-user`} className="text-xs">Username (optional)</Label>
                  <Input id={`${kind}-test-user`} className="h-8 w-64 text-sm" value={testName}
                    onChange={e => setTestName(e.target.value)} onKeyDown={e => e.key === 'Enter' && test()} />
                </div>
                <Button size="sm" variant="outline" onClick={test} disabled={testing}>
                  {testing ? 'Testing…' : 'Test'}
                </Button>
              </div>
              {testError && <p role="alert" className="text-sm text-destructive">{testError}</p>}
              {testResult && (
                <div role="status" className="rounded-md border p-3 text-sm">
                  <p>Connected, and the bind account was accepted.</p>
                  {tested && !testResult.found && <p className="text-destructive">No account named "{tested}" was found under the base DN.</p>}
                  {account && testResult.found && (
                    <div className="mt-2 flex flex-col gap-1">
                      <p>Account <span className="font-mono text-xs">{account.username}</span>{account.disabled && <span className="text-destructive"> is disabled in {name} and cannot sign in</span>}</p>
                      <p className="break-all font-mono text-xs text-muted-foreground">{account.dn}</p>
                      <p>Groups: {account.groups.length === 0 ? 'none' : account.groups.map(g => g.name || g.dn).join(', ')}</p>
                      {account.mapped ? (
                        <p>By its groups: role <strong>{account.role}</strong>, {account.namespaces.length === 0 ? 'whole cluster' : `namespaces ${account.namespaces.join(', ')}`}.</p>
                      ) : (
                        <p>In no group listed above. It can sign in only if it is added on the Users page.</p>
                      )}
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {canManage && (
          <FormActions>
            <Button size="sm" onClick={save} disabled={saving || unticked}>{saving ? 'Saving…' : 'Save'}</Button>
          </FormActions>
        )}
      </div>
    </>
  )
}
