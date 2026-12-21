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
import { CommaListInput } from '../components/CommaListInput'
import {
  directoryApi, roleApi, type DirectoryMapping, type DirectorySettings, type DirectoryTestResult,
} from '../api/client'
import { useAuth } from '../layout/AuthContext'
import { useToast } from '../layout/AppToaster'

const said = (err: unknown, fallback: string) =>
  err instanceof Error && err.message ? err.message : fallback

// How Active Directory is reached, and which of its groups get which role.
// One account at a time is given a role on the Users page; that wins over
// what is here.
export function DirectoryPage() {
  const { can } = useAuth()
  const canManage = can('system', 'manage')
  const toast = useToast()
  const [form, setForm] = useState<DirectorySettings | null>(null)
  const [failed, setFailed] = useState(false)
  const [roles, setRoles] = useState<string[]>(['admin', 'viewer'])
  const [saving, setSaving] = useState(false)
  // A mapping row keeps its place, and its namespaces field keeps what was
  // typed: reordering or removing a row gives the rows new keys.
  const [rowsVersion, setRowsVersion] = useState(0)

  const [testName, setTestName] = useState('')
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<DirectoryTestResult | null>(null)
  const [testError, setTestError] = useState('')
  const [tested, setTested] = useState('')

  const load = () => {
    setFailed(false)
    directoryApi.get().then(s => { setForm({ ...s, bindPassword: '' }); setRowsVersion(v => v + 1) }).catch(() => setFailed(true))
  }
  useEffect(() => {
    load()
    roleApi.list().then(rs => setRoles(rs.map(r => r.name))).catch(() => {})
  }, [])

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
      await directoryApi.save(form)
      toast.success('Active Directory settings saved. Active Directory accounts sign in again.')
      load()
    } catch (err) {
      toast.error(said(err, 'Failed to save the Active Directory settings.'))
    } finally {
      setSaving(false)
    }
  }

  const test = async () => {
    if (!form) return
    setTesting(true); setTestResult(null); setTestError('')
    try {
      setTestResult(await directoryApi.test(form, testName.trim()))
      setTested(testName.trim())
    } catch (err) {
      setTestError(said(err, 'The test failed.'))
    } finally {
      setTesting(false)
    }
  }

  if (failed) {
    return (
      <div className="flex flex-col gap-3">
        <p className="text-sm text-destructive">Failed to load the Active Directory settings.</p>
        <Button size="sm" variant="outline" className="w-fit" onClick={load}>Retry</Button>
      </div>
    )
  }
  if (!form) return <div className="text-sm text-muted-foreground">Loading…</div>

  const account = testResult?.account
  return (
    <>
      <div className="mb-6">
        <h4 className="text-xl font-semibold">Active Directory</h4>
        <p className="mt-1 max-w-3xl text-sm text-muted-foreground">
          People sign in on the same form with their Active Directory name and password. Local accounts
          keep working and are tried first, so a local admin can still sign in when Active Directory
          cannot be reached.
        </p>
      </div>

      <div className="flex max-w-3xl flex-col gap-4">
        <Card>
          <CardHeader className="border-b pb-3">
            <CardTitle className="text-sm font-medium">Connection</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 pt-4">
            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <Checkbox checked={form.enabled} disabled={!canManage}
                onCheckedChange={on => set({ enabled: on === true })} />
              Let Active Directory accounts sign in
            </label>
            <div className="grid grid-cols-2 gap-3">
              <div className="flex flex-col gap-1">
                <Label htmlFor="ad-url" className="text-xs">Server URL</Label>
                <Input id="ad-url" className="h-8 font-mono text-sm" placeholder="ldaps://dc01.example.com:636"
                  value={form.url} disabled={!canManage} onChange={e => set({ url: e.target.value })} />
                <p className="text-[11px] text-muted-foreground">LDAPS only: passwords are never sent unencrypted.</p>
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="ad-tls-name" className="text-xs">Certificate name (optional)</Label>
                <Input id="ad-tls-name" className="h-8 font-mono text-sm" placeholder="dc01.example.com"
                  value={form.tlsServerName} disabled={!canManage} onChange={e => set({ tlsServerName: e.target.value })} />
                <p className="text-[11px] text-muted-foreground">
                  The name on the server's certificate, when the URL has an IP address or another name.
                </p>
              </div>
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="ad-ca" className="text-xs">CA certificate (PEM)</Label>
              <textarea id="ad-ca" rows={5} spellCheck={false} disabled={!canManage}
                className="rounded-md border bg-transparent px-3 py-2 font-mono text-xs shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:opacity-50"
                placeholder="-----BEGIN CERTIFICATE-----"
                value={form.caCert} onChange={e => set({ caCert: e.target.value })} />
              <p className="text-[11px] text-muted-foreground">
                The certificate authority that issued the domain controller's certificate. The server's
                certificate is always checked.
              </p>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="flex flex-col gap-1">
                <Label htmlFor="ad-bind" className="text-xs">Bind account</Label>
                <Input id="ad-bind" className="h-8 font-mono text-sm" placeholder="svc-sentinel@example.com"
                  value={form.bindDN} disabled={!canManage} onChange={e => set({ bindDN: e.target.value })} />
                <p className="text-[11px] text-muted-foreground">
                  An ordinary account Sentinel reads the directory with. It needs no special rights.
                </p>
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="ad-bind-password" className="text-xs">Bind password</Label>
                <Input id="ad-bind-password" className="h-8 text-sm" type="password" autoComplete="new-password"
                  placeholder={form.bindPasswordSet ? 'Saved. Leave empty to keep it.' : ''}
                  value={form.bindPassword ?? ''} disabled={!canManage} onChange={e => set({ bindPassword: e.target.value })} />
              </div>
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="ad-base" className="text-xs">Base DN</Label>
              <Input id="ad-base" className="h-8 font-mono text-sm" placeholder="DC=example,DC=com"
                value={form.baseDN} disabled={!canManage} onChange={e => set({ baseDN: e.target.value })} />
              <p className="text-[11px] text-muted-foreground">Where accounts and groups are searched for.</p>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="border-b pb-3">
            <CardTitle className="text-sm font-medium">Group access</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 pt-4">
            <p className="text-xs text-muted-foreground">
              Members of a group, nested groups included, sign in with the role and namespaces given here.
              For someone in several, the first from the top applies. A role given to one account on the
              Users page wins over these. An account with neither is refused.
            </p>
            {form.mappings.length > 0 && (
              <div className="grid grid-cols-[1.4fr_10rem_1.2fr_auto] items-center gap-x-2 gap-y-2">
                <span className="text-xs text-muted-foreground">AD group (name or DN)</span>
                <span className="text-xs text-muted-foreground">Role</span>
                <span className="text-xs text-muted-foreground">Namespaces (empty: whole cluster)</span>
                <span />
                {form.mappings.map((m, i) => (
                  // Rows have no identity but their place, and are edited in place.
                  // eslint-disable-next-line react/no-array-index-key
                  <div key={`${rowsVersion}-${i}`} className="contents">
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
                      <CommaListInput className="h-8 font-mono text-xs" placeholder="Whole cluster"
                        value={m.namespaces} onChange={namespaces => editMapping(i, { namespaces })} />
                    ) : (
                      <span className="font-mono text-xs">{m.namespaces.join(', ') || 'Whole cluster'}</span>
                    )}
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
                  </div>
                ))}
              </div>
            )}
            {form.mappings.length === 0 && (
              <p className="text-sm text-muted-foreground">No groups. Only accounts added on the Users page can sign in.</p>
            )}
            {canManage && (
              <Button size="sm" variant="outline" className="w-fit"
                onClick={() => setMappings(ms => [...ms, { group: '', role: 'viewer', namespaces: [] }])}>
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
              <p className="text-xs text-muted-foreground">
                Tries the settings above as they are now, saved or not. With a username it also shows which
                groups that account is in and what they give it. Nobody's password is asked for.
              </p>
              <div className="flex items-end gap-2">
                <div className="flex flex-col gap-1">
                  <Label htmlFor="ad-test-user" className="text-xs">Username (optional)</Label>
                  <Input id="ad-test-user" className="h-8 w-64 text-sm" value={testName}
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
                      <p>Account <span className="font-mono text-xs">{account.username}</span>{account.disabled && <span className="text-destructive"> is disabled in Active Directory and cannot sign in</span>}</p>
                      <p className="break-all font-mono text-xs text-muted-foreground">{account.dn}</p>
                      <p>Groups: {account.groups.length === 0 ? 'none' : account.groups.map(g => g.name).join(', ')}</p>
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
          <div>
            <Button size="sm" onClick={save} disabled={saving}>{saving ? 'Saving…' : 'Save'}</Button>
          </div>
        )}
      </div>
    </>
  )
}
