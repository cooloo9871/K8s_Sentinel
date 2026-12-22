import { useEffect, useState } from 'react'
import { IconTrash } from '@tabler/icons-react'
import { Card, CardContent } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { internalNetworksApi, type InternalNetwork } from '../api/client'
import { useAuth } from '../layout/AuthContext'
import { useToast } from '../layout/AppToaster'
import { FormActions, FORM_WIDTH } from '../components/SettingsLayout'

// The address ranges outside the cluster that are the organisation's own. The
// Network Topology draws an address in one as that network's, not as the
// internet's. The server checks the list; a refusal is shown as it words it.
export function InternalNetworksPage() {
  const { can } = useAuth()
  const isAdmin = can('system', 'manage')
  const toast = useToast()
  const [rows, setRows] = useState<InternalNetwork[] | null>(null)
  const [failed, setFailed] = useState(false)
  const [saving, setSaving] = useState(false)

  const load = () => {
    setFailed(false)
    internalNetworksApi.get().then(r => setRows(r.networks)).catch(() => setFailed(true))
  }
  useEffect(load, [])

  const edit = (i: number, patch: Partial<InternalNetwork>) =>
    setRows(rs => rs && rs.map((r, j) => (j === i ? { ...r, ...patch } : r)))

  const save = async () => {
    if (!rows) return
    setSaving(true)
    try {
      setRows((await internalNetworksApi.set(rows)).networks)
      toast.success('Internal networks updated.')
    } catch (err) {
      const said = (err as { response?: { data?: unknown } }).response?.data
      toast.error(typeof said === 'string' && said.trim() ? said.trim() : 'Failed to update internal networks.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      <div className="mb-6">
        <h4 className="text-xl font-semibold">Internal Networks</h4>
      </div>

      <Card className={FORM_WIDTH}>
        <CardContent className="flex flex-col gap-3 pt-4">
          {failed ? (
            <div className="flex flex-col gap-3">
              <p className="text-sm text-destructive">Failed to load internal networks.</p>
              <Button size="sm" variant="outline" className="w-fit" onClick={load}>Retry</Button>
            </div>
          ) : !rows ? (
            <div className="text-sm text-muted-foreground">Loading…</div>
          ) : (<>
            {rows.length > 0 && (
              <div className="grid grid-cols-[1fr_1fr_auto] items-center gap-x-2 gap-y-2">
                <span className="text-xs text-muted-foreground">Name</span>
                <span className="text-xs text-muted-foreground">Address range (CIDR)</span>
                <span />
                {rows.map((r, i) => (
                  // Rows have no identity but their place, and are edited in place.
                  // eslint-disable-next-line react/no-array-index-key
                  <div key={i} className="contents">
                    <Input
                      aria-label={`Name ${i + 1}`}
                      value={r.name}
                      onChange={e => edit(i, { name: e.target.value })}
                      className="h-8 text-sm"
                      disabled={!isAdmin}
                    />
                    <Input
                      aria-label={`Address range ${i + 1}`}
                      value={r.cidr}
                      onChange={e => edit(i, { cidr: e.target.value })}
                      className="h-8 text-sm font-mono"
                      disabled={!isAdmin}
                    />
                    {isAdmin ? (
                      <Button
                        variant="ghost" size="icon" className="size-8"
                        aria-label={`Remove ${r.name || `network ${i + 1}`}`}
                        onClick={() => setRows(rs => rs && rs.filter((_, j) => j !== i))}
                      >
                        <IconTrash size={14} />
                      </Button>
                    ) : <span />}
                  </div>
                ))}
              </div>
            )}
            {rows.length === 0 && !isAdmin && (
              <div className="text-sm text-muted-foreground">No internal networks.</div>
            )}
            {isAdmin && (<>
              <Button size="sm" variant="outline" className="w-fit" onClick={() => setRows(rs => [...(rs ?? []), { name: '', cidr: '' }])}>
                + Add Network
              </Button>
              <FormActions>
                <Button size="sm" onClick={save} disabled={saving}>{saving ? 'Saving…' : 'Save'}</Button>
              </FormActions>
            </>)}
          </>)}
        </CardContent>
      </Card>
    </>
  )
}
