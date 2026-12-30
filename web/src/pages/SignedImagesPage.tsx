import { Fragment, useCallback, useEffect, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import axios from 'axios'
import { signedImagesApi, type SignedImageResult, type SignedImageRow, type SignedImagesPageData } from '../api/client'
import { useAuth } from '../layout/AuthContext'
import { Card, CardContent } from '@/components/ui/card'
import {
  Table, TableHeader, TableBody, TableRow, TableHead, TableCell,
} from '@/components/ui/table'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { NamespaceSelect } from '../components/NamespaceSelect'
import { FilterPopover } from '../components/FilterPopover'
import { formatTWTime } from '../utils/time'

// Which of the images the cluster runs are signed as a Signed Images policy
// asks. It only tells: nothing is admitted or refused by the policy.
//
// The three answers of a check are never put together, and neither is an
// image the policy does not name, or one whose answer has not come yet.

export const RESULT_LABEL: Record<SignedImageResult, string> = {
  'signed': 'Signed',
  'not-signed': 'Not signed',
  'not-checked': 'Not checked',
  'checking': 'Checking',
  'not-covered': 'Not covered',
}

const RESULT_ORDER: SignedImageResult[] = ['not-signed', 'not-checked', 'checking', 'signed', 'not-covered']

// What is said under an image: why it could not be checked, and why it is
// not signed when that is more than there being no signature.
export function reasonOf(row: SignedImageRow): string {
  if (row.result === 'not-checked') return row.reason ?? ''
  if (row.result === 'not-signed' && row.reason !== 'No signature') return row.reason ?? ''
  return ''
}

export const shortDigest = (digest: string) => digest.replace(/^sha256:/, '').slice(0, 12)

function Result({ row }: { row: SignedImageRow }) {
  switch (row.result) {
    case 'signed':
      return <span>Signed <span className="text-muted-foreground">{row.key}</span></span>
    case 'not-signed':
      return <Badge variant="destructive">Not signed</Badge>
    case 'not-checked':
      return <Badge variant="outline" className="border-amber-300 bg-amber-50 text-amber-800">Not checked</Badge>
    default:
      return <span className="text-muted-foreground">{RESULT_LABEL[row.result]}</span>
  }
}

export function SignedImagesPage() {
  const { name = '' } = useParams()
  const { limited, can } = useAuth()
  // Entering a registry is for an account that manages them for the cluster.
  const entersRegistries = !limited && can('vulnerabilities', 'manage')

  const [data, setData] = useState<SignedImagesPageData | null>(null)
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')
  const [query, setQuery] = useState('')
  const [namespace, setNamespace] = useState('')
  const [results, setResults] = useState<string[]>([])
  const [page, setPage] = useState(1)
  const [busy, setBusy] = useState(false)
  // The lines whose digest is shown in full.
  const [whole, setWhole] = useState<Set<string>>(new Set())

  // The search is sent when the typing stops.
  useEffect(() => {
    const t = setTimeout(() => { setQuery(search.trim()); setPage(1) }, 300)
    return () => clearTimeout(t)
  }, [search])

  const latest = useRef(0)
  const load = useCallback((again: boolean) => {
    const turn = ++latest.current
    const params: Record<string, string> = { page: String(page) }
    if (query) params.q = query
    if (namespace) params.namespace = namespace
    if (results.length) params.result = results.join(',')
    if (again) params.refresh = '1'
    if (again) setBusy(true)
    return signedImagesApi.images(name, params)
      .then(d => { if (turn === latest.current) { setData(d); setError('') } })
      .catch(e => {
        if (turn !== latest.current) return
        setError(axios.isAxiosError(e) && typeof e.response?.data === 'string' ? e.response.data.trim() : 'The images could not be read.')
      })
      .finally(() => { if (again) setBusy(false) })
  }, [name, page, query, namespace, results])

  useEffect(() => { load(false) }, [load])

  // While registries are being asked, what has come is read every few seconds.
  const pending = data ? data.asking > 0 || data.counts.checking > 0 : false
  useEffect(() => {
    if (!pending) return
    const t = setInterval(() => load(false), 3000)
    return () => clearInterval(t)
  }, [pending, load])

  // "Check again" asks a registry no sooner than the page is told. Until then
  // the button cannot be pressed, instead of being pressed for nothing.
  const againAt = data?.againAt ? Date.parse(data.againAt) : 0
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    setNow(Date.now())
    if (!againAt || againAt <= Date.now()) return
    const t = setTimeout(() => setNow(Date.now()), Math.min(againAt - Date.now(), 2 ** 31 - 1))
    return () => clearTimeout(t)
  }, [againAt])
  const tooSoon = againAt > now

  const counts = data?.counts
  const from = data && data.total > 0 ? (data.page - 1) * data.pageSize + 1 : 0
  const to = data ? Math.min(data.page * data.pageSize, data.total) : 0

  return (
    <>
      <div className="mb-6 flex flex-wrap items-center gap-2">
        <h4 className="text-xl font-semibold">{name}</h4>
        <Badge variant="outline" className="text-[10px]">Not enforced</Badge>
      </div>

      <div className="mb-4 flex items-center gap-2">
        <Input placeholder="Search image or workload..." aria-label="Search image or workload"
          value={search} onChange={e => setSearch(e.target.value)} className="h-8 w-56 text-sm" />
        <NamespaceSelect value={namespace} onChange={v => { setNamespace(v); setPage(1) }}
          namespaces={data?.namespaces ?? []} noneLabel="All namespaces" className="h-8 w-48 text-sm" />
        <FilterPopover sections={[{
          label: 'Result',
          value: results,
          onChange: v => { setResults(v); setPage(1) },
          options: RESULT_ORDER.map(key => ({ key, label: RESULT_LABEL[key] })),
        }]} />
        <Button variant="outline" size="sm" className="ml-auto" disabled={busy || pending || tooSoon || !data}
          onClick={() => load(true)}>
          {pending ? 'Checking…' : 'Check Again'}
        </Button>
      </div>

      {error && <p role="alert" className="mb-4 text-sm text-destructive">{error}</p>}
      {data?.problems.map(p => <p key={p} role="alert" className="mb-2 text-sm text-destructive">{p}</p>)}

      {data && counts && (
        <Card className="overflow-x-hidden">
          <div className="flex flex-wrap items-center gap-6 border-b px-5 py-3 text-sm">
            <span className="text-muted-foreground">{counts.images} images</span>
            <span>{counts.signed} signed</span>
            <div className="flex items-center gap-1.5">
              <span className="size-2 rounded-full bg-destructive" />
              <span className="text-destructive">{counts.notSigned} not signed</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="size-2 rounded-full bg-amber-400" />
              <span className="text-amber-700">{counts.notChecked} not checked</span>
            </div>
            {counts.checking > 0 && <span className="text-muted-foreground">{counts.checking} checking</span>}
            <span className="text-muted-foreground">{counts.notCovered} not covered</span>
          </div>
          <CardContent className="p-0">
            {data.rows.length === 0 ? (
              <p className="py-10 text-center text-sm text-muted-foreground">
                {counts.images === 0 ? 'No images' : 'No images match the current filters.'}
              </p>
            ) : (
              // The widths are fixed, so that a long workload name wraps in its
              // own column and the image, which is what the page is about, has
              // what is left.
              <Table className="table-fixed">
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-28 xl:w-32">Result</TableHead>
                    <TableHead>Image</TableHead>
                    <TableHead className="w-24 xl:w-28">Namespace</TableHead>
                    <TableHead className="w-[20%]">Workload</TableHead>
                    <TableHead className="w-28 xl:w-44">Checked</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.rows.map(row => {
                    const key = [row.namespace, row.kind, row.name, row.image, row.digest].join(' ')
                    return (
                      <TableRow key={key}
                        className={row.result === 'not-signed' ? 'bg-destructive/5 hover:bg-destructive/10' : undefined}>
                        <TableCell className="align-top whitespace-normal [overflow-wrap:anywhere]"><Result row={row} /></TableCell>
                        <TableCell className="align-top whitespace-normal">
                          <span className="font-mono text-xs [overflow-wrap:anywhere]">
                            {row.image.split('/').map((part, i) => <Fragment key={i}>{i > 0 && <>/<wbr /></>}{part}</Fragment>)}
                          </span>
                          {row.digest && (
                            <p className="mt-1 font-mono text-xs text-muted-foreground">
                              <button type="button" className="text-left [overflow-wrap:anywhere] hover:text-foreground"
                                aria-expanded={whole.has(key)}
                                onClick={() => setWhole(prev => {
                                  const next = new Set(prev)
                                  if (!next.delete(key)) next.add(key)
                                  return next
                                })}>
                                {whole.has(key) ? row.digest : shortDigest(row.digest)}
                              </button>
                              {row.byTag && <Badge variant="outline" className="ml-2 font-sans text-[10px]">by tag</Badge>}
                            </p>
                          )}
                          {reasonOf(row) && (
                            <p className="mt-1 text-xs text-muted-foreground">
                              {reasonOf(row)}
                              {row.registry && entersRegistries && (
                                <Link to="/registries/new" className="ml-2 text-foreground underline underline-offset-2">Enter {row.registry}</Link>
                              )}
                            </p>
                          )}
                        </TableCell>
                        <TableCell className="align-top whitespace-normal [overflow-wrap:anywhere]">{row.namespace}</TableCell>
                        <TableCell className="align-top whitespace-normal [overflow-wrap:anywhere]">{row.kind} / {row.name}</TableCell>
                        <TableCell className="align-top whitespace-normal text-muted-foreground">{formatTWTime(row.checkedAt)}</TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            )}
          </CardContent>
          {data.total > data.pageSize && (
            <div className="flex items-center justify-end gap-3 border-t px-5 py-3 text-sm">
              <span className="text-muted-foreground">{from}–{to} of {data.total}</span>
              <Button variant="outline" size="sm" disabled={data.page <= 1} onClick={() => setPage(data.page - 1)}>Previous</Button>
              <Button variant="outline" size="sm" disabled={to >= data.total} onClick={() => setPage(data.page + 1)}>Next</Button>
            </div>
          )}
        </Card>
      )}
    </>
  )
}
