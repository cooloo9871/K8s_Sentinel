// @vitest-environment jsdom
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest'
import { render, screen, fireEvent, cleanup, waitFor, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import type { SignedImageRow, SignedImagesPageData } from '../api/client'

const images = vi.fn()
vi.mock('../api/client', async (actual) => ({
  ...(await actual<typeof import('../api/client')>()),
  signedImagesApi: { images: (...a: unknown[]) => images(...a) },
}))
let limited = false
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ limited, can: () => true }) }))

import { SignedImagesPage, reasonOf } from './SignedImagesPage'

const row = (over: Partial<SignedImageRow>): SignedImageRow => ({
  result: 'signed', image: 'registry.example.com/shop/cart:1.9', digest: 'sha256:' + 'a'.repeat(64),
  namespace: 'shop', kind: 'Deployment', name: 'cart', ...over,
})

const rows: SignedImageRow[] = [
  row({ result: 'not-signed', image: 'registry.example.com/shop/fx:latest', name: 'fx', reason: 'No signature', checkedAt: '2026-12-30T04:05:06Z' }),
  row({ result: 'not-signed', image: 'registry.example.com/shop/ledger:3', name: 'ledger', reason: "1 signature, none by one of the policy's keys" }),
  row({ result: 'not-checked', image: 'harbor.internal/shop/search:5', name: 'search', digest: '', registry: 'harbor.internal',
    reason: 'harbor.internal is not a public address, and the registry is not one entered under Registries' }),
  row({ result: 'checking', image: 'registry.example.com/shop/new:1', name: 'new', digest: '' }),
  row({ key: 'release-2026', byTag: true, checkedAt: '2026-12-30T04:05:06Z' }),
  row({ result: 'not-covered', image: 'nginx:1.29', name: 'proxy', digest: '' }),
]

const answer = (over: Partial<SignedImagesPageData> = {}): SignedImagesPageData => ({
  problems: [], namespaces: ['pay', 'shop'], asking: 0, total: rows.length, page: 1, pageSize: 100, rows,
  counts: { images: 6, signed: 1, notSigned: 2, notChecked: 1, checking: 0, notCovered: 1 }, ...over,
})

const open = () => render(
  <MemoryRouter initialEntries={['/policies/admission/shop-images/images']}>
    <Routes><Route path="/policies/admission/:name/images" element={<SignedImagesPage />} /></Routes>
  </MemoryRouter>,
)

const lastCall = () => images.mock.calls[images.mock.calls.length - 1]
const line = (image: string) => screen.getByText(image).closest('tr') as HTMLElement

beforeEach(() => { images.mockReset(); limited = false })
afterEach(() => { cleanup(); vi.useRealTimers() })

describe('the images of a Signed Images policy', () => {
  it('says of each image what was found, and never one answer for another', async () => {
    images.mockResolvedValue(answer())
    open()
    await screen.findByText('registry.example.com/shop/fx:latest')
    expect(within(line('registry.example.com/shop/fx:latest')).getByText('Not signed')).toBeTruthy()
    expect(within(line('harbor.internal/shop/search:5')).getByText('Not checked')).toBeTruthy()
    expect(within(line('harbor.internal/shop/search:5')).queryByText('Not signed')).toBeNull()
    expect(within(line('registry.example.com/shop/new:1')).getByText('Checking')).toBeTruthy()
    expect(within(line('nginx:1.29')).getByText('Not covered')).toBeTruthy()
    const signed = line('registry.example.com/shop/cart:1.9')
    expect(signed.textContent).toContain('Signed release-2026')
    // When it was checked, and that the answer is about the tag.
    expect(signed.textContent).toContain('2026/12/30 12:05:06')
    expect(within(signed).getByText('by tag')).toBeTruthy()
    expect(within(signed).getByText('aaaaaaaaaaaa')).toBeTruthy()
    // The counts, each its own.
    for (const text of ['6 images', '1 signed', '2 not signed', '1 not checked', '1 not covered']) {
      expect(screen.getByText(text)).toBeTruthy()
    }
  })

  it('gives the reason, and where to enter an internal registry', async () => {
    images.mockResolvedValue(answer())
    open()
    await screen.findByText('harbor.internal/shop/search:5')
    expect(screen.getByText(/is not a public address, and the registry is not one entered under Registries/)).toBeTruthy()
    expect(screen.getByText('Enter harbor.internal').getAttribute('href')).toBe('/registries/new')
    expect(screen.getByText(/1 signature, none by one of the policy's keys/)).toBeTruthy()
    // That there is no signature is what "Not signed" says already.
    expect(screen.queryByText('No signature')).toBeNull()
    expect(reasonOf(row({ result: 'signed', reason: 'anything' }))).toBe('')
  })

  it('does not send an account that cannot enter registries to do so', async () => {
    limited = true
    images.mockResolvedValue(answer())
    open()
    await screen.findByText('harbor.internal/shop/search:5')
    expect(screen.getByText(/is not a public address/)).toBeTruthy()
    expect(screen.queryByText('Enter harbor.internal')).toBeNull()
  })

  it('says nothing of refusing', async () => {
    images.mockResolvedValue(answer())
    open()
    await screen.findByText('nginx:1.29')
    expect(screen.getByText('Not enforced')).toBeTruthy()
    expect(document.body.textContent).not.toMatch(/refus|denied|deny|block|reject|violat/i)
  })

  it('says what of the policy cannot be read', async () => {
    images.mockResolvedValue(answer({ problems: ['"registry.example.com/shop/*/x:1.*" names no image: it is not a pattern Sentinel reads.'] }))
    open()
    expect((await screen.findByRole('alert')).textContent).toContain('names no image')
  })

  it('asks for a check again only when asked to, and not while one is under way', async () => {
    images.mockResolvedValue(answer())
    open()
    const button = await screen.findByRole('button', { name: 'Check Again' })
    expect(images).toHaveBeenCalledTimes(1)
    expect(images.mock.calls[0]).toEqual(['shop-images', { page: '1' }])
    images.mockResolvedValue(answer({ asking: 2 }))
    fireEvent.click(button)
    await waitFor(() => expect(images).toHaveBeenCalledTimes(2))
    expect(images.mock.calls[1]).toEqual(['shop-images', { page: '1', refresh: '1' }])
    const busy = await screen.findByRole('button', { name: 'Checking…' }) as HTMLButtonElement
    expect(busy.disabled).toBe(true)
  })

  it('cannot be asked to check again before a registry would be asked, and can from then on', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    images.mockResolvedValue(answer({ againAt: new Date(Date.now() + 20_000).toISOString() }))
    open()
    const button = await screen.findByRole('button', { name: 'Check Again' }) as HTMLButtonElement
    expect(button.disabled).toBe(true)
    fireEvent.click(button)
    expect(images).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(21_000)
    await waitFor(() => expect(button.disabled).toBe(false))
    // Nothing was asked for by the waiting.
    expect(images).toHaveBeenCalledTimes(1)
    fireEvent.click(button)
    await waitFor(() => expect(images.mock.calls[1]).toEqual(['shop-images', { page: '1', refresh: '1' }]))
  })

  it('gives the whole digest of a line when its short form is pressed', async () => {
    images.mockResolvedValue(answer())
    open()
    await screen.findByText('registry.example.com/shop/cart:1.9')
    const signed = line('registry.example.com/shop/cart:1.9')
    const whole = 'sha256:' + 'a'.repeat(64)
    expect(signed.textContent).not.toContain(whole)
    fireEvent.click(within(signed).getByRole('button', { name: 'aaaaaaaaaaaa' }))
    expect(within(signed).getByRole('button', { name: whole })).toBeTruthy()
    // Of that line only.
    expect(line('registry.example.com/shop/fx:latest').textContent).not.toContain(whole)
    fireEvent.click(within(signed).getByRole('button', { name: whole }))
    expect(signed.textContent).not.toContain(whole)
  })

  // What a browser does with this is in the pictures; here, that the columns
  // which may be long wrap inside a width of their own, and the image has
  // what is left.
  it('gives the image the room, and lets a long workload wrap', async () => {
    images.mockResolvedValue(answer({ rows: [row({ kind: 'Pod', name: 'kube-controller-manager-a-node-with-a-long-name', checkedAt: '2026-12-30T04:05:06Z' })] }))
    open()
    await screen.findByText('registry.example.com/shop/cart:1.9')
    const table = screen.getByRole('table')
    expect(table.className).toContain('table-fixed')
    const heads = Object.fromEntries(within(table).getAllByRole('columnheader').map(h => [h.textContent, h.className]))
    expect(Object.keys(heads)).toEqual(['Result', 'Image', 'Namespace', 'Workload', 'Checked'])
    expect(heads['Image']).not.toMatch(/(^| )w-/)
    for (const fixed of ['Result', 'Namespace', 'Workload', 'Checked']) expect(heads[fixed]).toMatch(/(^| )w-/)
    const cells = within(line('registry.example.com/shop/cart:1.9')).getAllByRole('cell')
    const workload = cells[3]
    expect(workload.textContent).toBe('Pod / kube-controller-manager-a-node-with-a-long-name')
    expect(workload.className).toContain('whitespace-normal')
    expect(workload.className).toContain('[overflow-wrap:anywhere]')
    // The time it was checked may break between the day and the hour, never be cut.
    expect(cells[4].className).toContain('whitespace-normal')
  })

  it('reads what has come while registries are being asked, without asking again', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    images.mockResolvedValue(answer({ asking: 1 }))
    open()
    await screen.findByRole('button', { name: 'Checking…' })
    images.mockResolvedValue(answer())
    await vi.advanceTimersByTimeAsync(3100)
    await screen.findByRole('button', { name: 'Check Again' })
    expect(images.mock.calls.every(c => !('refresh' in (c[1] as object)))).toBe(true)
    const calls = images.mock.calls.length
    await vi.advanceTimersByTimeAsync(10_000)
    expect(images.mock.calls.length).toBe(calls)
  })

  it('pages and filters on the server', async () => {
    images.mockResolvedValue(answer({ total: 230 }))
    open()
    expect(await screen.findByText('1–100 of 230')).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Previous' }) as HTMLButtonElement).disabled).toBe(true)
    images.mockResolvedValue(answer({ total: 230, page: 2 }))
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(await screen.findByText('101–200 of 230')).toBeTruthy()
    expect(lastCall()).toEqual(['shop-images', { page: '2' }])
    // A search starts from the first page.
    fireEvent.change(screen.getByLabelText('Search image or workload'), { target: { value: ' ledger ' } })
    await waitFor(() => expect(lastCall()).toEqual(['shop-images', { page: '1', q: 'ledger' }]))
  })

  it('shows what the server says when the images cannot be read', async () => {
    images.mockRejectedValue({ isAxiosError: true, response: { data: 'Signed Images policy "shop-images" not found\n' } })
    open()
    expect((await screen.findByRole('alert')).textContent).toBe('Signed Images policy "shop-images" not found')
  })
})
