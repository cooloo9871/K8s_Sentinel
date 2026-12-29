import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import type { PolicyRecord } from '../api/types'

// The server: what the list answers with, read by read. The last answer is
// repeated. Every read is counted.
const server = vi.hoisted(() => ({ answers: [] as unknown[][], reads: 0 }))
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  policyApi: {
    list: async () => {
      const answer = server.answers[Math.min(server.reads, server.answers.length - 1)]
      server.reads++
      if (answer instanceof Error) throw answer
      return structuredClone(answer)
    },
    delete: async () => {},
    setMode: async () => {},
  },
}))
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ can: () => true, limited: false }) }))
vi.mock('../layout/AppToaster', () => ({ useToast: () => toast }))

import { PolicyListPage } from './PolicyListPage'

const policy = (over: Partial<PolicyRecord> = {}): PolicyRecord => ({
  name: 'block-shells', namespace: 'shop', scope: 'namespaced', mode: 'Monitoring',
  createdBy: 'admin', createdAt: '2026-12-29T00:00:00Z', rawYaml: '', ...over,
})

// Arrived as the editor does after a save, or as from the menu.
const open = async (saved = false) => {
  render(
    <MemoryRouter initialEntries={[{ pathname: '/policies/tracing', state: saved ? { saved: true } : null }]}>
      <PolicyListPage />
    </MemoryRouter>,
  )
  await act(async () => { await vi.advanceTimersByTimeAsync(0) })
}
const pass = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
const skeleton = () => document.querySelector('[data-slot="skeleton"]')

beforeEach(() => {
  vi.useFakeTimers()
  server.answers = []
  server.reads = 0
  toast.error.mockClear()
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('the policy list after a save', () => {
  // Tetragon takes seconds to load a policy, and the list no longer waits for
  // it: what it failed to load is marked by a read the page makes itself.
  it('reads once more by itself, and marks what Tetragon failed to load', async () => {
    server.answers = [[policy({ pending: true })], [policy({ inactive: 'key too big for map' })]]
    await open(true)
    expect(server.reads).toBe(1)
    expect(screen.queryByText('Not active')).toBeNull()

    await pass(4900)
    expect(server.reads).toBe(1)
    await pass(200)
    expect(server.reads).toBe(2)
    expect(screen.getByText('Not active').getAttribute('title')).toBe('key too big for map')

    // Known now: nothing more is read.
    await pass(60_000)
    expect(server.reads).toBe(2)
  })

  it('reads again without a skeleton, and keeps the rows it has', async () => {
    let finish = () => {}
    server.answers = [[policy({ pending: true })], [policy()]]
    await open(true)
    const row = screen.getByText('block-shells').closest('tr')
    // The second read is held, to look at the page while it is under way.
    const { policyApi } = await import('../api/client')
    const list = vi.spyOn(policyApi, 'list').mockImplementationOnce(() => new Promise(r => { finish = () => r([policy()]) }))
    await pass(5000)
    expect(list).toHaveBeenCalledTimes(1)
    expect(skeleton()).toBeNull()
    expect(screen.getByText('block-shells').closest('tr')).toBe(row)
    await act(async () => { finish() })
    expect(skeleton()).toBeNull()
    expect(screen.getByText('block-shells').closest('tr')).toBe(row)
    list.mockRestore()
  })

  it('reads once after a save even when nothing is pending', async () => {
    server.answers = [[policy()]]
    await open(true)
    await pass(5000)
    expect(server.reads).toBe(2)
    await pass(60_000)
    expect(server.reads).toBe(2)
  })

  it('reads a few more times while a state is not known, and then stops', async () => {
    server.answers = [[policy({ pending: true })]]
    await open(true)
    await pass(5000)
    expect(server.reads).toBe(2)
    await pass(3000)
    expect(server.reads).toBe(3)
    await pass(120_000)
    expect(server.reads).toBe(5)
  })

  it('says nothing when a read of its own fails, and keeps the list', async () => {
    server.answers = [[policy({ pending: true })], new Error('busy') as never, [policy({ inactive: 'no room' })]]
    await open(true)
    await pass(5000)
    expect(toast.error).not.toHaveBeenCalled()
    expect(screen.getByText('block-shells')).toBeTruthy()
    await pass(3000)
    expect(screen.getByText('Not active')).toBeTruthy()
  })
})

describe('a policy whose state is not known', () => {
  // Not loaded and not failed: the row is as it is for a policy in force,
  // which the page has always shown with no mark at all.
  it('has no mark', async () => {
    server.answers = [[policy({ pending: true }), policy({ name: 'in-force' })]]
    await open()
    const cells = screen.getAllByRole('row').slice(1).map(r => r.querySelector('td')!)
    expect(cells).toHaveLength(2)
    expect(cells[0].querySelectorAll('[data-slot="badge"]')).toHaveLength(0)
    expect(cells[0].className).toBe(cells[1].className)
    expect(cells[0].textContent).toBe('block-shells')
  })

  it('is read again without a save, as one applied with kubectl is', async () => {
    server.answers = [[policy({ pending: true })], [policy({ inactive: 'no room' })]]
    await open()
    await pass(5000)
    expect(server.reads).toBe(2)
    expect(screen.getByText('Not active')).toBeTruthy()
  })

  it('does not make a list with everything known read again', async () => {
    server.answers = [[policy()]]
    await open()
    await pass(60_000)
    expect(server.reads).toBe(1)
  })
})

describe('a change made on the list', () => {
  it('is followed by a read of its own', async () => {
    server.answers = [[policy(), policy({ name: 'other' })], [policy()]]
    await open()
    fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[1])
    // The dialog's own button, the last of that name.
    await act(async () => { fireEvent.click(screen.getAllByRole('button', { name: 'Delete' }).slice(-1)[0]) })
    await pass(0)
    const after = server.reads
    expect(after).toBe(2)
    await pass(5000)
    expect(server.reads).toBe(after + 1)
    await pass(60_000)
    expect(server.reads).toBe(after + 1)
  })

  it('stops reading when the page is left', async () => {
    server.answers = [[policy({ pending: true })]]
    await open(true)
    cleanup()
    await pass(60_000)
    expect(server.reads).toBe(1)
  })
})
