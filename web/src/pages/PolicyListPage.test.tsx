import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import type { PolicyRecord } from '../api/types'

// The server: what the list answers with, read by read. The last answer is
// repeated. Every read is counted.
const server = vi.hoisted(() => ({ answers: [] as unknown[][], reads: 0, hold: 0 }))
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  policyApi: {
    list: async () => {
      const answer = server.answers[Math.min(server.reads, server.answers.length - 1)]
      server.reads++
      if (server.hold) await new Promise(done => setTimeout(done, server.hold))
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
  server.hold = 0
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

  // Tetragon takes one policy at a time, so the last of several applied
  // together is known long after the first: the page goes on reading, less
  // and less often, and after some five minutes leaves it at that.
  it('goes on reading while a state is not known, less and less often, and then stops', async () => {
    server.answers = [[policy({ pending: true })]]
    await open(true)
    const at: number[] = []
    for (let s = 1; s <= 600; s++) {
      const before = server.reads
      await pass(1000)
      if (server.reads > before) at.push(s)
    }
    expect(at).toEqual([5, 8, 12, 18, 26, 36, 51, 71, 101, 131, 161, 221, 281])
    // Still not known at the end: no mark, as before.
    expect(document.querySelectorAll('[data-slot="badge"]')).toHaveLength(2)
  })

  it('stops reading once every state is known', async () => {
    server.answers = [[policy({ pending: true })], [policy({ pending: true })], [policy({ pending: true })], [policy({ inactive: 'no room' })]]
    await open(true)
    await pass(600_000)
    expect(server.reads).toBe(4)
    expect(screen.getByText('Not active')).toBeTruthy()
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

describe('the number of pods a policy selects', () => {
  const cell = (name: string) => screen.getByText(name).closest('tr')!.children[4] as HTMLElement

  it('has its own column, between the namespace and who created the policy', async () => {
    server.answers = [[policy({ name: 'web-allow', pods: 3 })]]
    await open()
    const heads = [...document.querySelectorAll('thead th')].map(th => th.textContent)
    expect(heads).toEqual(['Name', 'Scope', 'Mode', 'Namespace', 'Pods', 'Created By', 'Created Time', 'Actions'])
    expect(cell('web-allow').textContent).toBe('3')
    expect(cell('web-allow').className).not.toContain('text-muted-foreground')
  })

  it('is grey when the policy selects none', async () => {
    server.answers = [[policy({ name: 'typo', pods: 0 })]]
    await open()
    expect(cell('typo').textContent).toBe('0')
    expect(cell('typo').className).toContain('text-muted-foreground')
  })

  it('is left empty when the server could not count', async () => {
    server.answers = [[policy({ name: 'unknown' })]]
    await open()
    expect(cell('unknown').textContent).toBe('')
  })

  // The numbers alone, as the server gives them to an open list. Each read
  // of them is counted apart from the reads of the list.
  const numbers = { reads: 0, age: 0, answer: [] as unknown as (Partial<PolicyRecord>[] | Error) }
  beforeEach(async () => {
    numbers.reads = 0
    numbers.age = 0
    numbers.answer = []
    const { policyApi } = await import('../api/client')
    ;(policyApi as { pods?: unknown }).pods = async () => {
      numbers.reads++
      if (numbers.answer instanceof Error) throw numbers.answer
      return { age: numbers.age, counts: structuredClone(numbers.answer) }
    }
  })
  afterEach(async () => {
    const { policyApi } = await import('../api/client')
    delete (policyApi as { pods?: unknown }).pods
  })
  const web = (pods?: number) => policy({ name: 'web-allow', pods })

  it('is read again every quarter of a minute while the list is open, without reading the list', async () => {
    server.answers = [[web(3), policy({ name: 'other', pods: 1 })]]
    numbers.answer = [web(5)]
    await open()
    await pass(14_900)
    expect(numbers.reads).toBe(0)
    expect(cell('web-allow').textContent).toBe('3')
    await pass(200)
    expect(numbers.reads).toBe(1)
    expect(cell('web-allow').textContent).toBe('5')
    // A policy the answer does not speak of keeps its number.
    expect(cell('other').textContent).toBe('1')
    expect(skeleton()).toBeNull()

    numbers.answer = [web(0)]
    await pass(15_000)
    expect(cell('web-allow').textContent).toBe('0')
    expect(cell('web-allow').className).toContain('text-muted-foreground')
    await pass(600_000)
    expect(numbers.reads).toBe(42)
    expect(server.reads).toBe(1)
  })

  it('is not read while the page is hidden, and at once when it is shown again', async () => {
    server.answers = [[web(3)]]
    numbers.answer = [web(5)]
    await open()
    const hidden = vi.spyOn(document, 'hidden', 'get')
    hidden.mockReturnValue(true)
    document.dispatchEvent(new Event('visibilitychange'))
    await pass(120_000)
    expect(numbers.reads).toBe(0)

    hidden.mockReturnValue(false)
    document.dispatchEvent(new Event('visibilitychange'))
    await pass(0)
    expect(numbers.reads).toBe(1)
    expect(cell('web-allow').textContent).toBe('5')
    expect(server.reads).toBe(1)
    hidden.mockRestore()
  })

  it('is read at once when the window gets the focus back', async () => {
    server.answers = [[web(3)]]
    numbers.answer = [web(5)]
    await open()
    await pass(1000)
    window.dispatchEvent(new Event('focus'))
    await pass(0)
    expect(numbers.reads).toBe(1)
    expect(cell('web-allow').textContent).toBe('5')
  })

  it('is emptied when the server can no longer count', async () => {
    server.answers = [[web(3)]]
    numbers.answer = [web()]
    await open()
    await pass(15_000)
    expect(cell('web-allow').textContent).toBe('')
  })

  it('keeps the numbers when that read fails, and says nothing', async () => {
    server.answers = [[web(3)]]
    numbers.answer = new Error('down')
    await open()
    await pass(15_000)
    expect(numbers.reads).toBe(1)
    expect(cell('web-allow').textContent).toBe('3')
    expect(toast.error).not.toHaveBeenCalled()
  })

  // The server counts once for everyone and for a quarter of a minute, so an
  // answer may be of the policies as they were before a change the page has
  // already read.
  it('drops numbers counted before the list on the page was read', async () => {
    server.answers = [[web(3)], [web(8)]]
    numbers.answer = [web(5)]
    await open()
    await pass(10_000)
    fireEvent.click(screen.getByText('Refresh'))
    await pass(0)
    expect(cell('web-allow').textContent).toBe('8')
    // Five seconds after the list, an answer the server worked out nine seconds ago.
    numbers.age = 9000
    await pass(5000)
    expect(numbers.reads).toBe(1)
    expect(cell('web-allow').textContent).toBe('8')
    // The next is of a count made after it.
    numbers.age = 2000
    await pass(15_000)
    expect(cell('web-allow').textContent).toBe('5')
  })

  it('fills the whole row that says there is no policy', async () => {
    server.answers = [[]]
    await open()
    expect(screen.getByText('No policies found').getAttribute('colspan')).toBe('8')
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

  // A read of the page's own may be answered after the read that follows a
  // delete, with the list as it was before it.
  it('is not undone by a late answer to an earlier read', async () => {
    server.answers = [[policy({ pending: true }), policy({ name: 'other' })]]
    await open()
    server.answers = [[policy({ pending: true }), policy({ name: 'other' })], [policy({ pending: true })], [policy()]]
    server.reads = 0
    server.hold = 2500 // the page's own read at 5 s is answered at 7.5 s
    await pass(5000)
    server.hold = 0
    fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[1])
    await act(async () => { fireEvent.click(screen.getAllByRole('button', { name: 'Delete' }).slice(-1)[0]) })
    await pass(0)
    expect(screen.queryByText('other')).toBeNull()
    await pass(3000)
    expect(screen.queryByText('other')).toBeNull()
    // And the reads that follow the delete are still made.
    await pass(5000)
    expect(server.reads).toBe(3)
    expect(screen.queryByText('other')).toBeNull()
  })

  it('stops reading when the page is left', async () => {
    server.answers = [[policy({ pending: true })]]
    await open(true)
    cleanup()
    await pass(60_000)
    expect(server.reads).toBe(1)
  })
})
