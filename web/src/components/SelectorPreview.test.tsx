import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, render, screen } from '@testing-library/react'

const calls = vi.hoisted(() => ({ tracing: [] as unknown[], labels: [] as unknown[] }))
const answer = vi.hoisted(() => ({ value: { total: 0, pods: [] as { namespace: string; name: string }[], containers: [] as string[] } }))
const auth = vi.hoisted(() => ({ limited: false }))

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  selectorApi: {
    preview: async (namespace: string, matchLabels: unknown, tracing?: { containers: string[] }) => {
      if (tracing) calls.tracing.push({ namespace, matchLabels, ...tracing })
      else calls.labels.push({ namespace, matchLabels })
      return answer.value
    },
  },
}))
vi.mock('../layout/AuthContext', () => ({ useAuth: () => auth }))

import { SelectorPreview } from './SelectorPreview'

const settle = (ms = 0) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })

beforeEach(() => {
  vi.useFakeTimers()
  calls.tracing = []
  calls.labels = []
  auth.limited = false
  answer.value = { total: 2, pods: [{ namespace: 'shop', name: 'web-1' }, { namespace: 'shop', name: 'web-2' }], containers: ['app', 'sidecar'] }
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('the preview of a Tracing Policy', () => {
  it('asks the server which pods the policy would select, with its containers', async () => {
    const containers = vi.fn()
    render(<SelectorPreview namespace="shop" matchLabels={{ app: 'web' }} tracing={{ containers: ['app', ' '] }} onContainers={containers} />)
    await settle()
    expect(calls.tracing).toEqual([{ namespace: 'shop', matchLabels: { app: 'web' }, containers: ['app'] }])
    expect(calls.labels).toEqual([])
    expect(screen.getByText(/Selects 2 pods in shop: web-1, web-2/)).toBeTruthy()
    expect(containers).toHaveBeenLastCalledWith(['app', 'sidecar'])
  })

  it('asks again when a container is chosen, and shows no answer for the earlier choice meanwhile', async () => {
    const { rerender } = render(<SelectorPreview namespace="shop" matchLabels={{ app: 'web' }} tracing={{ containers: [] }} />)
    await settle()
    answer.value = { total: 0, pods: [], containers: ['app', 'sidecar'] }
    rerender(<SelectorPreview namespace="shop" matchLabels={{ app: 'web' }} tracing={{ containers: ['setup'] }} />)
    expect(screen.queryByText(/Selects/)).toBeNull()
    await settle(400)
    expect(calls.tracing).toHaveLength(2)
    expect(screen.getByText(/Selects no pods in shop right now/)).toBeTruthy()
  })

  it('asks about the whole cluster once containers are named', async () => {
    const { rerender } = render(<SelectorPreview namespace="" matchLabels={{}} tracing={{ containers: [] }} />)
    await settle()
    expect(calls.tracing).toEqual([])
    expect(screen.getByText('No labels: selects every pod in the cluster.')).toBeTruthy()
    rerender(<SelectorPreview namespace="" matchLabels={{}} tracing={{ containers: ['app'] }} />)
    await settle(400)
    expect(calls.tracing).toEqual([{ namespace: '', matchLabels: {}, containers: ['app'] }])
  })

  it('does not ask for an account of some namespaces before one is chosen', async () => {
    auth.limited = true
    render(<SelectorPreview namespace="" matchLabels={{ app: 'web' }} tracing={{ containers: [] }} />)
    await settle()
    expect(calls.tracing).toEqual([])
  })
})

describe('the preview of a Network Policy', () => {
  it('still asks by labels alone', async () => {
    render(<SelectorPreview namespace="shop" matchLabels={{ app: 'web' }} />)
    await settle()
    expect(calls.labels).toEqual([{ namespace: 'shop', matchLabels: { app: 'web' } }])
    expect(calls.tracing).toEqual([])
  })
})
