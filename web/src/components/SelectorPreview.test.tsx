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

// The sentence around the number, for each thing the form can have named.
describe('what the preview says', () => {
  const some = { total: 1, pods: [{ namespace: 'data', name: 'bare' }], containers: ['app', 'dbg'] }
  const none = { total: 0, pods: [], containers: ['app'] }
  const said = async (labels: Record<string, string>, containers: string[] | undefined, namespace: string, value: typeof some) => {
    answer.value = value
    render(<SelectorPreview namespace={namespace} matchLabels={labels} tracing={containers && { containers }} />)
    await settle()
    const line = document.querySelector('p')!
    const colour = ['text-destructive', 'text-amber-600', 'text-muted-foreground'].find(c => line.className.includes(c))
    cleanup()
    return `${colour}: ${line.textContent}`
  }

  it('does not say every pod when a container is named', async () => {
    expect(await said({}, ['dbg'], 'data', some)).toBe('text-muted-foreground: Selects 1 pod in data: bare')
    expect(await said({}, ['dbg'], '', some)).toBe('text-muted-foreground: Selects 1 pod in the cluster: data/bare')
    expect(await said({ app: 'db' }, ['dbg'], 'data', some)).toBe('text-muted-foreground: Selects 1 pod in data: bare')
  })

  it('says every pod only when neither a label nor a container is named', async () => {
    expect(await said({}, [], 'data', some)).toBe('text-amber-600: No labels: selects every pod in data, currently 1. bare')
    expect(await said({}, [' '], 'data', some)).toBe('text-amber-600: No labels: selects every pod in data, currently 1. bare')
    expect(await said({}, undefined, 'data', some)).toBe('text-amber-600: No labels: selects every pod in data, currently 1. bare')
    expect(await said({ app: 'db' }, [], 'data', some)).toBe('text-muted-foreground: Selects 1 pod in data: bare')
  })

  it('blames what was named when nothing is selected', async () => {
    const noPods = { total: 0, pods: [], containers: [] }
    expect(await said({ app: 'bd' }, [], 'data', noPods))
      .toBe('text-destructive: Selects no pods in data right now. A typo in a label selects nothing, silently.')
    // No pod carries the labels: the container named is not what is wrong.
    expect(await said({ app: 'bd' }, ['app'], 'data', noPods))
      .toBe('text-destructive: Selects no pods in data right now. A typo in a label selects nothing, silently.')
    // Pods carry them, and none runs the container: one that has finished, or a name nobody has.
    expect(await said({ app: 'db' }, ['setup'], '', none))
      .toBe('text-destructive: Selects no pods in the cluster right now. None of the containers named is running.')
    expect(await said({}, ['setup'], 'data', none))
      .toBe('text-destructive: Selects no pods in data right now. None of the containers named is running.')
    expect(await said({}, ['dgb'], 'data', noPods))
      .toBe('text-destructive: Selects no pods in data right now. None of the containers named is running.')
    // Nothing typed and nothing there: no typo to blame.
    expect(await said({}, [], 'data', none)).toBe('text-amber-600: No labels: selects every pod in data, currently none.')
    expect(await said({}, undefined, 'data', none)).toBe('text-amber-600: No labels: selects every pod in data, currently none.')
  })
})
