import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import type { AdmissionEvent } from '../api/client'

const page = vi.hoisted(() => ({ events: [] as unknown[], limited: false }))
vi.mock('../layout/AdmissionEventsProvider', () => ({ useAdmissionEvents: () => ({ events: page.events }) }))
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ limited: page.limited }) }))
vi.mock('../components/LostEvents', () => ({ LostEvents: () => null }))

import { AdmissionEventsPage } from './AdmissionEventsPage'

const event = (over: Partial<AdmissionEvent> = {}): AdmissionEvent => ({
  id: 'e1', time: '2026-12-30T01:00:00Z', count: 1, namespace: 'team-a', involvedKind: '', involvedName: '',
  resource: 'pods', name: 'web-1', operation: 'CREATE', username: 'alice', policyName: 'no-latest-tag',
  bindingName: 'no-latest-tag', message: 'denied', severity: 'warning', source: 'audit', ...over,
})

// What /api/ingestion/health answers of the audit log.
const health = vi.fn()
const answers = (...sources: object[]) => health.mockResolvedValue({ ok: true, json: async () => ({ sources }) })
const webhook = (state: string) => ({ kind: 'audit-webhook', name: 'kube-apiserver', state, connected: state === 'receiving' })
const show = () => render(<MemoryRouter><AdmissionEventsPage /></MemoryRouter>)
const link = () => screen.queryByRole('link', { name: 'Event Sources' })

beforeEach(() => {
  page.events = []
  page.limited = false
  health.mockReset()
  vi.stubGlobal('fetch', health)
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('Admission Events with nothing to list', () => {
  it.each(['none', 'stopped', 'refused'])('points at Event Sources while the audit log is not arriving (%s)', async state => {
    answers(webhook(state))
    show()
    expect(screen.getByText('No admission events yet')).toBeTruthy()
    await waitFor(() => expect(link()?.getAttribute('href')).toBe('/cluster/tetragon'))
    // Neither how to set the webhook up nor its address: that is in the documentation.
    expect(document.body.textContent).not.toMatch(/webhook|\/api\//i)
  })

  // Each API server by itself: one that is not sending is the audit log not
  // arriving, wherever it is in the list, and one not heard yet is not.
  const apiServer = (name: string, state: string, lastError?: string) =>
    ({ kind: 'audit-apiserver', name, state, connected: state === 'receiving', lastError })

  it('points at Event Sources while one API server is not sending, the first one receiving', async () => {
    answers(apiServer('cp1', 'receiving'), apiServer('cp2', 'receiving'), apiServer('cp3', 'none', 'Not sending its audit log'))
    show()
    await waitFor(() => expect(link()?.getAttribute('href')).toBe('/cluster/tetragon'))
  })

  it('points at Event Sources while an API server has stopped sending', async () => {
    answers(apiServer('cp1', 'stopped', 'Stopped sending its audit log'), apiServer('cp2', 'receiving'))
    show()
    await waitFor(() => expect(link()).not.toBeNull())
  })

  it('shows no link while every API server is receiving or not heard yet', async () => {
    answers(apiServer('cp1', 'receiving'), apiServer('cp2', 'none'))
    show()
    await waitFor(() => expect(health).toHaveBeenCalled())
    await Promise.resolve()
    expect(link()).toBeNull()
  })

  it('says only that there are none while the audit log is arriving', async () => {
    answers(webhook('receiving'))
    show()
    await waitFor(() => expect(health).toHaveBeenCalled())
    await Promise.resolve()
    expect(screen.getByText('No admission events yet')).toBeTruthy()
    expect(link()).toBeNull()
  })

  it('goes by the forwarders where the cluster has them', async () => {
    answers(webhook('none'), { kind: 'audit', name: 'cp-1', connected: true })
    show()
    await waitFor(() => expect(health).toHaveBeenCalled())
    await Promise.resolve()
    expect(link()).toBeNull()

    cleanup()
    answers(webhook('none'), { kind: 'audit', name: 'cp-1', connected: true }, { kind: 'audit', name: 'cp-2', connected: false })
    show()
    await waitFor(() => expect(link()).not.toBeNull())
  })

  it('does not ask for an account limited to namespaces, which has no Event Sources', async () => {
    page.limited = true
    answers(webhook('none'))
    show()
    expect(screen.getByText('No admission events yet')).toBeTruthy()
    await Promise.resolve()
    expect(health).not.toHaveBeenCalled()
    expect(link()).toBeNull()
  })

  it('shows no link when the state cannot be read', async () => {
    health.mockResolvedValue({ ok: false, json: async () => ({}) })
    show()
    await waitFor(() => expect(health).toHaveBeenCalled())
    await Promise.resolve()
    expect(link()).toBeNull()
  })

  it('says the filters match nothing when there are events', async () => {
    page.events = [event()]
    answers(webhook('none'))
    show()
    expect(screen.getByText('web-1')).toBeTruthy()
    fireEvent.change(screen.getByPlaceholderText('Search name or policy...'), { target: { value: 'nothing-like-it' } })
    expect(screen.getByText('No events match the current filters.')).toBeTruthy()
    expect(screen.queryByText('No admission events yet')).toBeNull()
    expect(health).not.toHaveBeenCalled()
    expect(link()).toBeNull()
  })
})

describe('where an admission event came from', () => {
  // Not "audit log": Settings has an Audit Log of its own.
  it('is named alike in the filter and on each event', () => {
    page.events = [event(), event({ id: 'e2', source: 'k8s-event', involvedKind: 'Pod', involvedName: 'api-2' })]
    show()
    fireEvent.click(screen.getByRole('button', { name: /Filter/ }))
    expect(screen.getByRole('checkbox', { name: 'API Server' }).getAttribute('aria-checked')).toBe('true')
    fireEvent.click(screen.getByRole('checkbox', { name: 'API Server' }))
    expect(screen.getByRole('checkbox', { name: 'K8s event' })).toBeTruthy()
    const sources = screen.getAllByRole('row').slice(1).map(r => r.querySelectorAll('td')[2]?.textContent)
    expect(sources).toEqual(['API Server', 'K8s event'])
    expect(document.body.textContent).not.toMatch(/audit log/i)
  })
})
