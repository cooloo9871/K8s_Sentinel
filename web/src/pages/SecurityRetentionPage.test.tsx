import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'

// The server: what it holds for each of the three settings, and how the next
// requests to it go. Every request is counted.
type Kind = 'security' | 'admission' | 'topology' | 'audit'
const START = { security: { ttlDays: 7, maxWarnings: 500, maxCriticals: 200 }, admission: { ttlDays: 31, maxWarnings: 1000, maxCriticals: 400 }, topology: { days: 5 }, audit: { days: 0 } }
const server = vi.hoisted(() => ({
  holds: {} as Record<string, unknown>,
  calls: [] as string[],
  // Replaced by a test to refuse, lose or hold a request. Returning undefined lets it through.
  onGet: (_kind: string): Promise<never> | undefined => undefined,
  onSet: (_kind: string, _value: unknown): Promise<unknown> | undefined => undefined,
}))
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))

vi.mock('../api/client', () => {
  const api = (kind: string) => ({
    get: async () => { server.calls.push(`GET ${kind}`); await server.onGet(kind); return structuredClone(server.holds[kind]) },
    set: async (value: unknown) => {
      server.calls.push(`PUT ${kind} ${JSON.stringify(value)}`)
      const held = server.onSet(kind, value)
      if (held) return held
      server.holds[kind] = structuredClone(value)
      return structuredClone(value)
    },
  })
  return { securityRetentionApi: api('security'), admissionRetentionApi: api('admission'), topologyRetentionApi: api('topology'), auditRetentionApi: api('audit') }
})
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ can: () => true }) }))
vi.mock('../layout/AppToaster', () => ({ useToast: () => toast }))
vi.mock('../layout/SecurityEventsProvider', () => ({ useSecurityEvents: () => ({ applyRetention: vi.fn() }) }))
vi.mock('../layout/AdmissionEventsProvider', () => ({ useAdmissionEvents: () => ({ applyRetention: vi.fn() }) }))

import { SecurityRetentionPage } from './SecurityRetentionPage'

const refuse = (message: string) => Promise.reject(new Error(message))
const card = (title: string) => screen.getByText(title).closest('[data-slot="card"]') as HTMLElement
const field = (title: string, label: RegExp) => within(card(title)).getByLabelText(label) as HTMLInputElement
const type = (title: string, label: RegExp, value: string) => fireEvent.change(field(title, label), { target: { value } })
const saveButton = () => screen.getByRole('button', { name: /^Sav/ }) as HTMLButtonElement
const puts = () => server.calls.filter(c => c.startsWith('PUT'))
const gets = (kind: Kind) => server.calls.filter(c => c === `GET ${kind}`).length
// Presses Save and waits until every request it caused is over.
const save = async () => { fireEvent.click(saveButton()); await waitFor(() => expect(saveButton()).toHaveTextContent(/^Save$/)) }
async function open() {
  render(<SecurityRetentionPage />)
  await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument())
}

beforeEach(() => {
  server.holds = structuredClone(START)
  server.calls = []
  server.onGet = () => undefined
  server.onSet = () => undefined
  toast.success.mockClear(); toast.error.mockClear()
})

describe('Event Retention', () => {
  it('shows what the server holds, with nothing to save', async () => {
    await open()
    expect(field('Security Events', /Keep for/).value).toBe('7')
    expect(field('Admission Events', /Max warning events/).value).toBe('1000')
    expect(field('Admission Events', /Max critical events/).value).toBe('400')
    expect(field('Network Topology', /Keep for/).value).toBe('5')
    expect(saveButton()).toBeDisabled()
  })

  it('sends only what was edited and says it was updated', async () => {
    await open()
    type('Admission Events', /Keep for/, '40')
    await save()
    expect(puts()).toEqual(['PUT admission {"ttlDays":40,"maxWarnings":1000,"maxCriticals":400}'])
    expect(toast.success).toHaveBeenCalledWith('Retention updated.')
    expect(saveButton()).toBeDisabled()
  })

  it('sets Admission Events like Security Events: days, warnings, criticals, and nothing else', async () => {
    await open()
    const labels = (title: string) => Array.from(card(title).querySelectorAll('label')).map(l => l.textContent)
    expect(labels('Security Events')).toEqual(['Keep for (1–90 days)', 'Max warning events (1–5000)', 'Max critical events (1–2000)'])
    expect(labels('Admission Events')).toEqual(['Keep for (1–365 days)', 'Max warning events (1–5000)', 'Max critical events (1–5000)'])
    expect(card('Admission Events').querySelectorAll('p')).toHaveLength(0)
  })

  it('sends each severity of Admission Events as its own number', async () => {
    await open()
    type('Admission Events', /Max critical events/, '250')
    await save()
    expect(puts()).toEqual(['PUT admission {"ttlDays":31,"maxWarnings":1000,"maxCriticals":250}'])
  })

  it('keeps the Audit Log for ever until a number of days is given', async () => {
    await open()
    expect(field('Audit Log', /Keep for/)).toHaveValue(null)
    expect(field('Audit Log', /Keep for/).placeholder).toBe('Forever')
    type('Audit Log', /Keep for/, '200')
    await save()
    expect(puts()).toEqual(['PUT audit {"days":200}'])
    type('Audit Log', /Keep for/, '')
    await save()
    expect(puts()[1]).toBe('PUT audit {"days":0}')
  })

  it('lets nothing be typed while a save is on its way', async () => {
    let answer = () => {}
    server.onSet = kind => kind === 'security' ? new Promise(resolve => { answer = () => resolve({ ...START.security, ttlDays: 8 }) }) : undefined
    await open()
    type('Security Events', /Keep for/, '8')
    type('Network Topology', /Keep for/, '4')
    fireEvent.click(saveButton())
    await waitFor(() => expect(saveButton()).toHaveTextContent('Saving…'))
    for (const input of screen.getAllByRole('spinbutton')) expect(input).toBeDisabled()
    await act(async () => { answer() })
    await waitFor(() => expect(saveButton()).toHaveTextContent(/^Save$/))
    for (const input of screen.getAllByRole('spinbutton')) expect(input).toBeEnabled()
    expect(puts()).toEqual(['PUT security {"ttlDays":8,"maxWarnings":500,"maxCriticals":200}', 'PUT topology {"days":4}'])
    expect(field('Network Topology', /Keep for/).value).toBe('4')
  })

  describe('when the server refuses one setting', () => {
    async function refused() {
      server.onSet = kind => kind === 'security' ? refuse('maxWarnings must be 1–5000') : undefined
      await open()
      type('Security Events', /Max warning/, '9999')
      type('Network Topology', /Keep for/, '3')
      await save()
    }

    it('saves the others, keeps what was typed and says why in the card', async () => {
      await refused()
      expect(toast.error).toHaveBeenCalledWith('Saved: Network Topology. Not saved: Security Events.')
      expect(within(card('Security Events')).getByRole('alert')).toHaveTextContent('Not saved: maxWarnings must be 1–5000')
      expect(field('Security Events', /Max warning/).value).toBe('9999')
      expect(server.holds.topology).toEqual({ days: 3 })
      expect(within(card('Network Topology')).queryByRole('alert')).not.toBeInTheDocument()
      expect(saveButton()).toBeEnabled()
    })

    it('says so only for the value that was refused', async () => {
      await refused()
      type('Security Events', /Max warning/, '500')
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
      expect(saveButton()).toBeDisabled()
      type('Security Events', /Max warning/, '9999')
      expect(within(card('Security Events')).getByRole('alert')).toHaveTextContent('Not saved: maxWarnings must be 1–5000')
    })

    it('never shows Not saved beside a later success', async () => {
      await refused()
      type('Security Events', /Max warning/, '500')
      server.onSet = () => undefined
      type('Admission Events', /Keep for/, '40')
      await save()
      expect(toast.success).toHaveBeenLastCalledWith('Retention updated.')
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    })

    it('sends only the refused one when Save is pressed again', async () => {
      await refused()
      server.calls = []
      server.onSet = () => undefined
      type('Security Events', /Max warning/, '5000')
      await save()
      expect(puts()).toEqual(['PUT security {"ttlDays":7,"maxWarnings":5000,"maxCriticals":200}'])
      expect(toast.success).toHaveBeenLastCalledWith('Retention updated.')
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    })
  })

  it('Retry on a card that did not load loads that card and leaves the others as typed', async () => {
    server.onGet = kind => kind === 'security' ? refuse('Network Error') : undefined
    server.onSet = kind => kind === 'topology' ? refuse('days must be 1–7') : undefined
    await open()
    expect(within(card('Security Events')).getByText('Failed to load retention settings.')).toBeInTheDocument()
    type('Network Topology', /Keep for/, '99')
    await save()
    type('Admission Events', /Keep for/, '45')
    server.onGet = () => undefined
    const before = { admission: gets('admission'), topology: gets('topology') }
    fireEvent.click(within(card('Security Events')).getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(field('Security Events', /Keep for/).value).toBe('7'))
    expect(field('Admission Events', /Keep for/).value).toBe('45')
    expect(field('Network Topology', /Keep for/).value).toBe('99')
    expect(within(card('Network Topology')).getByRole('alert')).toHaveTextContent('Not saved: days must be 1–7')
    expect({ admission: gets('admission'), topology: gets('topology') }).toEqual(before)
  })

  describe('when a request gets no answer', () => {
    it('reloads the setting, and says saved if the server applied it', async () => {
      server.onSet = (kind, value) => { server.holds[kind] = value; return refuse('Network Error') }
      await open()
      type('Admission Events', /Keep for/, '60')
      await save()
      expect(server.calls.slice(-2)).toEqual(['PUT admission {"ttlDays":60,"maxWarnings":1000,"maxCriticals":400}', 'GET admission'])
      expect(toast.success).toHaveBeenCalledWith('Retention updated.')
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
      expect(field('Admission Events', /Keep for/).value).toBe('60')
      expect(saveButton()).toBeDisabled()
    })

    it('reloads the setting, and says not saved if the server still holds the old value', async () => {
      server.onSet = () => refuse('Network Error')
      await open()
      type('Admission Events', /Keep for/, '70')
      await save()
      expect(toast.error).toHaveBeenCalledWith('Not saved: Admission Events.')
      expect(within(card('Admission Events')).getByRole('alert')).toHaveTextContent('Not saved: Network Error')
      expect(field('Admission Events', /Keep for/).value).toBe('70')
      expect(saveButton()).toBeEnabled()
    })

    it('measures the form against what the reload found, not against what the page first loaded', async () => {
      // Someone else set 50 meanwhile. Typing the first value back is then a change, and Save must stay.
      server.onSet = kind => { server.holds[kind] = { ttlDays: 50, maxWarnings: 1000, maxCriticals: 400 }; return refuse('Network Error') }
      await open()
      type('Admission Events', /Keep for/, '70')
      await save()
      type('Admission Events', /Keep for/, '31')
      expect(saveButton()).toBeEnabled()
      type('Admission Events', /Keep for/, '50')
      expect(saveButton()).toBeDisabled()
    })

    it('claims nothing when the reload is not answered either, and keeps Save until the server answers', async () => {
      server.onSet = () => refuse('Network Error')
      await open()
      server.onGet = () => refuse('Network Error')
      type('Admission Events', /Keep for/, '80')
      await save()
      expect(toast.error).toHaveBeenCalledWith('Not confirmed: Admission Events.')
      expect(within(card('Admission Events')).getByRole('alert')).toHaveTextContent('Not confirmed: Network Error')
      expect(screen.queryByText(/Not saved/)).not.toBeInTheDocument()

      // Back to the value the page loaded: the server may hold 80, so this is still to be sent.
      type('Admission Events', /Keep for/, '31')
      expect(within(card('Admission Events')).getByRole('alert')).toHaveTextContent('Not confirmed: Network Error')
      expect(saveButton()).toBeEnabled()
      server.onSet = () => undefined
      server.onGet = () => undefined
      server.calls = []
      await save()
      expect(puts()).toEqual(['PUT admission {"ttlDays":31,"maxWarnings":1000,"maxCriticals":400}'])
      expect(toast.success).toHaveBeenLastCalledWith('Retention updated.')
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
      expect(saveButton()).toBeDisabled()
    })
  })
})
