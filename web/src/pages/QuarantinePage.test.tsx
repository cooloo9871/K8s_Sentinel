import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import type { KeepResult, QuarantinedPod } from '../api/client'

let pods: QuarantinedPod[] = []
const loaded: QuarantinedPod[] = [
  { namespace: 'shop', pod: 'web-7c9d8f6b5-x2kqp', node: 'w1', by: 'alice', at: '2026-12-29T06:03:02Z', kept: true, deployment: 'web' },
  { namespace: 'shop', pod: 'api-5b7c9d4f6-8hjrt', node: 'm1', by: 'bob', at: '2026-12-28T14:17:40Z', kept: false, deployment: 'api' },
  { namespace: 'data', pod: 'db-0', node: 'w2', by: 'admin', at: '2026-12-21T01:51:10Z' },
]
const release = vi.fn(async () => {})
const keep = vi.fn(async () => {})
const add = vi.fn(async (): Promise<KeepResult | undefined> => undefined)
// What the server says of the pod, and whether it has said it yet.
let keepable = true
let answered = true
let manage = true

vi.mock('../api/client', async importOriginal => ({
  ...await importOriginal<typeof import('../api/client')>(),
  quarantineApi: {
    list: async () => pods,
    keepable: () => answered ? Promise.resolve(keepable) : new Promise(() => {}),
    add: (...a: unknown[]) => add(...a as []),
    keep: (...a: unknown[]) => keep(...a as []),
    release: (...a: unknown[]) => release(...a as []),
  },
}))
vi.mock('../layout/AuthContext', () => ({
  useAuth: () => ({ user: { username: 'alice' }, can: (_: string, level: string) => manage || level === 'view' }),
}))
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('../layout/AppToaster', () => ({ useToast: () => toast }))

import { QuarantinePage } from './QuarantinePage'
import { QuarantineAction } from '../components/QuarantineAction'

beforeEach(() => {
  pods = loaded
  release.mockClear(); keep.mockReset(); add.mockReset(); toast.success.mockClear(); toast.error.mockClear()
  keepable = true
  answered = true
  manage = true
})

const rowOf = async (pod: string) => (await screen.findByText(pod)).closest('tr') as HTMLElement

describe('the Quarantine list', () => {
  it('says which pods are kept, and offers Keep for one that is not', async () => {
    render(<QuarantinePage />)
    const kept = await rowOf('web-7c9d8f6b5-x2kqp')
    const not = await rowOf('api-5b7c9d4f6-8hjrt')
    const never = await rowOf('db-0')
    const column = screen.getAllByRole('columnheader').findIndex(h => h.textContent === 'Kept')
    const cell = (row: HTMLElement) => within(row).getAllByRole('cell')[column].textContent
    expect([cell(kept), cell(not), cell(never)]).toEqual(['Yes', 'No', '—'])
    expect(within(kept).queryByRole('button', { name: 'Keep' })).toBeNull()
    expect(within(never).queryByRole('button', { name: 'Keep' })).toBeNull()

    fireEvent.click(within(not).getByRole('button', { name: 'Keep' }))
    await waitFor(() => expect(keep).toHaveBeenCalledWith('shop', 'api-5b7c9d4f6-8hjrt'))
    expect(add).not.toHaveBeenCalled()
  })

  it('quarantines nothing when Keep is pressed on a row somebody released since, says so and reads the list again', async () => {
    render(<QuarantinePage />)
    const row = await rowOf('api-5b7c9d4f6-8hjrt')
    pods = loaded.filter(p => p.pod !== 'api-5b7c9d4f6-8hjrt')
    keep.mockRejectedValue(new Error('not kept: it is no longer quarantined'))
    fireEvent.click(within(row).getByRole('button', { name: 'Keep' }))
    await waitFor(() => expect(toast.error).toHaveBeenCalledWith('api-5b7c9d4f6-8hjrt: not kept: it is no longer quarantined'))
    expect(add).not.toHaveBeenCalled()
    await waitFor(() => expect(screen.queryByText('api-5b7c9d4f6-8hjrt')).toBeNull())
  })

  it('says before releasing a kept pod that it stays outside its Deployment', async () => {
    render(<QuarantinePage />)
    fireEvent.click(within(await rowOf('web-7c9d8f6b5-x2kqp')).getByRole('button', { name: 'Release' }))
    expect(await screen.findByRole('alertdialog')).toHaveTextContent('It stays outside Deployment web until it is deleted.')
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))

    fireEvent.click(within(await rowOf('api-5b7c9d4f6-8hjrt')).getByRole('button', { name: 'Release' }))
    expect(await screen.findByRole('alertdialog')).not.toHaveTextContent('stays outside')
  })

  it('offers an account that may only view neither Keep nor Release', async () => {
    manage = false
    render(<QuarantinePage />)
    const not = await rowOf('api-5b7c9d4f6-8hjrt')
    expect(within(not).queryByRole('button')).toBeNull()
  })
})

describe('the quarantine dialog', () => {
  const open = async () => {
    render(<QuarantineAction namespace="shop" pod="web-7c9d8f6b5-x2kqp" quarantined={false} onChanged={() => {}} />)
    fireEvent.click(screen.getByRole('button', { name: 'Quarantine this pod' }))
    const dialog = await screen.findByRole('alertdialog')
    if (answered && keepable) await within(dialog).findByRole('checkbox')
    return dialog
  }

  it('keeps a Deployment\'s pod through rollouts unless the box is unticked', async () => {
    let dialog = await open()
    expect(within(dialog).getByRole('checkbox', { name: 'Keep through rollouts' })).toBeChecked()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Quarantine' }))
    await waitFor(() => expect(add).toHaveBeenCalledWith('shop', 'web-7c9d8f6b5-x2kqp', true))

    document.body.innerHTML = ''
    dialog = await open()
    fireEvent.click(within(dialog).getByRole('checkbox', { name: 'Keep through rollouts' }))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Quarantine' }))
    await waitFor(() => expect(add).toHaveBeenLastCalledWith('shop', 'web-7c9d8f6b5-x2kqp', false))
  })

  it('has no box for a pod that is no Deployment\'s', async () => {
    keepable = false
    const dialog = await open()
    expect(within(dialog).queryByRole('checkbox')).toBeNull()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Quarantine' }))
    await waitFor(() => expect(add).toHaveBeenCalledWith('shop', 'web-7c9d8f6b5-x2kqp', false))
  })

  it('quarantines at once, before the server has said whether the pod can be kept', async () => {
    answered = false
    add.mockResolvedValue({ kept: true })
    const dialog = await open()
    const button = within(dialog).getByRole('button', { name: 'Quarantine' })
    expect(button).toBeEnabled()
    fireEvent.click(button)
    await waitFor(() => expect(add).toHaveBeenCalledWith('shop', 'web-7c9d8f6b5-x2kqp', true))
    await waitFor(() => expect(toast.success).toHaveBeenCalled())
    expect(toast.error).not.toHaveBeenCalled()
  })

  it('says so when the pod is quarantined and could not be kept', async () => {
    add.mockResolvedValue({ kept: false, notKept: 'it kept changing while Sentinel tried' })
    const dialog = await open()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Quarantine' }))
    await waitFor(() => expect(toast.error).toHaveBeenCalledWith(
      'web-7c9d8f6b5-x2kqp is not kept through rollouts: it kept changing while Sentinel tried.'))
    expect(toast.success).toHaveBeenCalled()
  })

  it('says nothing of keep for a pod that was never one to keep', async () => {
    answered = false
    add.mockResolvedValue({ kept: false, notKept: "it is not a Deployment's", notApplicable: true })
    const dialog = await open()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Quarantine' }))
    await waitFor(() => expect(toast.success).toHaveBeenCalled())
    expect(toast.error).not.toHaveBeenCalled()
  })
})
