import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import type { QuarantinedPod } from '../api/client'

const pods: QuarantinedPod[] = [
  { namespace: 'shop', pod: 'web-7c9d8f6b5-x2kqp', node: 'w1', by: 'alice', at: '2026-12-29T06:03:02Z', kept: true, deployment: 'web' },
  { namespace: 'shop', pod: 'api-5b7c9d4f6-8hjrt', node: 'm1', by: 'bob', at: '2026-12-28T14:17:40Z', kept: false, deployment: 'api' },
  { namespace: 'data', pod: 'db-0', node: 'w2', by: 'admin', at: '2026-12-21T01:51:10Z' },
]
const keep = vi.fn(async () => {})
const release = vi.fn(async () => {})
const add = vi.fn(async () => {})
let keepable = true
let manage = true

vi.mock('../api/client', async importOriginal => ({
  ...await importOriginal<typeof import('../api/client')>(),
  quarantineApi: {
    list: async () => pods,
    keepable: async () => keepable,
    add: (...a: unknown[]) => add(...a as []),
    keep: (...a: unknown[]) => keep(...a as []),
    release: (...a: unknown[]) => release(...a as []),
  },
}))
vi.mock('../layout/AuthContext', () => ({
  useAuth: () => ({ user: { username: 'alice' }, can: (_: string, level: string) => manage || level === 'view' }),
}))
vi.mock('../layout/AppToaster', () => {
  const toast = { success: vi.fn(), error: vi.fn() }
  return { useToast: () => toast }
})

import { QuarantinePage } from './QuarantinePage'
import { QuarantineAction } from '../components/QuarantineAction'

beforeEach(() => {
  keep.mockClear(); release.mockClear(); add.mockClear()
  keepable = true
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
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Quarantine' })).toBeEnabled())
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
})
