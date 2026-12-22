import { describe, it, expect } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { useState } from 'react'
import { CommaListInput } from './CommaListInput'
import { EventFilterFields, type EventFilter } from './SettingsLayout'

// The field as a form holds it: the list it reports is the list the form saves.
function Held({ names, start = [] }: { names?: boolean; start?: string[] }) {
  const [list, setList] = useState(start)
  return (<>
    <CommaListInput names={names} value={list} onChange={setList} placeholder="list" />
    <output>{JSON.stringify(list)}</output>
  </>)
}
const field = () => screen.getByPlaceholderText('list') as HTMLInputElement
const list = () => JSON.parse(screen.getByRole('status').textContent!)
const type = (text: string) => fireEvent.change(field(), { target: { value: text } })

describe('a list of names', () => {
  it('reads commas as separators', () => {
    render(<Held names />)
    type('default, kube-system,shop')
    expect(list()).toEqual(['default', 'kube-system', 'shop'])
  })

  it('reads spaces and semicolons as separators too, as no name holds one', () => {
    render(<Held names />)
    type('default kube-system; shop;payments ;  reporting')
    expect(list()).toEqual(['default', 'kube-system', 'shop', 'payments', 'reporting'])
  })

  it('shows the list as it will be saved once the field is left', () => {
    render(<Held names />)
    type('default kube-system; shop,')
    expect(field().value).toBe('default kube-system; shop,')
    fireEvent.blur(field())
    expect(field().value).toBe('default, kube-system, shop')
    expect(list()).toEqual(['default', 'kube-system', 'shop'])
  })

  it('keeps a comma just typed, so the next name can follow', () => {
    render(<Held names start={['default']} />)
    type('default, ')
    expect(field().value).toBe('default, ')
    expect(list()).toEqual(['default'])
  })

  it('reads names pasted one per line as a list', () => {
    render(<Held names />)
    type('default, ')
    field().setSelectionRange(9, 9)
    fireEvent.paste(field(), { clipboardData: { getData: () => 'kube-system\r\nshop\npayments\n' } })
    expect(list()).toEqual(['default', 'kube-system', 'shop', 'payments'])
    fireEvent.blur(field())
    expect(field().value).toBe('default, kube-system, shop, payments')
  })

  it('is empty for separators alone', () => {
    render(<Held names start={['default']} />)
    type(' ; , ')
    expect(list()).toEqual([])
  })
})

describe('a list of anything else', () => {
  it('splits at commas only: a path or a value may hold a space or a semicolon', () => {
    render(<Held />)
    type('/var/lib/my data, a;b')
    expect(list()).toEqual(['/var/lib/my data', 'a;b'])
    fireEvent.blur(field())
    expect(field().value).toBe('/var/lib/my data, a;b')
  })
})

describe('Namespaces and Policies of Alerts and Syslog', () => {
  function Form() {
    const [value, setValue] = useState<EventFilter>({ eventTypes: ['security'], severities: ['critical'], namespaces: [], policies: [] })
    return (<>
      <EventFilterFields value={value} onChange={patch => setValue(v => ({ ...v, ...patch }))} />
      <output>{JSON.stringify([value.namespaces, value.policies])}</output>
    </>)
  }

  it('say the format in the label and what empty means in the field', () => {
    render(<Form />)
    expect(screen.getByText('Namespaces (comma-separated)')).toBeInTheDocument()
    expect(screen.getByText('Policies (comma-separated)')).toBeInTheDocument()
    expect(screen.getByPlaceholderText('All namespaces')).toHaveValue('')
    expect(screen.getByPlaceholderText('All policies')).toHaveValue('')
  })

  it('save names typed with spaces or semicolons between them as separate names', () => {
    render(<Form />)
    fireEvent.change(screen.getByPlaceholderText('All namespaces'), { target: { value: 'default kube-system' } })
    fireEvent.change(screen.getByPlaceholderText('All policies'), { target: { value: 'block-exec;detect-shell' } })
    expect(JSON.parse(screen.getByRole('status').textContent!)).toEqual([['default', 'kube-system'], ['block-exec', 'detect-shell']])
  })
})
