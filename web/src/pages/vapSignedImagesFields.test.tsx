// @vitest-environment jsdom
import { describe, it, expect, afterEach } from 'vitest'
import { useState } from 'react'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import { SignedImagesFields, emptySignedImagesRule, generateSignedPolicyYaml, type SignedImagesRule } from './vapSignedImages'

afterEach(cleanup)

const PRIVATE = '-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTHISISNOTAREALKEY\n-----END PRIVATE KEY-----'

// The form as the page holds it: the rule in state, and the YAML beside it.
function Form({ seen }: { seen: SignedImagesRule[] }) {
  const [rule, setRule] = useState(emptySignedImagesRule())
  seen.push(rule)
  return (
    <>
      <SignedImagesFields rule={rule} onChange={setRule} />
      <pre data-testid="yaml">{generateSignedPolicyYaml('p', rule)}</pre>
    </>
  )
}

describe('the Signed Images form', () => {
  // Pasted by mistake, a private key is not kept: not in the box, not in the
  // page's state, not in the YAML shown beside the form.
  it('does not keep a private key that is pasted into it', () => {
    const seen: SignedImagesRule[] = []
    render(<Form seen={seen} />)
    const box = screen.getByLabelText('Key 1 public key') as HTMLTextAreaElement
    fireEvent.change(box, { target: { value: PRIVATE } })
    expect(box.value).toBe('')
    expect(screen.getByText(/This is a private key/)).toBeTruthy()
    expect(document.body.textContent).not.toContain('THISISNOTAREALKEY')
    expect(JSON.stringify(seen)).not.toContain('THISISNOTAREALKEY')
  })

  it('adds and removes images and keys', () => {
    const seen: SignedImagesRule[] = []
    render(<Form seen={seen} />)
    fireEvent.change(screen.getByLabelText('Image 1'), { target: { value: 'harbor.example.com/shop/*' } })
    fireEvent.click(screen.getByText('+ Add Image'))
    fireEvent.change(screen.getByLabelText('Image 2'), { target: { value: 'https://harbor.example.com/x' } })
    expect(screen.getByText(/An image is one repository .* or everything under a path/)).toBeTruthy()
    fireEvent.click(screen.getByText('+ Add Key'))
    fireEvent.change(screen.getByLabelText('Key 1 name'), { target: { value: 'release' } })
    fireEvent.change(screen.getByLabelText('Key 2 name'), { target: { value: 'release' } })
    expect(screen.getByText('Another key has this name.')).toBeTruthy()
    const last = seen[seen.length - 1]
    expect(last.images).toEqual(['harbor.example.com/shop/*', 'https://harbor.example.com/x'])
    expect(last.keys.map(k => k.name)).toEqual(['release', 'release'])
  })
})
