import { describe, expect, it } from 'vitest'
import { signInError } from './signInError'

const answered = (status: number) => ({ response: { status } })

describe('signInError', () => {
  it('blames the password only when the server did', () => {
    expect(signInError(answered(401))).toBe('Invalid username or password')
  })

  it('says what else went wrong', () => {
    expect(signInError(answered(429))).toBe('Too many attempts. Try again in a minute.')
    expect(signInError(answered(404))).toContain('HTTP 404')
    expect(signInError(answered(502))).toContain('HTTP 502')
    expect(signInError(new Error('Network Error'))).toContain('Could not reach')
  })
})
