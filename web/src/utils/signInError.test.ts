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

  // Signing in with an Active Directory account has two more ways to fail,
  // and neither is a wrong password.
  it('tells an AD account without access from a wrong password', () => {
    const refused = { response: { status: 403 }, message: 'this Active Directory account has not been given access to K8s Sentinel' }
    expect(signInError(refused)).toBe('This Active Directory account has not been given access to K8s Sentinel. Ask an administrator for it.')
    // A 403 that is not about that is not dressed up as it.
    expect(signInError({ response: { status: 403 }, message: 'cross-origin request refused' })).toContain('HTTP 403')
  })

  it('says when Active Directory could not be reached', () => {
    const down = { response: { status: 503 }, message: 'Active Directory could not be reached' }
    expect(signInError(down)).toBe('Active Directory could not be reached, so this account could not be checked. Local accounts still work.')
    // A proxy in front can answer 503 too, and knows nothing of the directory.
    expect(signInError(answered(503))).toContain('HTTP 503')
  })
})
