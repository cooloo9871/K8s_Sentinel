import { describe, expect, it } from 'vitest'
import { basePathOf, proxyHeaders } from './base'

const RANCHER = '/k8s/clusters/c-m-abc/api/v1/namespaces/sentinel-system/services/http:sentinel:80/proxy'

describe('basePathOf', () => {
  it('is empty at the root of an address', () => {
    expect(basePathOf('http://localhost:8080/assets/index-abc.js')).toBe('')
    expect(basePathOf('http://localhost:5173/src/utils/base.ts')).toBe('')
  })

  it('is the path a proxy serves the console under', () => {
    expect(basePathOf(`https://rancher.example.com${RANCHER}/assets/index-abc.js`)).toBe(RANCHER)
  })
})

describe('proxyHeaders', () => {
  it('repeats the token of the proxy in front', () => {
    expect(proxyHeaders(RANCHER, 'R_LOCALE=en-us; CSRF=abc123')).toEqual({ 'X-API-CSRF': 'abc123' })
  })

  it('adds nothing without a proxy or without a token', () => {
    expect(proxyHeaders('', 'CSRF=abc123')).toEqual({})
    expect(proxyHeaders(RANCHER, 'R_LOCALE=en-us')).toEqual({})
  })
})
