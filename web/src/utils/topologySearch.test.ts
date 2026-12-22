import { describe, expect, it } from 'vitest'
import { matchesSearch } from './topologySearch'

const pod = {
  pod: 'web-7f8fbb96d-sskjp',
  label: 'web-7f8fbb96d-sskjp',
  workload: { kind: 'Deployment', name: 'web' },
  services: ['storefront', 'storefront-internal'],
}

describe('matchesSearch', () => {
  it('finds a pod by its own name', () => {
    expect(matchesSearch(pod, 'sskjp')).toBe(true)
  })

  it('finds a pod by the workload it belongs to', () => {
    // A StatefulSet named for something its pods are not.
    const db = { pod: 'pg-0', label: 'pg-0', workload: { kind: 'Cluster', name: 'orders-db' } }
    expect(matchesSearch(db, 'orders')).toBe(true)
  })

  it('finds a pod by a Service that selects it, whichever of them', () => {
    expect(matchesSearch(pod, 'storefront')).toBe(true)
    expect(matchesSearch(pod, 'internal')).toBe(true)
  })

  it('ignores case and the spaces around what was typed', () => {
    expect(matchesSearch(pod, '  StoreFront ')).toBe(true)
  })

  it('does not find a pod by its kind', () => {
    expect(matchesSearch(pod, 'deployment')).toBe(false)
  })

  it('finds a pod nothing owns and no Service selects by its name alone', () => {
    const bare = { pod: 'debug', label: 'debug' }
    expect(matchesSearch(bare, 'debug')).toBe(true)
    expect(matchesSearch(bare, 'web')).toBe(false)
  })

  it('matches everything while nothing is typed', () => {
    expect(matchesSearch(pod, ' ')).toBe(true)
  })
})
