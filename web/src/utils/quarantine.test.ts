import { describe, expect, it } from 'vitest'
import { quarantineSummary, stalledMessage, stillOnNetwork } from './quarantine'

describe('quarantineSummary', () => {
  it('says nothing is contained', () => {
    expect(quarantineSummary([])).toBe('No pods are contained')
  })
  it('claims cut off only for quarantines that are in force', () => {
    expect(quarantineSummary([{ state: 'isolated' }, { state: 'isolated' }])).toBe('2 pods cut off from the network')
    expect(quarantineSummary([{ state: 'isolated' }, { state: 'isolating' }])).toBe('2 pods quarantined, 1 still on the network')
    expect(quarantineSummary([{ state: 'stalled' }])).toBe('1 pod quarantined, 1 still on the network')
  })
  it('keeps the old wording where the state cannot be read', () => {
    expect(quarantineSummary([{}])).toBe('1 pod cut off from the network')
  })
})

describe('stillOnNetwork', () => {
  it('is true until Cilium has applied it', () => {
    expect(stillOnNetwork('isolating')).toBe(true)
    expect(stillOnNetwork('stalled')).toBe(true)
    expect(stillOnNetwork('isolated')).toBe(false)
    expect(stillOnNetwork(undefined)).toBe(false)
  })
})

describe('stalledMessage', () => {
  it('names the pod and the node to look at', () => {
    expect(stalledMessage({ namespace: 'shop', pod: 'web-1', node: 'w1' })).toBe(
      'shop/web-1 is still on the network: Cilium has not applied the quarantine. Check the Cilium agent on w1. A pod on the host network cannot be quarantined.')
  })
})
