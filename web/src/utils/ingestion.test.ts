import { describe, expect, it } from 'vitest'
import { missingNodesMessage, summarizeSources, type SourceAgent } from './ingestion'

const agent = (nodeName: string, over: Partial<SourceAgent> = {}): SourceAgent => ({
  nodeName, ready: true, phase: 'Running', ingestObserved: true, ingestConnected: true, ...over,
})
const flows = (over: object = {}) => ({ name: 'relay', connected: true, consecutiveFailures: 0, ...over })

describe('summarizeSources', () => {
  it('counts each kind of source once', () => {
    const s = summarizeSources([agent('n1'), agent('n2'), agent('n3')], flows(), 'ok')
    expect(s).toEqual({ reporting: 3, total: 3, problems: [], missing: [] })
  })

  it('leaves out a source the cluster does not have', () => {
    const noCilium = flows({ connected: false, lastError: 'Cilium not detected' })
    expect(summarizeSources([agent('n1')], noCilium, 'muted')).toEqual({ reporting: 1, total: 1, problems: [], missing: [] })
    expect(summarizeSources([agent('n1')], null, 'muted')).toEqual({ reporting: 1, total: 1, problems: [], missing: [] })
  })

  it('names the nodes Tetragon is not delivering from', () => {
    const s = summarizeSources(
      [agent('n1'), agent('n2', { ingestConnected: false }), agent('n3', { ready: false })], flows(), 'ok')
    expect(s).toEqual({ reporting: 2, total: 3, problems: ['Tetragon on n2, n3'], missing: [] })
  })

  it('counts Tetragon as down when no agent is found', () => {
    expect(summarizeSources([], flows(), 'muted')).toEqual({ reporting: 1, total: 2, problems: ['Tetragon'], missing: [] })
  })

  it('names a failed flow stream by where the flows come from', () => {
    const down = { connected: false, consecutiveFailures: 3, lastError: 'connection refused' }
    expect(summarizeSources([agent('n1')], flows(down), 'muted').problems).toEqual(['Hubble'])
    expect(summarizeSources([agent('n1')], flows({ ...down, name: 'agent' }), 'muted').problems).toEqual(['Flow agents'])
  })

  it('does not count a flow stream still coming up as failed', () => {
    const starting = flows({ connected: false })
    expect(summarizeSources([agent('n1')], starting, 'muted')).toEqual({ reporting: 1, total: 1, problems: [], missing: [] })
  })

  it('names a source that is connected and dropping events', () => {
    const now = Date.parse('2026-01-01T00:10:00Z')
    const recent = '2026-01-01T00:08:00Z'
    const old = '2026-01-01T00:01:00Z'
    const s = summarizeSources(
      [agent('n1', { ingestLastLostAt: recent }), agent('n2', { ingestLastLostAt: old })],
      flows({ lastLostAt: recent }), 'muted', now)
    expect(s).toEqual({ reporting: 0, total: 2, problems: ['Tetragon losing events on n1', 'Hubble losing flows'], missing: [] })
    expect(summarizeSources([agent('n1', { ingestLastLostAt: old })], flows({ lastLostAt: old }), 'muted', now).problems).toEqual([])
  })

  it('names the nodes Hubble Relay cannot reach, though its stream is up', () => {
    const now = Date.parse('2026-01-01T00:10:00Z')
    const missing = flows({ unavailableNodes: 1, unavailableNodeNames: ['m1'], lastLostAt: '2026-01-01T00:09:00Z' })
    expect(summarizeSources([agent('n1')], missing, 'muted', now))
      .toEqual({ reporting: 1, total: 2, problems: ['Hubble on m1'], missing: [] })
    expect(summarizeSources([agent('n1')], flows({ unavailableNodes: 0 }), 'muted', now).problems).toEqual([])
  })

  it('counts the audit forwarders where the cluster has them', () => {
    const now = Date.parse('2026-01-01T00:10:00Z')
    const fw = (name: string, over: object = {}) => ({ name, connected: true, ...over })
    expect(summarizeSources([agent('n1')], null, 'muted', now, [fw('m1'), fw('m2')]))
      .toEqual({ reporting: 2, total: 2, problems: [], missing: [] })
    expect(summarizeSources([agent('n1')], null, 'muted', now, [fw('m1'), fw('m2', { connected: false })]).problems)
      .toEqual(['API Server on m2'])
    expect(summarizeSources([agent('n1')], null, 'muted', now, [fw('m1', { lastLostAt: '2026-01-01T00:09:00Z' })]).problems)
      .toEqual(['API Server losing events on m1'])
  })

  it('counts the audit log on every cluster, and one that is not sent as missing, not as a problem', () => {
    const hook = (state: string) => ({ name: 'kube-apiserver', connected: state === 'receiving', state })
    expect(summarizeSources([agent('n1')], null, 'muted', 0, [hook('receiving')]))
      .toEqual({ reporting: 2, total: 2, problems: [], missing: [] })
    expect(summarizeSources([agent('n1')], null, 'muted', 0, [hook('none')]))
      .toEqual({ reporting: 1, total: 2, problems: [], missing: ['No API server events'] })
  })

  it('names the API servers that are not sending, and raises none that has not had the time to', () => {
    const server = (name: string, state: string, lastError?: string) =>
      ({ kind: 'audit-apiserver', name, connected: state === 'receiving', state, lastError })
    expect(summarizeSources([agent('n1')], null, 'muted', 0, [server('cp1', 'receiving'), server('cp2', 'receiving')]))
      .toEqual({ reporting: 2, total: 2, problems: [], missing: [] })
    expect(summarizeSources([agent('n1')], null, 'muted', 0, [
      server('cp3', 'stopped', 'Stopped sending its audit log'),
      server('cp1', 'receiving'),
      server('cp2', 'none', 'Not sending its audit log'),
    ])).toEqual({ reporting: 1, total: 2, problems: ['API Server on cp2, cp3'], missing: [] })
    expect(summarizeSources([agent('n1')], null, 'muted', 0, [server('cp1', 'receiving'), server('cp2', 'none')]))
      .toEqual({ reporting: 2, total: 2, problems: [], missing: [] })
  })

  it('counts an audit log that is refused or has stopped as a source that is not delivering', () => {
    const hook = (state: string) => ({ name: 'kube-apiserver', connected: false, state })
    expect(summarizeSources([agent('n1')], null, 'muted', 0, [hook('refused')]))
      .toEqual({ reporting: 1, total: 2, problems: ['API Server refused'], missing: [] })
    expect(summarizeSources([agent('n1')], null, 'muted', 0, [hook('stopped')]))
      .toEqual({ reporting: 1, total: 2, problems: ['API Server stopped'], missing: [] })
  })

  it('goes by the forwarders where the cluster has them, whatever is posted to the webhook', () => {
    const hook = (state: string) => ({ name: 'kube-apiserver', connected: false, state })
    for (const state of ['refused', 'stopped', 'none']) {
      expect(summarizeSources([agent('n1')], null, 'muted', 0, [{ name: 'm1', connected: true }, hook(state)]))
        .toEqual({ reporting: 2, total: 2, problems: [], missing: [] })
    }
    expect(summarizeSources([agent('n1')], null, 'muted', 0, [{ name: 'm1', connected: false }, hook('refused')]).problems)
      .toEqual(['API Server on m1'])
  })

  it('counts a scanner that is stale or unreadable as not reporting', () => {
    expect(summarizeSources([agent('n1')], flows(), 'warn')).toEqual({ reporting: 2, total: 3, problems: ['Trivy Operator'], missing: [] })
    expect(summarizeSources([agent('n1')], flows(), 'down')).toEqual({ reporting: 2, total: 3, problems: ['Trivy Operator'], missing: [] })
  })
})

describe('missingNodesMessage', () => {
  it('says nothing when every node is reached or it is not known', () => {
    expect(missingNodesMessage({})).toBe('')
    expect(missingNodesMessage({ unavailableNodes: 0 })).toBe('')
  })

  it('names the nodes and the port to check', () => {
    expect(missingNodesMessage({ unavailableNodes: 2, unavailableNodeNames: ['w1', 'm1'] }))
      .toBe('Hubble Relay cannot reach m1, w1. Network flows from there are missing. Check that the Cilium agent is running there and that TCP 4244 is open between nodes.')
  })

  it('counts the nodes Relay did not name', () => {
    expect(missingNodesMessage({ unavailableNodes: 12, unavailableNodeNames: ['m1'] })).toContain('cannot reach m1 and 11 more.')
    expect(missingNodesMessage({ unavailableNodes: 3 })).toContain('cannot reach 3 nodes.')
  })
})
