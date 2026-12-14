import { describe, expect, it } from 'vitest'
import { templateScope } from './PolicyTemplatesPage'

describe('templateScope', () => {
  it('goes by the kind, however the manifest is written', () => {
    expect(templateScope('apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: a\n')).toBe('cluster')
    expect(templateScope('kind: TracingPolicyNamespaced\nmetadata:\n  name: a\n  namespace: x\n')).toBe('namespace')
    expect(templateScope('{"kind":"TracingPolicyNamespaced","metadata":{"name":"a","namespace":"x"}}')).toBe('namespace')
    expect(templateScope('kind: CiliumClusterwideNetworkPolicy\nmetadata:\n  name: a\n')).toBe('cluster')
    expect(templateScope('kind: NetworkPolicy\nmetadata:\n  name: a\n')).toBe('namespace')
    expect(templateScope('kind: [')).toBe('cluster')
  })
})
