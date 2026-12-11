import { describe, it, expect } from 'vitest'
import yaml from 'js-yaml'
import { generatePolicyYaml, tryParseBuilderPolicy } from './VAPPage'
import {
  type WorkloadRuleType, type WorkloadRules,
  emptyWorkloadRules, normalizeCapability, workloadRuleValid,
} from './vapWorkloadRules'

const policy = (type: WorkloadRuleType, rules: WorkloadRules) => generatePolicyYaml(
  'p', type, [], [], [], 'workloads', [], undefined, undefined, undefined, undefined, undefined,
  { workloadRules: rules },
)

// What the API server adds to a policy it stores.
function asStored(raw: string): string {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const doc = yaml.load(raw) as any
  const mc = doc.spec.matchConstraints
  mc.matchPolicy = 'Equivalent'
  mc.namespaceSelector = {}
  mc.objectSelector = {}
  for (const r of mc.resourceRules) r.scope = '*'
  doc.metadata.uid = '5e2f1a'
  return yaml.dump(doc)
}

const with_ = (change: (r: WorkloadRules) => void) => {
  const r = emptyWorkloadRules()
  change(r)
  return r
}

const cases: [WorkloadRuleType, WorkloadRules][] = [
  ['capabilities', with_(r => { r.capabilities = { forbidden: ['SYS_ADMIN', 'NET_RAW'], dropAll: true } })],
  ['capabilities', with_(r => { r.capabilities = { forbidden: [], dropAll: true } })],
  ['capabilities', with_(r => { r.capabilities = { forbidden: ['SYS_PTRACE'], dropAll: false } })],
  ['service-exposure', with_(r => { r.exposure = { types: ['LoadBalancer', 'NodePort'], externalIPs: true } })],
  ['service-exposure', with_(r => { r.exposure = { types: [], externalIPs: true } })],
  ['service-account', with_(r => { r.serviceAccount = { noDefault: true, noAutomount: false } })],
  ['service-account', with_(r => { r.serviceAccount = { noDefault: true, noAutomount: true } })],
  ['host-ports', emptyWorkloadRules()],
  ['host-ports', with_(r => { r.hostPorts = { allowed: ['80', '443'] } })],
  ['hardening', with_(r => { r.hardening = { readOnlyRoot: true, seccomp: false } })],
  ['hardening', with_(r => { r.hardening = { readOnlyRoot: true, seccomp: true } })],
]

describe('workload rules', () => {
  it.each(cases)('%s is read back into the form as it was written', (type, rules) => {
    const parsed = tryParseBuilderPolicy(asStored(policy(type, rules)))
    expect(parsed?.ruleType).toBe(type)
    expect(parsed?.workloadRules).toEqual(rules)
  })

  it('a policy changed by hand is left to the YAML editor', () => {
    const raw = policy('host-ports', emptyWorkloadRules()).replace('failurePolicy: Fail', 'failurePolicy: Ignore')
    expect(tryParseBuilderPolicy(raw)).toBeNull()
  })

  it('writes a capability one way however it was typed', () => {
    expect(['cap_net_admin', 'CAP_NET_ADMIN', ' net_admin '].map(normalizeCapability)).toEqual(['NET_ADMIN', 'NET_ADMIN', 'NET_ADMIN'])
    const raw = policy('capabilities', with_(r => { r.capabilities.forbidden = ['cap_sys_admin', 'SYS_ADMIN'] }))
    expect(raw).toContain(`"['SYS_ADMIN']"`)
  })

  it('a Service rule matches Services only', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const doc = yaml.load(policy('service-exposure', with_(r => { r.exposure.externalIPs = true }))) as any
    expect(doc.spec.matchConstraints.resourceRules.map((r: { resources: string[] }) => r.resources)).toEqual([['services']])
  })

  it('rules that look at every container see the ones kubectl debug adds', () => {
    const sees = (type: WorkloadRuleType, rules: WorkloadRules) => policy(type, rules).includes('pods/ephemeralcontainers')
    expect(sees('capabilities', with_(r => { r.capabilities.dropAll = true }))).toBe(true)
    expect(sees('hardening', with_(r => { r.hardening.seccomp = true }))).toBe(true)
  })

  it('nothing chosen cannot be applied', () => {
    const none = emptyWorkloadRules()
    expect(workloadRuleValid('capabilities', none)).toBe(false)
    expect(workloadRuleValid('service-exposure', none)).toBe(false)
    expect(workloadRuleValid('service-account', none)).toBe(false)
    expect(workloadRuleValid('hardening', none)).toBe(false)
    // No port allowed is the rule: every hostPort is refused.
    expect(workloadRuleValid('host-ports', none)).toBe(true)
  })

  it('refuses what could not be a capability or a port', () => {
    expect(workloadRuleValid('capabilities', with_(r => { r.capabilities.forbidden = ["X'] || true"] }))).toBe(false)
    expect(workloadRuleValid('host-ports', with_(r => { r.hostPorts.allowed = ['0'] }))).toBe(false)
    expect(workloadRuleValid('host-ports', with_(r => { r.hostPorts.allowed = ['70000'] }))).toBe(false)
    expect(workloadRuleValid('host-ports', with_(r => { r.hostPorts.allowed = ['http'] }))).toBe(false)
  })
})
