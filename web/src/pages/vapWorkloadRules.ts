// Five admission rule types, each one fixed shape with what the administrator
// chose kept in CEL variables: capabilities, how a Service is exposed, service
// accounts, host ports, and the read-only root filesystem with seccomp.
// Reading a policy back is reading those variables.

import { POD_SPEC_VARIABLE, SPEC_CHANGE_CONDITION, anyContainer } from './vapMoreRules'

export type WorkloadRuleType = 'capabilities' | 'service-exposure' | 'service-account' | 'host-ports' | 'hardening'

export const WORKLOAD_RULE_TYPES: WorkloadRuleType[] = ['capabilities', 'service-exposure', 'service-account', 'host-ports', 'hardening']

export const isWorkloadRuleType = (t: string): t is WorkloadRuleType =>
  (WORKLOAD_RULE_TYPES as string[]).includes(t)

export interface WorkloadRules {
  capabilities: {
    // Capabilities no container may add, written without the CAP_ prefix.
    forbidden: string[]
    // Every container has to drop ALL.
    dropAll: boolean
  }
  exposure: {
    // Service types that are refused.
    types: string[]
    externalIPs: boolean
  }
  serviceAccount: { noDefault: boolean; noAutomount: boolean }
  // Host ports that stay allowed. With none, every hostPort is refused.
  hostPorts: { allowed: string[] }
  hardening: { readOnlyRoot: boolean; seccomp: boolean }
}

export const emptyWorkloadRules = (): WorkloadRules => ({
  capabilities: { forbidden: [], dropAll: false },
  exposure: { types: [], externalIPs: false },
  serviceAccount: { noDefault: false, noAutomount: false },
  hostPorts: { allowed: [] },
  hardening: { readOnlyRoot: false, seccomp: false },
})

// The types a Service can have besides ClusterIP, which exposes nothing.
export const SERVICE_TYPES = ['LoadBalancer', 'NodePort', 'ExternalName']

const CAPABILITY = /^[A-Za-z_]+$/

// "cap_net_admin", "CAP_NET_ADMIN" and "NET_ADMIN" are one capability.
export function normalizeCapability(name: string): string {
  const upper = name.trim().toUpperCase()
  return upper.startsWith('CAP_') ? upper.slice(4) : upper
}

const portOk = (p: string) => /^\d+$/.test(p.trim()) && Number(p) >= 1 && Number(p) <= 65535

export function workloadRuleValid(type: WorkloadRuleType, r: WorkloadRules): boolean {
  switch (type) {
    case 'capabilities':
      return r.capabilities.forbidden.every(c => CAPABILITY.test(c.trim()))
        && (r.capabilities.forbidden.length > 0 || r.capabilities.dropAll)
    case 'service-exposure':
      return r.exposure.types.length > 0 || r.exposure.externalIPs
    case 'service-account':
      return r.serviceAccount.noDefault || r.serviceAccount.noAutomount
    case 'host-ports':
      return r.hostPorts.allowed.every(portOk)
    case 'hardening':
      return r.hardening.readOnlyRoot || r.hardening.seccomp
  }
}

// ── What is kept in the spec ─────────────────────────────────────────────────

const variable = (name: string, expression: string) => [
  `    - name: ${name}`,
  `      expression: "${expression}"`,
]
const flag = (name: string, on: boolean) => variable(name, on ? 'true' : 'false')
const strings = (name: string, items: string[]) => variable(name, `[${items.map(i => `'${i}'`).join(', ')}]`)

type Variable = { name?: string; expression?: string }
const find = (spec: unknown, name: string): Variable | undefined =>
  ((spec as { variables?: Variable[] })?.variables ?? []).find(v => v?.name === name)

const readFlag = (spec: unknown, name: string) => String(find(spec, name)?.expression ?? '').trim() === 'true'
const readStrings = (spec: unknown, name: string) =>
  [...String(find(spec, name)?.expression ?? '').matchAll(/'([^']*)'/g)].map(m => m[1])

function validation(expression: string[], message: string): string[] {
  return ['    - expression: >-', ...expression, `      message: "${message}"`, '      reason: Forbidden']
}

// True when every container, of the kinds named, passes.
function everyContainer(pred: string, ephemeral: boolean): string[] {
  return [
    `        variables.podSpec.containers.all(c, ${pred}) &&`,
    `        variables.podSpec.?initContainers.orValue([]).all(c, ${pred})${ephemeral ? ' &&' : ''}`,
    ...(ephemeral ? [`        variables.podSpec.?ephemeralContainers.orValue([]).all(c, ${pred})`] : []),
  ]
}

// A form with nothing chosen yet still previews something that parses.
const orNothing = (validations: string[]) => validations.length ? validations : ['    - expression: "true"']

function podRule(variables: string[], validations: string[]): string[] {
  return [
    '  matchConditions:',
    ...SPEC_CHANGE_CONDITION,
    '  variables:',
    ...POD_SPEC_VARIABLE,
    ...variables,
    '  validations:',
    ...orNothing(validations),
  ]
}

// ── Capabilities ─────────────────────────────────────────────────────────────

function capabilitySpecLines(r: WorkloadRules['capabilities']): string[] {
  const forbidden = [...new Set(r.forbidden.filter(c => CAPABILITY.test(c.trim())).map(normalizeCapability))]
  const validations: string[] = []
  if (forbidden.length) {
    // ALL holds every capability, the forbidden ones among them. A runtime
    // takes the names with or without CAP_, in either case.
    const added = "c.?securityContext.?capabilities.?add.orValue([]).exists(a, a.upperAscii() == 'ALL' || a.upperAscii() == 'CAP_ALL' || "
      + "variables.forbiddenCapabilities.exists(f, a.upperAscii() == f || a.upperAscii() == 'CAP_' + f))"
    validations.push(...validation(
      ['        !', ...anyContainer(added)],
      `Containers must not add these capabilities, or ALL: ${forbidden.join(', ')}`,
    ))
  }
  if (r.dropAll) {
    validations.push(...validation(
      everyContainer("c.?securityContext.?capabilities.?drop.orValue([]).exists(d, d.upperAscii() == 'ALL')", true),
      'Every container must drop ALL capabilities',
    ))
  }
  return podRule([...strings('forbiddenCapabilities', forbidden), ...flag('requireDropAll', r.dropAll)], validations)
}

// ── How a Service is exposed ─────────────────────────────────────────────────

function exposureSpecLines(r: WorkloadRules['exposure']): string[] {
  const types = SERVICE_TYPES.filter(t => r.types.includes(t))
  const validations: string[] = []
  if (types.length) {
    validations.push(...validation(
      ["        !(object.spec.?type.orValue('ClusterIP') in variables.forbiddenServiceTypes)"],
      `Services of type ${types.join(', ')} are not allowed`,
    ))
  }
  if (r.externalIPs) {
    validations.push(...validation(
      ['        size(object.spec.?externalIPs.orValue([])) == 0'],
      'Services must not set externalIPs',
    ))
  }
  return [
    '  matchConditions:',
    ...SPEC_CHANGE_CONDITION,
    '  variables:',
    ...strings('forbiddenServiceTypes', types),
    ...flag('forbidExternalIPs', r.externalIPs),
    '  validations:',
    ...orNothing(validations),
  ]
}

// ── Service accounts ─────────────────────────────────────────────────────────

function serviceAccountSpecLines(r: WorkloadRules['serviceAccount']): string[] {
  const validations: string[] = []
  if (r.noDefault) {
    // Left out, the name is "default": the API server fills it in for a Pod,
    // and a workload's template is read as it was written.
    validations.push(...validation(
      ["        variables.podSpec.?serviceAccountName.orValue('default') != 'default'"],
      'Workloads must not run as the default service account',
    ))
  }
  if (r.noAutomount) {
    validations.push(...validation(
      ['        variables.podSpec.?automountServiceAccountToken.orValue(true) == false'],
      'Workloads must set automountServiceAccountToken: false',
    ))
  }
  return podRule(
    [...flag('forbidDefaultServiceAccount', r.noDefault), ...flag('requireNoTokenMount', r.noAutomount)],
    validations,
  )
}

// ── Host ports ───────────────────────────────────────────────────────────────

function hostPortSpecLines(r: WorkloadRules['hostPorts']): string[] {
  const allowed = [...new Set(r.allowed.filter(portOk).map(p => Number(p)))].sort((a, b) => a - b)
  const taken = 'c.?ports.orValue([]).exists(p, p.?hostPort.orValue(0) != 0 && !(p.hostPort in variables.allowedHostPorts))'
  return podRule(
    variable('allowedHostPorts', `[${allowed.join(', ')}]`),
    validation(
      [
        `        !(variables.podSpec.containers.exists(c, ${taken}) ||`,
        `        variables.podSpec.?initContainers.orValue([]).exists(c, ${taken}))`,
      ],
      allowed.length ? `hostPort is allowed only for: ${allowed.join(', ')}` : 'hostPort is not allowed',
    ),
  )
}

// ── Read-only root filesystem and seccomp ────────────────────────────────────

function hardeningSpecLines(r: WorkloadRules['hardening']): string[] {
  const validations: string[] = []
  if (r.readOnlyRoot) {
    validations.push(...validation(
      everyContainer('c.?securityContext.?readOnlyRootFilesystem.orValue(false)', false),
      'Every container must set readOnlyRootFilesystem: true',
    ))
  }
  if (r.seccomp) {
    // A container's own profile is the one it runs with; without one it has
    // the pod's.
    const profile = "c.?securityContext.?seccompProfile.?type.orValue(variables.podSpec.?securityContext.?seccompProfile.?type.orValue('')) in ['RuntimeDefault', 'Localhost']"
    validations.push(...validation(
      everyContainer(profile, true),
      'Every container must run with the RuntimeDefault or a Localhost seccomp profile',
    ))
  }
  return podRule(
    [...flag('requireReadOnlyRoot', r.readOnlyRoot), ...flag('requireSeccomp', r.seccomp)],
    validations,
  )
}

export function workloadRuleSpecLines(type: WorkloadRuleType, r: WorkloadRules): string[] {
  switch (type) {
    case 'capabilities': return capabilitySpecLines(r.capabilities)
    case 'service-exposure': return exposureSpecLines(r.exposure)
    case 'service-account': return serviceAccountSpecLines(r.serviceAccount)
    case 'host-ports': return hostPortSpecLines(r.hostPorts)
    case 'hardening': return hardeningSpecLines(r.hardening)
  }
}

// Each type is known by a variable only it keeps.
export function parseWorkloadRule(spec: unknown): { type: WorkloadRuleType; rules: WorkloadRules } | null {
  const rules = emptyWorkloadRules()
  if (find(spec, 'forbiddenCapabilities')) {
    rules.capabilities = { forbidden: readStrings(spec, 'forbiddenCapabilities'), dropAll: readFlag(spec, 'requireDropAll') }
    return { type: 'capabilities', rules }
  }
  if (find(spec, 'forbiddenServiceTypes')) {
    rules.exposure = { types: readStrings(spec, 'forbiddenServiceTypes'), externalIPs: readFlag(spec, 'forbidExternalIPs') }
    return { type: 'service-exposure', rules }
  }
  if (find(spec, 'forbidDefaultServiceAccount')) {
    rules.serviceAccount = { noDefault: readFlag(spec, 'forbidDefaultServiceAccount'), noAutomount: readFlag(spec, 'requireNoTokenMount') }
    return { type: 'service-account', rules }
  }
  const ports = find(spec, 'allowedHostPorts')
  if (ports) {
    rules.hostPorts = { allowed: String(ports.expression ?? '').match(/\d+/g) ?? [] }
    return { type: 'host-ports', rules }
  }
  if (find(spec, 'requireReadOnlyRoot')) {
    rules.hardening = { readOnlyRoot: readFlag(spec, 'requireReadOnlyRoot'), seccomp: readFlag(spec, 'requireSeccomp') }
    return { type: 'hardening', rules }
  }
  return null
}
