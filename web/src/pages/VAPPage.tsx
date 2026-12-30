import { useCallback, useEffect, useRef, useState } from 'react'
import { useLocation, useMatch, useNavigate, useSearchParams } from 'react-router-dom'
import {
  IconTag, IconNotes, IconBrandDocker, IconCopy, IconCpu,
  IconShieldLock, IconServer, IconRefresh, IconFileDescription, IconLock, IconBug, IconBugOff, IconFolder, IconVariable, IconScan,
  IconKey, IconShieldCheck, IconPlug, IconUserShield, IconWorld, IconCertificate,
} from '@tabler/icons-react'
import React from 'react'
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs'
import {
  Table, TableHeader, TableBody, TableRow, TableHead, TableCell,
} from '@/components/ui/table'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { Label } from '@/components/ui/label'
import { Checkbox } from '@/components/ui/checkbox'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import {
  Select, SelectContent, SelectGroup, SelectItem, SelectLabel, SelectTrigger, SelectValue,
} from '@/components/ui/select'
import yaml from 'js-yaml'
import {
  vapApi, signedImagesApi, namespaceApi,
  type VAPRecord, type VAPBindingRecord, type SignedPolicyRecord, type SignedBindingRecord,
} from '../api/client'
import { ScopeFilter } from '../components/ScopeFilter'
import { YamlEditor } from '../components/YamlEditor'
import { useAuth } from '../layout/AuthContext'
import { useToast } from '../layout/AppToaster'
import { formatTWTime } from '../utils/time'
import { Input } from '@/components/ui/input'
import { CommaListInput } from '../components/CommaListInput'
import {
  type WorkloadRuleType, type WorkloadRules, SERVICE_TYPES,
  emptyWorkloadRules, isWorkloadRuleType, workloadRuleValid, workloadRuleSpecLines, parseWorkloadRule,
} from './vapWorkloadRules'
import {
  type VolumeRule, type EnvRule, type CveRule,
  emptyVolumeRule, emptyEnvRule, emptyCveRule,
  volumeRuleValid, envRuleValid, cveRuleValid, validVulnIds,
  exceptedVariableLines, countWithoutExcepted, parseExcepted,
  SCANNED_VARIABLE_LINES, SCANNED_VALIDATION, parseScannedSpec,
  autoVolumeMessage, volumeSpecLines, parseVolumeSpec,
  envSpecLines, parseEnvSpec,
  cveVariableLines, CVE_VALIDATION, parseCveSpec, POD_SPEC_VARIABLE, SPEC_CHANGE_CONDITION,
} from './vapMoreRules'
import {
  type SignedImagesRule, SIGNED_POLICY_KIND, SIGNED_BINDING_KIND,
  emptySignedImagesRule, signedImagesRuleValid, isSignedImagesManifest, privateKeyInManifest, keysSummary, foundBadges,
  generateSignedPolicyYaml, generateSignedBindingYaml, tryParseSignedPolicy, tryParseSignedBinding,
  SignedImagesFields,
} from './vapSignedImages'

type EditTarget = { kind: 'policy' | 'binding'; name?: string; yaml: string }
// A Signed Images policy is bound under this in the binding form: its name may
// be an admission policy's too, and a policy's name cannot hold a slash.
const SIGNED = 'signed-images/'
// What saving one says: it is kept, and nothing is refused by it.
const SIGNED_SAVED = { policy: 'Policy saved. It is not enforced yet.', binding: 'Binding saved. Nothing is refused by it yet.' }
type LabelCondition = '==' | '!='
type ValidationAction = 'Deny' | 'Audit' | 'Warn'
type PolicyRuleType = 'label' | 'annotation' | 'image' | 'replica' | 'resource-limits' | 'security-context' | 'host-access' | 'configmap-size' | 'secret-size' | 'vulnerability' | 'cve' | 'scanned' | 'volumes' | 'env' | WorkloadRuleType | 'signed-images'
type ImagePolicyType = 'no-latest' | 'required-registry'
type ResourceLimitType = 'cpu' | 'memory' | 'both'
type LabelApplyTo =
  | 'all' | 'workloads'
  | 'pods' | 'deployments' | 'statefulsets' | 'daemonsets' | 'jobs' | 'cronjobs'
  | 'configmaps' | 'secrets' | 'persistentvolumeclaims' | 'services'
  | 'ingresses' | 'networkpolicies' | 'serviceaccounts'
  | 'namespaces'

interface LabelRule {
  key: string
  condition: LabelCondition
  value: string
  message: string
}

interface ImageRule {
  type: ImagePolicyType
  registry: string  // only for 'required-registry'
  message: string
}

type ReplicaResourceType = 'deployments' | 'statefulsets' | 'both'

interface ReplicaRule {
  maxReplicas: number
  resourceType: ReplicaResourceType
  message: string
}

interface ResourceLimitRule {
  limitType: ResourceLimitType
  message: string
  // The most a container may ask for, as Kubernetes writes quantities ("2",
  // "500m", "4Gi"). Blank sets no ceiling.
  maxCpu: string
  maxMemory: string
}

// The other rule types' settings, passed to the generator as one object.
export interface MoreRules {
  volumeRule?: VolumeRule
  envRule?: EnvRule
  cveRule?: CveRule
  workloadRules?: WorkloadRules
}

const QUANTITY = /^\d+(\.\d+)?(m|k|M|G|T|P|E|Ki|Mi|Gi|Ti|Pi|Ei)?$/
const quantityOk = (v: string) => v.trim() === '' || QUANTITY.test(v.trim())

// Rules are all applied, so two that no object can meet together refuse
// everything: a key that must be one value and must not be it, or must be two
// values at once.
export function labelRulesConflict(rules: LabelRule[]): boolean {
  const done = rules.filter(r => r.key.trim() && r.value.trim())
  return done.some((a, i) => done.some((b, j) => i < j && a.key.trim() === b.key.trim()
    && (a.condition === '!=' || b.condition === '!=')
    && (a.condition !== b.condition) === (a.value.trim() === b.value.trim())))
}

// An image is from one registry: with two required, none passes.
export function imageRulesConflict(rules: ImageRule[]): boolean {
  const slash = (r: string) => (r.endsWith('/') ? r : r + '/').toLowerCase()
  return new Set(rules.filter(r => r.type === 'required-registry' && r.registry.trim()).map(r => slash(r.registry.trim()))).size > 1
}

// A ceiling the limit type hides is not written, so it cannot be wrong.
const resourceLimitRuleValid = (r: ResourceLimitRule) =>
  (r.limitType === 'memory' || quantityOk(r.maxCpu)) && (r.limitType === 'cpu' || quantityOk(r.maxMemory))

type SecurityContextCheckType = 'no-privileged' | 'run-as-non-root' | 'both' | 'no-privilege-escalation' | 'all'

interface SecurityContextRule {
  checkType: SecurityContextCheckType
  message: string
}

const emptyRule = (): LabelRule => ({ key: '', condition: '==', value: '', message: '' })
const emptyImageRule = (): ImageRule => ({ type: 'no-latest', registry: '', message: '' })
const emptyReplicaRule = (): ReplicaRule => ({ maxReplicas: 5, resourceType: 'deployments', message: '' })
const emptyResourceLimitRule = (): ResourceLimitRule => ({ limitType: 'both', message: '', maxCpu: '', maxMemory: '' })
const emptySecurityContextRule = (): SecurityContextRule => ({ checkType: 'no-privileged', message: '' })

type HostAccessCheckType = 'no-host-network' | 'no-host-pid' | 'no-host-ipc' | 'all'

interface HostAccessRule {
  checkType: HostAccessCheckType
  message: string
}

const emptyHostAccessRule = (): HostAccessRule => ({ checkType: 'all', message: '' })

// Shared by the ConfigMap and Secret size rules: one cap on the whole object.
// The KB field is a string so it starts blank instead of carrying a preset
// number; apply is refused until it parses to a positive int.
interface SizeLimitRule {
  totalKB: string
  message: string
}

const emptySizeLimitRule = (): SizeLimitRule => ({ totalKB: '', message: '' })

// How many critical and high vulnerabilities an image may have. A blank field
// leaves that severity out of the rule.
interface VulnerabilityRule {
  critical: string
  high: string
  // Count only the vulnerabilities a newer version of the package fixes: the
  // ones whoever built the image can do something about.
  fixableOnly: boolean
  // Vulnerability IDs the limit does not count.
  exceptions: string[]
}

const emptyVulnerabilityRule = (): VulnerabilityRule => ({ critical: '', high: '', fixableOnly: false, exceptions: [] })

// "" is not counted; anything else has to be a whole number from 0 up, and
// short enough to be written out as one.
function vulnLimit(v: string): number | null {
  const t = v.trim()
  return /^\d{1,6}$/.test(t) ? Number(t) : null
}

function vulnerabilityRuleValid(rule: VulnerabilityRule): boolean {
  const ok = (v: string) => v.trim() === '' || vulnLimit(v) !== null
  return ok(rule.critical) && ok(rule.high) && (vulnLimit(rule.critical) !== null || vulnLimit(rule.high) !== null)
    && validVulnIds(rule.exceptions)
}

// The generated expressions work in whole bytes.
function kbToBytes(kb: string): number {
  const n = Number(kb)
  return Number.isFinite(n) && n > 0 ? Math.floor(n * 1024) : 0
}

// Module-level constant — single source of truth for both the dropdown and
// the readonly display. Avoids the two lists drifting when a new rule type is added.
const RULE_TYPE_CARDS: { value: PolicyRuleType; icon: React.ReactElement; readonlyLabel: string }[] = [
  { value: 'label',           icon: <IconTag size={14} />, readonlyLabel: 'Label Check' },
  { value: 'annotation',      icon: <IconNotes size={14} />, readonlyLabel: 'Annotation Check' },
  { value: 'image',           icon: <IconBrandDocker size={14} />, readonlyLabel: 'Image Policy' },
  { value: 'replica',         icon: <IconCopy size={14} />, readonlyLabel: 'Replica Limit' },
  { value: 'resource-limits', icon: <IconCpu size={14} />, readonlyLabel: 'Resource Limits' },
  { value: 'security-context',icon: <IconShieldLock size={14} />, readonlyLabel: 'Security Context' },
  { value: 'host-access',     icon: <IconServer size={14} />, readonlyLabel: 'Host Access' },
  { value: 'configmap-size',  icon: <IconFileDescription size={14} />, readonlyLabel: 'ConfigMap Size Limit' },
  { value: 'secret-size',     icon: <IconLock size={14} />, readonlyLabel: 'Secret Size Limit' },
  { value: 'vulnerability',   icon: <IconBug size={14} />, readonlyLabel: 'Vulnerability Limit' },
  { value: 'cve',             icon: <IconBugOff size={14} />, readonlyLabel: 'Blocked CVEs' },
  { value: 'scanned',         icon: <IconScan size={14} />, readonlyLabel: 'Scanned Images' },
  { value: 'volumes',         icon: <IconFolder size={14} />, readonlyLabel: 'Host Path Volumes' },
  { value: 'env',             icon: <IconVariable size={14} />, readonlyLabel: 'Environment Variables' },
  { value: 'capabilities',    icon: <IconKey size={14} />, readonlyLabel: 'Capabilities' },
  { value: 'hardening',       icon: <IconShieldCheck size={14} />, readonlyLabel: 'Read-only Filesystem and Seccomp' },
  { value: 'host-ports',      icon: <IconPlug size={14} />, readonlyLabel: 'Host Ports' },
  { value: 'service-account', icon: <IconUserShield size={14} />, readonlyLabel: 'Service Account' },
  { value: 'service-exposure',icon: <IconWorld size={14} />, readonlyLabel: 'Service Exposure' },
  { value: 'signed-images',   icon: <IconCertificate size={14} />, readonlyLabel: 'Signed Images' },
]

// Policy builder ---------------------------------------------------------------

function applyToResourceRuleLines(applyTo: LabelApplyTo): string[] {
  const core = (resources: string) => [
    '      - apiGroups: [""]', '        apiVersions: ["v1"]',
    '        operations: [CREATE, UPDATE]', `        resources: ["${resources}"]`,
  ]
  const apps = (resources: string) => [
    '      - apiGroups: ["apps"]', '        apiVersions: ["v1"]',
    '        operations: [CREATE, UPDATE]', `        resources: [${resources}]`,
  ]
  const batch = (resources: string) => [
    '      - apiGroups: ["batch"]', '        apiVersions: ["v1"]',
    '        operations: [CREATE, UPDATE]', `        resources: [${resources}]`,
  ]
  const networking = (resources: string) => [
    '      - apiGroups: ["networking.k8s.io"]', '        apiVersions: ["v1"]',
    '        operations: [CREATE, UPDATE]', `        resources: ["${resources}"]`,
  ]
  const prefix = '    resourceRules:'
  switch (applyTo) {
    case 'workloads': return [prefix, ...core('pods'), ...apps('"deployments", "statefulsets", "daemonsets", "replicasets"'), ...batch('"jobs", "cronjobs"')]
    case 'pods':                    return [prefix, ...core('pods')]
    case 'deployments':             return [prefix, ...apps('"deployments"')]
    case 'statefulsets':            return [prefix, ...apps('"statefulsets"')]
    case 'daemonsets':              return [prefix, ...apps('"daemonsets"')]
    case 'jobs':                    return [prefix, ...batch('"jobs"')]
    case 'cronjobs':                return [prefix, ...batch('"cronjobs"')]
    case 'configmaps':              return [prefix, ...core('configmaps')]
    case 'secrets':                 return [prefix, ...core('secrets')]
    case 'persistentvolumeclaims':  return [prefix, ...core('persistentvolumeclaims')]
    case 'services':                return [prefix, ...core('services')]
    case 'serviceaccounts':         return [prefix, ...core('serviceaccounts')]
    case 'ingresses':               return [prefix, ...networking('ingresses')]
    case 'networkpolicies':         return [prefix, ...networking('networkpolicies')]
    case 'namespaces':              return [prefix, ...core('namespaces')]
    default: return [prefix, '      - apiGroups: ["*"]', '        apiVersions: ["*"]', '        operations: [CREATE, UPDATE]', '        resources: ["*"]']
  }
}

function escapeYaml(s: string): string {
  return s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t')
}

function escapeCel(s: string): string {
  return s.replace(/\\/g, '\\\\').replace(/'/g, "\\'")
}

function buildAutoMessage(kind: 'label' | 'annotation', key: string, cond: LabelCondition, value: string): string {
  if (!key.trim() || !value.trim()) return `${kind === 'label' ? 'Label' : 'Annotation'} policy validation failed`
  return cond === '=='
    ? `Resources with ${kind} ${key}=${value} are not allowed`
    : `Resources must have ${kind} ${key}=${value}`
}

function autoMessage(key: string, cond: LabelCondition, value: string): string {
  return buildAutoMessage('label', key, cond, value)
}

function ruleToYamlLines(rule: LabelRule): string[] {
  const k = escapeCel(rule.key.trim()   || 'app')
  const v = escapeCel(rule.value.trim() || 'value')
  const m = rule.message.trim() || autoMessage(rule.key, rule.condition, rule.value)
  const exprLines = rule.condition === '=='
    ? [
        '        !has(object.metadata.labels) ||',
        `        !('${k}' in object.metadata.labels) ||`,
        `        object.metadata.labels['${k}'] != '${v}'`,
      ]
    : [
        '        has(object.metadata.labels) &&',
        `        '${k}' in object.metadata.labels &&`,
        `        object.metadata.labels['${k}'] == '${v}'`,
      ]
  return [
    '    - expression: >-',
    ...exprLines,
    `      message: "${escapeYaml(m)}"`,
    '      reason: Forbidden',
  ]
}

function autoAnnotationMessage(key: string, cond: LabelCondition, value: string): string {
  return buildAutoMessage('annotation', key, cond, value)
}

function annotationRuleToYamlLines(rule: LabelRule): string[] {
  const k = escapeCel(rule.key.trim()   || 'app')
  const v = escapeCel(rule.value.trim() || 'value')
  const m = rule.message.trim() || autoAnnotationMessage(rule.key, rule.condition, rule.value)
  const exprLines = rule.condition === '=='
    ? [
        '        !has(object.metadata.annotations) ||',
        `        !('${k}' in object.metadata.annotations) ||`,
        `        object.metadata.annotations['${k}'] != '${v}'`,
      ]
    : [
        '        has(object.metadata.annotations) &&',
        `        '${k}' in object.metadata.annotations &&`,
        `        object.metadata.annotations['${k}'] == '${v}'`,
      ]
  return [
    '    - expression: >-',
    ...exprLines,
    `      message: "${escapeYaml(m)}"`,
    '      reason: Forbidden',
  ]
}

function autoImageMessage(rule: ImageRule): string {
  if (rule.type === 'no-latest') return 'Container images must not use the :latest tag'
  const r = rule.registry.trim()
  return r ? `Container images must be from ${r}` : 'Container images must be from an allowed registry'
}

function imageRuleToYamlLines(rule: ImageRule): string[] {
  const m = escapeYaml(rule.message.trim() || autoImageMessage(rule))
  const regRaw = rule.registry.trim() || 'registry.example.com'
  // Ensure trailing slash to prevent subdomain bypass (registry.example.com.evil.io would
  // pass a startsWith('registry.example.com') check without the slash). Lowercased
  // because image hosts are case-insensitive: Registry.Example.Com/app pulls from
  // the same registry and must not slip past the prefix check. Repository paths
  // are lowercase by image-reference syntax, so lowering the whole image is safe.
  const reg = escapeCel((regRaw.endsWith('/') ? regRaw : `${regRaw}/`).toLowerCase())
  // The tag colon is looked for in the last path segment only: in
  // myregistry:5000/app the colon belongs to the registry port and the image is
  // still untagged (implicitly :latest). A digest (@sha256:...) keeps a colon in
  // the last segment and passes, which is right — a digest pin is stricter than
  // a tag.
  const check = rule.type === 'no-latest'
    ? `all(c, c.image.substring(c.image.lastIndexOf('/') + 1).contains(':') && !c.image.endsWith(':latest'))`
    : `all(c, c.image.lowerAscii().startsWith('${reg}'))`
  // Every container list a workload can carry: containers and initContainers at
  // the three template depths, plus ephemeralContainers, which only exist on
  // Pods (injected by kubectl debug through the pods/ephemeralcontainers
  // subresource — matched in matchConstraints for exactly that reason).
  return [
    '    - expression: >-',
    `        object.spec.?containers.orValue([]).${check} &&`,
    `        object.spec.?initContainers.orValue([]).${check} &&`,
    `        object.spec.?ephemeralContainers.orValue([]).${check} &&`,
    `        object.spec.?template.?spec.?containers.orValue([]).${check} &&`,
    `        object.spec.?template.?spec.?initContainers.orValue([]).${check} &&`,
    `        object.spec.?jobTemplate.?spec.?template.?spec.?containers.orValue([]).${check} &&`,
    `        object.spec.?jobTemplate.?spec.?template.?spec.?initContainers.orValue([]).${check}`,
    `      message: "${m}"`,
    '      reason: Forbidden',
  ]
}

function autoHostAccessMessage(rule: HostAccessRule): string {
  if (rule.checkType === 'no-host-network') return 'hostNetwork is not allowed'
  if (rule.checkType === 'no-host-pid') return 'hostPID is not allowed'
  if (rule.checkType === 'no-host-ipc') return 'hostIPC is not allowed'
  return 'hostNetwork, hostPID, and hostIPC are not allowed'
}

function hostAccessRuleToYamlLines(rule: HostAccessRule): string[] {
  const m = escapeYaml(rule.message.trim() || autoHostAccessMessage(rule))
  const noNet = rule.checkType === 'no-host-network' || rule.checkType === 'all'
  const noPid = rule.checkType === 'no-host-pid'     || rule.checkType === 'all'
  const noIpc = rule.checkType === 'no-host-ipc'     || rule.checkType === 'all'

  // Check all three nesting paths: Pod (spec), template-based (spec.template.spec),
  // and CronJob (spec.jobTemplate.spec.template.spec).
  function pathCheck(field: string): string {
    return [
      `!object.spec.?${field}.orValue(false)`,
      `!object.spec.?template.?spec.?${field}.orValue(false)`,
      `!object.spec.?jobTemplate.?spec.?template.?spec.?${field}.orValue(false)`,
    ].join(' && ')
  }

  const parts: string[] = []
  if (noNet) parts.push(pathCheck('hostNetwork'))
  if (noPid) parts.push(pathCheck('hostPID'))
  if (noIpc) parts.push(pathCheck('hostIPC'))
  const expr = parts.join(' && ')
  return [
    '    - expression: >-',
    `        ${expr}`,
    `      message: "${m}"`,
    '      reason: Forbidden',
  ]
}

function autoSecurityContextMessage(rule: SecurityContextRule): string {
  if (rule.checkType === 'no-privileged') return 'Privileged containers are not allowed'
  if (rule.checkType === 'run-as-non-root') return 'Workloads must set runAsNonRoot: true in pod securityContext'
  if (rule.checkType === 'no-privilege-escalation') return 'Containers must set allowPrivilegeEscalation: false'
  if (rule.checkType === 'all') return 'Containers must not be privileged, must run as non-root, and must set allowPrivilegeEscalation: false'
  return 'Containers must not be privileged and must run as non-root'
}

function securityContextRuleToYamlLines(rule: SecurityContextRule): string[] {
  const lines: string[] = []
  const m = escapeYaml(rule.message.trim() || autoSecurityContextMessage(rule))
  const noPriv = rule.checkType === 'no-privileged' || rule.checkType === 'both' || rule.checkType === 'all'
  const nonRoot = rule.checkType === 'run-as-non-root' || rule.checkType === 'both' || rule.checkType === 'all'
  const noEscalation = rule.checkType === 'no-privilege-escalation' || rule.checkType === 'all'
  if (noPriv) {
    const check = `all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || c.securityContext.privileged == false)`
    // ephemeralContainers only exist on Pods, injected by kubectl debug through
    // the pods/ephemeralcontainers subresource — a privileged debug container is
    // exactly what this rule is for, so that path is checked too.
    lines.push(
      '    - expression: >-',
      `        object.spec.?containers.orValue([]).${check} &&`,
      `        object.spec.?initContainers.orValue([]).${check} &&`,
      `        object.spec.?ephemeralContainers.orValue([]).${check} &&`,
      `        object.spec.?template.?spec.?containers.orValue([]).${check} &&`,
      `        object.spec.?template.?spec.?initContainers.orValue([]).${check} &&`,
      `        object.spec.?jobTemplate.?spec.?template.?spec.?containers.orValue([]).${check} &&`,
      `        object.spec.?jobTemplate.?spec.?template.?spec.?initContainers.orValue([]).${check}`,
      `      message: "${m}"`,
      '      reason: Forbidden',
    )
  }
  if (nonRoot) {
    // Use nested orValue to model K8s inheritance: container-level overrides pod-level.
    // c.?securityContext.?runAsNonRoot.orValue(podDefault) — if container sets the field,
    // use it; otherwise fall back to the pod/template securityContext value.
    const podCheck   = `all(c, c.?securityContext.?runAsNonRoot.orValue(object.spec.?securityContext.?runAsNonRoot.orValue(false)) == true)`
    const tmplCheck  = `all(c, c.?securityContext.?runAsNonRoot.orValue(object.spec.?template.?spec.?securityContext.?runAsNonRoot.orValue(false)) == true)`
    const jobCheck   = `all(c, c.?securityContext.?runAsNonRoot.orValue(object.spec.?jobTemplate.?spec.?template.?spec.?securityContext.?runAsNonRoot.orValue(false)) == true)`
    lines.push(
      '    - expression: >-',
      `        object.spec.?containers.orValue([]).${podCheck} &&`,
      `        object.spec.?initContainers.orValue([]).${podCheck} &&`,
      `        object.spec.?ephemeralContainers.orValue([]).${podCheck} &&`,
      `        object.spec.?template.?spec.?containers.orValue([]).${tmplCheck} &&`,
      `        object.spec.?template.?spec.?initContainers.orValue([]).${tmplCheck} &&`,
      `        object.spec.?jobTemplate.?spec.?template.?spec.?containers.orValue([]).${jobCheck} &&`,
      `        object.spec.?jobTemplate.?spec.?template.?spec.?initContainers.orValue([]).${jobCheck}`,
      `      message: "${m}"`,
      '      reason: Forbidden',
    )
  }
  if (noEscalation) {
    // Unset means allowed, so only an explicit false passes.
    const check = `all(c, c.?securityContext.?allowPrivilegeEscalation.orValue(true) == false)`
    lines.push(
      '    - expression: >-',
      `        object.spec.?containers.orValue([]).${check} &&`,
      `        object.spec.?initContainers.orValue([]).${check} &&`,
      `        object.spec.?ephemeralContainers.orValue([]).${check} &&`,
      `        object.spec.?template.?spec.?containers.orValue([]).${check} &&`,
      `        object.spec.?template.?spec.?initContainers.orValue([]).${check} &&`,
      `        object.spec.?jobTemplate.?spec.?template.?spec.?containers.orValue([]).${check} &&`,
      `        object.spec.?jobTemplate.?spec.?template.?spec.?initContainers.orValue([]).${check}`,
      `      message: "${m}"`,
      '      reason: Forbidden',
    )
  }
  return lines
}

function autoResourceLimitMessage(rule: ResourceLimitRule): string {
  return rule.limitType === 'cpu'
    ? 'All containers must set CPU limits'
    : rule.limitType === 'memory'
    ? 'All containers must set memory limits'
    : 'All containers must set CPU and memory limits'
}

function resourceLimitRuleToYamlLines(rule: ResourceLimitRule): string[] {
  const m = escapeYaml(rule.message.trim() || autoResourceLimitMessage(rule))
  const check = rule.limitType === 'cpu'
    ? `all(c, has(c.resources) && has(c.resources.limits) && has(c.resources.limits.cpu))`
    : rule.limitType === 'memory'
    ? `all(c, has(c.resources) && has(c.resources.limits) && has(c.resources.limits.memory))`
    : `all(c, has(c.resources) && has(c.resources.limits) && has(c.resources.limits.cpu) && has(c.resources.limits.memory))`
  return [
    '    - expression: >-',
    `        object.spec.?containers.orValue([]).${check} &&`,
    `        object.spec.?initContainers.orValue([]).${check} &&`,
    `        object.spec.?template.?spec.?containers.orValue([]).${check} &&`,
    `        object.spec.?template.?spec.?initContainers.orValue([]).${check} &&`,
    `        object.spec.?jobTemplate.?spec.?template.?spec.?containers.orValue([]).${check} &&`,
    `        object.spec.?jobTemplate.?spec.?template.?spec.?initContainers.orValue([]).${check}`,
    `      message: "${m}"`,
    '      reason: Forbidden',
    // A ceiling belongs to a limit the rule is about.
    ...(rule.limitType !== 'memory' ? resourceMaxLines('cpu', rule.maxCpu) : []),
    ...(rule.limitType !== 'cpu' ? resourceMaxLines('memory', rule.maxMemory) : []),
  ]
}

// A ceiling on a limit. The limit has to be set for there to be one: a
// container with no limit may use more than any ceiling.
function resourceMaxLines(resource: 'cpu' | 'memory', max: string): string[] {
  const q = max.trim()
  if (!q || !QUANTITY.test(q)) return []
  const check = `all(c, has(c.resources) && has(c.resources.limits) && has(c.resources.limits.${resource}) && quantity(c.resources.limits.${resource}).compareTo(quantity('${q}')) <= 0)`
  return [
    '    - expression: >-',
    `        object.spec.?containers.orValue([]).${check} &&`,
    `        object.spec.?initContainers.orValue([]).${check} &&`,
    `        object.spec.?template.?spec.?containers.orValue([]).${check} &&`,
    `        object.spec.?template.?spec.?initContainers.orValue([]).${check} &&`,
    `        object.spec.?jobTemplate.?spec.?template.?spec.?containers.orValue([]).${check} &&`,
    `        object.spec.?jobTemplate.?spec.?template.?spec.?initContainers.orValue([]).${check}`,
    `      message: "${resource === 'cpu' ? 'CPU' : 'Memory'} limit must be set and must not exceed ${q}"`,
    '      reason: Forbidden',
  ]
}

function autoReplicaMessage(rule: ReplicaRule): string {
  const max = rule.maxReplicas > 0 ? rule.maxReplicas : 5
  const label = rule.resourceType === 'statefulsets' ? 'StatefulSet'
    : rule.resourceType === 'both' ? 'Workload'
    : 'Deployment'
  return `${label} replicas must not exceed ${max}`
}

function replicaRuleToYamlLines(rule: ReplicaRule): string[] {
  const max = rule.maxReplicas > 0 ? rule.maxReplicas : 5
  const m = escapeYaml(rule.message.trim() || autoReplicaMessage(rule))
  // The guard reads request.resource.resource, NOT object.kind: a kubectl scale
  // or HPA change arrives through the scale subresource, where the object's
  // kind is 'Scale' whichever workload it belongs to — a kind guard was always
  // true there and single-type rules let every scale request through. The
  // request resource stays 'deployments'/'statefulsets' on both paths.
  const expr = rule.resourceType === 'deployments'
    ? `request.resource.resource != 'deployments' || object.spec.replicas <= ${max}`
    : rule.resourceType === 'statefulsets'
    ? `request.resource.resource != 'statefulsets' || object.spec.replicas <= ${max}`
    : `object.spec.replicas <= ${max}`
  return [
    `    - expression: "${expr}"`,
    `      message: "${m}"`,
    '      reason: Forbidden',
  ]
}

// The size-limit CEL, shared verbatim between the generator and the parser so
// the two cannot drift. One rule, one number: the object's total size (keys and
// values, data and binaryData combined) must fit the cap. An existing object
// already over the cap keeps working, but an update may not grow it. The cap
// lives in the totalLimit variable, which keeps this expression constant text.
const SIZE_TOTAL_EXPR = [
  'variables.newTotal <= variables.totalLimit ||',
  '(variables.isUpdate && variables.newTotal <= variables.oldTotal)',
]

function autoSizeLimitMessage(kind: 'ConfigMap' | 'Secret', rule: SizeLimitRule): string {
  const bytes = kbToBytes(rule.totalKB)
  return bytes > 0
    ? `${kind} total size exceeds ${bytes} bytes`
    : `${kind} total size limit exceeded`
}

// matchConditions + variables, emitted at spec level. The skip-huge-maps guard
// is a CEL cost budget: past ~200 keys the per-key comprehensions risk blowing
// the runtime cost limit, which under failurePolicy Fail would make the object
// permanently unwritable — skipping it is the safer failure. oldObject is null
// on CREATE, which is what scopes the grandfather clause to updates.
function configMapSizeSpecLines(rule: SizeLimitRule): string[] {
  return [
    '  matchConditions:',
    '    - name: skip-huge-maps',
    '      expression: >-',
    '        (has(object.data) ? size(object.data) : 0) +',
    '        (has(object.binaryData) ? size(object.binaryData) : 0) <= 200',
    '  variables:',
    '    - name: totalLimit',
    `      expression: "${kbToBytes(rule.totalKB)}"`,
    '    - name: isUpdate',
    `      expression: 'request.operation == "UPDATE" && oldObject != null'`,
    '    - name: newData',
    '      expression: "has(object.data) ? object.data : {}"',
    '    - name: oldData',
    '      expression: "(variables.isUpdate && has(oldObject.data)) ? oldObject.data : {}"',
    '    - name: newBin',
    '      expression: "has(object.binaryData) ? object.binaryData : {}"',
    '    - name: oldBin',
    '      expression: "(variables.isUpdate && has(oldObject.binaryData)) ? oldObject.binaryData : {}"',
    '    - name: newTotal',
    '      expression: >-',
    '        variables.newData.map(k, k.size() + bytes(variables.newData[k]).size()).sum() +',
    '        variables.newBin.map(k, k.size() + (variables.newBin[k].size() * 3) / 4).sum()',
    '    - name: oldTotal',
    '      expression: >-',
    '        variables.oldData.map(k, k.size() + bytes(variables.oldData[k]).size()).sum() +',
    '        variables.oldBin.map(k, k.size() + (variables.oldBin[k].size() * 3) / 4).sum()',
  ]
}

// Secrets whose size is controlled by the system, not the user, are skipped:
// service-account tokens, bootstrap tokens and Helm release blobs would
// otherwise be denied through no fault of anyone's. stringData needs no
// handling — the apiserver folds it into data before admission runs.
function secretSizeSpecLines(rule: SizeLimitRule): string[] {
  return [
    '  matchConditions:',
    '    - name: skip-managed-types',
    '      expression: >-',
    '        !(object.type in [',
    '          "kubernetes.io/service-account-token",',
    '          "bootstrap.kubernetes.io/token",',
    '          "helm.sh/release.v1"',
    '        ])',
    '    - name: skip-huge-maps',
    '      expression: "(has(object.data) ? size(object.data) : 0) <= 200"',
    '  variables:',
    '    - name: totalLimit',
    `      expression: "${kbToBytes(rule.totalKB)}"`,
    '    - name: isUpdate',
    `      expression: 'request.operation == "UPDATE" && oldObject != null'`,
    '    - name: newData',
    '      expression: "has(object.data) ? object.data : {}"',
    '    - name: oldData',
    '      expression: "(variables.isUpdate && has(oldObject.data)) ? oldObject.data : {}"',
    '    - name: newTotal',
    '      expression: >-',
    '        variables.newData.map(k, k.size() + (variables.newData[k].size() * 3) / 4).sum()',
    '    - name: oldTotal',
    '      expression: >-',
    '        variables.oldData.map(k, k.size() + (variables.oldData[k].size() * 3) / 4).sum()',
  ]
}

// The one validation: the total-size expression with a plain message, custom or
// the same default the field previews as its placeholder.
function sizeRuleToYamlLines(kind: 'ConfigMap' | 'Secret', rule: SizeLimitRule): string[] {
  const m = escapeYaml(rule.message.trim() || autoSizeLimitMessage(kind, rule))
  return [
    '    - expression: >-',
    ...SIZE_TOTAL_EXPR.map(l => `        ${l}`),
    `      message: "${m}"`,
    '      reason: Forbidden',
  ]
}

// The vulnerability rule reads the counts K8s Sentinel keeps in the cluster for
// every image it has scanned: the VulnerabilityGate object the binding passes
// in as params. An image that is not in it has not been scanned and is
// admitted. What the cluster's own controllers create from a workload already
// admitted is left alone, so an image that goes over the limit tomorrow does
// not stop what runs today from coming back up. failurePolicy is Ignore for
// the same reason: counts that cannot be read must not be what stops a cluster
// from deploying.
export const GATE_PARAM_KIND = 'VulnerabilityGate'
export const GATE_PARAM_NAME = 'sentinel-vulnerability-gate'

// The counts a rule compares: all of them, or the ones with a fix.
function vulnerabilityFields(fixableOnly: boolean): [string, string] {
  return fixableOnly ? ['fixableCritical', 'fixableHigh'] : ['critical', 'high']
}

// What every rule that reads the scan counts shares: skip what the cluster's
// own controllers make, find the images, and leave the exempt namespaces alone.
//
// A controller is known by who is asking, not by the object saying it has an
// owner: anyone may write an ownerReference into a manifest. The built-in
// controllers act as kube-controller-manager or as their service accounts in
// kube-system, and a kubelet announces its static pods as its node.
const GATE_BASE_LINES = [
  '  matchConditions:',
  '    - name: not-from-a-cluster-controller',
  '      expression: >-',
  "        !(request.userInfo.username == 'system:kube-controller-manager' ||",
  "        request.userInfo.username.startsWith('system:serviceaccount:kube-system:') ||",
  "        request.userInfo.username.startsWith('system:node:'))",
  ...SPEC_CHANGE_CONDITION,
  '  variables:',
  ...POD_SPEC_VARIABLE,
  '    - name: images',
  '      expression: >-',
  '        variables.podSpec.containers.map(c, c.image) +',
  '        variables.podSpec.?initContainers.orValue([]).map(c, c.image) +',
  '        variables.podSpec.?ephemeralContainers.orValue([]).map(c, c.image)',
  '    - name: exempt',
  '      expression: >-',
  '        has(params.spec) && has(params.spec.exemptNamespaces) &&',
  '        request.namespace in params.spec.exemptNamespaces',
]

function vulnerabilitySpecLines(rule: VulnerabilityRule): string[] {
  const c = vulnLimit(rule.critical)
  const h = vulnLimit(rule.high)
  const [critical, high] = vulnerabilityFields(rule.fixableOnly)
  // With exceptions the limit is written first, so that reading the policy
  // back does not have to find it behind the subtraction.
  const tests = rule.exceptions.length ? [
    ...(c !== null ? [`${c} < ${countWithoutExcepted('i', critical)}`] : []),
    ...(h !== null ? [`${h} < ${countWithoutExcepted('i', high)}`] : []),
  ] : [
    ...(c !== null ? [`params.spec.images[i].${critical} > ${c}`] : []),
    ...(h !== null ? [`params.spec.images[i].${high} > ${h}`] : []),
  ]
  // An unfinished form still previews something that parses.
  const test = tests.length ? tests.join(' || ') : 'false'
  return [
    ...GATE_BASE_LINES,
    ...(rule.exceptions.length ? exceptedVariableLines(rule.exceptions) : []),
    '    - name: over',
    '      expression: >-',
    '        has(params.spec) && has(params.spec.images)',
    `        ? variables.images.filter(i, i in params.spec.images && (${test}))`,
    '        : []',
  ]
}

function vulnerabilityValidationLines(rule: VulnerabilityRule): string[] {
  const [critical, high] = vulnerabilityFields(rule.fixableOnly)
  if (rule.exceptions.length) {
    return [
      '    - expression: "variables.exempt || size(variables.over) == 0"',
      '      messageExpression: >-',
      "        'image ' + variables.over[0] + ' is over the vulnerability limit: ' +",
      `        string(${countWithoutExcepted('variables.over[0]', critical)}) + ' critical, ' +`,
      `        string(${countWithoutExcepted('variables.over[0]', high)}) + '${rule.fixableOnly ? ' high with a fix available' : ' high'}, exceptions left out'`,
      '      reason: Forbidden',
    ]
  }
  return [
    '    - expression: "variables.exempt || size(variables.over) == 0"',
    '      messageExpression: >-',
    "        'image ' + variables.over[0] + ' is over the vulnerability limit: ' +",
    `        string(params.spec.images[variables.over[0]].${critical}) + ' critical, ' +`,
    `        string(params.spec.images[variables.over[0]].${high}) + '${rule.fixableOnly ? ' high with a fix available' : ' high'}'`,
    '      reason: Forbidden',
  ]
}

export function generatePolicyYaml(
  name: string, ruleType: PolicyRuleType, labelRules: LabelRule[], imageRules: ImageRule[],
  replicaRules: ReplicaRule[], applyTo: LabelApplyTo = 'all',
  resourceLimitRules: ResourceLimitRule[] = [],
  securityContextRule: SecurityContextRule = emptySecurityContextRule(),
  hostAccessRule: HostAccessRule = emptyHostAccessRule(),
  configMapSizeRule: SizeLimitRule = emptySizeLimitRule(),
  secretSizeRule: SizeLimitRule = emptySizeLimitRule(),
  vulnerabilityRule: VulnerabilityRule = emptyVulnerabilityRule(),
  more: MoreRules = {},
): string {
  const volumeRule = more.volumeRule ?? emptyVolumeRule()
  const envRule = more.envRule ?? emptyEnvRule()
  const cveRule = more.cveRule ?? emptyCveRule()
  const workloadRules = more.workloadRules ?? emptyWorkloadRules()
  const usesGate = ruleType === 'vulnerability' || ruleType === 'cve' || ruleType === 'scanned'
  const safeName = name.trim() || 'my-policy'
  let validationLines: string[]
  if (ruleType === 'label') {
    const active = labelRules.filter(r => r.key.trim() && r.value.trim())
    validationLines = active.length ? active.flatMap(ruleToYamlLines) : ruleToYamlLines(emptyRule())
  } else if (ruleType === 'annotation') {
    const active = labelRules.filter(r => r.key.trim() && r.value.trim())
    validationLines = active.length ? active.flatMap(annotationRuleToYamlLines) : annotationRuleToYamlLines(emptyRule())
  } else if (ruleType === 'image') {
    const active = imageRules.filter(r => r.type === 'no-latest' || r.registry.trim())
    validationLines = active.length ? active.flatMap(imageRuleToYamlLines) : imageRuleToYamlLines(emptyImageRule())
  } else if (ruleType === 'resource-limits') {
    validationLines = resourceLimitRules.length ? resourceLimitRules.flatMap(resourceLimitRuleToYamlLines) : resourceLimitRuleToYamlLines(emptyResourceLimitRule())
  } else if (ruleType === 'security-context') {
    validationLines = securityContextRuleToYamlLines(securityContextRule)
  } else if (ruleType === 'host-access') {
    validationLines = hostAccessRuleToYamlLines(hostAccessRule)
  } else if (ruleType === 'configmap-size') {
    validationLines = sizeRuleToYamlLines('ConfigMap', configMapSizeRule)
  } else if (ruleType === 'secret-size') {
    validationLines = sizeRuleToYamlLines('Secret', secretSizeRule)
  } else if (ruleType === 'vulnerability') {
    validationLines = vulnerabilityValidationLines(vulnerabilityRule)
  } else if (ruleType === 'cve') {
    validationLines = CVE_VALIDATION
  } else if (ruleType === 'scanned') {
    validationLines = SCANNED_VALIDATION
  } else if (ruleType === 'volumes' || ruleType === 'env' || isWorkloadRuleType(ruleType)) {
    validationLines = [] // these write their own validations block below
  } else {
    const active = replicaRules.filter(r => r.maxReplicas > 0)
    validationLines = active.length ? active.flatMap(replicaRuleToYamlLines) : replicaRuleToYamlLines(emptyReplicaRule())
  }

  const resourceRuleLines = ruleType === 'replica'
    ? [
        '    resourceRules:',
        '    - apiGroups: ["apps"]',
        '      apiVersions: ["v1"]',
        '      operations: [CREATE, UPDATE]',
        '      resources: ["deployments", "statefulsets"]',
        '    - apiGroups: ["apps"]',
        '      apiVersions: ["v1"]',
        '      operations: [UPDATE]',
        '      resources: ["deployments/scale", "statefulsets/scale"]',
      ]
    : (ruleType === 'configmap-size' || ruleType === 'secret-size')
    ? [
        '    resourceRules:',
        '      - apiGroups: [""]',
        '        apiVersions: ["v1"]',
        '        operations: [CREATE, UPDATE]',
        `        resources: ["${ruleType === 'configmap-size' ? 'configmaps' : 'secrets'}"]`,
      ]
    : usesGate
    ? [
        '    resourceRules:',
        '      - apiGroups: [""]',
        '        apiVersions: ["v1"]',
        '        operations: [CREATE, UPDATE]',
        '        resources: ["pods", "replicationcontrollers"]',
        '      - apiGroups: ["apps"]',
        '        apiVersions: ["v1"]',
        '        operations: [CREATE, UPDATE]',
        '        resources: ["deployments", "statefulsets", "daemonsets", "replicasets"]',
        '      - apiGroups: ["batch"]',
        '        apiVersions: ["v1"]',
        '        operations: [CREATE, UPDATE]',
        '        resources: ["jobs", "cronjobs"]',
        // kubectl debug adds a container, and so an image, through this.
        '      - apiGroups: [""]',
        '        apiVersions: ["v1"]',
        '        operations: [UPDATE]',
        '        resources: ["pods/ephemeralcontainers"]',
      ]
    : ruleType === 'service-exposure'
    ? applyToResourceRuleLines('services')
    : (ruleType === 'image' || ruleType === 'resource-limits' || ruleType === 'security-context' || ruleType === 'host-access' || ruleType === 'volumes' || ruleType === 'env' || isWorkloadRuleType(ruleType))
    ? [
        '    resourceRules:',
        '      - apiGroups: [""]',
        '        apiVersions: ["v1"]',
        '        operations: [CREATE, UPDATE]',
        // ReplicationControllers carry a pod template the existing template.spec
        // paths already read; leaving them out of the match let a plain
        // `kubectl create rc` slip past every pod-template rule.
        '        resources: ["pods", "replicationcontrollers"]',
        '      - apiGroups: ["apps"]',
        '        apiVersions: ["v1"]',
        '        operations: [CREATE, UPDATE]',
        '        resources: ["deployments", "statefulsets", "daemonsets", "replicasets"]',
        '      - apiGroups: ["batch"]',
        '        apiVersions: ["v1"]',
        '        operations: [CREATE, UPDATE]',
        '        resources: ["jobs", "cronjobs"]',
        // kubectl debug injects containers through this subresource; without it
        // an ephemeral container never reaches the image and privilege checks.
        ...(ruleType === 'image' || ruleType === 'security-context' || ruleType === 'env' || ruleType === 'capabilities' || ruleType === 'hardening' ? [
          '      - apiGroups: [""]',
          '        apiVersions: ["v1"]',
          '        operations: [UPDATE]',
          '        resources: ["pods/ephemeralcontainers"]',
        ] : []),
      ]
    : applyToResourceRuleLines(applyTo)

  const applyToAnnotation = (ruleType === 'label' || ruleType === 'annotation')
    ? [`    sentinel.io/apply-to: "${applyTo}"`]
    : []

  return [
    'apiVersion: admissionregistration.k8s.io/v1',
    'kind: ValidatingAdmissionPolicy',
    'metadata:',
    `  name: "${escapeYaml(safeName)}"`,
    '  annotations:',
    '    sentinel.io/builder: "true"',
    ...applyToAnnotation,
    'spec:',
    ...(usesGate ? [
      '  failurePolicy: Ignore',
      '  paramKind:',
      '    apiVersion: sentinel.io/v1',
      `    kind: ${GATE_PARAM_KIND}`,
    ] : ['  failurePolicy: Fail']),
    '  matchConstraints:',
    ...resourceRuleLines,
    ...(ruleType === 'configmap-size' ? configMapSizeSpecLines(configMapSizeRule) : []),
    ...(ruleType === 'secret-size' ? secretSizeSpecLines(secretSizeRule) : []),
    ...(ruleType === 'vulnerability' ? vulnerabilitySpecLines(vulnerabilityRule) : []),
    ...(ruleType === 'cve' ? [...GATE_BASE_LINES, ...cveVariableLines(cveRule)] : []),
    ...(ruleType === 'scanned' ? [...GATE_BASE_LINES, ...SCANNED_VARIABLE_LINES] : []),
    ...(ruleType === 'volumes'
      ? volumeSpecLines(volumeRule, escapeYaml(volumeRule.message.trim() || autoVolumeMessage(volumeRule)))
      : ruleType === 'env'
      ? envSpecLines(envRule)
      : isWorkloadRuleType(ruleType)
      ? workloadRuleSpecLines(ruleType, workloadRules)
      : ['  validations:', ...validationLines]),
  ].join('\n')
}

// Binding builder --------------------------------------------------------------

// How a binding is scoped to namespaces: everywhere, only the listed ones (In),
// or everywhere except the listed ones (NotIn).
export type BindingNsMode = 'all' | 'include' | 'exclude'

export function generateBindingYaml(
  name: string, policyName: string, nsMode: BindingNsMode, namespaces: string[],
  actions: ValidationAction[],
  // The policy is a vulnerability rule: hand it the counts K8s Sentinel keeps.
  // With the counts missing the policy admits, so that removing Sentinel does
  // not leave a cluster unable to deploy.
  gateParam = false,
): string {
  const safeName   = name.trim()       || 'my-binding'
  const safePolicy = policyName.trim() || 'my-policy'
  const nsList     = namespaces.map(n => n.trim()).filter(Boolean)
  const actStr     = actions.join(', ')

  const lines = [
    'apiVersion: admissionregistration.k8s.io/v1',
    'kind: ValidatingAdmissionPolicyBinding',
    'metadata:',
    `  name: "${escapeYaml(safeName)}"`,
    '  annotations:',
    '    sentinel.io/builder: "true"',
    'spec:',
    `  policyName: "${escapeYaml(safePolicy)}"`,
    `  validationActions: [${actStr}]`,
    ...(gateParam ? [
      '  paramRef:',
      `    name: ${GATE_PARAM_NAME}`,
      '    parameterNotFoundAction: Allow',
    ] : []),
  ]
  if (nsMode !== 'all' && nsList.length > 0) {
    if (nsMode === 'include' && nsList.length === 1) {
      // A single included namespace keeps the matchLabels shape older bindings
      // were saved with, so reopening and resaving them changes nothing.
      lines.push(
        '  matchResources:',
        '    namespaceSelector:',
        '      matchLabels:',
        `        kubernetes.io/metadata.name: ${nsList[0]}`,
      )
    } else {
      lines.push(
        '  matchResources:',
        '    namespaceSelector:',
        '      matchExpressions:',
        '        - key: kubernetes.io/metadata.name',
        `          operator: ${nsMode === 'include' ? 'In' : 'NotIn'}`,
        '          values:',
        ...nsList.map(n => `            - ${n}`),
      )
    }
  }
  return lines.join('\n')
}

// YAML → builder state parsers -------------------------------------------------

function parseExpressionToRule(expr: string, msg: string): LabelRule | null {
  const e = expr.replace(/\s+/g, ' ').trim()
  // == pattern: deny when key==value
  let m = e.match(/!\('([^']+)' in object\.metadata\.labels\).*object\.metadata\.labels\['[^']+'\] != '([^']+)'/)
  if (m) return { key: m[1], condition: '==', value: m[2], message: msg }
  // != pattern: deny when key!=value / missing
  m = e.match(/'([^']+)' in object\.metadata\.labels.*object\.metadata\.labels\['[^']+'\] == '([^']+)'/)
  if (m) return { key: m[1], condition: '!=', value: m[2], message: msg }
  return null
}

function parseExpressionToImageRule(expr: string, msg: string): ImageRule | null {
  const e = expr.replace(/\s+/g, ' ').trim()
  if (e.includes("!c.image.endsWith(':latest')"))
    return { type: 'no-latest', registry: '', message: msg }
  const m = e.match(/c\.image\.lowerAscii\(\)\.startsWith\('([^']+)'\)/)
  if (m) return { type: 'required-registry', registry: m[1], message: msg }
  return null
}

function parseExpressionToReplicaRule(expr: string, msg: string): ReplicaRule | null {
  const e = expr.replace(/\s+/g, ' ').trim()
  let m = e.match(/^request\.resource\.resource != 'deployments' \|\| object\.spec\.replicas <= (\d+)$/)
  if (m) return { maxReplicas: parseInt(m[1], 10), resourceType: 'deployments', message: msg }
  m = e.match(/^request\.resource\.resource != 'statefulsets' \|\| object\.spec\.replicas <= (\d+)$/)
  if (m) return { maxReplicas: parseInt(m[1], 10), resourceType: 'statefulsets', message: msg }
  m = e.match(/^object\.spec\.replicas\s*<=\s*(\d+)$/)
  if (m) return { maxReplicas: parseInt(m[1], 10), resourceType: 'both', message: msg }
  return null
}

function parseExpressionToAnnotationRule(expr: string, msg: string): LabelRule | null {
  const e = expr.replace(/\s+/g, ' ').trim()
  let m = e.match(/!\('([^']+)' in object\.metadata\.annotations\).*object\.metadata\.annotations\['[^']+'\] != '([^']+)'/)
  if (m) return { key: m[1], condition: '==', value: m[2], message: msg }
  m = e.match(/'([^']+)' in object\.metadata\.annotations.*object\.metadata\.annotations\['[^']+'\] == '([^']+)'/)
  if (m) return { key: m[1], condition: '!=', value: m[2], message: msg }
  return null
}

// A ceiling validation: which resource and the quantity it may not exceed.
function parseExpressionToResourceMax(expr: string): { resource: 'cpu' | 'memory'; max: string } | null {
  const m = expr.match(/quantity\(c\.resources\.limits\.(cpu|memory)\)\.compareTo\(quantity\('([^']+)'\)\)/)
  return m ? { resource: m[1] as 'cpu' | 'memory', max: m[2] } : null
}

function parseExpressionToResourceLimitRule(expr: string, msg: string): ResourceLimitRule | null {
  const e = expr.replace(/\s+/g, ' ').trim()
  if (!e.includes('has(c.resources.limits')) return null
  const hasCpu = e.includes('has(c.resources.limits.cpu)')
  const hasMem = e.includes('has(c.resources.limits.memory)')
  if (hasCpu && hasMem) return { limitType: 'both', message: msg, maxCpu: '', maxMemory: '' }
  if (hasCpu) return { limitType: 'cpu', message: msg, maxCpu: '', maxMemory: '' }
  if (hasMem) return { limitType: 'memory', message: msg, maxCpu: '', maxMemory: '' }
  return null
}

type SecurityContextPart = 'no-privileged' | 'run-as-non-root' | 'no-privilege-escalation'
function parseExpressionToSecurityContextPart(expr: string): SecurityContextPart | null {
  const e = expr.replace(/\s+/g, ' ').trim()
  if (e.includes('c.?securityContext.?allowPrivilegeEscalation.orValue(')) return 'no-privilege-escalation'
  if (e.includes('c.securityContext.privileged == false')) return 'no-privileged'
  if (e.includes('c.?securityContext.?runAsNonRoot.orValue(')) return 'run-as-non-root'
  return null
}

function parseExpressionToHostAccessPart(expr: string): HostAccessCheckType | null {
  const e = expr.replace(/\s+/g, ' ').trim()
  const hasNet = e.includes('hostNetwork')
  const hasPid = e.includes('hostPID')
  const hasIpc = e.includes('hostIPC')
  // Only accept expressions that match exactly one of the four generated shapes.
  // Partial combinations (e.g. hasNet && hasPid && !hasIpc) come from hand-edited
  // YAML — silently losing those constraints would corrupt the policy on re-save,
  // so fall through to the YAML editor instead.
  if (hasNet && hasPid && hasIpc) return 'all'
  if (hasNet && !hasPid && !hasIpc) return 'no-host-network'
  if (!hasNet && hasPid && !hasIpc) return 'no-host-pid'
  if (!hasNet && !hasPid && hasIpc) return 'no-host-ipc'
  return null
}

// parseSizeLimitSpec recognises the single-validation shape the size-limit
// builders write: the total expression verbatim (whitespace aside), the cap read
// from the totalLimit variable, and a plain message. Which of the two rules it
// is comes from the matchConstraints target; a message equal to the default for
// that cap reads back as blank so the field stays empty. Everything else about
// the spec (variables, matchConditions) is checked by the regenerate-and-compare
// guard in tryParseBuilderPolicy.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function parseSizeLimitSpec(spec: any): { ruleType: 'configmap-size' | 'secret-size'; rule: SizeLimitRule } | null {
  const norm = (s: string) => s.replace(/\s+/g, ' ').trim()
  const vals = spec?.validations ?? []
  if (vals.length !== 1) return null
  if (norm(vals[0].expression ?? '') !== norm(SIZE_TOTAL_EXPR.join(' '))) return null
  if (vals[0].messageExpression) return null

  const resources: string[] = spec?.matchConstraints?.resourceRules?.[0]?.resources ?? []
  const ruleType = resources.includes('configmaps') ? 'configmap-size' as const
    : resources.includes('secrets') ? 'secret-size' as const : null
  if (!ruleType) return null

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const limitVar = (spec.variables ?? []).find((v: any) => v?.name === 'totalLimit')
  const bytes = Number(limitVar?.expression)
  if (!Number.isFinite(bytes) || bytes <= 0 || bytes % 1024 !== 0) return null
  const totalKB = String(bytes / 1024)

  const kind = ruleType === 'configmap-size' ? 'ConfigMap' : 'Secret'
  const message = vals[0].message ?? ''
  const isDefault = message === autoSizeLimitMessage(kind, { totalKB, message: '' })
  return { ruleType, rule: { totalKB, message: isDefault ? '' : message } }
}

// policyTakesGate reports a policy made with the vulnerability rule, whose
// binding has to pass it the counts.
export function policyTakesGate(rawYaml: string): boolean {
  try {
    const doc = yaml.load(rawYaml) as { spec?: { paramKind?: { kind?: string } } } | undefined
    return doc?.spec?.paramKind?.kind === GATE_PARAM_KIND
  } catch { return false }
}

// parseVulnerabilitySpec reads the two limits back out of the `over` variable.
// The rest of the spec is checked by the regenerate-and-compare guard.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function parseVulnerabilitySpec(spec: any): VulnerabilityRule | null {
  if (spec?.paramKind?.kind !== GATE_PARAM_KIND) return null
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const over = String((spec.variables ?? []).find((v: any) => v?.name === 'over')?.expression ?? '')
  return {
    critical: over.match(/\.(?:fixableCritical|critical) > (\d+)/)?.[1]
      ?? over.match(/(\d+) < \(params\.spec\.images\[i\]\.(?:fixableCritical|critical) -/)?.[1] ?? '',
    high: over.match(/\.(?:fixableHigh|high) > (\d+)/)?.[1]
      ?? over.match(/(\d+) < \(params\.spec\.images\[i\]\.(?:fixableHigh|high) -/)?.[1] ?? '',
    fixableOnly: over.includes('.fixable'),
    exceptions: parseExcepted(spec),
  }
}

// metadataBeyondBuilder reports metadata a form save would silently drop: any
// labels, or annotations other than the builder's own and kubectl's bookkeeping
// (which kubectl rewrites on its next apply anyway). Saving regenerates the
// whole manifest, so such a resource must stay in the YAML editor.
function metadataBeyondBuilder(doc: Record<string, unknown>): boolean {
  const meta = (doc.metadata ?? {}) as { labels?: Record<string, unknown>; annotations?: Record<string, unknown> }
  if (Object.keys(meta.labels ?? {}).length > 0) return true
  // sentinel.io/namespaces is the server's: it puts it back on every save.
  const ownAnnotations = ['sentinel.io/builder', 'sentinel.io/apply-to', 'sentinel.io/created-by', 'sentinel.io/namespaces', 'kubectl.kubernetes.io/last-applied-configuration']
  return Object.keys(meta.annotations ?? {}).some(k => !ownAnnotations.includes(k))
}

// forNamespaces reports whether a policy or binding was made by an account
// limited to namespaces, which the server marks.
function forNamespaces(doc: Record<string, unknown>): boolean {
  const meta = (doc.metadata ?? {}) as { annotations?: Record<string, unknown> }
  return !!meta.annotations?.['sentinel.io/namespaces']
}

// specForCompare renders a spec for comparison against a regenerated one,
// dropping the values the kube-apiserver defaults on persist — matchPolicy:
// Equivalent, empty selectors, per-rule scope "*". The builder never writes
// those, the cluster always returns them, and a rebuild-save gets them
// defaulted right back — so they are not information the builder can lose.
// Only the exact default values are dropped: an operator's explicit
// non-default (matchPolicy: Exact) is a real difference a rebuild would
// erase, and still forces the YAML editor.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function specForCompare(spec: any, forNamespaces = false): string {
  const copy = JSON.parse(JSON.stringify(spec ?? {}))
  const emptyObj = (v: unknown) => typeof v === 'object' && v !== null && Object.keys(v).length === 0
  for (const mc of [copy.matchConstraints, copy.matchResources]) {
    if (!mc) continue
    if (mc.matchPolicy === 'Equivalent') delete mc.matchPolicy
    if (emptyObj(mc.namespaceSelector)) delete mc.namespaceSelector
    if (emptyObj(mc.objectSelector)) delete mc.objectSelector
    for (const rules of [mc.resourceRules, mc.excludeResourceRules]) {
      for (const r of rules ?? []) {
        // On a policy marked for namespaces the server sets Namespaced on
        // every save, so there it is no more the builder's to lose.
        if (r.scope === '*' || (forNamespaces && r.scope === 'Namespaced')) delete r.scope
      }
    }
  }
  return yaml.dump(copy, { sortKeys: true })
}

// Exported for its tests.
export function tryParseBuilderPolicy(rawYaml: string): {
  name: string; ruleType: PolicyRuleType; applyTo: LabelApplyTo
  labelRules: LabelRule[]; imageRules: ImageRule[]; replicaRules: ReplicaRule[]
  resourceLimitRules: ResourceLimitRule[]; securityContextRule: SecurityContextRule
  hostAccessRule: HostAccessRule; configMapSizeRule: SizeLimitRule; secretSizeRule: SizeLimitRule
  vulnerabilityRule: VulnerabilityRule
  volumeRule: VolumeRule; envRule: EnvRule; cveRule: CveRule
  workloadRules: WorkloadRules
} | null {
  try {
    const doc = yaml.load(rawYaml) as Record<string, unknown>
    if (doc?.kind !== 'ValidatingAdmissionPolicy') return null
    const meta = doc.metadata as { name?: string; annotations?: Record<string, unknown> }
    if (String(meta?.annotations?.['sentinel.io/builder']) !== 'true') return null
    const spec = doc.spec as { validations?: Array<{ expression?: string; message?: string }> }
    if (!spec?.validations?.length) return null

    // The size limits are whole-spec shapes (a fixed validation + variables +
    // matchConditions), not per-validation expressions, so they branch before
    // the loop. The regenerate-and-compare guard below still applies.
    // Rule types whose spec is one fixed shape are recognised by what they
    // keep in it, then checked like the rest: regenerate and compare.
    const cve = parseCveSpec(spec)
    const scanned = !cve && parseScannedSpec(spec)
    const vuln = cve || scanned ? null : parseVulnerabilitySpec(spec)
    const volume = parseVolumeSpec(spec)
    const env = parseEnvSpec(spec)
    const workload = parseWorkloadRule(spec)
    const whole: PolicyRuleType | null = cve ? 'cve' : scanned ? 'scanned' : vuln ? 'vulnerability' : volume ? 'volumes' : env ? 'env' : workload ? workload.type : null
    if (whole) {
      if (metadataBeyondBuilder(doc)) return null
      const result = {
        name: meta?.name ?? '', ruleType: whole, applyTo: 'workloads' as LabelApplyTo,
        labelRules: [], imageRules: [], replicaRules: [], resourceLimitRules: [],
        securityContextRule: emptySecurityContextRule(), hostAccessRule: emptyHostAccessRule(),
        configMapSizeRule: emptySizeLimitRule(), secretSizeRule: emptySizeLimitRule(),
        vulnerabilityRule: vuln ?? emptyVulnerabilityRule(),
        volumeRule: volume ?? emptyVolumeRule(), envRule: env ?? emptyEnvRule(), cveRule: cve ?? emptyCveRule(),
        workloadRules: workload?.rules ?? emptyWorkloadRules(),
      }
      const regen = yaml.load(generatePolicyYaml(
        result.name, result.ruleType, [], [], [], result.applyTo, [],
        result.securityContextRule, result.hostAccessRule,
        result.configMapSizeRule, result.secretSizeRule, result.vulnerabilityRule,
        { volumeRule: result.volumeRule, envRule: result.envRule, cveRule: result.cveRule, workloadRules: result.workloadRules },
      )) as Record<string, unknown> | undefined
      if (!regen || specForCompare(regen.spec) !== specForCompare(doc.spec, forNamespaces(doc))) return null
      return result
    }

    const sized = parseSizeLimitSpec(spec)
    if (sized) {
      if (metadataBeyondBuilder(doc)) return null
      const result = {
        name: meta?.name ?? '', ruleType: sized.ruleType as PolicyRuleType, applyTo: 'workloads' as LabelApplyTo,
        labelRules: [], imageRules: [], replicaRules: [], resourceLimitRules: [],
        securityContextRule: emptySecurityContextRule(), hostAccessRule: emptyHostAccessRule(),
        configMapSizeRule: sized.ruleType === 'configmap-size' ? sized.rule : emptySizeLimitRule(),
        secretSizeRule: sized.ruleType === 'secret-size' ? sized.rule : emptySizeLimitRule(),
        vulnerabilityRule: emptyVulnerabilityRule(),
        volumeRule: emptyVolumeRule(), envRule: emptyEnvRule(), cveRule: emptyCveRule(),
        workloadRules: emptyWorkloadRules(),
      }
      const regen = yaml.load(generatePolicyYaml(
        result.name, result.ruleType, [], [], [], result.applyTo, [],
        result.securityContextRule, result.hostAccessRule,
        result.configMapSizeRule, result.secretSizeRule,
      )) as Record<string, unknown> | undefined
      if (!regen || specForCompare(regen.spec) !== specForCompare(doc.spec, forNamespaces(doc))) return null
      return result
    }

    const labelRules: LabelRule[] = []
    const imageRules: ImageRule[] = []
    const replicaRules: ReplicaRule[] = []
    const annotationRules: LabelRule[] = []
    const resourceLimitRules: ResourceLimitRule[] = []
    const resourceMax: { cpu?: string; memory?: string } = {}
    const scParts: { part: SecurityContextPart; message: string }[] = []
    let hostAccessParsed: HostAccessRule | null = null
    for (const v of spec.validations) {
      const lr = parseExpressionToRule(v.expression ?? '', v.message ?? '')
      if (lr) { labelRules.push(lr); continue }
      const ar = parseExpressionToAnnotationRule(v.expression ?? '', v.message ?? '')
      if (ar) { annotationRules.push(ar); continue }
      const ir = parseExpressionToImageRule(v.expression ?? '', v.message ?? '')
      if (ir) { imageRules.push(ir); continue }
      const rr = parseExpressionToReplicaRule(v.expression ?? '', v.message ?? '')
      if (rr) { replicaRules.push(rr); continue }
      const mx = parseExpressionToResourceMax(v.expression ?? '')
      if (mx) { resourceMax[mx.resource] = mx.max; continue }
      const rlr = parseExpressionToResourceLimitRule(v.expression ?? '', v.message ?? '')
      if (rlr) { resourceLimitRules.push(rlr); continue }
      const scp = parseExpressionToSecurityContextPart(v.expression ?? '')
      if (scp) { scParts.push({ part: scp, message: v.message ?? '' }); continue }
      const hap = parseExpressionToHostAccessPart(v.expression ?? '')
      if (hap) { hostAccessParsed = { checkType: hap, message: v.message ?? '' }; continue }
      return null  // unknown expression type — fall through to YAML editor
    }
    // Build security context rule from parts
    const hasNoPriv = scParts.some(p => p.part === 'no-privileged')
    const hasNonRoot = scParts.some(p => p.part === 'run-as-non-root')
    const hasNoEsc = scParts.some(p => p.part === 'no-privilege-escalation')
    // The pairs the select cannot show come back different from the regenerated
    // spec below, and so open in the YAML editor.
    const checkType: SecurityContextCheckType = hasNoPriv && hasNonRoot && hasNoEsc ? 'all'
      : hasNoPriv && hasNonRoot ? 'both'
      : hasNoEsc ? 'no-privilege-escalation'
      : hasNonRoot ? 'run-as-non-root' : 'no-privileged'
    // The ceilings belong to the one rule the form shows.
    if (resourceLimitRules.length > 0) {
      resourceLimitRules[0] = { ...resourceLimitRules[0], maxCpu: resourceMax.cpu ?? '', maxMemory: resourceMax.memory ?? '' }
    } else if (resourceMax.cpu || resourceMax.memory) {
      return null
    }
    // A message that is the one written when the field is left blank reads
    // back as blank, so that changing the check changes the message with it.
    const scMessage = scParts[0]?.message ?? ''
    const securityContextRule: SecurityContextRule = {
      checkType,
      message: scMessage === autoSecurityContextMessage({ checkType, message: '' }) ? '' : scMessage,
    }
    for (const [i, r] of resourceLimitRules.entries()) {
      if (r.message === autoResourceLimitMessage(r)) resourceLimitRules[i] = { ...r, message: '' }
    }
    const hostAccessRule: HostAccessRule = hostAccessParsed ?? emptyHostAccessRule()
    // All rules must be the same type
    const typesUsed = [labelRules.length > 0, annotationRules.length > 0, imageRules.length > 0, replicaRules.length > 0, resourceLimitRules.length > 0, scParts.length > 0, hostAccessParsed !== null].filter(Boolean).length
    if (typesUsed > 1) return null
    const ruleType: PolicyRuleType = replicaRules.length > 0 ? 'replica'
      : imageRules.length > 0 ? 'image'
      : annotationRules.length > 0 ? 'annotation'
      : resourceLimitRules.length > 0 ? 'resource-limits'
      : scParts.length > 0 ? 'security-context'
      : hostAccessParsed !== null ? 'host-access'
      : 'label'
    const applyTo = (meta?.annotations?.['sentinel.io/apply-to'] as LabelApplyTo | undefined) || 'workloads'
    const result = { name: meta?.name ?? '', ruleType, applyTo, labelRules: annotationRules.length > 0 ? annotationRules : labelRules, imageRules, replicaRules, resourceLimitRules, securityContextRule, hostAccessRule, configMapSizeRule: emptySizeLimitRule(), secretSizeRule: emptySizeLimitRule(), vulnerabilityRule: emptyVulnerabilityRule(), volumeRule: emptyVolumeRule(), envRule: emptyEnvRule(), cveRule: emptyCveRule(), workloadRules: emptyWorkloadRules() }

    // The builder may only open a policy it can reproduce: saving regenerates
    // the whole manifest, so whatever these fields cannot show — a hand-tuned
    // matchConstraints, matchConditions, failurePolicy: Ignore — is deleted on
    // save, not preserved. Regenerate from the parsed state and demand the spec
    // come out identical; anything else opens in the YAML editor, which shows it.
    if (metadataBeyondBuilder(doc)) return null
    const regen = yaml.load(generatePolicyYaml(
      result.name, ruleType, result.labelRules, imageRules, replicaRules,
      applyTo, resourceLimitRules, securityContextRule, hostAccessRule,
    )) as Record<string, unknown> | undefined
    if (!regen || specForCompare(regen.spec) !== specForCompare(doc.spec, forNamespaces(doc))) {
      return null
    }
    return result
  } catch { return null }
}

// Exported for its tests.
export function tryParseBuilderBinding(rawYaml: string): {
  name: string; policyName: string; nsMode: BindingNsMode; namespaces: string[]
  actions: ValidationAction[]; gateParam: boolean
} | null {
  try {
    const doc = yaml.load(rawYaml) as Record<string, unknown>
    if (doc?.kind !== 'ValidatingAdmissionPolicyBinding') return null
    const meta = doc.metadata as { name?: string; annotations?: Record<string, unknown> }
    // Use String() to handle both string 'true' and boolean true — K8s YAML
    // serialization may omit quotes, causing js-yaml to parse the value as boolean.
    if (String(meta?.annotations?.['sentinel.io/builder']) !== 'true') return null
    const spec = doc.spec as {
      policyName?: string
      validationActions?: string[]
      paramRef?: { name?: string }
      matchResources?: {
        namespaceSelector?: {
          matchLabels?: Record<string, string>
          matchExpressions?: { key?: string; operator?: string; values?: string[] }[]
        }
      }
    }

    // The namespace scope the form can hold: nothing, a matchLabels single
    // namespace (the legacy shape), or ONE metadata.name expression with In or
    // NotIn. Anything else — several expressions, another key or operator —
    // would be rewritten on save, so it stays in the YAML editor.
    let nsMode: BindingNsMode = 'all'
    let namespaces: string[] = []
    const sel = spec?.matchResources?.namespaceSelector
    const labelNs = sel?.matchLabels?.['kubernetes.io/metadata.name']
    const exprs = sel?.matchExpressions ?? []
    if (labelNs) {
      if (exprs.length > 0) return null // both shapes at once is not the form's
      nsMode = 'include'
      namespaces = [labelNs]
    } else if (exprs.length === 1) {
      const e = exprs[0]
      if (e.key !== 'kubernetes.io/metadata.name') return null
      if (e.operator !== 'In' && e.operator !== 'NotIn') return null
      const values = (e.values ?? []).filter(Boolean)
      if (values.length === 0) return null
      nsMode = e.operator === 'In' ? 'include' : 'exclude'
      namespaces = values
    } else if (exprs.length > 1) {
      return null
    }

    const result = {
      name: meta?.name ?? '',
      policyName: spec?.policyName ?? '',
      actions: (spec?.validationActions ?? ['Deny']) as ValidationAction[],
      nsMode,
      namespaces,
      // Any other paramRef fails the regenerate-and-compare below.
      gateParam: spec?.paramRef?.name === GATE_PARAM_NAME,
    }
    // Same bar as the policy: the form may only open a binding it can
    // reproduce, or a paramRef or objectSelector added by hand would be
    // silently deleted on the next save.
    if (metadataBeyondBuilder(doc)) return null
    const regen = yaml.load(generateBindingYaml(
      result.name, result.policyName, result.nsMode, result.namespaces, result.actions, result.gateParam,
    )) as Record<string, unknown> | undefined
    if (!regen || specForCompare(regen.spec) !== specForCompare(doc.spec, forNamespaces(doc))) {
      return null
    }
    return result
  } catch { return null }
}

// Page -------------------------------------------------------------------------


export function VAPPage() {
  // limited: the account is an admin of some namespaces. Its policies reach
  // namespaced resources only and its bindings name its namespaces; the server
  // refuses anything else, and the form does not offer it.
  const { user, limited, can } = useAuth()
  const isAdmin = can('admission', 'manage')
  const toast = useToast()

  const [policies, setPolicies] = useState<VAPRecord[]>([])
  const [bindings, setBindings] = useState<VAPBindingRecord[]>([])
  const hasLoaded = useRef(false)
  const [loading, setLoading] = useState(!hasLoaded.current)
  const [editor, setEditor] = useState<EditTarget | null>(null)
  const [editorYaml, setEditorYaml] = useState('')
  const [editorValid, setEditorValid] = useState(true)
  const [editorKey, setEditorKey] = useState(0)
  const [saving, setSaving] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<{ kind: 'policy' | 'binding'; name: string; signed?: boolean } | null>(null)
  // Signed Images policies and bindings are listed with the others. What the
  // cluster needs before it can hold any is said in the form (signedNeeds).
  const [signedPolicies, setSignedPolicies] = useState<SignedPolicyRecord[]>([])
  const [signedBindings, setSignedBindings] = useState<SignedBindingRecord[]>([])
  const [signedNeeds, setSignedNeeds] = useState('')
  const [search, setSearch] = useState('')
  const [activeTab, setActiveTab] = useState<'policies' | 'bindings'>('policies')

  // Which screen is up lives in the URL, so Back returns to the list, F5 stays
  // on the editor, and an edit has an address. The screens themselves are the
  // state below; this block drives it from the route.
  const navigate = useNavigate()
  const { pathname, search: routeSearch, state: routeState } = useLocation()
  // Arriving from a template: the YAML editor opens on the template's text.
  const templateYaml = (routeState as { templateYaml?: string } | null)?.templateYaml ?? ''
  const [searchParams] = useSearchParams()
  const isPolicyNew = !!useMatch('/policies/admission/new')
  const isBindingNew = !!useMatch('/policies/admission/bindings/new')
  const policyEditParam = useMatch('/policies/admission/:name/edit')?.params.name
  const bindingEditParam = useMatch('/policies/admission/bindings/:name/edit')?.params.name
  const yamlMode = searchParams.get('mode') === 'yaml'
  const signedParam = searchParams.get('kind') === 'signed-images'
  const [listsLoaded, setListsLoaded] = useState(false)

  // Policy builder state
  const [showBuilder, setShowBuilder] = useState(false)
  const [builderEditName, setBuilderEditName] = useState<string | undefined>()
  const [builderName, setBuilderName] = useState('')
  const [builderRuleType, setBuilderRuleType] = useState<PolicyRuleType>('label')
  const [builderApplyTo, setBuilderApplyTo] = useState<LabelApplyTo>('workloads')
  const [labelRules, setLabelRules] = useState<LabelRule[]>([emptyRule()])
  const [imageRules, setImageRules] = useState<ImageRule[]>([emptyImageRule()])
  const [replicaRules, setReplicaRules] = useState<ReplicaRule[]>([emptyReplicaRule()])
  const [resourceLimitRules, setResourceLimitRules] = useState<ResourceLimitRule[]>([emptyResourceLimitRule()])
  const [securityContextRule, setSecurityContextRule] = useState<SecurityContextRule>(emptySecurityContextRule())
  const [hostAccessRule, setHostAccessRule] = useState<HostAccessRule>(emptyHostAccessRule())
  const [configMapSizeRule, setConfigMapSizeRule] = useState<SizeLimitRule>(emptySizeLimitRule())
  const [secretSizeRule, setSecretSizeRule] = useState<SizeLimitRule>(emptySizeLimitRule())
  const [vulnerabilityRule, setVulnerabilityRule] = useState<VulnerabilityRule>(emptyVulnerabilityRule())
  const [volumeRule, setVolumeRule] = useState<VolumeRule>(emptyVolumeRule())
  const [envRule, setEnvRule] = useState<EnvRule>(emptyEnvRule())
  const [cveRule, setCveRule] = useState<CveRule>(emptyCveRule())
  const [workloadRules, setWorkloadRules] = useState<WorkloadRules>(emptyWorkloadRules())
  const [signedRule, setSignedRule] = useState<SignedImagesRule>(emptySignedImagesRule())
  const moreRules: MoreRules = { volumeRule, envRule, cveRule, workloadRules }
  const [builderSaving, setBuilderSaving] = useState(false)

  const updateRule = (i: number, field: keyof LabelRule, val: string) =>
    setLabelRules(prev => prev.map((r, idx) => idx === i ? { ...r, [field]: val } : r))
  const addRule = () => setLabelRules(prev => [...prev, emptyRule()])
  const removeRule = (i: number) => setLabelRules(prev => prev.filter((_, idx) => idx !== i))

  const updateImageRule = (i: number, field: keyof ImageRule, val: string) =>
    setImageRules(prev => prev.map((r, idx) => idx === i ? { ...r, [field]: val } : r))
  const addImageRule = () => setImageRules(prev => [...prev, emptyImageRule()])
  const removeImageRule = (i: number) => setImageRules(prev => prev.filter((_, idx) => idx !== i))

  const updateReplicaRule = (i: number, field: keyof ReplicaRule, val: string | number) =>
    setReplicaRules(prev => prev.map((r, idx) => idx === i ? { ...r, [field]: val } : r))


  const updateResourceLimitRule = (i: number, field: keyof ResourceLimitRule, val: string) =>
    setResourceLimitRules(prev => prev.map((r, idx) => idx === i ? { ...r, [field]: val } : r))


  const resetBuilderForm = () => {
    setBuilderEditName(undefined)
    setBuilderName('')
    setBuilderRuleType('label')
    setBuilderApplyTo('workloads')
    setLabelRules([emptyRule()])
    setImageRules([emptyImageRule()])
    setReplicaRules([emptyReplicaRule()])
    setResourceLimitRules([emptyResourceLimitRule()])
    setSecurityContextRule(emptySecurityContextRule())
    setHostAccessRule(emptyHostAccessRule())
    setConfigMapSizeRule(emptySizeLimitRule())
    setSecretSizeRule(emptySizeLimitRule())
    setVulnerabilityRule(emptyVulnerabilityRule())
    setVolumeRule(emptyVolumeRule())
    setWorkloadRules(emptyWorkloadRules())
    setEnvRule(emptyEnvRule())
    setCveRule(emptyCveRule())
    setSignedRule(emptySignedImagesRule())
  }

  // Binding builder state
  const [showBindingBuilder, setShowBindingBuilder] = useState(false)
  const [bindingEditName, setBindingEditName] = useState<string | undefined>()
  const [bindingName, setBindingName] = useState('')
  const [bindingPolicy, setBindingPolicy] = useState('')
  const [bindingNsMode, setBindingNsMode] = useState<BindingNsMode>(limited ? 'include' : 'all')
  // A new binding of an account limited to namespaces starts on its own.
  const ownNamespaces = limited ? user?.namespaces ?? [] : []
  const [bindingNamespaces, setBindingNamespaces] = useState<string[]>(ownNamespaces)
  const [clusterNamespaces, setClusterNamespaces] = useState<string[]>([])
  const [bindingActions, setBindingActions] = useState<Set<ValidationAction>>(new Set(['Deny']))
  const [bindingBuilderSaving, setBindingBuilderSaving] = useState(false)
  // A binding opened with the counts already passed in keeps them even when
  // its policy can no longer be read to say so.
  const [bindingHadGate, setBindingHadGate] = useState(false)
  const bindingGateParam = bindingHadGate
    || policyTakesGate(policies.find(p => p.name === bindingPolicy)?.rawYaml ?? '')
  // The binding is of a Signed Images policy: it names namespaces and no action.
  const bindingSigned = bindingPolicy.startsWith(SIGNED)

  const load = useCallback(async (showSpinner = false) => {
    if (showSpinner) setLoading(true)
    try {
      const [p, b] = await Promise.all([vapApi.listPolicies(), vapApi.listBindings()])
      setPolicies(p)
      setBindings(b)
      // On its own: a cluster without the kinds lists its admission policies as before.
      try {
        const [sp, sb] = await Promise.all([signedImagesApi.listPolicies(), signedImagesApi.listBindings()])
        setSignedPolicies(sp)
        setSignedBindings(sb)
        setSignedNeeds('')
      } catch (e) {
        setSignedPolicies([])
        setSignedBindings([])
        const err = e as { response?: { status?: number }; message?: string }
        setSignedNeeds(err.response?.status === 503 ? err.message ?? '' : '')
      }
      setListsLoaded(true)
      hasLoaded.current = true
    } catch { /* ignore */ }
    finally { setLoading(false) }
  }, [])

  // Show spinner only on first load; subsequent navigations silently refresh in background
  useEffect(() => { load(!hasLoaded.current) }, [load])
  useEffect(() => { namespaceApi.list().then(setClusterNamespaces).catch(() => {}) }, [])

  const openNew = (kind: 'policy' | 'binding') => {
    setEditorYaml(templateYaml)
    setEditorValid(true)
    setEditorKey(k => k + 1)
    setEditor({ kind, yaml: templateYaml })
  }

  const openEdit = (kind: 'policy' | 'binding', name: string, rawYaml: string) => {
    if (kind === 'policy') {
      const signed = tryParseSignedPolicy(rawYaml)
      if (signed) {
        setBuilderEditName(name)
        setBuilderName(signed.name)
        setBuilderRuleType('signed-images')
        setSignedRule(signed.rule)
        setShowBuilder(true)
        return
      }
      const parsed = tryParseBuilderPolicy(rawYaml)
      if (parsed) {
        setBuilderEditName(name)
        setBuilderName(parsed.name)
        setBuilderRuleType(parsed.ruleType)
        setBuilderApplyTo(parsed.applyTo)
        setLabelRules(parsed.labelRules.length ? parsed.labelRules : [emptyRule()])
        setImageRules(parsed.imageRules.length ? parsed.imageRules : [emptyImageRule()])
        setReplicaRules(parsed.replicaRules.length ? parsed.replicaRules : [emptyReplicaRule()])
        setResourceLimitRules(parsed.resourceLimitRules.length ? parsed.resourceLimitRules : [emptyResourceLimitRule()])
        setSecurityContextRule(parsed.securityContextRule)
        setHostAccessRule(parsed.hostAccessRule)
        setConfigMapSizeRule(parsed.configMapSizeRule)
        setSecretSizeRule(parsed.secretSizeRule)
        setVulnerabilityRule(parsed.vulnerabilityRule)
        setVolumeRule(parsed.volumeRule)
        setWorkloadRules(parsed.workloadRules)
        setEnvRule(parsed.envRule)
        setCveRule(parsed.cveRule)
        setShowBuilder(true)
        return
      }
    }
    if (kind === 'binding') {
      const signed = tryParseSignedBinding(rawYaml)
      if (signed) {
        setBindingEditName(name)
        setBindingName(signed.name)
        setBindingPolicy(SIGNED + signed.policyName)
        setBindingNsMode(signed.nsMode)
        setBindingNamespaces(signed.namespaces)
        setBindingHadGate(false)
        setShowBindingBuilder(true)
        return
      }
      const parsed = tryParseBuilderBinding(rawYaml)
      if (parsed) {
        setBindingEditName(name)
        setBindingName(parsed.name)
        setBindingPolicy(parsed.policyName)
        setBindingNsMode(parsed.nsMode)
        setBindingNamespaces(parsed.namespaces)
        setBindingActions(new Set(parsed.actions))
        setBindingHadGate(parsed.gateParam)
        setShowBindingBuilder(true)
        return
      }
    }
    setEditorYaml(rawYaml)
    setEditorValid(true)
    setEditorKey(k => k + 1)
    setEditor({ kind, name, yaml: rawYaml })
  }

  const newFormRoute = useRef('')
  // Route → screen. Editing needs the record, so it waits for the lists; a
  // deep link naming something that no longer exists goes back with a toast.
  useEffect(() => {
    // A new form is opened once for its route. The lists arriving later run
    // this again, and would empty what has been typed since.
    const route = pathname + routeSearch
    if ((isPolicyNew || isBindingNew) && !isAdmin) {
      navigate('/policies/admission', { replace: true })
      return
    }
    if ((isPolicyNew || isBindingNew) && newFormRoute.current === route) return
    newFormRoute.current = isPolicyNew || isBindingNew ? route : ''
    if (isPolicyNew) {
      if (yamlMode) {
        openNew('policy')
      } else {
        resetBuilderForm()
        setBuilderEditName(undefined)
        setShowBuilder(true)
      }
      return
    }
    if (isBindingNew) {
      if (yamlMode) {
        openNew('binding')
      } else {
        setBindingEditName(undefined)
        setBindingName(''); setBindingPolicy('')
        setBindingNsMode(limited ? 'include' : 'all'); setBindingNamespaces(ownNamespaces)
        setBindingActions(new Set(['Deny']))
        setBindingHadGate(false)
        setShowBindingBuilder(true)
      }
      setActiveTab('bindings')
      return
    }
    if (policyEditParam || bindingEditParam) {
      if (!listsLoaded) return
      const kind = policyEditParam ? 'policy' as const : 'binding' as const
      const name = policyEditParam ?? bindingEditParam!
      const rec = policyEditParam
        ? (signedParam ? signedPolicies : policies).find(x => x.name === name)
        : (signedParam ? signedBindings : bindings).find(x => x.name === name)
      if (!rec) {
        toast.error(`${kind === 'policy' ? 'Policy' : 'Binding'} ${name} no longer exists.`)
        navigate('/policies/admission', { replace: true })
        return
      }
      if (kind === 'binding') setActiveTab('bindings')
      openEdit(kind, rec.name, rec.rawYaml)
      return
    }
    // The list route closes every screen and clears what they held.
    setShowBuilder(false)
    setShowBindingBuilder(false)
    setEditor(null)
    setBuilderEditName(undefined)
    setBindingEditName(undefined)
    resetBuilderForm()
  // Deliberately not keyed on the record lists: re-running openEdit on a
  // background refresh would overwrite what the user is typing.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pathname, routeSearch, listsLoaded])

  const handleSave = async () => {
    if (!editor || !editorValid) return
    const privateKey = privateKeyInManifest(editorYaml)
    if (privateKey) {
      toast.error(privateKey)
      return
    }
    setSaving(true)
    try {
      // By its kind: the two sets of routes take the same calls.
      const signed = isSignedImagesManifest(editorYaml)
      const api = signed ? signedImagesApi : vapApi
      if (editor.kind === 'policy') {
        if (editor.name) await api.updatePolicy(editor.name, editorYaml)
        else await api.applyPolicy(editorYaml)
      } else {
        if (editor.name) await api.updateBinding(editor.name, editorYaml)
        else await api.applyBinding(editorYaml)
      }
      toast.success(signed ? SIGNED_SAVED[editor.kind] : `${editor.kind === 'policy' ? 'Policy' : 'Binding'} applied.`)
      setActiveTab(editor.kind === 'policy' ? 'policies' : 'bindings')
      load()
      navigate('/policies/admission')
    } catch (e: unknown) {
      toast.error((e as Error)?.message || 'Failed to apply')
    } finally { setSaving(false) }
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    try {
      const api = deleteTarget.signed ? signedImagesApi : vapApi
      if (deleteTarget.kind === 'policy') await api.deletePolicy(deleteTarget.name)
      else await api.deleteBinding(deleteTarget.name)
      toast.success(`${deleteTarget.kind === 'policy' ? 'Policy' : 'Binding'} deleted.`)
      setDeleteTarget(null)
      load()
    } catch (e) { toast.error(e instanceof Error && e.message ? e.message : 'Failed to delete') }
  }

  // Every row has to be whole: one left half filled is not written.
  const rulesOk = builderRuleType === 'signed-images'
    ? signedImagesRuleValid(signedRule) && !signedNeeds
    : (builderRuleType === 'label' || builderRuleType === 'annotation')
    ? labelRules.every(r => r.key.trim() && r.value.trim()) && !labelRulesConflict(labelRules)
    : builderRuleType === 'image'
    ? imageRules.every(r => r.type === 'no-latest' || r.registry.trim()) && !imageRulesConflict(imageRules)
    : builderRuleType === 'resource-limits'
    ? resourceLimitRuleValid(resourceLimitRules[0])
    : (builderRuleType === 'security-context' || builderRuleType === 'host-access' || builderRuleType === 'scanned')
    ? true
    : builderRuleType === 'cve' ? cveRuleValid(cveRule)
    : builderRuleType === 'volumes' ? volumeRuleValid(volumeRule)
    : builderRuleType === 'env' ? envRuleValid(envRule)
    : isWorkloadRuleType(builderRuleType) ? workloadRuleValid(builderRuleType, workloadRules)
    : builderRuleType === 'configmap-size'
    ? kbToBytes(configMapSizeRule.totalKB) > 0
    : builderRuleType === 'secret-size'
    ? kbToBytes(secretSizeRule.totalKB) > 0
    : builderRuleType === 'vulnerability'
    ? vulnerabilityRuleValid(vulnerabilityRule)
    : replicaRules.some(r => r.maxReplicas > 0)

  const handleBuilderApply = async () => {
    const nameOk = builderName.trim()
    if (!nameOk || !rulesOk) return
    setBuilderSaving(true)
    try {
      const signed = builderRuleType === 'signed-images'
      const y = signed
        ? generateSignedPolicyYaml(builderName, signedRule)
        : generatePolicyYaml(builderName, builderRuleType, labelRules, imageRules, replicaRules, builderApplyTo, resourceLimitRules, securityContextRule, hostAccessRule, configMapSizeRule, secretSizeRule, vulnerabilityRule, moreRules)
      const api = signed ? signedImagesApi : vapApi
      if (builderEditName) await api.updatePolicy(builderEditName, y)
      else await api.applyPolicy(y)
      toast.success(signed ? SIGNED_SAVED.policy : 'Policy applied.')
      load()
      navigate('/policies/admission')
    } catch (e: unknown) {
      toast.error((e as Error)?.message || 'Failed to apply')
    } finally { setBuilderSaving(false) }
  }

  const handleBindingBuilderApply = async () => {
    if (!bindingName.trim() || !bindingPolicy.trim() || (bindingActions.size === 0 && !bindingSigned)) return
    if (bindingNsMode !== 'all' && bindingNamespaces.length === 0) return
    setBindingBuilderSaving(true)
    try {
      const y = bindingSigned
        ? generateSignedBindingYaml(bindingName, bindingPolicy.slice(SIGNED.length), bindingNsMode, bindingNamespaces)
        : generateBindingYaml(bindingName, bindingPolicy, bindingNsMode, bindingNamespaces, [...bindingActions], bindingGateParam)
      const api = bindingSigned ? signedImagesApi : vapApi
      if (bindingEditName) await api.updateBinding(bindingEditName, y)
      else await api.applyBinding(y)
      toast.success(bindingSigned ? SIGNED_SAVED.binding : 'Binding applied.')
      load()
      navigate('/policies/admission')
    } catch (e: unknown) {
      toast.error((e as Error)?.message || 'Failed to apply')
    } finally { setBindingBuilderSaving(false) }
  }

  const toggleAction = (a: ValidationAction) =>
    setBindingActions(prev => {
      const next = new Set(prev)
      next.has(a) ? next.delete(a) : next.add(a)
      // The API server refuses a binding with both: choosing one takes the other off.
      if (next.has(a) && a !== 'Audit') next.delete(a === 'Deny' ? 'Warn' : 'Deny')
      return next
    })

  // ── Policy builder view ────────────────────────────────────────────────────
  if (showBuilder) {
    const previewYaml = builderRuleType === 'signed-images'
      ? generateSignedPolicyYaml(builderName, signedRule)
      : generatePolicyYaml(builderName, builderRuleType, labelRules, imageRules, replicaRules, builderApplyTo, resourceLimitRules, securityContextRule, hostAccessRule, configMapSizeRule, secretSizeRule, vulnerabilityRule, moreRules)
    const canApply = builderName.trim() !== '' && rulesOk
    return (
      <>
        <div className="mb-6 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h4 className="text-xl font-semibold">{builderEditName ? `Edit ${builderEditName}` : 'New Policy'}</h4>
          </div>
          <div className="flex gap-2">
            <Button variant="outline" onClick={() => navigate('/policies/admission')}>Cancel</Button>
            {isAdmin && (
              <Button onClick={handleBuilderApply} disabled={!canApply || builderSaving}>
                {builderSaving ? 'Applying...' : 'Apply'}
              </Button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
          {/* Left: form */}
          <Card>
            <CardContent className="flex flex-col gap-5 p-6">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="builder-name">Policy Name</Label>
                <Input id="builder-name" value={builderName} onChange={e => setBuilderName(e.target.value)}
                  readOnly={!!builderEditName} className={builderEditName ? 'opacity-60 cursor-default' : ''} />
              </div>

              <div className="flex flex-col gap-1.5">
                <Label>Rule Type</Label>
                {builderEditName ? (
                  <div className="flex h-9 items-center rounded-md border bg-muted/40 px-3 text-sm text-muted-foreground opacity-60">
                    {RULE_TYPE_CARDS.find(t => t.value === builderRuleType)?.readonlyLabel ?? builderRuleType}
                  </div>
                ) : (
                  <>
                    <Select
                      value={builderRuleType}
                      onValueChange={v => {
                        setBuilderRuleType(v as PolicyRuleType)
                        setLabelRules([emptyRule()])
                        setImageRules([emptyImageRule()])
                        setReplicaRules([emptyReplicaRule()])
                        setResourceLimitRules([emptyResourceLimitRule()])
                        setSecurityContextRule(emptySecurityContextRule())
                        setHostAccessRule(emptyHostAccessRule())
                        setConfigMapSizeRule(emptySizeLimitRule())
                        setSecretSizeRule(emptySizeLimitRule())
                        setVulnerabilityRule(emptyVulnerabilityRule())
                        setVolumeRule(emptyVolumeRule())
                        setWorkloadRules(emptyWorkloadRules())
                        setEnvRule(emptyEnvRule())
                        setCveRule(emptyCveRule())
                        setSignedRule(emptySignedImagesRule())
                      }}
                    >
                      <SelectTrigger aria-label="Rule Type">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {RULE_TYPE_CARDS.map(t => (
                            <SelectItem key={t.value} value={t.value}>
                              <span className="flex items-center gap-2">
                                <span className="shrink-0 text-muted-foreground">{t.icon}</span>
                                {t.readonlyLabel}
                              </span>
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </>
                )}
              </div>

              {/* ── Signed Images ── */}
              {builderRuleType === 'signed-images' && (signedNeeds
                ? <p role="alert" className="rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3 text-sm text-destructive">{signedNeeds}</p>
                : <SignedImagesFields rule={signedRule} onChange={setSignedRule} />)}

              {/* ── Apply To (label / annotation only) ── */}
              {(builderRuleType === 'label' || builderRuleType === 'annotation') && (
                <div className="flex flex-col gap-1.5">
                  <Label>Apply To</Label>
                  <Select value={builderApplyTo} onValueChange={v => setBuilderApplyTo(v as LabelApplyTo)}>
                    <SelectTrigger className="w-full *:data-[slot=select-value]:block! *:data-[slot=select-value]:truncate"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        <SelectItem value="workloads">All Workloads (Pods, Deployments, StatefulSets, DaemonSets, Jobs, CronJobs)</SelectItem>
                        <SelectItem value="pods">Pods</SelectItem>
                        <SelectItem value="deployments">Deployments</SelectItem>
                        <SelectItem value="statefulsets">StatefulSets</SelectItem>
                        <SelectItem value="daemonsets">DaemonSets</SelectItem>
                        <SelectItem value="jobs">Jobs</SelectItem>
                        <SelectItem value="cronjobs">CronJobs</SelectItem>
                        <SelectItem value="configmaps">ConfigMaps</SelectItem>
                        <SelectItem value="secrets">Secrets</SelectItem>
                        <SelectItem value="persistentvolumeclaims">PersistentVolumeClaims (PVC)</SelectItem>
                        <SelectItem value="services">Services</SelectItem>
                        <SelectItem value="serviceaccounts">ServiceAccounts</SelectItem>
                        <SelectItem value="ingresses">Ingresses</SelectItem>
                        <SelectItem value="networkpolicies">NetworkPolicies</SelectItem>
                        {!limited && <SelectItem value="namespaces">Namespaces</SelectItem>}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </div>
              )}

              {/* ── Label / Annotation Check rules ── */}
              {(builderRuleType === 'label' || builderRuleType === 'annotation') && (
                <div className="flex flex-col gap-3">
                  <div className="flex items-center justify-between">
                    <Label>{builderRuleType === 'annotation' ? 'Annotation Rules' : 'Label Rules'}</Label>
                    <Button variant="outline" size="sm" onClick={addRule}>+ Add Rule</Button>
                  </div>

                  {labelRules.map((rule, i) => (
                    <div key={i} className="flex flex-col gap-3 rounded-lg border p-4">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-muted-foreground">Rule {i + 1}</span>
                        {labelRules.length > 1 && (
                          <Button variant="ghost" size="sm" className="h-6 px-2 text-xs text-destructive hover:text-destructive"
                            onClick={() => removeRule(i)}>
                            Remove
                          </Button>
                        )}
                      </div>

                      <div className="grid grid-cols-2 gap-2">
                        <div className="flex flex-col gap-1">
                          <span className="text-xs text-muted-foreground">Key</span>
                          <Input value={rule.key} onChange={e => updateRule(i, 'key', e.target.value)} className="h-8 text-sm" />
                        </div>
                        <div className="flex flex-col gap-1">
                          <span className="text-xs text-muted-foreground">Value</span>
                          <Input value={rule.value} onChange={e => updateRule(i, 'value', e.target.value)} className="h-8 text-sm" />
                        </div>
                      </div>

                      <div className="flex flex-col gap-1">
                        <span className="text-xs text-muted-foreground">Condition</span>
                        <Select value={rule.condition} onValueChange={v => updateRule(i, 'condition', v)}>
                          <SelectTrigger className="text-sm"><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectGroup>
                              <SelectItem value="==">
                                {builderRuleType === 'annotation' ? 'Deny when annotation key matches the value' : 'Deny when label key matches the value'}
                              </SelectItem>
                              <SelectItem value="!=">
                                {builderRuleType === 'annotation' ? 'Deny when annotation key is missing or does not match the value' : 'Deny when label key is missing or does not match the value'}
                              </SelectItem>
                            </SelectGroup>
                          </SelectContent>
                        </Select>
                      </div>

                      <div className="flex flex-col gap-1">
                        <span className="text-xs text-muted-foreground">Violation Message (optional)</span>
                        <Input value={rule.message} onChange={e => updateRule(i, 'message', e.target.value)}
                          placeholder={builderRuleType === 'annotation'
                            ? autoAnnotationMessage(rule.key || 'key', rule.condition, rule.value || 'value')
                            : autoMessage(rule.key || 'key', rule.condition, rule.value || 'value')}
                          className="h-8 text-sm" />
                      </div>

                    </div>
                  ))}

                  {labelRules.length > 1 && (
                    <p className="text-xs text-muted-foreground">
                      {labelRulesConflict(labelRules)
                        ? 'Two of these rules cannot both be met: every request would be denied.'
                        : 'Each rule is evaluated independently. A request is denied if any rule fails.'}
                    </p>
                  )}
                </div>
              )}

              {/* ── Image Policy rules ── */}
              {builderRuleType === 'image' && (
                <div className="flex flex-col gap-3">
                  <div className="flex items-center justify-between">
                    <Label>Image Rules</Label>
                    <Button variant="outline" size="sm" onClick={addImageRule}>+ Add Rule</Button>
                  </div>

                  {imageRules.map((rule, i) => (
                    <div key={i} className="flex flex-col gap-3 rounded-lg border p-4">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-muted-foreground">Rule {i + 1}</span>
                        {imageRules.length > 1 && (
                          <Button variant="ghost" size="sm" className="h-6 px-2 text-xs text-destructive hover:text-destructive"
                            onClick={() => removeImageRule(i)}>
                            Remove
                          </Button>
                        )}
                      </div>

                      <div className="flex flex-col gap-1">
                        <span className="text-xs text-muted-foreground">Image Check</span>
                        <Select value={rule.type} onValueChange={v => updateImageRule(i, 'type', v)}>
                          <SelectTrigger className="text-sm"><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectGroup>
                              <SelectItem value="no-latest">No Latest Tag: deny images using :latest or no tag</SelectItem>
                              <SelectItem value="required-registry">Allowed Registry: deny images not from the specified registry</SelectItem>
                            </SelectGroup>
                          </SelectContent>
                        </Select>
                      </div>

                      {rule.type === 'required-registry' && (
                        <div className="flex flex-col gap-1">
                          <span className="text-xs text-muted-foreground">Allowed Registry</span>
                          <Input
                            value={rule.registry}
                            onChange={e => updateImageRule(i, 'registry', e.target.value)}
                            onBlur={e => {
                              const v = e.target.value.trim()
                              if (v && !v.endsWith('/')) updateImageRule(i, 'registry', v + '/')
                            }}
                            placeholder="e.g. registry.example.com/"
                            className="h-8 text-sm"
                          />
                        </div>
                      )}

                      <div className="flex flex-col gap-1">
                        <span className="text-xs text-muted-foreground">Violation Message (optional)</span>
                        <Input value={rule.message} onChange={e => updateImageRule(i, 'message', e.target.value)}
                          placeholder={autoImageMessage(rule)} className="h-8 text-sm" />
                      </div>

                    </div>
                  ))}

                  {imageRules.length > 1 && (
                    <p className="text-xs text-muted-foreground">
                      {imageRulesConflict(imageRules)
                        ? 'An image is from one registry. With two allowed registries every request would be denied.'
                        : 'Each rule is evaluated independently. A request is denied if any rule fails.'}
                    </p>
                  )}
                </div>
              )}

              {/* ── Replica Limit rules ── */}
              {builderRuleType === 'replica' && (() => {
                const rule = replicaRules[0]
                return (
                  <div className="flex flex-col gap-3">
                    <Label>Replica Limit Rule</Label>
                    <div className="flex flex-col gap-3 rounded-lg border p-4">
                      <div className="grid grid-cols-2 gap-2">
                        <div className="flex flex-col gap-1">
                          <span className="text-xs text-muted-foreground">Resource Type</span>
                          <Select value={rule.resourceType} onValueChange={v => updateReplicaRule(0, 'resourceType', v)}>
                            <SelectTrigger className="h-8 text-sm"><SelectValue /></SelectTrigger>
                            <SelectContent>
                              <SelectGroup>
                                <SelectItem value="deployments">Deployments</SelectItem>
                                <SelectItem value="statefulsets">StatefulSets</SelectItem>
                                <SelectItem value="both">Both</SelectItem>
                              </SelectGroup>
                            </SelectContent>
                          </Select>
                        </div>
                        <div className="flex flex-col gap-1">
                          <span className="text-xs text-muted-foreground">Max Replicas</span>
                          <Input
                            type="number" min={1}
                            value={rule.maxReplicas}
                            onChange={e => updateReplicaRule(0, 'maxReplicas', Math.max(1, parseInt(e.target.value) || 1))}
                            className="h-8 text-sm"
                          />
                        </div>
                      </div>
                      <div className="flex flex-col gap-1">
                        <span className="text-xs text-muted-foreground">Violation Message (optional)</span>
                        <Input value={rule.message} onChange={e => updateReplicaRule(0, 'message', e.target.value)}
                          placeholder={autoReplicaMessage(rule)} className="h-8 text-sm" />
                      </div>
                    </div>
                  </div>
                )
              })()}

              {/* ── Resource Limits rules ── */}
              {builderRuleType === 'resource-limits' && (() => {
                const rule = resourceLimitRules[0]
                return (
                  <div className="flex flex-col gap-3">
                    <Label>Resource Limit Rule</Label>
                    <div className="flex flex-col gap-3 rounded-lg border p-4">
                      <div className="flex flex-col gap-1">
                        <span className="text-xs text-muted-foreground">Limit Type</span>
                        <Select value={rule.limitType} onValueChange={v => updateResourceLimitRule(0, 'limitType', v)}>
                          <SelectTrigger className="text-sm"><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectGroup>
                              <SelectItem value="both">CPU and Memory: both limits must be set</SelectItem>
                              <SelectItem value="cpu">CPU only: CPU limit must be set</SelectItem>
                              <SelectItem value="memory">Memory only: memory limit must be set</SelectItem>
                            </SelectGroup>
                          </SelectContent>
                        </Select>
                      </div>
                      <div className="flex gap-4">
                        {([['maxCpu', 'Max CPU limit'], ['maxMemory', 'Max memory limit']] as const)
                          .filter(([field]) => rule.limitType === 'both' || (rule.limitType === 'cpu') === (field === 'maxCpu'))
                          .map(([field, label]) => (
                          <div key={field} className="flex flex-col gap-1">
                            <span className="text-xs text-muted-foreground">{label} (optional)</span>
                            <Input
                              value={rule[field]}
                              onChange={e => updateResourceLimitRule(0, field, e.target.value)}
                              aria-invalid={!quantityOk(rule[field])}
                              className="h-8 w-40 text-sm"
                            />
                          </div>
                        ))}
                      </div>
                      <div className="flex flex-col gap-1">
                        <span className="text-xs text-muted-foreground">Violation Message (optional)</span>
                        <Input value={rule.message} onChange={e => updateResourceLimitRule(0, 'message', e.target.value)}
                          placeholder={autoResourceLimitMessage(rule)} className="h-8 text-sm" />
                      </div>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      A maximum is written as Kubernetes writes quantities: 2, 500m, 4Gi. With one given, that limit has to be set.
                    </p>
                  </div>
                )
              })()}

              {/* ── Security Context rules ── */}
              {builderRuleType === 'security-context' && (
                <div className="flex flex-col gap-3">
                  <Label>Security Context Rule</Label>
                  <div className="flex flex-col gap-3 rounded-lg border p-4">
                    <div className="flex flex-col gap-1">
                      <span className="text-xs text-muted-foreground">Check Type</span>
                      <Select value={securityContextRule.checkType} onValueChange={v => setSecurityContextRule(r => ({ ...r, checkType: v as SecurityContextCheckType }))}>
                        <SelectTrigger className="text-sm"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectGroup>
                            <SelectItem value="no-privileged">No Privileged Containers</SelectItem>
                            <SelectItem value="run-as-non-root">Run as Non-Root</SelectItem>
                            <SelectItem value="no-privilege-escalation">No Privilege Escalation</SelectItem>
                            <SelectItem value="both">No Privileged Containers and Run as Non-Root</SelectItem>
                            <SelectItem value="all">All three</SelectItem>
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="flex flex-col gap-1">
                      <span className="text-xs text-muted-foreground">Violation Message (optional)</span>
                      <Input
                        value={securityContextRule.message}
                        onChange={e => setSecurityContextRule(r => ({ ...r, message: e.target.value }))}
                        placeholder={autoSecurityContextMessage(securityContextRule)}
                        className="h-8 text-sm"
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* ── Host Access rules ── */}
              {builderRuleType === 'host-access' && (
                <div className="flex flex-col gap-3">
                  <Label>Host Access Rule</Label>
                  <div className="flex flex-col gap-3 rounded-lg border p-4">
                    <div className="flex flex-col gap-1">
                      <span className="text-xs text-muted-foreground">Check Type</span>
                      <Select value={hostAccessRule.checkType} onValueChange={v => setHostAccessRule(r => ({ ...r, checkType: v as HostAccessCheckType }))}>
                        <SelectTrigger className="text-sm"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectGroup>
                            <SelectItem value="all">All: deny hostNetwork, hostPID, and hostIPC</SelectItem>
                            <SelectItem value="no-host-network">No Host Network</SelectItem>
                            <SelectItem value="no-host-pid">No Host PID</SelectItem>
                            <SelectItem value="no-host-ipc">No Host IPC</SelectItem>
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="flex flex-col gap-1">
                      <span className="text-xs text-muted-foreground">Violation Message (optional)</span>
                      <Input
                        value={hostAccessRule.message}
                        onChange={e => setHostAccessRule(r => ({ ...r, message: e.target.value }))}
                        placeholder={autoHostAccessMessage(hostAccessRule)}
                        className="h-8 text-sm"
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* ── ConfigMap / Secret size rules — same fields, different target ── */}
              {(builderRuleType === 'configmap-size' || builderRuleType === 'secret-size') && (() => {
                const isSecret = builderRuleType === 'secret-size'
                const rule = isSecret ? secretSizeRule : configMapSizeRule
                const setRule = isSecret ? setSecretSizeRule : setConfigMapSizeRule
                return (
                  <div className="flex flex-col gap-3">
                    <Label>{isSecret ? 'Secret' : 'ConfigMap'} Size Rule</Label>
                    <div className="flex flex-col gap-3 rounded-lg border p-4">
                      <div className="flex flex-col gap-1">
                        <span className="text-xs text-muted-foreground">Max total size (KB)</span>
                        <Input
                          type="number"
                          min={1}
                          value={rule.totalKB}
                          onChange={e => setRule(r => ({ ...r, totalKB: e.target.value }))}
                          className="h-8 w-40 text-sm"
                        />
                      </div>
                      <div className="flex flex-col gap-1">
                        <span className="text-xs text-muted-foreground">Violation Message (optional)</span>
                        <Input
                          value={rule.message}
                          onChange={e => setRule(r => ({ ...r, message: e.target.value }))}
                          placeholder={autoSizeLimitMessage(isSecret ? 'Secret' : 'ConfigMap', rule)}
                          className="h-8 text-sm"
                        />
                      </div>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {isSecret
                        ? 'Caps the total size of a Secret. A new Secret must fit the limit; an existing oversized one may stay or shrink, but not grow. Service-account tokens, bootstrap tokens and Helm releases are exempt.'
                        : 'Caps the total size of a ConfigMap (data and binaryData combined). A new ConfigMap must fit the limit; an existing oversized one may stay or shrink, but not grow.'}
                    </p>
                  </div>
                )
              })()}

              {/* ── Scanned images ── */}
              {builderRuleType === 'scanned' && (
                <div className="flex flex-col gap-3">
                  <Label>Scanned Images</Label>
                  <p className="text-xs text-muted-foreground">
                    An image K8s Sentinel has no scan result for is refused. Scan an image from Vulnerabilities, Registries before it is first deployed.
                  </p>
                </div>
              )}

              {/* ── Blocked CVEs ── */}
              {builderRuleType === 'cve' && (
                <div className="flex flex-col gap-3">
                  <Label>Blocked CVEs</Label>
                  <div className="flex flex-col gap-1 rounded-lg border p-4">
                    <span className="text-xs text-muted-foreground">Vulnerability IDs, separated by commas</span>
                    <CommaListInput key={builderEditName ?? 'new'} value={cveRule.ids} onChange={ids => setCveRule({ ids })} className="h-8 text-sm" />
                  </div>
                  <p className="text-xs text-muted-foreground">
                    An image that has any of these is refused. Only images K8s Sentinel has scanned are checked.
                  </p>
                </div>
              )}

              {/* ── hostPath volumes ── */}
              {builderRuleType === 'volumes' && (
                <div className="flex flex-col gap-3">
                  <Label>Host Path Rule</Label>
                  <div className="flex flex-col gap-3 rounded-lg border p-4">
                    <div className="flex flex-col gap-1">
                      <span className="text-xs text-muted-foreground">Deny</span>
                      <Select value={volumeRule.mode} onValueChange={v => setVolumeRule(r => ({ ...r, mode: v as VolumeRule['mode'] }))}>
                        <SelectTrigger className="text-sm"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectGroup>
                            <SelectItem value="all">Every hostPath volume</SelectItem>
                            <SelectItem value="paths">hostPath volumes that reach these paths</SelectItem>
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </div>
                    {volumeRule.mode === 'paths' && (
                      <div className="flex flex-col gap-1">
                        <span className="text-xs text-muted-foreground">Paths, separated by commas</span>
                        <CommaListInput key={builderEditName ?? 'new'} value={volumeRule.paths} onChange={paths => setVolumeRule(r => ({ ...r, paths }))} className="h-8 text-sm" />
                      </div>
                    )}
                    <div className="flex flex-col gap-1">
                      <span className="text-xs text-muted-foreground">Violation Message (optional)</span>
                      <Input
                        value={volumeRule.message}
                        onChange={e => setVolumeRule(r => ({ ...r, message: e.target.value }))}
                        placeholder={autoVolumeMessage(volumeRule)}
                        className="h-8 text-sm"
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* ── Environment variables ── */}
              {builderRuleType === 'env' && (
                <div className="flex flex-col gap-3">
                  <Label>Environment Variable Rule</Label>
                  <div className="flex flex-col gap-3 rounded-lg border p-4">
                    <div className="flex flex-col gap-1">
                      <span className="text-xs text-muted-foreground">Required in every container, separated by commas</span>
                      <CommaListInput key={builderEditName ?? 'new'} value={envRule.required} onChange={required => setEnvRule(r => ({ ...r, required }))} className="h-8 text-sm" />
                    </div>
                    <div className="flex flex-col gap-1">
                      <span className="text-xs text-muted-foreground">Not allowed, separated by commas</span>
                      <CommaListInput key={builderEditName ?? 'new'} value={envRule.forbidden} onChange={forbidden => setEnvRule(r => ({ ...r, forbidden }))} className="h-8 text-sm" />
                    </div>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    A name that is not allowed is matched whole, in any capitalisation. A required name has to be exact.
                    Variables a container takes from envFrom are not seen.
                  </p>
                </div>
              )}

              {/* ── Capabilities ── */}
              {builderRuleType === 'capabilities' && (
                <div className="flex flex-col gap-3">
                  <Label>Capability Rule</Label>
                  <div className="flex flex-col gap-3 rounded-lg border p-4">
                    <div className="flex flex-col gap-1">
                      <span className="text-xs text-muted-foreground">Not allowed, separated by commas</span>
                      <CommaListInput key={builderEditName ?? 'new'} value={workloadRules.capabilities.forbidden} onChange={forbidden => setWorkloadRules(r => ({ ...r, capabilities: { ...r.capabilities, forbidden } }))} className="h-8 text-sm" />
                    </div>
                    <label className="flex items-center gap-2 text-sm">
                      <Checkbox checked={workloadRules.capabilities.dropAll} onCheckedChange={v => setWorkloadRules(r => ({ ...r, capabilities: { ...r.capabilities, dropAll: v === true } }))} />
                      Every container must drop ALL
                    </label>
                  </div>
                </div>
              )}

              {/* ── Read-only root filesystem and seccomp ── */}
              {builderRuleType === 'hardening' && (
                <div className="flex flex-col gap-3">
                  <Label>Container Rule</Label>
                  <div className="flex flex-col gap-3 rounded-lg border p-4">
                    <label className="flex items-center gap-2 text-sm">
                      <Checkbox checked={workloadRules.hardening.readOnlyRoot} onCheckedChange={v => setWorkloadRules(r => ({ ...r, hardening: { ...r.hardening, readOnlyRoot: v === true } }))} />
                      Require a read-only root filesystem
                    </label>
                    <label className="flex items-center gap-2 text-sm">
                      <Checkbox checked={workloadRules.hardening.seccomp} onCheckedChange={v => setWorkloadRules(r => ({ ...r, hardening: { ...r.hardening, seccomp: v === true } }))} />
                      Require the RuntimeDefault or a Localhost seccomp profile
                    </label>
                  </div>
                </div>
              )}

              {/* ── Host ports ── */}
              {builderRuleType === 'host-ports' && (
                <div className="flex flex-col gap-3">
                  <Label>Host Port Rule</Label>
                  <div className="flex flex-col gap-3 rounded-lg border p-4">
                    <div className="flex flex-col gap-1">
                      <span className="text-xs text-muted-foreground">Host ports still allowed, separated by commas</span>
                      <CommaListInput key={builderEditName ?? 'new'} value={workloadRules.hostPorts.allowed} onChange={allowed => setWorkloadRules(r => ({ ...r, hostPorts: { allowed } }))} className="h-8 text-sm" />
                    </div>
                  </div>
                </div>
              )}

              {/* ── Service accounts ── */}
              {builderRuleType === 'service-account' && (
                <div className="flex flex-col gap-3">
                  <Label>Service Account Rule</Label>
                  <div className="flex flex-col gap-3 rounded-lg border p-4">
                    <label className="flex items-center gap-2 text-sm">
                      <Checkbox checked={workloadRules.serviceAccount.noDefault} onCheckedChange={v => setWorkloadRules(r => ({ ...r, serviceAccount: { ...r.serviceAccount, noDefault: v === true } }))} />
                      Forbid the default service account
                    </label>
                    <label className="flex items-center gap-2 text-sm">
                      <Checkbox checked={workloadRules.serviceAccount.noAutomount} onCheckedChange={v => setWorkloadRules(r => ({ ...r, serviceAccount: { ...r.serviceAccount, noAutomount: v === true } }))} />
                      Require automountServiceAccountToken: false
                    </label>
                  </div>
                </div>
              )}

              {/* ── How a Service is exposed ── */}
              {builderRuleType === 'service-exposure' && (
                <div className="flex flex-col gap-3">
                  <Label>Service Rule</Label>
                  <div className="flex flex-col gap-3 rounded-lg border p-4">
                    {SERVICE_TYPES.map(t => (
                      <label key={t} className="flex items-center gap-2 text-sm">
                        <Checkbox
                          checked={workloadRules.exposure.types.includes(t)}
                          onCheckedChange={v => setWorkloadRules(r => ({ ...r, exposure: { ...r.exposure, types: v === true ? [...r.exposure.types, t] : r.exposure.types.filter(x => x !== t) } }))}
                        />
                        Forbid type {t}
                      </label>
                    ))}
                    <label className="flex items-center gap-2 text-sm">
                      <Checkbox checked={workloadRules.exposure.externalIPs} onCheckedChange={v => setWorkloadRules(r => ({ ...r, exposure: { ...r.exposure, externalIPs: v === true } }))} />
                      Forbid externalIPs
                    </label>
                  </div>
                </div>
              )}

              {/* ── Vulnerability rule ── */}
              {builderRuleType === 'vulnerability' && (
                <div className="flex flex-col gap-3">
                  <Label>Vulnerability Rule</Label>
                  <div className="flex gap-4 rounded-lg border p-4">
                    {(['critical', 'high'] as const).map(sev => (
                      <div key={sev} className="flex flex-col gap-1">
                        <span className="text-xs text-muted-foreground">
                          {sev === 'critical' ? 'Critical' : 'High'} allowed
                        </span>
                        <Input
                          type="number"
                          min={0}
                          value={vulnerabilityRule[sev]}
                          onChange={e => setVulnerabilityRule(r => ({ ...r, [sev]: e.target.value }))}
                          className="h-8 w-40 text-sm"
                        />
                      </div>
                    ))}
                  </div>
                  <div className="flex flex-col gap-1 rounded-lg border p-4">
                    <span className="text-xs text-muted-foreground">Not counted: vulnerability IDs, separated by commas</span>
                    <CommaListInput
                      key={builderEditName ?? 'new'}
                      value={vulnerabilityRule.exceptions}
                      onChange={exceptions => setVulnerabilityRule(r => ({ ...r, exceptions }))}
                      className="h-8 text-sm"
                    />
                  </div>
                  <div className="flex items-center gap-2">
                    <Checkbox
                      id="vuln-fixable-only"
                      checked={vulnerabilityRule.fixableOnly}
                      onCheckedChange={v => setVulnerabilityRule(r => ({ ...r, fixableOnly: v === true }))}
                    />
                    <label htmlFor="vuln-fixable-only" className="cursor-pointer text-sm">
                      Count only vulnerabilities with a fix available
                    </label>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    An image with more than this is refused. A blank field is not counted.
                    Only images K8s Sentinel has scanned are checked.
                  </p>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Right: YAML preview. gap-0 py-0 so the code surface meets the frame:
              Card adds py-4 and gap-4 otherwise, insetting it. */}
          <Card className="gap-0 overflow-hidden py-0">
            <div className="flex items-center justify-between border-b px-4 py-3">
              <span className="text-sm font-medium">Generated YAML</span>
              <Badge variant="secondary" className="font-mono text-[10px]">{builderRuleType === 'signed-images' ? SIGNED_POLICY_KIND : 'ValidatingAdmissionPolicy'}</Badge>
            </div>
            <CardContent className="min-h-0 flex-1 p-0">
              <pre className="h-full min-h-[420px] overflow-auto rounded-b-xl bg-[#1e1e1e] p-4 font-mono text-xs leading-relaxed text-[#d4d4d4]">
                {previewYaml}
              </pre>
            </CardContent>
          </Card>
        </div>
      </>
    )
  }

  // ── Binding builder view ───────────────────────────────────────────────────
  if (showBindingBuilder) {
    const previewYaml = bindingSigned
      ? generateSignedBindingYaml(bindingName, bindingPolicy.slice(SIGNED.length), bindingNsMode, bindingNamespaces)
      : generateBindingYaml(bindingName, bindingPolicy, bindingNsMode, bindingNamespaces, [...bindingActions], bindingGateParam)
    const canApply = bindingName.trim() !== '' && bindingPolicy.trim() !== '' && (bindingActions.size > 0 || bindingSigned)
      && (bindingNsMode === 'all' || bindingNamespaces.length > 0)
    return (
      <>
        <div className="mb-6 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h4 className="text-xl font-semibold">{bindingEditName ? `Edit ${bindingEditName}` : 'New Binding'}</h4>
          </div>
          <div className="flex gap-2">
            <Button variant="outline" onClick={() => navigate('/policies/admission')}>Cancel</Button>
            {isAdmin && (
              <Button onClick={handleBindingBuilderApply} disabled={!canApply || bindingBuilderSaving}>
                {bindingBuilderSaving ? 'Applying...' : 'Apply'}
              </Button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
          {/* Left: form */}
          <Card>
            <CardContent className="flex flex-col gap-5 p-6">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="binding-name">Binding Name</Label>
                <Input id="binding-name" value={bindingName} onChange={e => setBindingName(e.target.value)}
                  readOnly={!!bindingEditName} className={bindingEditName ? 'opacity-60 cursor-default' : ''} />
              </div>

              <div className="flex flex-col gap-1.5">
                <Label>Policy</Label>
                {!loading && policies.length === 0 && signedPolicies.length === 0 ? (
                  <Input value={bindingPolicy} onChange={e => setBindingPolicy(e.target.value)}
                    placeholder="Enter policy name..." />
                ) : (
                  <Select value={bindingPolicy} onValueChange={setBindingPolicy} disabled={loading}>
                    <SelectTrigger>
                      <SelectValue placeholder={loading ? 'Loading...' : 'Select a policy...'} />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {policies.map(p => (
                          <SelectItem key={p.name} value={p.name}>{p.name}</SelectItem>
                        ))}
                      </SelectGroup>
                      {signedPolicies.length > 0 && (
                        <SelectGroup>
                          <SelectLabel>Signed Images</SelectLabel>
                          {signedPolicies.map(p => (
                            <SelectItem key={SIGNED + p.name} value={SIGNED + p.name}>{p.name}</SelectItem>
                          ))}
                        </SelectGroup>
                      )}
                    </SelectContent>
                  </Select>
                )}
              </div>

              <div className="flex flex-col gap-1.5">
                <Label>Namespaces</Label>
                <Select value={bindingNsMode} onValueChange={v => setBindingNsMode(v as BindingNsMode)}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {!limited && <SelectItem value="all">All namespaces</SelectItem>}
                      <SelectItem value="include">Only these namespaces</SelectItem>
                      {!limited && <SelectItem value="exclude">All except these namespaces</SelectItem>}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                {bindingNsMode !== 'all' && (
                  <ScopeFilter
                    value={bindingNamespaces}
                    onChange={setBindingNamespaces}
                    namespaces={clusterNamespaces}
                    includeCluster={false}
                    className="h-9 w-full justify-between text-sm font-normal"
                  />
                )}
                {/* Of an admission policy: a Signed Images binding denies nothing. */}
                {!(bindingSigned && (bindingNsMode === 'all' || bindingNamespaces.length > 0)) && <p className="text-xs text-muted-foreground">
                  {bindingNsMode === 'all'
                    ? 'No namespace filter. Applies cluster-wide, including kube-system; with Deny this can block system components. Consider excluding system namespaces.'
                    : bindingNamespaces.length === 0
                      ? 'Pick at least one namespace.'
                      : bindingNsMode === 'include'
                        ? `Applies only in: ${bindingNamespaces.join(', ')}`
                        : `Applies everywhere except: ${bindingNamespaces.join(', ')}`}
                </p>}
              </div>

              {!bindingSigned && <div className="flex flex-col gap-2">
                <Label>Validation Actions</Label>
                <div className="flex flex-col gap-2 rounded-lg border p-3">
                  {(['Deny', 'Audit', 'Warn'] as ValidationAction[]).map(a => (
                    <div key={a} className="flex items-center gap-2">
                      <Checkbox
                        id={`action-${a}`}
                        checked={bindingActions.has(a)}
                        onCheckedChange={() => toggleAction(a)}
                      />
                      <label htmlFor={`action-${a}`} className="cursor-pointer text-sm">
                        <span className="font-medium">{a}</span>
                        <span className="ml-2 text-xs text-muted-foreground">
                          {a === 'Deny'  && 'block the request'}
                          {a === 'Audit' && 'allow but record in audit log'}
                          {a === 'Warn'  && 'allow but return a warning'}
                        </span>
                      </label>
                    </div>
                  ))}
                </div>
              </div>}
            </CardContent>
          </Card>

          {/* Right: YAML preview. gap-0 py-0 so the code surface meets the frame:
              Card adds py-4 and gap-4 otherwise, insetting it. */}
          <Card className="gap-0 overflow-hidden py-0">
            <div className="flex items-center justify-between border-b px-4 py-3">
              <span className="text-sm font-medium">Generated YAML</span>
              <Badge variant="secondary" className="font-mono text-[10px]">{bindingSigned ? SIGNED_BINDING_KIND : 'ValidatingAdmissionPolicyBinding'}</Badge>
            </div>
            <CardContent className="min-h-0 flex-1 p-0">
              <pre className="h-full min-h-[420px] overflow-auto rounded-b-xl bg-[#1e1e1e] p-4 font-mono text-xs leading-relaxed text-[#d4d4d4]">
                {previewYaml}
              </pre>
            </CardContent>
          </Card>
        </div>
      </>
    )
  }

  // ── YAML editor view ───────────────────────────────────────────────────────
  if (editor) {
    const title = editor.name
      ? `${isAdmin ? 'Edit' : 'View'} ${editor.name}`
      : `New ${editor.kind === 'policy' ? 'Policy' : 'Binding'}`
    return (
      <>
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <h4 className="text-xl font-semibold">{title}</h4>
          <div className="flex items-center gap-2">
            <Button variant="outline" onClick={() => navigate('/policies/admission')}>Cancel</Button>
            {isAdmin && (
              <Button onClick={handleSave} disabled={!editorValid || saving}>
                {saving ? 'Applying...' : 'Apply'}
              </Button>
            )}
          </div>
        </div>
        <YamlEditor
          key={editorKey}
          initialValue={editorYaml}
          readOnly={!isAdmin}
          onValueChange={(v, valid) => { setEditorYaml(v); setEditorValid(valid) }}
        />
      </>
    )
  }

  // ── List view ──────────────────────────────────────────────────────────────
  // One list by name: the Signed Images rows among the others.
  const shown = <T extends { name: string }>(rows: T[]) => rows
    .filter(r => !search || r.name.toLowerCase().includes(search.toLowerCase()))
    .sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)
  const policyRows = shown([...policies.map(p => ({ ...p, signed: null })), ...signedPolicies.map(p => ({ ...p, signed: p }))])
  const bindingRows = shown([...bindings.map(b => ({ ...b, signed: false })), ...signedBindings.map(b => ({ ...b, signed: true, validationActions: [] as string[] }))])
  return (
    <>
      <div className="mb-6">
        <h4 className="text-xl font-semibold">Admission Policy</h4>
      </div>

      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as 'policies' | 'bindings')}>
        <TabsList variant="line" className="mb-4 w-full justify-start rounded-none border-b bg-transparent p-0">
          <TabsTrigger value="policies"
            className="rounded-none border-b-2 border-transparent data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:shadow-none">
            Policies
          </TabsTrigger>
          <TabsTrigger value="bindings"
            className="rounded-none border-b-2 border-transparent data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:shadow-none">
            Bindings
          </TabsTrigger>
        </TabsList>

        {/* Policies Tab */}
        <TabsContent value="policies">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <Input placeholder="Search by name..." value={search} onChange={e => setSearch(e.target.value)} className="h-8 w-56 text-sm" />
            <div className="flex gap-2">
              <Button variant="outline" size="sm" onClick={() => load(true)} disabled={loading}>
                <IconRefresh size={14} className="mr-1.5" />
                Refresh
              </Button>
              {isAdmin && (
                <>
                  <Button size="sm" onClick={() => navigate('/policies/admission/new')}>+ New Policy</Button>
                  <Button size="sm" variant="outline" onClick={() => navigate('/policies/admission/new?mode=yaml')}>+ New YAML</Button>
                </>
              )}
            </div>
          </div>
          <Card>
            <CardContent className="p-0">
              {loading ? (
                <div className="flex flex-col gap-2 p-4">{Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)}</div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Name</TableHead>
                      <TableHead>Failure Policy</TableHead>
                      <TableHead>Validations</TableHead>
                      <TableHead>Created By</TableHead>
                      <TableHead>Created Time</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {policyRows.length === 0 ? (
                      <TableRow><TableCell colSpan={7} className="py-10 text-center text-muted-foreground">No policies found</TableCell></TableRow>
                    ) : policyRows.map(p => p.signed ? (
                      // Stored and shown; it has no failure policy because it refuses nothing.
                      <TableRow key={SIGNED + p.name}>
                        <TableCell className="font-medium whitespace-normal">
                          {p.name}
                          {p.namespaces?.map(ns => <Badge key={ns} variant="outline" className="ml-2 font-mono text-[10px]">{ns}</Badge>)}
                          <Badge variant="outline" className="ml-2 text-[10px]">Not enforced</Badge>
                          {foundBadges(p.signed.found, p.signed.bindingUnread).map(b => (
                            <Badge key={b.text} variant={b.tone === 'not-signed' ? 'destructive' : 'outline'}
                              className={b.tone === 'not-checked' ? 'ml-2 border-amber-300 bg-amber-50 text-[10px] text-amber-800' : 'ml-2 text-[10px]'}>{b.text}</Badge>
                          ))}
                        </TableCell>
                        <TableCell className="text-muted-foreground">—</TableCell>
                        <TableCell className="text-muted-foreground">
                          {keysSummary(p.signed.keys).count}
                          {keysSummary(p.signed.keys).unusable && <span className="ml-2 text-destructive">{keysSummary(p.signed.keys).unusable}</span>}
                        </TableCell>
                        <TableCell className="text-muted-foreground text-xs">{p.createdBy}</TableCell>
                        <TableCell className="text-muted-foreground">{formatTWTime(p.createdAt)}</TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-2">
                            <Button variant="outline" size="sm" onClick={() => navigate(`/policies/admission/${p.name}/images`)}>Images</Button>
                            <Button variant="outline" size="sm" onClick={() => navigate(`/policies/admission/${p.name}/edit?kind=signed-images`)}>{isAdmin ? 'Edit' : 'View YAML'}</Button>
                            {isAdmin && <Button variant="destructive" size="sm" onClick={() => setDeleteTarget({ kind: 'policy', name: p.name, signed: true })}>Delete</Button>}
                          </div>
                        </TableCell>
                      </TableRow>
                    ) : (
                      <TableRow key={p.name}>
                        <TableCell className="font-medium">
                          {p.name}
                          {p.namespaces?.map(ns => <Badge key={ns} variant="outline" className="ml-2 font-mono text-[10px]">{ns}</Badge>)}
                        </TableCell>
                        <TableCell>
                          <Badge variant="secondary">{(p as VAPRecord).failurePolicy || '—'}</Badge>
                        </TableCell>
                        <TableCell className="text-muted-foreground">{(p as VAPRecord).validationCount}</TableCell>
                        <TableCell className="text-muted-foreground text-xs">{p.createdBy}</TableCell>
                        <TableCell className="text-muted-foreground">{formatTWTime(p.createdAt)}</TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-2">
                            <Button variant="outline" size="sm" onClick={() => navigate(`/policies/admission/${p.name}/edit`)}>{isAdmin ? 'Edit' : 'View YAML'}</Button>
                            {isAdmin && <Button variant="destructive" size="sm" onClick={() => setDeleteTarget({ kind: 'policy', name: p.name })}>Delete</Button>}
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Bindings Tab */}
        <TabsContent value="bindings">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <Input placeholder="Search by name..." value={search} onChange={e => setSearch(e.target.value)} className="h-8 w-56 text-sm" />
            <div className="flex gap-2">
              <Button variant="outline" size="sm" onClick={() => load(true)} disabled={loading}>
                <IconRefresh size={14} className="mr-1.5" />
                Refresh
              </Button>
              {isAdmin && (
                <>
                  <Button size="sm" onClick={() => navigate('/policies/admission/bindings/new')}>+ New Binding</Button>
                  <Button size="sm" variant="outline" onClick={() => navigate('/policies/admission/bindings/new?mode=yaml')}>+ New YAML</Button>
                </>
              )}
            </div>
          </div>
          <Card>
            <CardContent className="p-0">
              {loading ? (
                <div className="flex flex-col gap-2 p-4">{Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)}</div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Name</TableHead>
                      <TableHead>Policy</TableHead>
                      <TableHead>Validation Actions</TableHead>
                      <TableHead>Created By</TableHead>
                      <TableHead>Created Time</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {bindingRows.length === 0 ? (
                      <TableRow><TableCell colSpan={7} className="py-10 text-center text-muted-foreground">No bindings found</TableCell></TableRow>
                    ) : bindingRows.map(b => (
                      <TableRow key={(b.signed ? SIGNED : '') + b.name}>
                        <TableCell className="font-medium">
                          {b.name}
                          {b.namespaces?.map(ns => <Badge key={ns} variant="outline" className="ml-2 font-mono text-[10px]">{ns}</Badge>)}
                          {'problem' in b && b.problem && <Badge variant="destructive" className="ml-2 text-[10px]">Selector unreadable: no namespace</Badge>}
                        </TableCell>
                        <TableCell className="text-muted-foreground">{b.policyName}</TableCell>
                        <TableCell>
                          <div className="flex gap-1 flex-wrap">
                            {b.signed && <span className="text-muted-foreground">None</span>}
                            {b.validationActions.map(a => (
                              <Badge key={a} variant={a === 'Deny' ? 'destructive' : 'secondary'} className="text-[10px]">{a}</Badge>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell className="text-muted-foreground text-xs">{b.createdBy}</TableCell>
                        <TableCell className="text-muted-foreground">{formatTWTime(b.createdAt)}</TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-2">
                            <Button variant="outline" size="sm" onClick={() => navigate(`/policies/admission/bindings/${b.name}/edit${b.signed ? '?kind=signed-images' : ''}`)}>{isAdmin ? 'Edit' : 'View YAML'}</Button>
                            {isAdmin && <Button variant="destructive" size="sm" onClick={() => setDeleteTarget({ kind: 'binding', name: b.name, signed: b.signed })}>Delete</Button>}
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <AlertDialog open={!!deleteTarget} onOpenChange={open => !open && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete {deleteTarget?.kind === 'policy' ? 'Policy' : 'Binding'}</AlertDialogTitle>
            <AlertDialogDescription>
              Are you sure you want to delete <strong>{deleteTarget?.name}</strong>?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={handleDelete}>Delete</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
