import axios from 'axios'
import { basePath, proxyHeaders, withBase } from '../utils/base'
import type { PolicyRecord, CreatePolicyPayload, PolicyFormInput } from './types'
import type { DeliveryStatus } from '../components/DeliveryBadge'
import type { Unrecorded } from '../utils/unrecorded'

const api = axios.create({ baseURL: withBase('/api'), withCredentials: true })

api.interceptors.request.use((config) => {
  if ((config.method ?? 'get').toLowerCase() !== 'get') {
    Object.entries(proxyHeaders(basePath, document.cookie)).forEach(([k, v]) => config.headers.set(k, v))
  }
  return config
})

// Fired when the server answers 401 to a signed-in page.
export const SESSION_ENDED = 'sentinel:session-ended'
// Fired by an event stream the server closed, which is how an expired session
// looks to an EventSource: it cannot see the status code, so the session is
// asked about instead.
export const SESSION_CHECK = 'sentinel:session-check'
// Fired when a change is refused because the audit log cannot be written.
export const AUDIT_FULL = 'sentinel:audit-full'

// How often a read that the server put off is asked again before the page is
// told.
const AGAIN = 2

api.interceptors.response.use(
  (res) => res,
  (err) => {
    // Busy, and it says when to ask again: a read is asked again then, as the
    // answer says to, before anything is shown as failed.
    const cfg = err?.config as ({ method?: string; again?: number } | undefined)
    const wait = Number(err?.response?.headers?.['retry-after'])
    if (cfg && (cfg.method ?? 'get').toLowerCase() === 'get' && [429, 503].includes(err?.response?.status) && wait > 0 && (cfg.again ?? 0) < AGAIN) {
      cfg.again = (cfg.again ?? 0) + 1
      return new Promise((resolve) => setTimeout(resolve, Math.min(wait, 5) * 1000)).then(() => api.request(cfg))
    }
    // The server says why it refused — writeError sends {"error": "..."} and
    // http.Error sends a bare string — but axios replaces message with
    // "Request failed with status code 400". Callers were each digging the real
    // one out by hand, in three different shapes, and the newest one was not
    // digging at all: it reported the status code and nothing else.
    const data = err?.response?.data
    const detail = typeof data === 'string' ? data.trim() : data?.error
    if (detail) err.message = detail
    // A session that has ended: the provider sends the user back to sign in,
    // instead of every page quietly showing nothing. A wrong password on the
    // sign-in form is also a 401, and is that form's to report.
    if (err?.response?.status === 401 && !String(err?.config?.url ?? '').includes('/auth/login')) {
      window.dispatchEvent(new Event(SESSION_ENDED))
    }
    // Refused because the audit log has no room: every page that changes
    // something can be answered so, and not every page shows why it failed.
    if (err?.response?.status === 507 && detail) {
      window.dispatchEvent(new CustomEvent(AUDIT_FULL, { detail }))
    }
    return Promise.reject(err)
  }
)

export const policyApi = {
  list: (): Promise<PolicyRecord[]> =>
    api.get('/policies').then((r) => r.data),

  get: (name: string, namespace?: string): Promise<PolicyRecord> =>
    api.get(`/policies/${name}`, { params: { namespace } }).then((r) => r.data),

  create: (payload: CreatePolicyPayload): Promise<void> =>
    api.post('/policies', payload),

  // The namespace the policy opened from is pinned on the request ("" for a
  // cluster-scoped one), so the server can refuse an edit that renames the
  // policy, moves it, or switches its kind — each would create a copy and
  // leave the original in place.
  update: (name: string, payload: CreatePolicyPayload, namespace?: string): Promise<void> =>
    api.put(`/policies/${name}`, payload, { params: { namespace: namespace ?? '' } }),

  delete: (name: string, namespace?: string): Promise<void> =>
    api.delete(`/policies/${name}`, { params: { namespace } }),

  setMode: (name: string, namespace: string | undefined, mode: 'Monitoring' | 'Protect'): Promise<void> =>
    api.put(`/policies/${name}/mode`, { mode }, { params: { namespace } }),

  // Limits a workload to the files its images came with. Reading them takes a
  // moment on a large image.
  lockToImage: (namespace: string, kind: string, name: string, mode: 'Monitoring' | 'Protect'): Promise<{ name: string; blocksOutside: boolean }> =>
    api.post('/policies/image-lock', { namespace, kind, name, mode }, { timeout: 90_000 }).then((r) => r.data),

  workloads: (namespace: string): Promise<{ kind: string; name: string }[]> =>
    api.get('/workloads', { params: { namespace } }).then((r) => r.data),

  // Renders the YAML the server would apply, using the same builder that applies
  // it. The body shape has to match the handler, which reads {form, action} —
  // this posted the form at the top level and nothing called it, so nothing
  // noticed until the preview was pointed at it.
  preview: (form: PolicyFormInput, action: string): Promise<string> =>
    api.post('/policies/preview', { form, action }).then((r) => r.data.yaml),
}

export const modeApi = {
  // Sets every tracing policy to Monitoring.
  stop: (): Promise<void> => api.put('/mode', { mode: 'Monitoring' }),
}

export const namespaceApi = {
  list: (): Promise<string[]> => api.get('/namespaces').then((r) => r.data),
}

export const podApi = {
  labels: (namespace: string, pod: string): Promise<{ labels: Record<string, string> }> =>
    api.get(`/pods/${namespace}/${pod}/labels`).then((r) => r.data),
}

export interface SelectorPreviewResult {
  total: number
  pods: { namespace: string; name: string }[]
  // Of every pod matched, init containers among them.
  containers: string[]
}

export const selectorApi = {
  // Which pods a label selector would govern right now; namespace "" means all.
  preview: (namespace: string, matchLabels: Record<string, string>): Promise<SelectorPreviewResult> =>
    api.post('/selector-preview', { namespace, matchLabels }).then((r) => r.data),
}

export type TemplateCategory = 'tracing' | 'network' | 'admission'

export interface CustomTemplatePayload {
  id: string
  name: string
  description?: string
  tags?: string[]
  yaml: string
  // Which kind of policy the YAML is. The server reads it from the YAML.
  category?: TemplateCategory
}

// The parts of the product a role grants separately, and how much of each.
export const AREAS = ['tracing', 'network', 'admission', 'quarantine', 'events', 'vulnerabilities', 'notifications', 'system'] as const
export type Area = typeof AREAS[number]
export type Level = 'none' | 'view' | 'manage'
export type Permissions = Record<Area, Level>

export interface AuthUser {
  username: string
  role: string
  permissions: Permissions
  // The namespaces the account is limited to; empty is the whole cluster.
  namespaces?: string[]
  mustChangePassword?: boolean
  // 'ad' for an account that signs in through Active Directory, 'ldap' for
  // one from LDAP.
  source?: string
}

// The directories an account can be from, by what the server calls them.
export type DirectoryKind = 'ad' | 'ldap'
export const DIRECTORIES: Record<DirectoryKind, { name: string; badge: string; path: string }> = {
  ad: { name: 'Active Directory', badge: 'AD', path: 'directory' },
  ldap: { name: 'LDAP', badge: 'LDAP', path: 'ldap' },
}
// What marks an account, or an audit entry, as a directory's.
export const directoryBadge = (source?: string) => DIRECTORIES[source as DirectoryKind]?.badge

export const authApi = {
  login: (username: string, password: string): Promise<AuthUser> =>
    api.post('/auth/login', { username, password }).then((r) => r.data),
  logout: (): Promise<void> =>
    api.post('/auth/logout'),
  me: (): Promise<AuthUser> =>
    api.get('/auth/me').then((r) => r.data),
}

export interface UserRecord {
  username: string
  role: string
  namespaces: string[]
  createdAt: string
  // 'ad' for an account from Active Directory, 'ldap' for one from LDAP;
  // empty for a local one.
  source: string
  // For a directory's account: its role was given to it by name. Unset, it came in by
  // one of its groups and has what the group mapping gives.
  assigned: boolean
}

export const userApi = {
  list: (): Promise<UserRecord[]> =>
    api.get('/users').then((r) => r.data),
  create: (username: string, password: string, role: string, namespaces: string[]): Promise<void> =>
    api.post('/users', { username, password, role, namespaces }),
  // Gives a directory's account a role by name. The server looks the name up
  // in the directory; no password is kept.
  addFromDirectory: (source: DirectoryKind, username: string, role: string, namespaces: string[]): Promise<void> =>
    api.post('/users', { username, source, role, namespaces }),
  setRole: (username: string, role: string): Promise<void> =>
    api.put(`/users/${encodeURIComponent(username)}/role`, { role }),
  setNamespaces: (username: string, namespaces: string[]): Promise<void> =>
    api.put(`/users/${encodeURIComponent(username)}/namespaces`, { namespaces }),
  delete: (username: string): Promise<void> =>
    api.delete(`/users/${encodeURIComponent(username)}`),
  // currentPassword is required when changing your own password; an admin
  // resetting another user's may leave it blank.
  changePassword: (username: string, password: string, currentPassword?: string): Promise<void> =>
    api.put(`/users/${encodeURIComponent(username)}/password`, { password, currentPassword }),
}

export interface RoleRecord {
  name: string
  permissions: Permissions
  builtIn: boolean
  // How many accounts have the role.
  users: number
}

export const roleApi = {
  list: (): Promise<RoleRecord[]> => api.get('/roles').then((r) => r.data),
  create: (name: string, permissions: Permissions): Promise<void> =>
    api.post('/roles', { name, permissions }),
  update: (name: string, permissions: Permissions): Promise<void> =>
    api.put(`/roles/${encodeURIComponent(name)}`, { permissions }),
  delete: (name: string): Promise<void> =>
    api.delete(`/roles/${encodeURIComponent(name)}`),
}

export interface AlertRule {
  id: string
  name: string
  webhookURL: string
  eventTypes: string[]   // ["security","admission"], empty = all
  severities: string[]   // ["warning","critical"], empty = all
  namespaces: string[]   // empty = all
  policies: string[]     // empty = all
  cooldownMin: number    // 0 = no cooldown
  enabled: boolean
  delivery?: DeliveryStatus
}

export interface RsyslogConfig {
  id: string
  name: string
  host: string
  port: number
  protocol: 'udp' | 'tcp'
  facility: number        // 16=local0 … 23=local7
  eventTypes: string[]   // ["security","admission"], empty = all
  severities: string[]   // ["warning","critical"], empty = all
  namespaces: string[]
  policies: string[]
  enabled: boolean
  delivery?: DeliveryStatus
  // There while the destination has not taken the Audit Log up to its end.
  auditLog?: { behindSince: string; error: string }
}

export const rsyslogApi = {
  list: (): Promise<RsyslogConfig[]> =>
    api.get('/rsyslog').then((r) => r.data ?? []),
  create: (cfg: Omit<RsyslogConfig, 'id'>): Promise<RsyslogConfig> =>
    api.post('/rsyslog', cfg).then((r) => r.data),
  update: (id: string, cfg: RsyslogConfig): Promise<RsyslogConfig> =>
    api.put(`/rsyslog/${id}`, cfg).then((r) => r.data),
  delete: (id: string): Promise<void> =>
    api.delete(`/rsyslog/${id}`),
  test: (cfg: Partial<RsyslogConfig>): Promise<{ message: string }> =>
    api.post('/rsyslog/test', cfg, { timeout: 6000 }).then((r) => r.data),
}

export const alertsApi = {
  list: (): Promise<AlertRule[]> =>
    api.get('/alerts').then((r) => r.data ?? []),
  create: (rule: Omit<AlertRule, 'id'>): Promise<AlertRule> =>
    api.post('/alerts', rule).then((r) => r.data),
  update: (id: string, rule: AlertRule): Promise<AlertRule> =>
    api.put(`/alerts/${id}`, rule).then((r) => r.data),
  delete: (id: string): Promise<void> =>
    api.delete(`/alerts/${id}`),
  test: (webhookURL: string): Promise<void> =>
    api.post('/alerts/test', { webhookURL }),
}

export interface VAPRecord {
  name: string
  namespace: string
  failurePolicy: string
  validationCount: number
  createdBy: string
  createdAt: string
  rawYaml: string
  // The namespaces it is for, when made by an account limited to namespaces.
  namespaces?: string[]
}

export interface VAPBindingRecord {
  name: string
  namespace: string
  policyName: string
  validationActions: string[]
  createdBy: string
  createdAt: string
  rawYaml: string
  namespaces?: string[]
}

// Signed Images: a rule type of the Admission Policy page kept in kinds of
// Sentinel's own. A key is listed by its name and fingerprint.
export interface SignedPolicyRecord {
  name: string
  images: string[]
  keys: { name: string; fingerprint: string }[]
  createdBy: string
  createdAt: string
  rawYaml: string
  namespaces?: string[]
  // What was found of its images the last time someone opened them.
  found?: SignedImageCounts
  // A binding of the policy is for no namespace: its selector cannot be read.
  bindingUnread?: boolean
}

export interface SignedImageCounts {
  images: number
  signed: number
  notSigned: number
  notChecked: number
  checking: number
  notCovered: number
}

export type SignedImageResult = 'signed' | 'not-signed' | 'not-checked' | 'checking' | 'not-covered'

export interface SignedImageRow {
  result: SignedImageResult
  image: string
  digest: string
  // The node reported no digest: the answer is about what the tag points to now.
  byTag?: boolean
  namespace: string
  kind: string
  name: string
  key?: string
  reason?: string
  // The registry to enter under Registries, when the reason asks for that.
  registry?: string
  checkedAt?: string
}

export interface SignedImagesPageData {
  problems: string[]
  counts: SignedImageCounts
  namespaces: string[]
  asking: number
  // When "check again" will next ask a registry anything; absent when it would now.
  againAt?: string
  total: number
  page: number
  pageSize: number
  rows: SignedImageRow[]
}

export interface SignedBindingRecord {
  name: string
  policyName: string
  createdBy: string
  createdAt: string
  rawYaml: string
  namespaces?: string[]
  // Why the binding is for no namespace: its selector cannot be read.
  problem?: string
}

export interface AdmissionEvent {
  id: string
  time: string
  count: number
  namespace: string
  // from K8s Events watcher
  involvedKind: string
  involvedName: string
  // from webhook (direct creates)
  resource: string
  name: string
  operation: string
  username: string
  // common
  policyName: string
  bindingName: string
  message: string
  severity: 'critical' | 'warning'
  source: 'audit' | 'k8s-event'
  rawMessage?: string
}

export const admissionApi = {
  list: (): Promise<AdmissionEvent[]> =>
    api.get('/admission-events').then((r) => r.data ?? []),
}



export const signedImagesApi = {
  listPolicies: (): Promise<SignedPolicyRecord[]> =>
    api.get('/signed-images/policies').then((r) => r.data),
  applyPolicy: (rawYaml: string): Promise<void> =>
    api.post('/signed-images/policies', { rawYaml }),
  updatePolicy: (name: string, rawYaml: string): Promise<void> =>
    api.put(`/signed-images/policies/${name}`, { rawYaml }),
  deletePolicy: (name: string): Promise<void> =>
    api.delete(`/signed-images/policies/${name}`),
  images: (name: string, params: Record<string, string>): Promise<SignedImagesPageData> =>
    api.get(`/signed-images/policies/${name}/images`, { params }).then((r) => r.data),
  listBindings: (): Promise<SignedBindingRecord[]> =>
    api.get('/signed-images/bindings').then((r) => r.data),
  applyBinding: (rawYaml: string): Promise<void> =>
    api.post('/signed-images/bindings', { rawYaml }),
  updateBinding: (name: string, rawYaml: string): Promise<void> =>
    api.put(`/signed-images/bindings/${name}`, { rawYaml }),
  deleteBinding: (name: string): Promise<void> =>
    api.delete(`/signed-images/bindings/${name}`),
}

export const vapApi = {
  listPolicies: (): Promise<VAPRecord[]> =>
    api.get('/vap').then((r) => r.data),
  getPolicy: (name: string): Promise<VAPRecord> =>
    api.get(`/vap/${name}`).then((r) => r.data),
  applyPolicy: (rawYaml: string): Promise<void> =>
    api.post('/vap', { rawYaml }),
  updatePolicy: (name: string, rawYaml: string): Promise<void> =>
    api.put(`/vap/${name}`, { rawYaml }),
  deletePolicy: (name: string): Promise<void> =>
    api.delete(`/vap/${name}`),
  listBindings: (): Promise<VAPBindingRecord[]> =>
    api.get('/vap-bindings').then((r) => r.data),
  getBinding: (name: string): Promise<VAPBindingRecord> =>
    api.get(`/vap-bindings/${name}`).then((r) => r.data),
  applyBinding: (rawYaml: string): Promise<void> =>
    api.post('/vap-bindings', { rawYaml }),
  updateBinding: (name: string, rawYaml: string): Promise<void> =>
    api.put(`/vap-bindings/${name}`, { rawYaml }),
  deleteBinding: (name: string): Promise<void> =>
    api.delete(`/vap-bindings/${name}`),
}

export const clusterApi = {
  cidr: (): Promise<{ podCIDRs: string[]; serviceCIDRs: string[]; nodeIPs: string[] }> =>
    api.get('/cluster/cidr').then((r) => r.data),
}

// One field an action changed. `before` is absent for a field that was not
// there, `after` for one that no longer is.
export interface AuditChange {
  path: string
  before?: string
  after?: string
  // For a field whose value is never recorded: only that it was set, changed
  // or removed.
  secret?: 'set' | 'changed' | 'removed'
}

export interface AuditEntry {
  id: string
  time: string
  user: string
  // 'ad' when the account is one from Active Directory, 'ldap' from LDAP.
  source?: string
  action: string
  target?: string
  method: string
  path: string
  status: number
  // What follows is not in an entry recorded before v0.96.
  ip?: string
  kind?: string
  verb?: string
  namespace?: string
  name?: string
  reason?: string
  // How many times the same thing happened, and when it last did.
  count?: number
  until?: string
  // What it changed is only in an entry asked for by ID, as is the thing
  // whole, as YAML.
  changes?: AuditChange[]
  changesOmitted?: number
  before?: string
  after?: string
  objects?: 'kept' | 'too large' | 'not read'
  // The resourceVersion the cluster gave the object after the change.
  resourceVersion?: string
}

export interface AuditUsage {
  bytes: number
  free: number
  total: number
  // Why the log cannot take an entry now.
  blocked?: string
  // Lines on file that are not entries and were passed over.
  unreadable?: number
  // All accounts together wrote more than the log takes; changes are refused for now.
  ceiling?: boolean
  // Administrators together wrote more, by deleting users and setting roles and passwords, than the log takes of that.
  apart?: boolean
}

export interface AuditList {
  entries: AuditEntry[]
  // Where the entries after these start; absent after the oldest.
  next?: string
  accounts: string[]
  kinds: string[]
  verbs: string[]
  usage: AuditUsage
}

export const auditApi = {
  list: (params: URLSearchParams): Promise<AuditList> => api.get('/audit', { params }).then((r) => r.data),
  get: (id: string): Promise<AuditEntry> => api.get('/audit', { params: { id } }).then((r) => r.data),
  exportURL: (params: URLSearchParams): string => withBase(`/api/audit/export?${params}`),
  // Whether an export would be started now; it fails with the reason when not.
  exportCheck: (params: URLSearchParams): Promise<void> => {
    const check = new URLSearchParams(params)
    check.set('check', '1')
    return api.get('/audit/export', { params: check }).then(() => undefined)
  },
}

export const settingsApi = {
  getSessionTTL: (): Promise<{ sessionTTL: number }> =>
    api.get('/settings/session-ttl').then((r) => r.data),
  setSessionTTL: (seconds: number): Promise<void> =>
    api.put('/settings/session-ttl', { sessionTTL: seconds }),
}

export interface DirectoryMapping {
  // The group's name or its DN.
  group: string
  role: string
  // What is ticked. Read and sent, the whole cluster is said and has none.
  namespaces: string[]
  wholeCluster: boolean
}

export interface DirectorySettings {
  enabled: boolean
  url: string
  tlsServerName: string
  caCert: string
  bindDN: string
  // Never sent back; left empty on an edit it keeps the saved one.
  bindPassword?: string
  bindPasswordSet?: boolean
  baseDN: string
  mappings: DirectoryMapping[]
  // LDAP alone: the attribute an account's name is in, what an entry must
  // match to be an account, and how groups say who is in them.
  userAttribute?: string
  userFilter?: string
  groups?: 'member' | 'memberUid' | 'memberOf'
  // Where groups are read from; empty is the base DN.
  groupBaseDN?: string
}

export interface DirectoryTestResult {
  found: boolean
  account: {
    username: string
    dn: string
    disabled: boolean
    groups: { dn: string; name: string }[]
    mapped: boolean
    role?: string
    namespaces: string[]
  }
}

// The certificate a directory server presented, and what trusting it puts in
// the settings. With a problem it cannot be trusted.
export interface ServerCertificate {
  subject: string
  names: string[]
  issuer: string
  notBefore: string
  notAfter: string
  // SHA-256.
  fingerprint: string
  // The host of the server URL it was fetched from.
  host: string
  problem?: string
  // 'ca': a CA, the one the server sent or its own certificate that is one;
  // 'server': its own certificate and no other; 'system': nothing, a CA that
  // is trusted already issued it.
  trusts?: 'ca' | 'server' | 'system'
  trustedSubject?: string
  // SHA-256 of the certificate that is trusted.
  trustedFingerprint?: string
  caCert: string
  tlsServerName: string
}

export const directoryApi = (kind: DirectoryKind) => {
  const at = `/settings/${DIRECTORIES[kind].path}`
  return {
    get: (): Promise<DirectorySettings> => api.get(at).then((r) => r.data),
    save: (settings: DirectorySettings): Promise<void> => api.put(at, settings),
    // Tries the settings as they are on the form, saved or not.
    test: (config: DirectorySettings, username: string): Promise<DirectoryTestResult> =>
      api.post(`${at}/test`, { config, username }).then((r) => r.data),
    // What the server at a URL presents. Nothing is saved, and the server is
    // sent no account and no password.
    certificate: (url: string): Promise<ServerCertificate> =>
      api.post(`${at}/certificate`, { url }).then((r) => r.data),
  }
}

export interface SecurityRetention {
  maxWarnings: number
  maxCriticals: number
  ttlDays: number
}

// What a list is missing since Sentinel started: security events received and
// not recorded, by severity, or audit requests that were not read in full.
export interface LostEvents {
  critical?: number
  warning?: number
  requests?: number
  since?: string
  lastAt?: string
}

// When no stream was open to a node's Tetragon agent, the latest first.
export const unrecordedApi = {
  list: (): Promise<Unrecorded[]> =>
    api.get('/security-events/unrecorded').then((r) => r.data),
}

export const lostEventsApi = {
  get: (list: 'security' | 'admission'): Promise<LostEvents> =>
    api.get(`/${list}-events/lost`).then((r) => r.data),
}

export const securityRetentionApi = {
  get: (): Promise<SecurityRetention> =>
    api.get('/security-events/retention').then((r) => r.data),
  set: (cfg: SecurityRetention): Promise<SecurityRetention> =>
    api.put('/security-events/retention', cfg).then((r) => r.data),
}

export interface AdmissionRetention {
  maxWarnings: number
  maxCriticals: number
  ttlDays: number
}

export const admissionRetentionApi = {
  get: (): Promise<AdmissionRetention> =>
    api.get('/admission-events/retention').then((r) => r.data),
  set: (cfg: AdmissionRetention): Promise<AdmissionRetention> =>
    api.put('/admission-events/retention', cfg).then((r) => r.data),
}

export interface TopologyRetention { days: number }

export const topologyRetentionApi = {
  get: (): Promise<TopologyRetention> =>
    api.get('/network-topology/retention').then((r) => r.data),
  set: (cfg: TopologyRetention): Promise<TopologyRetention> =>
    api.put('/network-topology/retention', cfg).then((r) => r.data),
}

// days 0: kept for ever.
export interface AuditRetention { days: number }

export const auditRetentionApi = {
  get: (): Promise<AuditRetention> =>
    api.get('/audit/retention').then((r) => r.data),
  set: (cfg: AuditRetention): Promise<AuditRetention> =>
    api.put('/audit/retention', cfg).then((r) => r.data),
}

export interface InternalNetwork { name: string; cidr: string }

export const internalNetworksApi = {
  get: (): Promise<{ networks: InternalNetwork[] }> =>
    api.get('/settings/internal-networks').then((r) => r.data),
  set: (networks: InternalNetwork[]): Promise<{ networks: InternalNetwork[] }> =>
    api.put('/settings/internal-networks', { networks }).then((r) => r.data),
}

export const templateApi = {
  list: (): Promise<{ templates: CustomTemplatePayload[] }> =>
    api.get('/templates').then((r) => r.data),
  create: (t: CustomTemplatePayload): Promise<CustomTemplatePayload> =>
    api.post('/templates', t).then((r) => r.data),
  update: (id: string, t: CustomTemplatePayload): Promise<CustomTemplatePayload> =>
    api.put(`/templates/${id}`, t).then((r) => r.data),
  delete: (id: string): Promise<void> =>
    api.delete(`/templates/${id}`),
}

export type NetworkPolicyKind = 'cilium' | 'kubernetes'

export interface CNPRecord {
  kind: NetworkPolicyKind
  name: string
  namespace: string          // "" for cluster-wide
  scope: 'namespace' | 'cluster'
  selector: string
  ingressRules: number
  egressRules: number
  hasL7: boolean
  defaultDeny: '' | 'ingress' | 'egress' | 'both'
  createdBy: string
  createdAt: string
  rawYaml: string
}

export interface CNPListResponse {
  available: boolean
  // Which families could be listed: Cilium's is absent under another CNI.
  kinds?: Record<NetworkPolicyKind, boolean>
  policies: CNPRecord[]
  message?: string
}

export const cnpApi = {
  list: (): Promise<CNPListResponse> =>
    api.get('/cnp').then((r) => r.data),
  apply: (rawYaml: string): Promise<void> =>
    api.post('/cnp', { rawYaml }),
  // An edit goes to the named route so the server can refuse a manifest that
  // renames the policy, moves it, or switches its kind — each would create a
  // copy and leave the original in place. A create has nothing to agree with
  // and POSTs.
  update: (p: CNPRecord, rawYaml: string): Promise<void> =>
    api.put(`/cnp/${p.name}`, { rawYaml }, { params: { namespace: p.namespace, scope: p.scope, kind: p.kind } }),
  delete: (p: CNPRecord): Promise<void> =>
    api.delete(`/cnp/${p.name}`, { params: { scope: p.scope, namespace: p.namespace, kind: p.kind } }),
}

// A network policy proposed from the traffic a workload was seen to make.
export interface TrafficPort { port: string; protocol: string }

/** One rule, in the shape the network policy form holds. */
export interface TrafficRule {
  peerKind: 'labels' | 'entity' | 'cidr' | 'any'
  labels?: Record<string, string>
  namespace?: string
  entity?: string
  cidr?: string
  ports?: TrafficPort[]
}

export interface TrafficRow {
  id: string
  direction: 'ingress' | 'egress'
  peer: { kind: string; namespace?: string; name: string; detail?: string }
  port: string
  protocol: string
  connections: number
  flows: number
  hoursSeen: number
  spread: number[]
  firstSeen: string
  lastSeen: string
  denied?: boolean
  deniedAt?: string
  deniedBy?: string
  // The last time it was seen, it was denied.
  blocked?: boolean
  new?: boolean
  rare?: boolean
  probe?: boolean
  note?: string
  // Other workloads the row's rule would let through with its peer.
  alsoMatches?: string[]
  // Why a rule that allows it does not settle that it stays allowed, and the
  // same where the policy leaves its direction alone.
  doubt?: string
  doubtUntouched?: string
  // The rules that allow it in each kind of policy; none where that kind
  // cannot write it.
  cilium?: TrafficRule[]
  native?: TrafficRule[]
  selected: boolean
}

export interface TrafficPolicyOn {
  kind: NetworkPolicyKind
  name: string
  scope: 'namespace' | 'cluster'
  selector: string
  ingressRules: number
  egressRules: number
  defaultDeny: '' | 'ingress' | 'egress' | 'both'
  createdBy: string
  maybe?: boolean
  rejected?: string
}

export interface TrafficProposal {
  namespace: string
  kind: string
  name: string
  selector: Record<string, string>
  // Other workloads whose pods the selector selects too.
  alsoSelects: { kind: string; name: string }[]
  from: string
  to: string
  source: 'hubble' | 'agent' | 'none'
  cilium: boolean
  policies: TrafficPolicyOn[]
  hours: { hour: string; state: 'missing' | 'part' | 'quiet' | 'traffic'; flows: number }[]
  hoursRecorded: number
  hoursTotal: number
  connections: number
  peers: number
  podsSeen: number
  spreadHours: number
  rows: TrafficRow[]
}

export type TrafficRange = '24h' | '3d' | '7d'

export const trafficPolicyApi = {
  workloads: (namespace: string): Promise<{ kind: string; name: string }[]> =>
    api.get('/network-policy-proposal/workloads', { params: { namespace } }).then((r) => r.data),
  propose: (namespace: string, kind: string, name: string, range: TrafficRange, signal?: AbortSignal): Promise<TrafficProposal> =>
    api.get('/network-policy-proposal', { params: { namespace, kind, name, range }, signal }).then((r) => r.data),
}

export interface QuarantinedPod {
  namespace: string
  pod: string
  node?: string
  by?: string
  at?: string
  // Whether Cilium has applied it yet. Absent where the server cannot tell.
  state?: 'isolating' | 'isolated' | 'stalled'
  // Whether it was taken out of its Deployment. Absent for a pod that is no
  // Deployment's.
  kept?: boolean
  deployment?: string
}

export interface KeepResult {
  kept: boolean
  notKept?: string
  // The pod is no Deployment's: there was nothing to keep it from.
  notApplicable?: boolean
}

export const quarantineApi = {
  list: (): Promise<QuarantinedPod[]> =>
    api.get('/quarantine').then((r) => r.data),
  keepable: (namespace: string, pod: string): Promise<boolean> =>
    api.get(`/quarantine/${namespace}/${pod}`).then((r) => r.data.keepable === true),
  // The pod is quarantined when this resolves. With keep it also says whether
  // the pod is kept.
  add: (namespace: string, pod: string, keep: boolean): Promise<KeepResult | undefined> =>
    api.post('/quarantine', { namespace, pod, keep }).then((r) => r.data || undefined),
  // Keeps a pod that is quarantined, and never quarantines one: refused when
  // somebody released the pod since the list was loaded.
  keep: (namespace: string, pod: string): Promise<void> =>
    api.post('/quarantine', { namespace, pod, only: 'keep' }),
  release: (namespace: string, pod: string): Promise<void> =>
    api.delete(`/quarantine/${namespace}/${pod}`),
}

export interface VulnCounts {
  critical: number
  high: number
  medium: number
  low: number
  unknown: number
}

export interface ImageVuln {
  container: string
  image: string
  scanned: boolean
  scannedAt?: string
  /** Why the last scan failed, when Trivy Operator's log says. */
  scanError?: string
  stale: boolean
  counts: VulnCounts
  fixable: number
}

export interface WorkloadVuln {
  namespace: string
  kind: string
  name: string
  images: ImageVuln[]
  counts: VulnCounts
  fixable: number
  scan: 'full' | 'partial' | 'none'
  scannedAt?: string
  stale: boolean
  exposed: boolean
}

export interface VulnOverview {
  status: 'ok' | 'not-installed' | 'forbidden' | 'error'
  message?: string
  workloads: WorkloadVuln[]
  /** Every report in the cluster, and when the newest was written. */
  reports: number
  lastScanAt?: string
}

export interface Vulnerability {
  id: string
  severity: string
  package: string
  installedVersion: string
  fixedVersion: string
  title: string
  link: string
  container: string
  image: string
}

export interface VulnDetail {
  findings: Vulnerability[]
  /** Containers whose report could not be read just now. */
  unavailable: string[]
}

export const vulnApi = {
  // refresh asks the server past its cache, for the Refresh button.
  overview: (refresh = false): Promise<VulnOverview> =>
    api.get('/vulnerabilities', { params: refresh ? { refresh: 1 } : undefined }).then((r) => r.data),
  // The workloads with a finding whose ID holds the text, as "namespace/kind/name".
  match: (id: string): Promise<string[]> =>
    api.get('/vulnerabilities/match', { params: { id } }).then((r) => r.data.workloads),
  detail: (namespace: string, kind: string, name: string): Promise<VulnDetail> =>
    api.get(`/vulnerabilities/${encodeURIComponent(namespace)}/${encodeURIComponent(kind)}/${encodeURIComponent(name)}`)
      .then((r) => r.data),
}

// ── Registry scanning ───────────────────────────────────────────────────────

export type RegistryType = 'docker' | 'harbor' | 'quay'

/** What the form edits. The password is write-only: it is never sent back. */
export interface RegistryInput {
  id?: string
  name: string
  type: RegistryType
  url: string
  username: string
  password: string
  /** "repository[:tag]" with * as a wildcard. */
  filters: string[]
  intervalDays: number
  skipTLSVerify: boolean
  /** PEM of the CA that signed the registry's certificate; empty for a public one. */
  caCert: string
}

export interface RegistryRun {
  running: boolean
  startedAt?: string
  finishedAt?: string
  total: number
  done: number
  /** Images the filters cover; more than total when the run was capped. */
  matched: number
  /** Why the registry could not be listed. */
  error?: string
}

export interface Registry extends Omit<RegistryInput, 'password'> {
  id: string
  hasPassword: boolean
  run: RegistryRun
  images: number
  failed: number
  counts: VulnCounts
  maxImages: number
}

export interface RegistryImage {
  image: string
  /** False, with error set, when the scan failed. */
  scanned: boolean
  counts: VulnCounts
  fixable: number
  scannedAt?: string
  error?: string
}

export interface RegistryFinding {
  id: string
  severity: string
  package: string
  installedVersion: string
  fixedVersion: string
  title: string
  link: string
}

export const registryApi = {
  list: (): Promise<Registry[]> => api.get('/registries').then((r) => r.data ?? []),
  create: (c: RegistryInput): Promise<Registry> => api.post('/registries', c).then((r) => r.data),
  update: (id: string, c: RegistryInput): Promise<Registry> => api.put(`/registries/${id}`, c).then((r) => r.data),
  delete: (id: string): Promise<void> => api.delete(`/registries/${id}`),
  scan: (id: string): Promise<void> => api.post(`/registries/${id}/scan`),
  // Lists the registry, which can take a while on a large one.
  test: (c: RegistryInput): Promise<{ matched: number; maxImages: number; sample: string[] }> =>
    api.post('/registries/test', c, { timeout: 95_000 }).then((r) => r.data),
  images: (id: string): Promise<{ registry: Registry; images: RegistryImage[] }> =>
    api.get(`/registries/${id}/images`).then((r) => r.data),
  findings: (id: string, image: string): Promise<RegistryFinding[]> =>
    api.get(`/registries/${id}/findings`, { params: { image } }).then((r) => r.data.findings ?? []),
}
