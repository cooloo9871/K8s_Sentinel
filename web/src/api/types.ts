export interface ProcessRule {
  binaries: string[]
}

export interface FileRule {
  paths: string[]
  exceptBinaries?: string[]              // binaries exempted from this rule (matchBinaries: NotIn)
  permission?: 'all' | 'read' | 'write' // default 'all'; 'read'=MAY_READ=4, 'write'=MAY_WRITE=2
}

// Network access control lives in CiliumNetworkPolicy, not here: CNP selects by
// identity so it cannot be bypassed by connecting straight to a backend pod IP,
// it covers ingress as well as egress, and it drops packets rather than killing
// the process. TracingPolicy keeps what only it can do — process and file rules
// with full process context. IP/port rules remain expressible via the YAML
// editor and the process-aware template for cases that need process context.
export interface PolicyFormInput {
  name: string
  namespace?: string
  podSelector?: Record<string, string>
  /** Container names the policy applies to. None is every container. */
  containers?: string[]
  processMode?: 'whitelist' | 'blacklist'  // whitelist = NotPostfix (default), blacklist = Postfix
  process?: ProcessRule[]
  fileMode?: 'whitelist' | 'blacklist'     // whitelist = NotPrefix, blacklist = Prefix (default)
  file?: FileRule[]
}

export interface PolicyRecord {
  name: string
  namespace?: string
  scope: 'cluster' | 'namespaced'
  mode: 'Monitoring' | 'Protect' | 'Mixed'
  unconditional?: boolean
  /** Why Tetragon is not applying the policy, when it failed to load it. */
  inactive?: string
  /** Whether Tetragon loaded it is not known yet. Shown as nothing. */
  pending?: boolean
  /** A change under way: the mode it is going to, and on how many nodes it is. */
  change?: { mode?: string; loaded: number; of: number }
  /** Why the last change was not made. */
  notChanged?: string
  // That change can be made without a temporary policy.
  canApply?: boolean
  /** What that writes: whose change it is, and the fields. */
  offer?: { by?: string; changes: { path: string; before?: string; after?: string }[]; more?: number }
  resourceVersion?: string
  /** The workload ("Kind/name") an image lock was made for. */
  imageLock?: string
  ownLog?: boolean
  /** How many pods it selects now. Absent when that could not be read. */
  pods?: number
  /** Workloads it selected and no longer selects all the running pods of. */
  lost?: LostWorkload[]
  /** Workloads it keeps a new version of from starting. */
  blocks?: BlockedWorkload[]
  createdBy: string
  createdAt: string
  rawYaml: string
}

/** A workload a policy no longer selects all the running pods of. */
export interface LostWorkload {
  kind: string
  name: string
  namespace: string
  notSelected: number
  of: number
  since?: string
}

/** One such with its policy: what stands now. */
export interface ProtectionLost extends LostWorkload {
  policy: string
  policyNamespace?: string
}

/** What a Protection lost event says beyond what every security event has. */
export interface LostDetail {
  kind?: string
  name?: string
  policyNamespace?: string
  mode: string
  notSelected: number
  of: number
  selector?: string
  podLabels?: string
  containers?: string[]
  since: string
  policyGone?: boolean
  /** Of a policy that lost several workloads at once: how many, and the first of them. */
  count?: number
  workloads?: LostWorkload[]
}

/** A workload a policy blocks the rollout of. */
export interface BlockedWorkload {
  kind: string
  name: string
  namespace: string
}

/** What a Rollout blocked event says beyond what every security event has. */
export interface RolloutDetail {
  kind: string
  name: string
  policyNamespace?: string
  mode: string
  version: string
  oldImage?: string
  newImage?: string
  stopped: { name: string; count: number }[]
  restarting: number
  serving: number
  since: string
}

/** A rollout that is blocked now, with its policy. */
export interface RolloutBlocked extends RolloutDetail {
  policy: string
  namespace: string
}

export interface TetragonEvent {
  type: 'exec' | 'exit' | 'kprobe'
  time: string
  nodeName: string
  namespace: string
  pod: string
  container: string
  binary: string
  arguments: string
  parentBin: string
  action: 'monitor' | 'kill' | ''
  policyName: string
  function: string
  filePath: string     // file path from file kprobes
  fileOp: string       // "read" | "write" | "mmap-read" | "mmap-write" | "truncate"
  netDest: string      // network destination "addr:port" from tcp_connect kprobe
  netSrc: string       // network source "addr:port" from tcp_connect kprobe
  processUid?: number  // effective UID of the process (undefined = unknown)
}

export interface CreatePolicyPayload {
  source: 'form' | 'yaml'
  form?: PolicyFormInput
  action?: string
  rawYaml?: string
  /** The version the editor read the policy at: an edit of an older one is refused. */
  resourceVersion?: string
}
