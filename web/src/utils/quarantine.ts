import type { QuarantinedPod } from '../api/client'

export type QuarantineState = NonNullable<QuarantinedPod['state']>

// What the Status column says. Nothing where the server could not read it.
export const quarantineStateLabel: Record<QuarantineState, string> = {
  isolating: 'Isolating',
  isolated: 'Isolated',
  stalled: 'Not isolated',
}

// A pod whose quarantine is not in force can still use the network.
export const stillOnNetwork = (state?: string) => state === 'isolating' || state === 'stalled'

// The line under the Dashboard card's heading.
export function quarantineSummary(pods: Pick<QuarantinedPod, 'state'>[]): string {
  if (pods.length === 0) return 'No pods are contained'
  const n = (count: number) => `${count} pod${count !== 1 ? 's' : ''}`
  const open = pods.filter(p => stillOnNetwork(p.state)).length
  if (open === 0) return `${n(pods.length)} cut off from the network`
  return `${n(pods.length)} quarantined, ${open} still on the network`
}

// Said above the list for a quarantine Cilium has not applied after a minute.
export function stalledMessage(p: Pick<QuarantinedPod, 'namespace' | 'pod' | 'node'>): string {
  return `${p.namespace}/${p.pod} is still on the network: Cilium has not applied the quarantine. `
    + `Check the Cilium agent${p.node ? ` on ${p.node}` : ''}. A pod on the host network cannot be quarantined.`
}
