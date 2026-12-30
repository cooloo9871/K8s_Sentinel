import type { PolicyOwner } from '../api/types'

/** What is said before a policy with an owner is changed here. */
export function ownerSays(o: PolicyOwner): string {
  return `${o.tool} ${o.kind} ${o.name} owns this policy and will put its own version back.`
}
