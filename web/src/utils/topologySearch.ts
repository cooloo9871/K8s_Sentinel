// What the search box on the Network Topology finds a pod by: its own name,
// the workload it belongs to, and the Services that select it. A pod's name
// carries its workload's only by convention, and a Service's not at all.

interface SearchableNode {
  pod: string
  label: string
  workload?: { name: string }
  services?: string[]
}

export function matchesSearch(node: SearchableNode, query: string): boolean {
  const q = query.trim().toLowerCase()
  if (!q) return true
  return [node.pod, node.label, node.workload?.name, ...(node.services ?? [])]
    .some(name => name?.toLowerCase().includes(q))
}
