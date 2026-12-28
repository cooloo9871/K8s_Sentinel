const STEPS = ['Workload', 'Rules', 'Preview', 'Policy']

/** Where a policy from traffic is on its way to being applied. */
export function TrafficSteps({ step }: { step: 1 | 2 | 3 | 4 }) {
  return (
    <ol className="mb-5 grid grid-cols-4 gap-1.5">
      {STEPS.map((name, i) => (
        <li key={name} aria-current={i + 1 === step ? 'step' : undefined}
          className={`truncate border-b-2 px-2 pb-2 text-sm ${i + 1 === step
            ? 'border-foreground font-semibold'
            : 'border-border text-muted-foreground'}`}>
          <span className="mr-2 text-xs font-normal text-muted-foreground">{i + 1}</span>
          {name}
        </li>
      ))}
    </ol>
  )
}
