import { Badge } from '@/components/ui/badge'
import { formatCount, formatTWTime } from '../utils/time'

// Whether what was sent on to a destination got there, since Sentinel started.
export interface DeliveryStatus {
  failed?: number
  lastFailedAt?: string
  lastError?: string
  lastDeliveredAt?: string
}

// Messages that did not reach their destination. Red while the last one sent
// failed too; amber once one has got through since.
export function DeliveryBadge({ delivery }: { delivery?: DeliveryStatus }) {
  if (!delivery?.failed) return null
  const failing = !delivery.lastDeliveredAt || (delivery.lastFailedAt ?? '') >= delivery.lastDeliveredAt
  const title = [delivery.lastError, delivery.lastFailedAt && formatTWTime(delivery.lastFailedAt)].filter(Boolean).join(' · ')
  return (
    <Badge
      variant={failing ? 'destructive' : 'outline'}
      className={failing ? 'text-[10px]' : 'text-[10px] border-amber-500/40 text-amber-700'}
      title={title}
    >
      {formatCount(delivery.failed)} not delivered
    </Badge>
  )
}
