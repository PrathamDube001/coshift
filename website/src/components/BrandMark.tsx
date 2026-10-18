import type { JSX } from 'react'
import { cn } from '../lib/cn'

/**
 * The nav mark: a 30 px square outlined in brand purple with a solid purple
 * diamond centred inside it, matching the geometry of the approved reference
 * (2 px border at full opacity, ~12 px diamond).
 */
export default function BrandMark({
  className,
}: {
  className?: string
}): JSX.Element {
  return (
    <span
      className={cn(
        'inline-flex h-[30px] w-[30px] shrink-0 items-center justify-center rounded-lg border-2 border-brand',
        className,
      )}
    >
      <svg
        viewBox="0 0 24 24"
        aria-hidden="true"
        className="h-3 w-3 text-brand"
        fill="currentColor"
      >
        <rect
          x="3.5"
          y="3.5"
          width="17"
          height="17"
          rx="2.5"
          transform="rotate(45 12 12)"
        />
      </svg>
    </span>
  )
}
