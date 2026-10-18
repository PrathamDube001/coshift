import type { JSX, ReactNode } from 'react'
import { cn } from '../lib/cn'

interface ContainerProps {
  children: ReactNode
  className?: string
}

/**
 * Shared page gutter. At 1440px this yields the 72px side gutters and 1296px
 * content width the design reference uses.
 */
export default function Container({
  children,
  className,
}: ContainerProps): JSX.Element {
  return (
    <div
      className={cn(
        'mx-auto w-full max-w-[1440px] px-6 sm:px-10 lg:px-[72px]',
        className,
      )}
    >
      {children}
    </div>
  )
}
