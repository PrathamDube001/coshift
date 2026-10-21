import type { JSX, ReactNode } from 'react'
import { cn } from '../lib/cn'

interface ButtonProps {
  href: string
  children: ReactNode
  variant?: 'primary' | 'outline'
  size?: 'sm' | 'lg'
  className?: string
}

const VARIANTS: Record<'primary' | 'outline', string> = {
  // Ink on purple: both approved references set the label in black. It also
  // clears AA contrast on the brand purple, where white does not.
  primary: 'bg-brand text-ink hover:bg-brand/90',
  outline:
    'border border-hairline-strong text-white hover:border-white/40 hover:bg-white/5',
}

/** Sizes measured from the design reference. */
const SIZES: Record<'sm' | 'lg', string> = {
  sm: 'h-11 rounded-[10px] px-[23px] text-[16px] font-semibold',
  lg: 'h-[52px] rounded-[10px] px-[30px] text-[16px] font-bold',
}

/** Link rendered as a button. */
export default function Button({
  href,
  children,
  variant = 'primary',
  size = 'lg',
  className,
}: ButtonProps): JSX.Element {
  return (
    <a
      href={href}
      className={cn(
        'inline-flex shrink-0 items-center justify-center whitespace-nowrap transition-colors duration-200',
        VARIANTS[variant],
        SIZES[size],
        className,
      )}
    >
      {children}
    </a>
  )
}
