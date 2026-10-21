import { useId } from 'react'
import type { JSX } from 'react'
import { cn } from '../lib/cn'

/**
 * Hero illustration: a neon shield inside a wireframe hexagon.
 *
 * Hand-built SVG rather than a bitmap so it stays sharp at any size and no
 * asset needs to ship. It is purely decorative: the hero copy carries the
 * meaning, and the element is hidden from assistive technology.
 *
 * The viewBox is 700 x 400 with the hexagon centred at (350, 200). All gradients
 * and filters use `useId` so two instances (desktop and mobile) cannot collide.
 */
export default function ShieldVisual({
  className,
}: {
  className?: string
}): JSX.Element {
  const rawId = useId()
  const uid = `shield-${rawId.replace(/[^a-zA-Z0-9_-]/g, '')}`

  const hex = '350,92 444,146 444,254 350,308 256,254 256,146'

  return (
    <svg
      viewBox="0 0 700 400"
      className={cn('h-auto w-full', className)}
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        <radialGradient id={`${uid}-halo`} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#a855f7" stopOpacity="0.24" />
          <stop offset="38%" stopColor="#7c3aed" stopOpacity="0.14" />
          <stop offset="68%" stopColor="#4c1d95" stopOpacity="0.06" />
          <stop offset="100%" stopColor="#000000" stopOpacity="0" />
        </radialGradient>
        <radialGradient id={`${uid}-core`} cx="50%" cy="52%" r="50%">
          <stop offset="0%" stopColor="#c084fc" stopOpacity="0.12" />
          <stop offset="55%" stopColor="#7c3aed" stopOpacity="0.06" />
          <stop offset="100%" stopColor="#000000" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={`${uid}-neon`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#f5d0fe" />
          <stop offset="32%" stopColor="#e879f9" />
          <stop offset="68%" stopColor="#a855f7" />
          <stop offset="100%" stopColor="#c084fc" />
        </linearGradient>
        <linearGradient id={`${uid}-rim`} x1="0" y1="0" x2="0.4" y2="1">
          <stop offset="0%" stopColor="#f0abfc" />
          <stop offset="45%" stopColor="#c084fc" />
          <stop offset="100%" stopColor="#9333ea" />
        </linearGradient>
        <linearGradient id={`${uid}-body`} x1="0" y1="0" x2="0.55" y2="1">
          <stop offset="0%" stopColor="#8b5cf6" />
          <stop offset="55%" stopColor="#7c3aed" />
          <stop offset="100%" stopColor="#5b21b6" />
        </linearGradient>
        <radialGradient id={`${uid}-sheen`} cx="35%" cy="28%" r="65%">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.3" />
          <stop offset="55%" stopColor="#ffffff" stopOpacity="0.04" />
          <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
        </radialGradient>
        <filter id={`${uid}-blur`} x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="6" />
        </filter>
        <filter id={`${uid}-soft`} x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="3" />
        </filter>
        <filter id={`${uid}-star`} x="-80%" y="-80%" width="260%" height="260%">
          <feGaussianBlur stdDeviation="2.5" result="glow" />
          <feMerge>
            <feMergeNode in="glow" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      {/* Ambient purple light. */}
      <ellipse cx="350" cy="200" rx="330" ry="230" fill={`url(#${uid}-halo)`} />
      <ellipse cx="350" cy="205" rx="185" ry="165" fill={`url(#${uid}-core)`} />

      {/* Circuit-board line work. */}
      <g
        fill="none"
        stroke="#7c3aed"
        strokeWidth="1"
        strokeLinecap="square"
        opacity="0.34"
      >
        <polygon points="350,8 532,113 532,287 350,392 168,287 168,113" opacity="0.4" />
        <polygon points="350,26 511,119 511,281 350,374 189,281 189,119" opacity="0.3" />
        <polygon points="350,116 434,164 434,236 350,284 266,236 266,164" opacity="0.32" />
        <path d="M64 78 H196 L236 101 M604 74 H512 L472 97" opacity="0.7" />
        <path d="M48 300 H150 L190 323 M650 306 H548 L508 329" opacity="0.65" />
        <path d="M92 190 H186 M612 200 H506" opacity="0.55" />
        <path d="M120 60 V142 L156 163 V214 M580 58 V140 L544 161 V212" opacity="0.6" />
        <path d="M76 250 V316 H128 M624 252 V318 H572" opacity="0.55" />
        <path d="M236 66 L198 88 V150 M464 66 L502 88 V150" opacity="0.5" />
        <path d="M236 334 L198 312 V252 M464 334 L502 312 V252" opacity="0.5" />
      </g>

      <g fill="#a855f7" opacity="0.5">
        <circle cx="196" cy="78" r="2" />
        <circle cx="512" cy="74" r="2" />
        <circle cx="150" cy="300" r="2" />
        <circle cx="548" cy="306" r="2" />
        <circle cx="186" cy="190" r="1.6" />
        <circle cx="506" cy="200" r="1.6" />
        <circle cx="120" cy="60" r="1.6" />
        <circle cx="580" cy="58" r="1.6" />
        <circle cx="128" cy="316" r="1.6" />
        <circle cx="572" cy="318" r="1.6" />
      </g>

      {/* Hexagon: blurred stroke for the neon bloom, then the crisp stroke. */}
      <polygon
        points={hex}
        fill="none"
        stroke={`url(#${uid}-neon)`}
        strokeWidth="7"
        strokeLinejoin="round"
        opacity="0.62"
        filter={`url(#${uid}-blur)`}
      />
      <polygon
        points={hex}
        fill="none"
        stroke={`url(#${uid}-neon)`}
        strokeWidth="2.2"
        strokeLinejoin="round"
        filter={`url(#${uid}-soft)`}
      />
      <polygon
        points={hex}
        fill="none"
        stroke="#f5d0fe"
        strokeWidth="0.9"
        strokeLinejoin="round"
        opacity="0.7"
      />

      {/* Inner hexagon, a dim echo. */}
      <polygon
        points="350,106 431,153 431,247 350,294 269,247 269,153"
        fill="none"
        stroke="#a855f7"
        strokeWidth="1"
        opacity="0.28"
      />

      {/* Shield. Grouped and scaled so it sits at ~40% of the hexagon width,
          matching the reference proportions. */}
      <g transform="translate(350 214) scale(0.72) translate(-350 -205)">
        <path
          d="M350 140 C 372 150, 396 154, 410 157 L 410 204 C 410 242, 386 268, 350 284 C 314 268, 290 242, 290 204 L 290 157 C 304 154, 328 150, 350 140 Z"
          fill={`url(#${uid}-rim)`}
        />
        <g transform="translate(350 205) scale(0.87) translate(-350 -205)">
          <path
            d="M350 140 C 372 150, 396 154, 410 157 L 410 204 C 410 242, 386 268, 350 284 C 314 268, 290 242, 290 204 L 290 157 C 304 154, 328 150, 350 140 Z"
            fill={`url(#${uid}-body)`}
          />
          <path
            d="M350 140 C 372 150, 396 154, 410 157 L 410 204 C 410 242, 386 268, 350 284 C 314 268, 290 242, 290 204 L 290 157 C 304 154, 328 150, 350 140 Z"
            fill={`url(#${uid}-sheen)`}
          />
        </g>
        <path
          d="M350 168 Q 353 196, 368 200 Q 353 204, 350 232 Q 347 204, 332 200 Q 347 196, 350 168 Z"
          fill="#ffffff"
          filter={`url(#${uid}-star)`}
        />
      </g>
    </svg>
  )
}
