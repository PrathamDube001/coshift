import type { JSX } from 'react'
import Container from './Container'
import { cn } from '../lib/cn'
import {
  SAFETY_EXTRA_ACTIVE_HAZARDS,
  SAFETY_HAZARD_EYEBROW,
  SAFETY_HAZARD_INTRO,
  SAFETY_HAZARD_SOURCE,
  SAFETY_HAZARDS,
} from '../data/safety'
import type { HazardItem } from '../lib/types'

const ACTIVE_NAMES = SAFETY_HAZARDS.filter(
  (hazard) => hazard.status === 'active',
).map((hazard) => hazard.label)
const PLANNED_NAMES = SAFETY_HAZARDS.filter(
  (hazard) => hazard.status === 'planned',
).map((hazard) => hazard.label)

function HazardCard({ hazard }: { hazard: HazardItem }): JSX.Element {
  const planned = hazard.status === 'planned'
  const Icon = hazard.icon

  return (
    <li
      className={cn(
        'flex gap-[16px] rounded-[10px] px-[13px] py-[13px]',
        planned
          ? 'border border-dashed border-brand/35 bg-[#04060c]'
          : 'border border-[#0b2a4d] bg-[#04060c]',
      )}
    >
      <span
        aria-hidden="true"
        className={cn(
          'flex h-12 w-12 shrink-0 items-center justify-center rounded-[15px] border',
          planned
            ? 'border-brand/40 text-brand/70'
            : 'border-brand/80 text-brand shadow-[0_0_20px_-4px_rgba(168,85,247,0.55)]',
        )}
      >
        <Icon className="h-[22px] w-[22px]" strokeWidth={1.5} />
      </span>

      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <h3 className="font-mono text-[12px] leading-[16px] font-bold text-white">
            {hazard.label}
          </h3>
          {planned ? (
            <span className="rounded-full border border-brand/40 px-[7px] py-[1px] text-[9px] leading-[13px] font-semibold tracking-[0.08em] text-brand uppercase">
              Planned
            </span>
          ) : null}
        </div>

        <p className="mt-[6px] text-[13px] leading-[19px] text-muted">
          {hazard.description}
        </p>
      </div>
    </li>
  )
}

/**
 * Key Hazard Types.
 *
 * Four cards are active checks in `kimiko/safety.py`; the three that follow are
 * labels from the reference with no matching hazard type in the source, so they
 * are dashed, chipped and explained in the ledger. The ledger also names the two
 * active `dict.get()` checks the reference does not draw.
 */
export default function HazardTypes(): JSX.Element {
  return (
    <section aria-labelledby="hazard-types-title" className="relative">
      <Container>
        <div className="rounded-[10px] border border-[#2b1a5c] bg-[#020106] px-4 pt-[10px] pb-[13px] sm:px-[18px]">
          <h2
            id="hazard-types-title"
            className="text-[20px] leading-[26px] font-bold tracking-[-0.01em] text-white"
          >
            {SAFETY_HAZARD_EYEBROW}
          </h2>
          <p className="mt-[4px] text-[14px] leading-[19px] text-muted">
            {SAFETY_HAZARD_INTRO}
          </p>

          <ul className="mt-[8px] grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {SAFETY_HAZARDS.map((hazard) => (
              <HazardCard key={hazard.id} hazard={hazard} />
            ))}
          </ul>

          <div className="mt-[15px] border-t border-white/10 pt-[10px] text-[11px] leading-[17px] text-muted">
            <p>
              <span className="font-semibold text-white">Active today: </span>
              <span className="font-mono text-[10.5px] text-white/85">
                {[...ACTIVE_NAMES, ...SAFETY_EXTRA_ACTIVE_HAZARDS].join(', ')}
              </span>
            </p>
            <p>
              <span className="font-semibold text-white">
                Planned, not implemented:{' '}
              </span>
              <span className="font-mono text-[10.5px] text-white/85">
                {PLANNED_NAMES.join(', ')}
              </span>
              . Hazard names follow{' '}
              <span className="font-mono text-[10.5px] text-white/85">
                {SAFETY_HAZARD_SOURCE}
              </span>
              .
            </p>
          </div>
        </div>
      </Container>
    </section>
  )
}
