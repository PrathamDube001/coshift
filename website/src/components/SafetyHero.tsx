import type { JSX } from 'react'
import Container from './Container'
import ShieldVisual from './ShieldVisual'
import {
  SAFETY_EYEBROW,
  SAFETY_LEAD,
  SAFETY_TITLE_LEAD,
  SAFETY_TITLE_TRAIL,
} from '../data/safety'

/** Decorative full stop: a brand-purple disc that sits on the baseline. */
function Stop(): JSX.Element {
  return (
    <span
      aria-hidden="true"
      className="ml-[0.13em] inline-block h-[0.37em] w-[0.37em] rounded-full bg-brand align-baseline"
    />
  )
}

/**
 * One headline line. Only the final word and the dot are kept together, so a
 * narrow viewport can wrap the rest of the line without orphaning the dot.
 */
function TitleLine({ text }: { text: string }): JSX.Element {
  const cut = text.lastIndexOf(' ')

  return (
    <span className="block">
      {text.slice(0, cut + 1)}
      <span className="whitespace-nowrap">
        {text.slice(cut + 1)}
        <Stop />
      </span>
    </span>
  )
}

/**
 * Safety page opener.
 *
 * The reference places the neon shield against the right edge of the viewport,
 * outside the text column, so the illustration is absolutely positioned and
 * clipped horizontally. It stays in flow below `lg`, where the two columns no
 * longer fit side by side.
 */
export default function SafetyHero(): JSX.Element {
  return (
    <section className="relative overflow-x-clip pt-[43px] pb-[29px] lg:pt-[47px]">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-[-16px] right-0 hidden h-[320px] w-[560px] lg:block xl:top-[-40px] xl:h-[400px] xl:w-[700px]"
      >
        <ShieldVisual />
      </div>

      <Container className="relative">
        <p className="text-[12px] leading-[16px] font-bold tracking-[0.1em] text-brand uppercase">
          {SAFETY_EYEBROW}
        </p>

        <h1 className="mt-[4px] text-[35px] leading-[1.2] font-bold tracking-[-0.02em] text-white sm:text-[44px] lg:text-[46px] xl:text-[50px]">
          <TitleLine text={SAFETY_TITLE_LEAD} />
          <TitleLine text={SAFETY_TITLE_TRAIL} />
        </h1>

        <p className="mt-[12px] max-w-[432px] text-[16px] leading-[25px] text-muted">
          {SAFETY_LEAD}
        </p>

        <div aria-hidden="true" className="mt-10 lg:hidden">
          <div className="mx-auto w-full max-w-[440px]">
            <ShieldVisual />
          </div>
        </div>
      </Container>
    </section>
  )
}
