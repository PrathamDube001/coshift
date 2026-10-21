import type { JSX } from 'react'
import Button from './Button'
import Container from './Container'
import { FEATURES_CTA_BODY, FEATURES_CTA_HEADING } from '../data/features'
import { PRIMARY_CTA, SAFETY_APPROACH } from '../data/home'

/**
 * Closing panel.
 *
 * The body repeats both standing disclaimers from the design: the examples on
 * this page are illustrations, and passing checks is not a proof of
 * equivalence. Change the copy only together with that meaning.
 */
export default function FeaturesCta(): JSX.Element {
  return (
    <section className="pb-[37px]">
      <Container>
        <div className="mt-[37px] flex flex-col gap-6 rounded-2xl border border-brand/45 bg-brand/[0.06] px-[32px] pt-[15px] pb-[18px] lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-[25px] leading-[30px] font-bold tracking-[-0.01em] text-white">
              {FEATURES_CTA_HEADING}
            </h2>
            <p className="mt-[7px] text-[14px] leading-[21px] text-muted">
              {FEATURES_CTA_BODY}
            </p>
          </div>

          <div className="flex flex-wrap gap-4">
            <Button href={PRIMARY_CTA} variant="primary">
              Get Started
            </Button>
            <Button href={SAFETY_APPROACH} variant="outline">
              See the safety approach
            </Button>
          </div>
        </div>
      </Container>
    </section>
  )
}
