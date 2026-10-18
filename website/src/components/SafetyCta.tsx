import type { JSX } from 'react'
import Button from './Button'
import Container from './Container'
import {
  PRIMARY_CTA,
  SAFETY_APPROACH,
  SAFETY_BODY,
  SAFETY_CTA_LABEL,
  SAFETY_HEADING,
} from '../data/home'

/** Closing call to action. The panel is the page's one purple-tinted surface. */
export default function SafetyCta(): JSX.Element {
  return (
    <section id="safety" className="scroll-mt-[76px] pb-[40px]">
      <Container>
        <div className="mt-[37px] flex flex-col gap-6 rounded-2xl border border-brand/45 bg-brand/[0.06] px-8 pt-[19px] pb-[16px] lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-[23px] leading-[30px] font-bold tracking-[-0.01em] text-white">
              {SAFETY_HEADING}
            </h2>
            <p className="mt-1 text-[14px] leading-[21px] text-muted">
              {SAFETY_BODY}
            </p>
          </div>

          <div className="flex flex-wrap gap-4">
            <Button href={PRIMARY_CTA}>Get Started</Button>
            <Button href={SAFETY_APPROACH} variant="outline">
              {SAFETY_CTA_LABEL}
            </Button>
          </div>
        </div>
      </Container>
    </section>
  )
}
