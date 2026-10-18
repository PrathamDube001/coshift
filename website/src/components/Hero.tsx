import type { JSX } from 'react'
import Button from './Button'
import CodePreview from './CodePreview'
import Container from './Container'
import {
  HERO_LEAD,
  HERO_NOTE,
  HERO_TITLE_LEAD,
  HERO_TITLE_TRAIL,
  PRIMARY_CTA,
  SEE_EXAMPLES,
} from '../data/home'

/** Two-column hero: message on the left, worked example on the right. */
export default function Hero(): JSX.Element {
  return (
    <section className="pt-[61px] pb-[17px]">
      <Container>
        <div className="grid grid-cols-1 items-start gap-12 lg:grid-cols-[minmax(0,1fr)_minmax(0,680px)] lg:gap-[76px]">
          <div className="min-w-0">
            <h1 className="mt-[6px] text-[42px] leading-[1.11] font-bold sm:text-[54px] lg:text-[70px]">
              <span className="block text-white">{HERO_TITLE_LEAD}</span>
              <span className="block text-brand">{HERO_TITLE_TRAIL}</span>
            </h1>

            <p className="mt-[31px] max-w-[505px] text-[18.5px] leading-[31px] text-muted">
              {HERO_LEAD}
            </p>

            <div className="mt-[37px] flex flex-wrap gap-4">
              <Button href={PRIMARY_CTA}>Get Started</Button>
              <Button href={SEE_EXAMPLES} variant="outline">
                See examples
              </Button>
            </div>

            <p className="mt-[28px] flex items-center gap-3.5 text-[13px] text-muted">
              <span
                aria-hidden="true"
                className="h-[7px] w-[7px] shrink-0 rounded-full bg-brand"
              />
              {HERO_NOTE}
            </p>
          </div>

          <CodePreview />
        </div>
      </Container>
    </section>
  )
}
