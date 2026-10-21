import type { JSX } from 'react'
import Container from './Container'
import { FEATURES_EYEBROW, FEATURES_LEAD, FEATURES_TITLE } from '../data/features'

/**
 * Page opener: small purple label, one statement on the left, the summary on
 * the right. The two columns are bottom-aligned, which is how the reference
 * lines the last lines up.
 */
export default function FeaturesHero(): JSX.Element {
  return (
    <section className="pt-[43px]">
      <Container>
        <div className="grid grid-cols-1 gap-y-6 lg:grid-cols-[minmax(0,1fr)_419px] lg:items-end lg:gap-x-6">
          <div className="min-w-0">
            <p className="flex items-center gap-3 text-[14px] leading-5 font-bold tracking-[0.02em] text-brand">
              <span
                aria-hidden="true"
                className="h-2 w-2 shrink-0 rounded-full bg-brand"
              />
              {FEATURES_EYEBROW}
            </p>

            <h1 className="mt-[13px] text-[38px] leading-[1.1] font-bold text-white sm:text-[44px] lg:max-w-[820px] lg:text-[46px] lg:leading-[54px]">
              {FEATURES_TITLE}
            </h1>
          </div>

          <p className="max-w-[419px] text-[17px] leading-[28px] text-muted lg:mb-1">
            {FEATURES_LEAD}
          </p>
        </div>
      </Container>
    </section>
  )
}
