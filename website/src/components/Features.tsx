import type { JSX } from 'react'
import Container from './Container'
import { FEATURES, FEATURES_LABEL } from '../data/home'

/**
 * Five capability cards.
 *
 * A single bordered panel divided by hairlines rather than five separate
 * cards, matching the reference. Cells sit on an opaque background so the
 * container's hairline colour shows through as the 1px dividers.
 */
export default function Features(): JSX.Element {
  return (
    <section id="features" className="scroll-mt-[76px]">
      <Container>
        <h2 className="text-[14px] leading-[20px] text-muted">{FEATURES_LABEL}</h2>

        <ul className="mt-[14px] grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-hairline bg-hairline bg-clip-padding lg:grid-cols-5">
          {FEATURES.map((feature) => (
            <li key={feature.id} className="flex flex-col bg-ink px-6 pt-[23px] pb-6">
              <feature.icon className="h-7 w-7 text-brand" />
              <h3 className="mt-[19px] text-[16px] leading-[21px] font-bold text-white">
                {feature.title}
              </h3>
              <p className="mt-1.5 text-[13px] leading-[21px] text-muted">
                {feature.body}
              </p>
            </li>
          ))}
        </ul>
      </Container>
    </section>
  )
}
