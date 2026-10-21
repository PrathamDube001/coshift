import type { JSX } from 'react'
import CodePanel from './CodePanel'
import Container from './Container'
import { FEATURES } from '../data/features'
import type { FeatureItem } from '../lib/types'

function Card({ feature }: { feature: FeatureItem }): JSX.Element {
  return (
    <li className="flex flex-col rounded-xl border border-hairline px-[25px] pt-[22px] pb-[22px]">
      <div className="flex items-center gap-[13px]">
        <feature.icon className="h-6 w-6 shrink-0 text-brand" />
        <h3 className="text-[18px] leading-6 font-bold text-white">
          {feature.title}
        </h3>
      </div>

      <p className="mt-[9px] max-w-[600px] text-[14px] leading-[22px] text-muted">
        {feature.body}
      </p>

      {feature.panel ? (
        <div className="mt-auto pt-[14px]">
          <CodePanel panel={feature.panel} />
        </div>
      ) : null}
    </li>
  )
}

/**
 * Capability grid.
 *
 * The three rows mirror the reference's proportions: three cards at
 * 417/417/430 px, then two cards at 640 px each across the 1296 px content
 * width. The sixth capability closes the grid as a full-width card; it has no
 * illustration because the reference does not define one, and the page must
 * not invent test output.
 */
export default function FeatureCards(): JSX.Element {
  const rowOne = FEATURES.slice(0, 3)
  const rowTwo = FEATURES.slice(3, 5)
  const rowThree = FEATURES.slice(5)

  return (
    <section id="capabilities" aria-labelledby="capabilities-heading" className="mt-[27px]">
      <Container>
        <h2 id="capabilities-heading" className="sr-only">
          Capabilities
        </h2>

        <div className="flex flex-col gap-4">
          <ul className="grid grid-cols-1 gap-4 lg:grid-cols-[417fr_417fr_430fr]">
            {rowOne.map((feature) => (
              <Card key={feature.id} feature={feature} />
            ))}
          </ul>

          <ul className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {rowTwo.map((feature) => (
              <Card key={feature.id} feature={feature} />
            ))}
          </ul>

          <ul className="grid grid-cols-1 gap-4">
            {rowThree.map((feature) => (
              <Card key={feature.id} feature={feature} />
            ))}
          </ul>
        </div>
      </Container>
    </section>
  )
}
