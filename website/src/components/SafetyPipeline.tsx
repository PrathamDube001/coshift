import type { JSX } from 'react'
import { ArrowRight } from 'lucide-react'
import Container from './Container'
import { cn } from '../lib/cn'
import {
  SAFETY_PIPELINE,
  SAFETY_PIPELINE_INTRO,
  SAFETY_PIPELINE_NOTE,
  SAFETY_PIPELINE_TITLE,
} from '../data/safety'

/**
 * Five-stage pipeline.
 *
 * The reference highlights Check, so that card is the only one with a stronger
 * border and glow. Each stage after the first carries a decorative arrow in the
 * gap; the list itself stays a clean ordered list for assistive technology.
 */
export default function SafetyPipeline(): JSX.Element {
  return (
    <section className="mt-[16px]" aria-labelledby="pipeline-title">
      <Container>
        <h2
          id="pipeline-title"
          className="text-[20px] leading-[26px] font-bold tracking-[-0.01em] text-white"
        >
          {SAFETY_PIPELINE_TITLE}
        </h2>
        <p className="mt-[2px] text-[14px] leading-[19px] text-muted">
          {SAFETY_PIPELINE_INTRO}
        </p>

        <ol className="mt-[6px] grid grid-cols-1 gap-3 lg:grid-cols-5 lg:gap-[27px]">
          {SAFETY_PIPELINE.map((stage, index) => {
            const Icon = stage.icon
            const isCheck = stage.id === 'check'

            return (
              <li
                key={stage.id}
                className={cn(
                  'relative flex items-start gap-[17px] rounded-[10px] border bg-[#020106] px-[17px] py-[15px]',
                  isCheck
                    ? 'border-brand/55 shadow-[0_0_24px_-6px_rgba(168,85,247,0.55)]'
                    : 'border-[#0b2a4d]',
                )}
              >
                {index < SAFETY_PIPELINE.length - 1 ? (
                  <span
                    aria-hidden="true"
                    className="absolute top-1/2 -right-[22px] hidden -translate-y-1/2 lg:block"
                  >
                    <ArrowRight
                      className="h-[15px] w-[15px] text-brand"
                      strokeWidth={1.5}
                    />
                  </span>
                ) : null}

                <span
                  aria-hidden="true"
                  className="flex h-12 w-12 shrink-0 items-center justify-center rounded-full border border-brand/70 text-brand shadow-[0_0_18px_-3px_rgba(168,85,247,0.55)]"
                >
                  <Icon className="h-[22px] w-[22px]" strokeWidth={1.4} />
                </span>

                <div className="min-w-0 pt-[6px]">
                  <h3 className="text-[14px] leading-[18px] font-bold text-white">
                    {stage.title}
                  </h3>
                  <p className="mt-[7px] text-[12px] leading-[17px] text-muted">
                    {stage.description}
                  </p>
                </div>
              </li>
            )
          })}
        </ol>

        <p className="mt-[13px] text-[12px] leading-[18px] text-muted">
          {SAFETY_PIPELINE_NOTE}
        </p>
      </Container>
    </section>
  )
}
