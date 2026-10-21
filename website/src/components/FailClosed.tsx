import type { JSX } from 'react'
import { TriangleAlert } from 'lucide-react'
import Container from './Container'
import {
  FAIL_CLOSED_BODY,
  FAIL_CLOSED_TITLE,
  FAIL_CLOSED_WARNING_ACTION,
  FAIL_CLOSED_WARNING_BODY,
  FAIL_CLOSED_WARNING_CAPTION,
  FAIL_CLOSED_WARNING_TITLE,
} from '../data/safety'

/**
 * Fail-closed panel.
 *
 * The warning window is an illustration of the rejection message, not a live
 * status from the CLI, and its caption says so. The "View details" pill is
 * therefore a decorative span, not a link: there is no detail view to open.
 */
export default function FailClosed(): JSX.Element {
  return (
    <section className="mt-[30px]" aria-labelledby="fail-closed-title">
      <Container>
        <div className="rounded-[10px] border border-[#3a2270] bg-[#010004] px-5 py-[13px] lg:flex lg:items-center lg:justify-between lg:gap-10 lg:px-[20px]">
          <div className="flex gap-3 lg:max-w-[440px]">
            <span
              aria-hidden="true"
              className="mt-[4px] h-[27px] w-[3px] shrink-0 rounded-full bg-brand shadow-[0_0_10px_rgba(168,85,247,0.7)]"
            />
            <div>
              <h2
                id="fail-closed-title"
                className="text-[22px] leading-[27px] font-bold tracking-[-0.01em] text-white"
              >
                {FAIL_CLOSED_TITLE}
              </h2>
              <p className="mt-[9px] text-[14px] leading-[19px] text-muted">
                {FAIL_CLOSED_BODY}
              </p>
            </div>
          </div>

          <figure className="mt-6 w-full lg:mt-0 lg:w-[750px] lg:max-w-[750px] lg:shrink-0">
            <div className="rounded-[10px] bg-gradient-to-r from-brand/45 via-brand/20 to-rose-500/40 p-px">
              <div className="flex items-center gap-[20px] rounded-[9px] bg-[#050209] px-5 py-[12px] sm:px-[24px]">
                <TriangleAlert
                  className="h-[30px] w-[30px] shrink-0 text-rose-500 drop-shadow-[0_0_10px_rgba(244,63,94,0.55)]"
                  strokeWidth={1.5}
                  aria-hidden="true"
                />

                <div className="min-w-0 flex-1">
                  <p className="text-[14px] leading-[18px] font-semibold text-rose-400">
                    {FAIL_CLOSED_WARNING_TITLE}
                  </p>
                  <p className="mt-[6px] text-[12.5px] leading-[18px] text-muted">
                    {FAIL_CLOSED_WARNING_BODY[0]}
                    <br />
                    {FAIL_CLOSED_WARNING_BODY[1]}
                  </p>
                </div>

                <span
                  aria-hidden="true"
                  className="hidden shrink-0 items-center gap-1 rounded-full border border-brand/60 px-[14px] py-[7px] text-[11px] leading-[15px] text-white sm:inline-flex"
                >
                  {FAIL_CLOSED_WARNING_ACTION}
                  <span className="text-brand">→</span>
                </span>
              </div>
            </div>

            <figcaption className="mt-[4px] text-right text-[11px] leading-[15px] text-muted/80 italic">
              {FAIL_CLOSED_WARNING_CAPTION}
            </figcaption>
          </figure>
        </div>
      </Container>
    </section>
  )
}
