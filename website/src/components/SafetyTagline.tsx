import type { JSX } from 'react'
import Container from './Container'
import { SAFETY_CLOSING_LEAD, SAFETY_CLOSING_NOTE, SAFETY_CLOSING_TRAIL } from '../data/safety'

/**
 * Closing statement.
 *
 * The reference ends with the tagline alone. The equivalence disclaimer is kept
 * from the Features page because "safe by construction" is a positioning line,
 * not a proof claim; the small line below keeps the distinction explicit.
 */
export default function SafetyTagline(): JSX.Element {
  return (
    <section className="pt-[27px] pb-[40px]" aria-labelledby="safety-closing">
      <Container className="text-center">
        <h2
          id="safety-closing"
          className="text-[19px] leading-[25px] font-bold text-white"
        >
          {SAFETY_CLOSING_LEAD}
          <span className="text-brand">.</span> {SAFETY_CLOSING_TRAIL}
          <span className="text-brand">.</span>
        </h2>
        <p className="mt-[8px] text-[11.5px] leading-[17px] text-muted">
          {SAFETY_CLOSING_NOTE}
        </p>
      </Container>
    </section>
  )
}
