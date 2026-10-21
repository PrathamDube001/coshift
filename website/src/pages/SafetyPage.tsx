import type { JSX } from 'react'
import Nav from '../components/Nav'
import SafetyHero from '../components/SafetyHero'
import HazardTypes from '../components/HazardTypes'
import SafetyPipeline from '../components/SafetyPipeline'
import FailClosed from '../components/FailClosed'
import SafetyTagline from '../components/SafetyTagline'

/** Kimiko Safety page. Composition only; all copy lives in `data/safety.ts`. */
export default function SafetyPage(): JSX.Element {
  return (
    <div id="top" className="min-h-screen bg-ink">
      <Nav />
      <main>
        <SafetyHero />
        <HazardTypes />
        <SafetyPipeline />
        <FailClosed />
        <SafetyTagline />
      </main>
    </div>
  )
}
