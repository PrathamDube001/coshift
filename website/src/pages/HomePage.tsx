import type { JSX } from 'react'
import Nav from '../components/Nav'
import Hero from '../components/Hero'
import Features from '../components/Features'
import SafetyCta from '../components/SafetyCta'

/** Kimiko Home page. Composition only; all copy lives in `data/home.ts`. */
export default function HomePage(): JSX.Element {
  return (
    <div id="top" className="min-h-screen bg-ink">
      <Nav />
      <main>
        <Hero />
        <Features />
        <SafetyCta />
      </main>
    </div>
  )
}
