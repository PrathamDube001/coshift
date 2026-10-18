import type { JSX } from 'react'
import Nav from './components/Nav'
import Hero from './components/Hero'
import Features from './components/Features'
import SafetyCta from './components/SafetyCta'

/** Kimiko Home page. */
export default function App(): JSX.Element {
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
