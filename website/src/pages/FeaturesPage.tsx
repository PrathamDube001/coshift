import type { JSX } from 'react'
import Nav from '../components/Nav'
import FeaturesHero from '../components/FeaturesHero'
import FeatureCards from '../components/FeatureCards'
import FeaturesCta from '../components/FeaturesCta'

/** Kimiko Features page. Composition only; all copy lives in `data/features.ts`. */
export default function FeaturesPage(): JSX.Element {
  return (
    <div id="top" className="min-h-screen bg-ink">
      <Nav />
      <main>
        <FeaturesHero />
        <FeatureCards />
        <FeaturesCta />
      </main>
    </div>
  )
}
