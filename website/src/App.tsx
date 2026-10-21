import { useEffect } from 'react'
import type { JSX } from 'react'
import { usePathname } from './lib/router'
import FeaturesPage from './pages/FeaturesPage'
import HomePage from './pages/HomePage'
import SafetyPage from './pages/SafetyPage'

const HOME_TITLE = 'Kimiko - Deterministic Python Refactoring'
const FEATURES_TITLE = 'Features - Kimiko'
const SAFETY_TITLE = 'Safety - Kimiko'

/**
 * Routes.
 *
 * Only three pages exist, so a path match replaces a router dependency. Every
 * nav link is a normal anchor, which the dev server and `vite preview` both
 * serve through the SPA fallback.
 */
export default function App(): JSX.Element {
  const path = usePathname()
  const onFeatures = path === '/features'
  const onSafety = path === '/safety'

  useEffect(() => {
    document.title = onSafety
      ? SAFETY_TITLE
      : onFeatures
        ? FEATURES_TITLE
        : HOME_TITLE
  }, [onFeatures, onSafety])

  if (onSafety) return <SafetyPage />
  return onFeatures ? <FeaturesPage /> : <HomePage />
}
