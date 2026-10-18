import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
// Self-hosted Inter (latin subset, weights used by the Home page). Bundled by
// Vite, so the page makes no third-party font requests at runtime.
import '@fontsource/inter/latin-400.css'
import '@fontsource/inter/latin-600.css'
import '@fontsource/inter/latin-700.css'
import './index.css'
import App from './App.tsx'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
