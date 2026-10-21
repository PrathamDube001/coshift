import { useEffect, useState } from 'react'

/** Strip a trailing slash so `/features/` and `/features` compare equal. */
export function normalizePath(pathname: string): string {
  const trimmed = pathname.replace(/\/+$/, '')
  return trimmed === '' ? '/' : trimmed
}

/**
 * Current pathname.
 *
 * Navigation is done with plain anchors, so a cross-page link reloads the
 * document and the initial value is already correct. The listener only covers
 * back/forward (including restoring the page from the back-forward cache).
 */
export function usePathname(): string {
  const [path, setPath] = useState(() => normalizePath(window.location.pathname))

  useEffect(() => {
    const sync = () => setPath(normalizePath(window.location.pathname))
    window.addEventListener('popstate', sync)
    return () => window.removeEventListener('popstate', sync)
  }, [])

  return path
}
