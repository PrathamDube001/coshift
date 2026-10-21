import { useEffect, useState } from 'react'
import type { JSX } from 'react'
import { Menu, X } from 'lucide-react'
import BrandMark from './BrandMark'
import Button from './Button'
import Container from './Container'
import { navLinks, PRIMARY_CTA } from '../data/home'
import { usePathname } from '../lib/router'
import { cn } from '../lib/cn'

/**
 * Sticky top navigation.
 *
 * `lg` and up matches the design reference: logo, centred links, call to
 * action. Below that the links collapse into a disclosure panel, which the
 * reference does not specify.
 */
export default function Nav(): JSX.Element {
  const [open, setOpen] = useState(false)
  const path = usePathname()
  const links = navLinks(path)

  useEffect(() => {
    if (!open) return
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open])

  return (
    <header className="sticky top-0 z-50 border-b border-hairline bg-ink/90 backdrop-blur-md">
      <Container>
        <nav
          aria-label="Main"
          className="grid h-[76px] grid-cols-[1fr_auto_1fr] items-center gap-4"
        >
          <a href="#top" className="flex items-center gap-[13px] justify-self-start">
            <BrandMark />
            <span className="text-[22px] leading-none font-bold tracking-[-0.01em] text-white">
              Kimiko
            </span>
          </a>

          <ul className="hidden items-center gap-[41px] lg:flex">
            {links.map((link) => (
              <li key={link.href}>
                <a
                  href={link.href}
                  aria-current={link.current ? 'page' : undefined}
                  className={cn(
                    'relative flex h-[76px] items-center text-[15px] transition-colors duration-200',
                    link.current ? 'text-white' : 'text-muted hover:text-white',
                  )}
                >
                  {link.label}
                  {link.current ? (
                    <span
                      aria-hidden="true"
                      className="absolute inset-x-0 bottom-[17px] h-0.5 rounded-full bg-white"
                    />
                  ) : null}
                </a>
              </li>
            ))}
          </ul>

          <div className="col-start-3 flex items-center gap-3 justify-self-end">
            {/* Below `sm` the header cannot hold the logo, the call to action
                and the menu button at once, so the call to action moves into
                the disclosure panel. */}
            <span className="hidden sm:block">
              <Button href={PRIMARY_CTA} size="sm">
                Get Started
              </Button>
            </span>
            <button
              type="button"
              onClick={() => setOpen((value) => !value)}
              aria-expanded={open}
              aria-controls="mobile-nav"
              aria-label={open ? 'Close navigation menu' : 'Open navigation menu'}
              className="inline-flex h-11 w-11 items-center justify-center rounded-[10px] border border-hairline text-muted transition-colors hover:text-white lg:hidden"
            >
              {open ? (
                <X className="h-5 w-5" aria-hidden="true" />
              ) : (
                <Menu className="h-5 w-5" aria-hidden="true" />
              )}
            </button>
          </div>
        </nav>
      </Container>

      {open ? (
        <div id="mobile-nav" className="border-t border-hairline bg-ink lg:hidden">
          <Container>
            <ul className="flex flex-col py-2">
              {links.map((link) => (
                <li key={link.href}>
                  <a
                    href={link.href}
                    onClick={() => setOpen(false)}
                    aria-current={link.current ? 'page' : undefined}
                    className={cn(
                      'block rounded-lg px-3 py-3 text-[15px] transition-colors',
                      link.current
                        ? 'text-white'
                        : 'text-muted hover:bg-white/5 hover:text-white',
                    )}
                  >
                    {link.label}
                  </a>
                </li>
              ))}
              <li className="mt-1 sm:hidden">
                <a
                  href={PRIMARY_CTA}
                  onClick={() => setOpen(false)}
                  className="block rounded-lg bg-brand px-3 py-[13px] text-center text-[15px] font-semibold text-ink"
                >
                  Get Started
                </a>
              </li>
            </ul>
          </Container>
        </div>
      ) : null}
    </header>
  )
}
