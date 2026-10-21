import { Link, useLocation } from "@tanstack/react-router";
import { Menu, X } from "lucide-react";
import { useState } from "react";
import { motion, AnimatePresence } from "motion/react";

import { cn } from "@/lib/utils";

export const NAV = [
  { to: "/", label: "Home" },
  { to: "/features", label: "Features" },
  { to: "/safety", label: "Safety" },
  { to: "/examples", label: "Playground" },
  { to: "/roadmap", label: "Roadmap" },
  { to: "/about", label: "About" },
] as const;

export function Wordmark() {
  return (
    <Link to="/" className="flex items-center gap-2 font-mono text-sm font-semibold tracking-tight">
      <span className="grid h-6 w-6 place-items-center rounded-sm border border-primary/50 bg-accent text-[11px] text-accent-foreground">
        K
      </span>
      kimiko
    </Link>
  );
}

export function Navbar() {
  const [open, setOpen] = useState(false);
  const pathname = useLocation().pathname;
  const isCurrent = (to: string) => (to === "/" ? pathname === "/" : pathname === to);
  const isPlayground = pathname === "/examples";
  return (
    <header className="sticky top-0 z-50 border-b border-border bg-background/80 backdrop-blur-md">
      <nav
        className={cn(
          "mx-auto flex h-14 items-center justify-between px-5",
          isPlayground ? "max-w-[1480px]" : "max-w-6xl",
        )}
        aria-label="Main"
      >
        <Wordmark />
        <ul className="hidden items-center gap-1 md:flex">
          {NAV.map((n) => (
            <li key={n.to}>
              <Link
                to={n.to}
                activeOptions={{ exact: n.to === "/" }}
                aria-current={isCurrent(n.to) ? "page" : undefined}
                className="group relative px-3 py-2 text-sm text-muted-foreground transition-colors hover:text-foreground data-[status=active]:text-foreground"
              >
                {({ isActive }) => (
                  <>
                    {n.label}
                    <span
                      className={`absolute inset-x-3 -bottom-px h-px origin-left bg-primary transition-transform duration-300 ${isActive ? "scale-x-100" : "scale-x-0 group-hover:scale-x-100"}`}
                    />
                  </>
                )}
              </Link>
            </li>
          ))}
        </ul>
        <div className="flex items-center gap-2">
          <Link
            to="/features"
            hash="cli"
            className="hidden rounded-md border border-primary/50 bg-accent px-3 py-1.5 text-sm font-medium text-accent-foreground transition-all hover:-translate-y-0.5 hover:shadow-glow sm:inline-flex"
          >
            Get Started
          </Link>
          <button
            type="button"
            className="grid h-9 w-9 place-items-center rounded-md border border-border md:hidden"
            aria-label={open ? "Close menu" : "Open menu"}
            aria-expanded={open}
            onClick={() => setOpen((o) => !o)}
          >
            {open ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </nav>
      <AnimatePresence>
        {open && (
          <motion.ul
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            className="overflow-hidden border-t border-border md:hidden"
          >
            {NAV.map((n) => (
              <li key={n.to}>
                <Link
                  to={n.to}
                  activeOptions={{ exact: n.to === "/" }}
                  aria-current={isCurrent(n.to) ? "page" : undefined}
                  onClick={() => setOpen(false)}
                  className="block px-5 py-3 text-sm text-muted-foreground data-[status=active]:text-accent-foreground"
                >
                  {n.label}
                </Link>
              </li>
            ))}
            <li className="px-5 py-3">
              <Link
                to="/features"
                hash="cli"
                onClick={() => setOpen(false)}
                className="text-sm text-accent-foreground"
              >
                Get Started →
              </Link>
            </li>
          </motion.ul>
        )}
      </AnimatePresence>
    </header>
  );
}

export function Footer() {
  return (
    <footer className="border-t border-border">
      <div className="mx-auto grid max-w-6xl gap-10 px-5 py-14 sm:grid-cols-[1.5fr_1fr]">
        <div>
          <Wordmark />
          <p className="mt-4 max-w-sm text-sm leading-relaxed text-muted-foreground">
            Deterministic, AST-based analysis and conservative refactoring for Python. Code evolves.
            Behavior stays.
          </p>
        </div>
        <ul className="grid grid-cols-2 gap-2 text-sm">
          {NAV.map((n) => (
            <li key={n.to}>
              <Link
                to={n.to}
                className="text-muted-foreground transition-colors hover:text-foreground"
              >
                {n.label}
              </Link>
            </li>
          ))}
        </ul>
      </div>
      <div className="border-t border-border">
        <p className="mx-auto max-w-6xl px-5 py-5 font-mono text-[11px] text-muted-foreground">
          Demo transformations on this site are illustrative. The Playground only displays results
          returned by a connected analysis backend.
        </p>
      </div>
    </footer>
  );
}
