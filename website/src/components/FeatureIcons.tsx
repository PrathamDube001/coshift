import type { JSX, SVGProps } from 'react'

type GlyphProps = SVGProps<SVGSVGElement>

/** Shared geometry so the hand-drawn glyphs match the stroked icon set. */
function Glyph({ children, ...props }: GlyphProps): JSX.Element {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      {children}
    </svg>
  )
}

/**
 * One node above two children.
 *
 * The reference uses a three-node graph for "AST Verification". It is drawn
 * here rather than pulled from the icon library because the library's closest
 * shape (a forked branch) has its nodes in the opposite arrangement.
 */
export function TreeNodeIcon(props: GlyphProps): JSX.Element {
  return (
    <Glyph {...props}>
      <circle cx="12" cy="5" r="2.5" />
      <circle cx="5" cy="19" r="2.5" />
      <circle cx="19" cy="19" r="2.5" />
      <path d="M10.88 7.24 6.12 16.76" />
      <path d="M13.12 7.24 17.88 16.76" />
    </Glyph>
  )
}

/**
 * Three thin rails with a highlighted segment on the middle one, for
 * "Surgical Splicing".
 *
 * Drawn to the reference's proportions: the rails are short, faint strokes
 * (35% purple) and only the pill that marks the edited span is at full
 * strength, which is what makes the icon read as "this region, not the
 * whole file".
 */
export function SpliceIcon(props: GlyphProps): JSX.Element {
  return (
    <Glyph {...props}>
      <path d="M1.7 6.85h18.85" strokeWidth={1.7} strokeOpacity={0.35} />
      <path d="M1.7 12h18.85" strokeWidth={1.7} strokeOpacity={0.35} />
      <path d="M1.7 17.15h18.85" strokeWidth={1.7} strokeOpacity={0.35} />
      <rect x="5.3" y="9.5" width="10.8" height="5" rx="2.5" />
    </Glyph>
  )
}

/**
 * A right arrow above a left arrow, for "Deterministic Transformations".
 *
 * The reference's glyph is a short, wide pair of arrows rather than the
 * icon library's taller standard one, so it is drawn here to match.
 */
export function TransformIcon(props: GlyphProps): JSX.Element {
  return (
    <Glyph {...props}>
      <path d="M16.5 5.5 20 8.5 16.5 11.5" />
      <path d="M20 8.5H4" />
      <path d="M7.5 12.5 4 15.5 7.5 18.5" />
      <path d="M4 15.5h16" />
    </Glyph>
  )
}

/**
 * A split panel with content lines, for "Reviewable Diffs".
 *
 * Drawn to match the reference's side-by-side pane glyph, which is slightly
 * wider than it is tall.
 */
export function SplitPanelIcon(props: GlyphProps): JSX.Element {
  return (
    <Glyph {...props}>
      <rect x="2.8" y="4.2" width="18" height="16.4" rx="3" />
      <path d="M11.9 4.2v16.4" />
      <path d="M6 9h3.5" />
      <path d="M6 13h3.5" />
      <path d="M15 13h3" />
    </Glyph>
  )
}
