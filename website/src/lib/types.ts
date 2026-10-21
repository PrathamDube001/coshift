import type { ComponentType } from 'react'

/**
 * Structural type for the icons used as data.
 *
 * `strokeWidth` is optional so lucide glyphs can be drawn thinner than their
 * 2 px default; hand-drawn components may ignore it.
 */
export type IconComponent = ComponentType<{
  className?: string
  strokeWidth?: number
}>

/**
 * Colour role of a code fragment inside a Features panel.
 *
 * `text` is ordinary source, `keyword` is syntax, `node` marks the AST node
 * names in the syntax-tree illustration, `call`/`attr` tint a call and its
 * attribute, `comment` is muted.
 */
export type CodeTone = 'text' | 'keyword' | 'node' | 'call' | 'attr' | 'comment'

export interface CodeSegment {
  text: string
  tone?: CodeTone
}

/** One line inside a Features code panel. */
export interface CodeRow {
  /** Gutter label. Omitted for note rows and for panels without a gutter. */
  number?: string
  /** Diff marker shown before the code. */
  marker?: '-' | '+'
  /**
   * How the row is presented: unchanged, struck out (replaced), highlighted
   * (the proposal or the flagged line), or a muted note.
   */
  state?: 'context' | 'removed' | 'added' | 'note'
  segments: CodeSegment[]
}

/** Decorative control shown in a panel's title bar. Never interactive. */
export interface PanelAction {
  label: string
  tone: 'solid' | 'quiet'
}

export interface CodePanelData {
  filename: string
  badge: string
  actions?: PanelAction[]
  rows: CodeRow[]
  /**
   * Spoken description. Every panel is an illustration authored for the page;
   * none of them is the output of a real analysis run.
   */
  caption: string
  /** Reserve a line-number column. */
  gutter?: boolean
}

export interface FeatureItem {
  id: string
  icon: IconComponent
  title: string
  body: string
  panel?: CodePanelData
}

/**
 * A hazard listed on the Safety page.
 *
 * `active` means `kimiko/safety.py` emits this hazard type today. `planned`
 * means the label only describes a check that does not exist yet; the UI must
 * keep the distinction visible.
 */
export interface HazardItem {
  id: string
  label: string
  description: string
  status: 'active' | 'planned'
  icon: IconComponent
}

/** One stage of the Safety page pipeline diagram. */
export interface PipelineStage {
  id: string
  title: string
  description: string
  icon: IconComponent
}
