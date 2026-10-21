import { ShieldCheck } from 'lucide-react'
import {
  SpliceIcon,
  SplitPanelIcon,
  TransformIcon,
  TreeNodeIcon,
} from '../components/FeatureIcons'
import type { IconComponent } from '../lib/types'

/**
 * Navigation.
 *
 * `Home`, `Features` and `Safety` resolve to sections that exist on this page.
 * `Examples`, `Roadmap` and `About` are separate pages that have not been built
 * yet, so they point at the routes those pages will live at.
 */
export interface NavLink {
  label: string
  href: string
  /** Marks the current page. */
  current?: boolean
}

/**
 * Nav targets for the page that is currently rendered.
 *
 * `Home`, `Features` and `Safety` are real pages and can be current; their
 * links use `#top` on their own page and the absolute route everywhere else.
 * `Examples`, `Roadmap` and `About` are pages that have not been built yet;
 * those links 404 by design.
 *
 * There is no client router: every cross-page target is a normal anchor.
 */
export function navLinks(path: string): NavLink[] {
  const onHome = path === '/'
  const onFeatures = path === '/features'
  const onSafety = path === '/safety'

  return [
    { label: 'Home', href: onHome ? '#top' : '/', current: onHome },
    {
      label: 'Features',
      href: onFeatures ? '#top' : '/features',
      current: onFeatures,
    },
    {
      label: 'Safety',
      href: onSafety ? '#top' : '/safety',
      current: onSafety,
    },
    { label: 'Examples', href: '/examples' },
    { label: 'Roadmap', href: '/roadmap' },
    { label: 'About', href: '/about' },
  ]
}

/**
 * Every "Get Started" points at the product overview, which is the only
 * destination available. When a signup or install page exists, change this
 * single constant. The absolute form works from any page.
 */
export const PRIMARY_CTA = '/#features'

export const SEE_EXAMPLES = '/examples'
export const SAFETY_APPROACH = '/safety'

export const HERO_TITLE_LEAD = 'Code evolves.'
export const HERO_TITLE_TRAIL = 'Behavior stays.'
export const HERO_LEAD =
  'Kimiko is a conservative code analysis and refactoring tool. It proposes small, reviewable changes only when its safety checks pass, and leaves everything else untouched.'
export const HERO_NOTE = 'Python is supported today. More languages are planned.'

export interface CodeLine {
  /** Line number shown in the gutter. */
  number: number
  text: string
  /** `muted` = replaced by the proposal, `added` = the proposal, `context` = untouched. */
  state: 'context' | 'muted' | 'added'
}

export const CODE_FILENAME = 'billing/report.py'
export const CODE_BADGE = 'Proposed diff'

export const CODE_LINES: CodeLine[] = [
  // The snippet is shown as a nested block (two spaces of base indent), which is
  // how the approved design reference renders it. Every line is still valid
  // Python: it is the body of a class, with 4-space steps inside the function.
  { number: 12, text: '  def active_names(users):', state: 'context' },
  { number: 13, text: '    names = []', state: 'muted' },
  { number: 14, text: '    for user in users:', state: 'muted' },
  { number: 15, text: '        if user.active:', state: 'muted' },
  {
    number: 16,
    text: '            names.append(user.name.strip())',
    state: 'muted',
  },
  {
    number: 13,
    text: '  names = [user.name.strip() for user in users if user.active]',
    state: 'added',
  },
  { number: 17, text: '    return names', state: 'context' },
]

/** What the rule requires before it will propose the change. Not a result. */
export const CODE_CHECKS = [
  'Parsed and analyzed before any edit',
  'The list is only appended to inside the loop',
  'No early exit, and the loop variable is not used afterward',
]

export const CODE_NOTE_LEFT = 'Illustrative example'
export const CODE_NOTE_RIGHT = 'Passing checks is not a proof of equivalence'

export interface Feature {
  id: string
  icon: IconComponent
  title: string
  body: string
}

export const FEATURES: Feature[] = [
  {
    id: 'ast',
    icon: TreeNodeIcon,
    title: 'AST Verification',
    body: 'Reads the syntax tree, not just text patterns.',
  },
  {
    id: 'hazards',
    icon: ShieldCheck,
    title: 'Hazard Guardrails',
    body: 'Rejects edits when a safety condition is not met.',
  },
  {
    id: 'splicing',
    icon: SpliceIcon,
    title: 'Surgical Splicing',
    body: 'Changes only the intended lines and keeps the rest.',
  },
  {
    id: 'deterministic',
    icon: TransformIcon,
    title: 'Deterministic Transformations',
    body: 'The same input always produces the same output.',
  },
  {
    id: 'diffs',
    icon: SplitPanelIcon,
    title: 'Reviewable Diffs',
    body: 'Every change arrives as a diff you can inspect.',
  },
]

export const FEATURES_LABEL = 'What Kimiko does'

export const SAFETY_HEADING = 'Safety first, by design.'
export const SAFETY_BODY =
  'If Kimiko cannot show that a change is safe, it does not propose it.'
export const SAFETY_CTA_LABEL = 'Read the safety approach'
