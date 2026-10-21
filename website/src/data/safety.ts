import {
  Box,
  CircleAlert,
  Code,
  Copy,
  Eye,
  RotateCw,
  Search,
  Shield,
  Sparkle,
  Sparkles,
  Sun,
  Target,
} from 'lucide-react'
import type { HazardItem, PipelineStage } from '../lib/types'

/**
 * Safety page copy.
 *
 * Hazard labels and their status were audited against `kimiko/safety.py`:
 * only the six `hazard_type` strings emitted there are marked `active`. The
 * three `planned` cards keep the reference's names but describe checks that do
 * not exist yet, and every surface that shows them says so. Do not promote one
 * to `active` without a matching hazard type in the Python source.
 */

export const SAFETY_EYEBROW = 'Safety first'

/** Rendered as two lines; the trailing dots are decorative spans. */
export const SAFETY_TITLE_LEAD = "Safety isn't optional"
export const SAFETY_TITLE_TRAIL = "It's the foundation"

export const SAFETY_LEAD =
  "Kimiko's guardrails analyze your code for potential risks before applying any transformation. If something looks suspicious, it's flagged — not fixed."

export const SAFETY_HAZARD_EYEBROW = 'Key Hazard Types'
export const SAFETY_HAZARD_INTRO =
  'These safety checks help prevent incorrect transformations and unexpected behavior.'

/**
 * The reference shows four active checks and three labels that the Python
 * source does not emit. The second row keeps the reference order and marks the
 * unimplemented labels; the ledger under the grid also names the two active
 * `dict.get()` checks that the reference leaves out.
 */
export const SAFETY_HAZARDS: HazardItem[] = [
  {
    id: 'scope',
    label: 'SCOPE_LEAK',
    status: 'active',
    icon: Target,
    description:
      'Flags a loop variable that is still read after the loop, where a comprehension would not leak it.',
  },
  {
    id: 'self-reference',
    label: 'SELF_REFERENCE',
    status: 'active',
    icon: Copy,
    description:
      'Rejects a rewrite when the target list is read in the iterable, element or condition it builds.',
  },
  {
    id: 'side-effect',
    label: 'SIDE_EFFECT_HAZARD',
    status: 'active',
    icon: Sun,
    description:
      'Flags yield, await or walrus expressions, plus mutation of the iterable being converted.',
  },
  {
    id: 'unhashable',
    label: 'UNHASHABLE_ELEMENT',
    status: 'active',
    icon: Box,
    description:
      'Blocks a list-to-set rewrite when an element may not be a hashable constant.',
  },
  {
    id: 'mutation',
    label: 'MUTATION_RISK',
    status: 'planned',
    icon: RotateCw,
    description: 'Proposed check for unintended mutation of shared data.',
  },
  {
    id: 'exception-partial',
    label: 'EXCEPTION_PARTIAL',
    status: 'planned',
    icon: CircleAlert,
    description: 'Proposed check for exceptions that leave partial changes.',
  },
  {
    id: 'builtin-shadowing',
    label: 'BUILTIN_SHADOWING',
    status: 'planned',
    icon: Sparkles,
    description: 'Proposed check for redefined or shadowed built-in names.',
  },
]

/** Active checks the reference does not draw a card for. */
export const SAFETY_EXTRA_ACTIVE_HAZARDS = [
  'EAGER_EVALUATION_HAZARD',
  'EXPRESSION_REEVALUATION_HAZARD',
]

export const SAFETY_HAZARD_SOURCE = 'kimiko/safety.py'

export const SAFETY_PIPELINE_TITLE = 'The Safety Pipeline'
export const SAFETY_PIPELINE_INTRO = 'How Kimiko ensures safe transformations:'

export const SAFETY_PIPELINE: PipelineStage[] = [
  {
    id: 'parse',
    title: 'Parse',
    icon: Code,
    description: 'Builds an AST from the source code.',
  },
  {
    id: 'match',
    title: 'Match',
    icon: Search,
    description: 'Finds a supported transformation pattern.',
  },
  {
    id: 'check',
    title: 'Check',
    icon: Shield,
    description: 'Validates preconditions and relevant hazards.',
  },
  {
    id: 'propose',
    title: 'Propose',
    icon: Sparkle,
    description: 'Creates a candidate transformation (if safe).',
  },
  {
    id: 'review',
    title: 'Review',
    icon: Eye,
    description: 'Shows the change before applying.',
  },
]

export const SAFETY_PIPELINE_NOTE =
  'Verification runs after Propose and before Review: only proposals that are both safe and verified can be applied.'

export const FAIL_CLOSED_TITLE = 'Fail-Closed Behavior'
export const FAIL_CLOSED_BODY =
  'If a required safety check fails or cannot be established, Kimiko rejects the transformation rather than modifying the source code.'

export const FAIL_CLOSED_WARNING_TITLE = 'Unable to transform'
export const FAIL_CLOSED_WARNING_BODY = [
  'Required safety condition not satisfied.',
  'Source left unchanged.',
]
export const FAIL_CLOSED_WARNING_ACTION = 'View details'
export const FAIL_CLOSED_WARNING_CAPTION =
  'Illustrative message — not a real error format.'

export const SAFETY_CLOSING_LEAD = 'Safe by construction'
export const SAFETY_CLOSING_TRAIL = 'Reviewable by default'
export const SAFETY_CLOSING_NOTE =
  'Passing checks is not a proof of equivalence.'
