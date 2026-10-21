import { FlaskConical, ShieldCheck } from 'lucide-react'
import {
  SpliceIcon,
  SplitPanelIcon,
  TransformIcon,
  TreeNodeIcon,
} from '../components/FeatureIcons'
import type { FeatureItem } from '../lib/types'

/**
 * Features page copy.
 *
 * Every code panel below is an illustration written for this page. None of it
 * is captured output, and none of the checks shown are reported results — the
 * panels repeat rule preconditions and hypothetical outcomes only. Each panel
 * carries a spoken caption saying so.
 */

export const FEATURES_EYEBROW = 'Features'

export const FEATURES_TITLE = 'Every change, verified before it touches your code.'

export const FEATURES_LEAD =
  'Kimiko analyzes Python syntax and applies conservative transformations only when their rule-specific safety checks pass.'

export const FEATURES: FeatureItem[] = [
  {
    id: 'ast',
    icon: TreeNodeIcon,
    title: 'AST Verification',
    body: 'Parses Python source into an abstract syntax tree and confirms the structure a rule requires before proposing anything.',
    panel: {
      filename: 'syntax tree',
      badge: 'Illustrative',
      caption:
        'Illustration: the syntax tree Kimiko would read for a loop that appends to a list.',
      gutter: false,
      rows: [
        {
          segments: [{ text: 'For', tone: 'text' }],
        },
        {
          segments: [
            { text: '├─ ', tone: 'comment' },
            { text: 'target', tone: 'comment' },
            { text: '  ' },
            { text: 'Name', tone: 'node' },
            { text: '(', tone: 'comment' },
            { text: 'user', tone: 'text' },
            { text: ')', tone: 'comment' },
          ],
        },
        {
          segments: [
            { text: '├─ ', tone: 'comment' },
            { text: 'iter', tone: 'comment' },
            { text: '    ' },
            { text: 'Name', tone: 'node' },
            { text: '(', tone: 'comment' },
            { text: 'users', tone: 'text' },
            { text: ')', tone: 'comment' },
          ],
        },
        {
          segments: [
            { text: '└─ ', tone: 'comment' },
            { text: 'body', tone: 'comment' },
            { text: '    ' },
            { text: 'If', tone: 'node' },
            { text: ' → ', tone: 'comment' },
            { text: 'Expr', tone: 'node' },
            { text: '(', tone: 'comment' },
            { text: 'Call', tone: 'call' },
            { text: ' ', tone: 'comment' },
            { text: '.append', tone: 'attr' },
            { text: ')', tone: 'comment' },
          ],
        },
      ],
    },
  },
  {
    id: 'hazards',
    icon: ShieldCheck,
    title: 'Hazard Guardrails',
    body: 'Rejects a proposed change when checks find risks such as scope changes, self-reference, or side effects.',
    panel: {
      filename: 'report.py',
      badge: 'Rejected',
      caption:
        'Illustration: a proposal rejected because the loop body reads the list it appends to.',
      gutter: true,
      rows: [
        {
          number: '8',
          segments: [
            { text: 'result', tone: 'text' },
            { text: ' = ', tone: 'comment' },
            { text: '[]', tone: 'text' },
          ],
        },
        {
          number: '9',
          segments: [
            { text: 'for', tone: 'keyword' },
            { text: ' x ', tone: 'text' },
            { text: 'in', tone: 'keyword' },
            { text: ' data:', tone: 'text' },
          ],
        },
        {
          number: '10',
          state: 'added',
          segments: [{ text: '    result.append(f(x, result))', tone: 'text' }],
        },
        {
          state: 'note',
          segments: [
            { text: 'Rejected: loop body reads `result`', tone: 'keyword' },
          ],
        },
      ],
    },
  },
  {
    id: 'splicing',
    icon: SpliceIcon,
    title: 'Surgical Splicing',
    body: 'Edits only the targeted source region and aims to keep surrounding formatting and comments as written.',
    panel: {
      filename: 'report.py',
      badge: 'Edit region only',
      caption:
        'Illustration: four lines around an edited line that are left untouched.',
      gutter: true,
      rows: [
        {
          number: '13',
          segments: [{ text: '# Active users only', tone: 'comment' }],
        },
        {
          number: '14',
          state: 'added',
          segments: [
            { text: 'names', tone: 'text' },
            { text: ' = [', tone: 'comment' },
            { text: 'u.name', tone: 'text' },
            { text: ' ', tone: 'text' },
            { text: 'for', tone: 'keyword' },
            { text: ' u ', tone: 'text' },
            { text: 'in', tone: 'keyword' },
            { text: ' users ', tone: 'text' },
            { text: 'if', tone: 'keyword' },
            { text: ' u.active]', tone: 'text' },
          ],
        },
        {
          number: '17',
          segments: [
            { text: 'print', tone: 'text' },
            { text: '(', tone: 'comment' },
            { text: 'len', tone: 'text' },
            { text: '(', tone: 'comment' },
            { text: 'names', tone: 'text' },
            { text: '))', tone: 'comment' },
            { text: '  # unchanged', tone: 'comment' },
          ],
        },
        {
          number: '18',
          segments: [
            { text: 'save', tone: 'text' },
            { text: '(', tone: 'comment' },
            { text: 'names', tone: 'text' },
            { text: ')', tone: 'comment' },
          ],
        },
      ],
    },
  },
  {
    id: 'deterministic',
    icon: TransformIcon,
    title: 'Deterministic Transformations',
    body: 'Explicit rules and preconditions drive every proposed change, not unconstrained AI-generated rewrites. The same input gives the same output.',
    panel: {
      filename: 'rule: loop_to_comprehension',
      badge: 'Illustrative',
      caption:
        'Illustration: three preconditions that the loop-to-comprehension rule checks.',
      gutter: false,
      rows: [
        {
          segments: [
            { text: 'requires', tone: 'keyword' },
            { text: ' accumulator starts empty', tone: 'text' },
          ],
        },
        {
          segments: [
            { text: 'requires', tone: 'keyword' },
            { text: ' loop body only appends', tone: 'text' },
          ],
        },
        {
          segments: [
            { text: 'requires', tone: 'keyword' },
            { text: ' no break, no outside reads of the list', tone: 'text' },
          ],
        },
      ],
    },
  },
  {
    id: 'diffs',
    icon: SplitPanelIcon,
    title: 'Reviewable Diffs',
    body: 'Inspect the original code and the proposed change, then decide whether to apply it.',
    panel: {
      filename: 'billing/report.py',
      badge: 'Proposed diff',
      actions: [
        { label: 'Apply change', tone: 'solid' },
        { label: 'Skip', tone: 'quiet' },
      ],
      caption:
        'Illustration: a diff with the replaced line struck out and the proposal highlighted.',
      gutter: false,
      rows: [
        {
          state: 'removed',
          marker: '-',
          segments: [
            {
              text: 'for u in users: if u.active: names.append(u.name)',
              tone: 'text',
            },
          ],
        },
        {
          state: 'added',
          marker: '+',
          segments: [
            { text: 'names', tone: 'text' },
            { text: ' = [', tone: 'comment' },
            { text: 'u.name', tone: 'text' },
            { text: ' ', tone: 'text' },
            { text: 'for', tone: 'keyword' },
            { text: ' u ', tone: 'text' },
            { text: 'in', tone: 'keyword' },
            { text: ' users ', tone: 'text' },
            { text: 'if', tone: 'keyword' },
            { text: ' u.active]', tone: 'text' },
          ],
        },
        {
          state: 'note',
          segments: [
            { text: 'Only the targeted lines change', tone: 'comment' },
          ],
        },
      ],
    },
  },
  {
    id: 'testing',
    icon: FlaskConical,
    title: 'Lightweight Testing',
    body: 'Runs a small sandbox comparison with representative inputs for the rules that support it. No coverage numbers are reported.',
  },
]

export const FEATURES_CTA_HEADING = 'Safe by construction. Reviewable by default.'

export const FEATURES_CTA_BODY =
  'Every example here is illustrative. Passing checks is not a proof of equivalence.'
