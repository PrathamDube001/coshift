import type { JSX } from 'react'
import type {
  CodePanelData,
  CodeRow,
  CodeTone,
  PanelAction,
} from '../lib/types'
import { cn } from '../lib/cn'

/** Colour role of each code fragment. Shared with the panel rows. */
const TONE_CLASS: Record<CodeTone, string> = {
  text: 'text-zinc-200',
  keyword: 'text-brand',
  node: 'text-brand',
  call: 'text-sky-300',
  attr: 'text-rose-300',
  comment: 'text-zinc-500',
}

function Action({ label, tone }: PanelAction): JSX.Element {
  return (
    <span
      className={cn(
        'rounded-[5px] px-[10px] py-[4px] text-[11px] leading-none font-semibold',
        tone === 'solid'
          ? 'bg-brand text-ink'
          : 'border border-hairline-strong text-white',
      )}
    >
      {label}
    </span>
  )
}

function Row({
  row,
  gutter,
  hasMarkers,
}: {
  row: CodeRow
  gutter: boolean
  hasMarkers: boolean
}): JSX.Element {
  const added = row.state === 'added'
  const removed = row.state === 'removed'

  return (
    <div
      className={cn(
        'relative flex h-[22px] items-center',
        added && 'bg-brand/[0.16]',
        removed && 'opacity-50',
      )}
    >
      {added ? (
        <span
          aria-hidden="true"
          className="absolute inset-y-0 left-0 w-[3px] bg-brand"
        />
      ) : null}

      {gutter ? (
        <span
          aria-hidden="true"
          className="w-[27px] shrink-0 font-mono text-[13.5px] text-zinc-600 select-none"
        >
          {row.number}
        </span>
      ) : null}

      {hasMarkers ? (
        <span
          aria-hidden="true"
          className="w-[26px] shrink-0 font-mono text-[13.5px] text-zinc-400 select-none"
        >
          {row.marker}
        </span>
      ) : null}

      <span className="font-mono text-[13.5px] whitespace-pre">
        {row.segments.map((segment, index) => (
          <span
            key={index}
            className={TONE_CLASS[segment.tone ?? 'text']}
          >
            {segment.text}
          </span>
        ))}
      </span>
    </div>
  )
}

/**
 * The small editor window used by every Features card.
 *
 * The window is decorative: its dots, badge and action pills are not controls,
 * and the code is an illustration written for the page. The spoken caption
 * says both things.
 */
export default function CodePanel({
  panel,
}: {
  panel: CodePanelData
}): JSX.Element {
  const hasMarkers = panel.rows.some((row) => row.marker !== undefined)

  return (
    <figure className="overflow-hidden rounded-[10px] border border-hairline bg-surface">
      <figcaption className="sr-only">{panel.caption}</figcaption>

      {/* Window chrome */}
      <div className="flex h-8 items-center gap-[14px] border-b border-hairline pr-[11px] pl-[12px]">
        <span aria-hidden="true" className="flex shrink-0 gap-[6px]">
          <span className="h-2 w-2 rounded-full bg-zinc-700" />
          <span className="h-2 w-2 rounded-full bg-zinc-700" />
          <span className="h-2 w-2 rounded-full bg-zinc-700" />
        </span>

        <span className="min-w-0 truncate font-mono text-[13px] text-faint">
          {panel.filename}
        </span>

        <span
          aria-hidden="true"
          className="ml-auto flex shrink-0 items-center gap-[10px]"
        >
          <span className="text-[11px] text-brand">{panel.badge}</span>
          {panel.actions?.map((action) => (
            <Action key={action.label} {...action} />
          ))}
        </span>
      </div>

      {/* Code */}
      <div className="py-[7.5px] pr-[10px] pl-4">
        {panel.rows.map((row, index) => (
          <Row
            key={index}
            row={row}
            gutter={panel.gutter === true}
            hasMarkers={hasMarkers}
          />
        ))}
      </div>
    </figure>
  )
}
