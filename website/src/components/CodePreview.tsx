import type { JSX } from 'react'
import { CircleCheck } from 'lucide-react'
import {
  CODE_BADGE,
  CODE_CHECKS,
  CODE_FILENAME,
  CODE_LINES,
  CODE_NOTE_LEFT,
  CODE_NOTE_RIGHT,
} from '../data/home'
import { TOKEN_CLASS, tokenize } from '../lib/highlight'
import { cn } from '../lib/cn'

/**
 * Illustrative before/after preview of a single proposed transformation.
 *
 * Nothing here comes from a live analysis run. The checklist states what the
 * rule requires before it will propose the change — it does not report a
 * verification result. Both disclaimers from the design reference are kept
 * for that reason.
 */
export default function CodePreview(): JSX.Element {
  return (
    <figure
      aria-labelledby="code-preview-filename"
      className="min-w-0 overflow-hidden rounded-xl border border-hairline bg-surface"
    >
      {/* Window chrome */}
      <div className="flex h-[46px] items-center gap-[22px] border-b border-hairline px-[18px]">
        <span aria-hidden="true" className="flex shrink-0 gap-2">
          <span className="h-[11px] w-[11px] rounded-full bg-zinc-700" />
          <span className="h-[11px] w-[11px] rounded-full bg-zinc-700" />
          <span className="h-[11px] w-[11px] rounded-full bg-zinc-700" />
        </span>

        <span
          id="code-preview-filename"
          className="truncate font-mono text-[15px] text-muted"
        >
          {CODE_FILENAME}
        </span>

        <span className="ml-auto shrink-0 rounded-full border border-brand/40 bg-brand/10 px-[9px] py-1 font-mono text-[11px] text-brand">
          {CODE_BADGE}
        </span>
      </div>

      {/* Code */}
      <div className="overflow-x-auto py-5">
        <div className="w-max min-w-full">
          {CODE_LINES.map((line, index) => {
            const added = line.state === 'added'
            const muted = line.state === 'muted'

            return (
              <div
                key={`${line.number}-${index}`}
                className={cn(
                  'relative flex',
                  muted && 'bg-white/5',
                  added && 'bg-brand/[0.16]',
                )}
              >
                {added ? (
                  <span
                    aria-hidden="true"
                    className="absolute inset-y-0 left-0 w-[3px] bg-brand"
                  />
                ) : null}

                <span
                  aria-hidden="true"
                  className="w-[42px] shrink-0 text-right font-mono text-[17.6px] leading-[30px] text-zinc-600 select-none"
                >
                  {line.number}
                </span>

                <span
                  className={cn(
                    'pl-[16px] font-mono text-[17.6px] leading-[30px] whitespace-pre',
                    muted && 'opacity-50',
                  )}
                >
                  {tokenize(line.text).map((token, tokenIndex) => (
                    <span key={tokenIndex} className={TOKEN_CLASS[token.kind]}>
                      {token.text}
                    </span>
                  ))}
                </span>
              </div>
            )
          })}
        </div>
      </div>

      {/* What the rule requires before it proposes the change */}
      <ul className="border-t border-hairline px-[21px] py-[12.5px]">
        {CODE_CHECKS.map((check) => (
          <li key={check} className="flex h-[31px] items-center gap-[15px]">
            <CircleCheck
              aria-hidden="true"
              className="h-5 w-5 shrink-0 text-brand"
            />
            <span className="text-[14px] text-muted">{check}</span>
          </li>
        ))}
      </ul>

      {/* Provenance */}
      <div className="flex items-center justify-between gap-4 border-t border-hairline px-6 py-[13px]">
        <span className="shrink-0 text-[12px] leading-none text-faint">
          {CODE_NOTE_LEFT}
        </span>
        <span className="truncate text-[12px] leading-none text-faint">
          {CODE_NOTE_RIGHT}
        </span>
      </div>
    </figure>
  )
}
