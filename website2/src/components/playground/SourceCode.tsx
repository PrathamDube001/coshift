import { useMemo, type ReactNode, type Ref, type UIEventHandler } from "react";

import { splitCodeLines } from "@/lib/playground/file";
import { cn } from "@/lib/utils";
import { highlightLine } from "@/components/site/Code";

export function CodeSurface({
  code,
  label,
  empty,
  addedLineNumbers,
  removedLineNumbers,
  busy = false,
  wrap = false,
  fontSize = 13,
  heightClassName = "min-h-0 flex-1",
  containerRef,
  onScroll,
}: {
  code: string | null;
  label: string;
  empty: ReactNode;
  addedLineNumbers?: ReadonlySet<number>;
  removedLineNumbers?: ReadonlySet<number>;
  busy?: boolean;
  wrap?: boolean;
  fontSize?: number;
  heightClassName?: string;
  containerRef?: Ref<HTMLDivElement>;
  onScroll?: UIEventHandler<HTMLDivElement>;
}) {
  const lines = useMemo(() => (code === null ? [] : splitCodeLines(code)), [code]);

  return (
    <div
      ref={containerRef}
      role="region"
      aria-label={label}
      aria-busy={busy}
      data-wrap={wrap ? "true" : "false"}
      tabIndex={code === null ? -1 : 0}
      onScroll={onScroll}
      className={cn(
        "relative bg-[linear-gradient(to_bottom,rgba(255,255,255,0.012),transparent_24%)]",
        heightClassName,
        code === null
          ? "overflow-hidden"
          : wrap
            ? "overflow-y-auto overflow-x-hidden overscroll-contain"
            : "overflow-auto overscroll-contain",
      )}
    >
      {code === null ? (
        empty
      ) : (
        <pre
          className={cn("py-2 font-mono", wrap ? "w-full min-w-0" : "w-max min-w-full")}
          style={{ fontSize: `${fontSize}px`, lineHeight: 1.7 }}
        >
          <code className="block min-w-full">
            {lines.map((line, index) => {
              const lineNumber = index + 1;
              const added = addedLineNumbers?.has(lineNumber) ?? false;
              const removed = removedLineNumbers?.has(lineNumber) ?? false;
              return (
                <span
                  key={lineNumber}
                  className={cn(
                    "flex min-w-full border-l-2 border-transparent",
                    added && "border-success/50 bg-success/[0.07]",
                    removed && "border-destructive/50 bg-destructive/[0.07]",
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn(
                      "sticky left-0 z-10 w-12 shrink-0 select-none border-r border-border/60 bg-surface px-2 text-right text-[10px] text-muted-foreground/70",
                      added && "text-success",
                      removed && "text-destructive",
                    )}
                  >
                    {lineNumber}
                  </span>
                  <span
                    className={cn(
                      "px-3 text-foreground",
                      wrap
                        ? "min-w-0 flex-1 whitespace-pre-wrap break-words [overflow-wrap:anywhere]"
                        : "whitespace-pre",
                    )}
                  >
                    {highlightLine(line)}
                    {line === "" ? " " : null}
                  </span>
                </span>
              );
            })}
          </code>
        </pre>
      )}
    </div>
  );
}
