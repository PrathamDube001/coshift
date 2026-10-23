import { GitCompareArrows } from "lucide-react";
import { useMemo, useRef } from "react";

import { useVirtualLines } from "@/hooks/use-virtual-lines";
import { StatusPill } from "@/components/playground/PlaygroundUi";
import { highlightLine } from "@/components/site/Code";
import { diffStats } from "@/lib/playground/diff";
import type { PlaygroundDiffLine } from "@/lib/playground/types";
import { cn } from "@/lib/utils";

const VIRTUALIZATION_THRESHOLD = 500;
const DIFF_ROW_HEIGHT = 20;
const diffRowHeight = () => DIFF_ROW_HEIGHT;

function DiffRow({ line, index }: { line: PlaygroundDiffLine; index: number }) {
  const prefix = line.type === "add" ? "+" : line.type === "remove" ? "−" : " ";
  return (
    <span
      className={cn(
        "flex min-w-full border-l-2 border-transparent",
        line.type === "add" && "border-success/40 bg-success/[0.07]",
        line.type === "remove" && "border-destructive/40 bg-destructive/[0.07]",
      )}
    >
      <span
        aria-hidden="true"
        className="w-9 shrink-0 select-none px-1 text-right text-[10px] text-muted-foreground/60"
      >
        {line.oldLine ?? ""}
      </span>
      <span
        aria-hidden="true"
        className="w-9 shrink-0 select-none px-1 text-right text-[10px] text-muted-foreground/60"
      >
        {line.newLine ?? ""}
      </span>
      <span
        aria-hidden="true"
        className={cn(
          "w-4 shrink-0 select-none text-center text-[10px]",
          line.type === "add"
            ? "text-success"
            : line.type === "remove"
              ? "text-destructive"
              : "text-muted-foreground/50",
        )}
      >
        {prefix}
      </span>
      <span className="whitespace-pre px-2 text-foreground">
        {highlightLine(line.text)}
        {line.text === "" ? " " : null}
      </span>
      <span className="sr-only">
        {line.type === "add"
          ? "Added line "
          : line.type === "remove"
            ? "Removed line "
            : "Context line "}
        {index + 1}
      </span>
    </span>
  );
}

export function UnifiedDiffView({
  diff,
  className,
  maxHeightClassName = "max-h-[420px]",
}: {
  diff: PlaygroundDiffLine[];
  className?: string;
  maxHeightClassName?: string;
}) {
  const stats = diffStats(diff);
  const containerRef = useRef<HTMLDivElement>(null);
  const virtualized = diff.length > VIRTUALIZATION_THRESHOLD;
  const virtual = useVirtualLines({
    count: diff.length,
    containerRef,
    enabled: virtualized,
    rowHeightFor: diffRowHeight,
  });
  const longestText = useMemo(() => {
    if (!virtualized) return null;
    let longest = "";
    for (const line of diff) {
      if (line.text.length > longest.length) longest = line.text;
    }
    return longest;
  }, [diff, virtualized]);
  const visibleDiff = virtualized ? diff.slice(virtual.start, virtual.end) : diff;

  return (
    <div className={cn("space-y-3", className)}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <GitCompareArrows aria-hidden="true" className="h-3.5 w-3.5 text-muted-foreground" />
          <h3 className="font-mono text-[11px] uppercase tracking-[0.13em] text-muted-foreground">
            Unified diff
          </h3>
        </div>
        <div className="flex items-center gap-1.5 font-mono text-[10px]">
          <StatusPill tone="neutral" className="border-success/20 bg-success/[0.06] text-success">
            +{stats.additions}
          </StatusPill>
          <StatusPill
            tone="neutral"
            className="border-destructive/20 bg-destructive/[0.06] text-destructive"
          >
            −{stats.removals}
          </StatusPill>
        </div>
      </div>

      {stats.additions === 0 && stats.removals === 0 ? (
        <p className="rounded-md border border-border bg-background/35 px-3 py-2 text-xs text-muted-foreground">
          The proposed code is textually identical to the original source.
        </p>
      ) : (
        <div
          ref={containerRef}
          role="region"
          aria-label="Unified diff between original and proposed code"
          data-virtualized={virtualized ? "true" : "false"}
          tabIndex={0}
          className={cn(
            "overflow-auto rounded-lg border border-border bg-background/45",
            maxHeightClassName,
          )}
        >
          <pre className="w-max min-w-full py-2 font-mono text-[12px] leading-5">
            <code className="block min-w-full">
              {longestText === null ? null : (
                <span
                  aria-hidden="true"
                  className="invisible block h-0 overflow-hidden whitespace-pre"
                  style={{ width: "max-content" }}
                >
                  {longestText === "" ? " " : longestText}
                </span>
              )}
              {virtualized && virtual.top > 0 ? (
                <span aria-hidden="true" className="block" style={{ height: `${virtual.top}px` }} />
              ) : null}
              {visibleDiff.map((line, offset) => {
                const index = virtualized ? virtual.start + offset : offset;
                return <DiffRow key={`${line.type}-${index}`} line={line} index={index} />;
              })}
              {virtualized && virtual.bottom > 0 ? (
                <span
                  aria-hidden="true"
                  className="block"
                  style={{ height: `${virtual.bottom}px` }}
                />
              ) : null}
            </code>
          </pre>
        </div>
      )}
    </div>
  );
}
