import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  type MutableRefObject,
  type ReactNode,
  type Ref,
  type UIEventHandler,
} from "react";

import { useVirtualLines } from "@/hooks/use-virtual-lines";
import { splitCodeLines } from "@/lib/playground/file";
import { cn } from "@/lib/utils";
import { highlightLine } from "@/components/site/Code";

const VIRTUALIZATION_THRESHOLD = 500;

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
  searchMatchLines,
  activeSearchLine = null,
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
  searchMatchLines?: readonly number[];
  activeSearchLine?: number | null;
}) {
  const lines = useMemo(() => (code === null ? [] : splitCodeLines(code)), [code]);
  const searchMatchSet = useMemo(() => new Set(searchMatchLines ?? []), [searchMatchLines]);
  const virtualNoteId = useId();
  const surfaceRef = useRef<HTMLDivElement>(null);
  const attachContainerRef = useCallback(
    (node: HTMLDivElement | null) => {
      surfaceRef.current = node;
      if (!containerRef) return;
      if (typeof containerRef === "function") {
        containerRef(node);
      } else {
        (containerRef as MutableRefObject<HTMLDivElement | null>).current = node;
      }
    },
    [containerRef],
  );
  const virtualized = lines.length > VIRTUALIZATION_THRESHOLD;

  const rowHeightFor = useCallback(
    (index: number, viewportWidth: number) => {
      const lineHeight = fontSize * 1.7;
      if (!wrap) return lineHeight;
      const availableWidth = Math.max(120, viewportWidth - 72);
      const charactersPerRow = Math.max(8, Math.floor(availableWidth / (fontSize * 0.61)));
      const line = lines[index] ?? "";
      const expandedLength = line.includes("\t") ? line.replace(/\t/g, "    ").length : line.length;
      return Math.max(1, Math.ceil(expandedLength / charactersPerRow)) * lineHeight;
    },
    [fontSize, lines, wrap],
  );

  const virtual = useVirtualLines({
    count: lines.length,
    containerRef: surfaceRef,
    enabled: virtualized,
    rowHeightFor,
  });
  const { scrollToIndex } = virtual;

  useEffect(() => {
    if (activeSearchLine === null) return;
    scrollToIndex(activeSearchLine);
  }, [activeSearchLine, scrollToIndex]);

  const longestLine = useMemo(() => {
    if (!virtualized || wrap) return null;
    let longest = "";
    for (const line of lines) {
      if (line.length > longest.length) longest = line;
    }
    return longest;
  }, [lines, virtualized, wrap]);

  const visibleLines = virtualized ? lines.slice(virtual.start, virtual.end) : lines;
  const renderedStart = virtualized ? virtual.start + 1 : lines.length > 0 ? 1 : 0;
  const renderedEnd = virtualized ? virtual.end : lines.length;

  return (
    <div
      ref={attachContainerRef}
      role="region"
      aria-label={label}
      aria-busy={busy}
      aria-describedby={virtualized ? virtualNoteId : undefined}
      data-wrap={wrap ? "true" : "false"}
      data-virtualized={virtualized ? "true" : "false"}
      data-total-lines={lines.length}
      data-rendered-start={renderedStart}
      data-rendered-end={renderedEnd}
      data-total-height={Math.round(virtual.totalHeight)}
      data-search-active-line={activeSearchLine === null ? undefined : activeSearchLine + 1}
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
      {virtualized ? (
        <p id={virtualNoteId} className="sr-only">
          This large viewer mounts only visible lines. Use the find field to search all{" "}
          {lines.length} lines. The copy action copies the complete file, including lines that are
          not mounted. Text selection is limited to the rows currently rendered.
        </p>
      ) : null}
      {code === null ? (
        empty
      ) : (
        <pre
          className={cn("py-2 font-mono", wrap ? "w-full min-w-0" : "w-max min-w-full")}
          style={{ fontSize: `${fontSize}px`, lineHeight: 1.7, tabSize: 4 }}
        >
          <code className="block min-w-full">
            {longestLine === null ? null : (
              <span
                aria-hidden="true"
                className="invisible block h-0 overflow-hidden whitespace-pre"
                style={{ width: "max-content" }}
              >
                {longestLine === "" ? " " : longestLine}
              </span>
            )}
            {virtualized && virtual.top > 0 ? (
              <span aria-hidden="true" className="block" style={{ height: `${virtual.top}px` }} />
            ) : null}
            {visibleLines.map((line, offset) => {
              const index = virtualized ? virtual.start + offset : offset;
              const lineNumber = index + 1;
              const added = addedLineNumbers?.has(lineNumber) ?? false;
              const removed = removedLineNumbers?.has(lineNumber) ?? false;
              const searchMatch = searchMatchSet.has(index);
              const activeMatch = activeSearchLine === index;
              return (
                <span
                  key={lineNumber}
                  data-search-match={searchMatch ? "true" : "false"}
                  data-search-active={activeMatch ? "true" : "false"}
                  className={cn(
                    "flex min-w-full border-l-2 border-transparent",
                    added && "border-success/50 bg-success/[0.07]",
                    removed && "border-destructive/50 bg-destructive/[0.07]",
                    searchMatch && "bg-warning/[0.08]",
                    activeMatch &&
                      "bg-warning/[0.18] outline outline-1 -outline-offset-1 outline-warning/50",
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
            {virtualized && virtual.bottom > 0 ? (
              <span
                aria-hidden="true"
                className="block"
                style={{ height: `${virtual.bottom}px` }}
              />
            ) : null}
          </code>
        </pre>
      )}
    </div>
  );
}
