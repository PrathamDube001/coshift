import { GitCompareArrows } from "lucide-react";
import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type UIEventHandler,
} from "react";

import { CodeSearchBar } from "@/components/playground/CodeSearch";
import { CopyCodeButton, StatusPill } from "@/components/playground/PlaygroundUi";
import { useVirtualLines } from "@/hooks/use-virtual-lines";
import { highlightLine } from "@/components/site/Code";
import { diffStats, formatDiffForClipboard } from "@/lib/playground/diff";
import {
  clampSearchIndex,
  findLineMatches,
  moveSearchIndex,
  type PlaygroundSearchState,
} from "@/lib/playground/search";
import type { PlaygroundDiffLine } from "@/lib/playground/types";
import { cn } from "@/lib/utils";

const VIRTUALIZATION_THRESHOLD = 500;
const DIFF_ROW_HEIGHT = 20;
const diffRowHeight = () => DIFF_ROW_HEIGHT;

function DiffRow({
  line,
  index,
  searchMatch,
  activeMatch,
}: {
  line: PlaygroundDiffLine;
  index: number;
  searchMatch: boolean;
  activeMatch: boolean;
}) {
  const prefix = line.type === "add" ? "+" : line.type === "remove" ? "−" : " ";
  return (
    <span
      data-search-match={searchMatch ? "true" : "false"}
      data-search-active={activeMatch ? "true" : "false"}
      className={cn(
        "flex min-w-full border-l-2 border-transparent",
        line.type === "add" && "border-success/40 bg-success/[0.07]",
        line.type === "remove" && "border-destructive/40 bg-destructive/[0.07]",
        searchMatch && "bg-warning/[0.08]",
        activeMatch && "bg-warning/[0.18] outline outline-1 -outline-offset-1 outline-warning/50",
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
  searchState,
  onSearchStateChange,
  initialScrollTop = 0,
  onScrollTopChange,
  lineEnding = "\n",
}: {
  diff: PlaygroundDiffLine[];
  className?: string;
  maxHeightClassName?: string;
  searchState?: PlaygroundSearchState;
  onSearchStateChange?: (state: PlaygroundSearchState) => void;
  initialScrollTop?: number;
  onScrollTopChange?: (scrollTop: number) => void;
  lineEnding?: string;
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
  const { scrollToIndex, scrollToOffset } = virtual;

  const [localSearch, setLocalSearch] = useState<PlaygroundSearchState>({
    query: "",
    activeIndex: 0,
  });
  const controlledSearch = searchState !== undefined && onSearchStateChange !== undefined;
  const search = controlledSearch ? searchState : localSearch;
  const updateSearch = useCallback(
    (next: PlaygroundSearchState) => {
      if (controlledSearch && onSearchStateChange) onSearchStateChange(next);
      else setLocalSearch(next);
    },
    [controlledSearch, onSearchStateChange],
  );

  useEffect(() => {
    if (controlledSearch) return;
    setLocalSearch({ query: "", activeIndex: 0 });
  }, [diff, controlledSearch]);

  const searchLines = useMemo(() => diff.map((line) => line.text), [diff]);
  const matches = useMemo(
    () => findLineMatches(searchLines, search.query),
    [search.query, searchLines],
  );
  const safeSearchIndex = clampSearchIndex(search.activeIndex, matches.length);
  const activeLine = matches[safeSearchIndex] ?? null;
  const matchLines = useMemo(() => new Set(matches), [matches]);

  useEffect(() => {
    if (activeLine === null) return;
    scrollToIndex(activeLine);
  }, [activeLine, scrollToIndex]);

  const restoredScroll = useRef(false);
  useEffect(() => {
    if (restoredScroll.current) return;
    restoredScroll.current = true;
    if (activeLine !== null) return;
    if (initialScrollTop > 0) scrollToOffset(initialScrollTop);
  }, [activeLine, initialScrollTop, scrollToOffset]);

  const copyText = useMemo(() => formatDiffForClipboard(diff, lineEnding), [diff, lineEnding]);
  const noteId = useId();

  const handleScroll: UIEventHandler<HTMLDivElement> = (event) => {
    onScrollTopChange?.(event.currentTarget.scrollTop);
  };

  const handleQueryChange = (query: string) => {
    updateSearch({ query, activeIndex: 0 });
  };

  const moveMatch = (direction: 1 | -1) => {
    updateSearch({
      query: search.query,
      activeIndex: moveSearchIndex(safeSearchIndex, matches.length, direction),
    });
  };

  const longestText = useMemo(() => {
    if (!virtualized) return null;
    let longest = "";
    for (const line of diff) {
      if (line.text.length > longest.length) longest = line.text;
    }
    return longest;
  }, [diff, virtualized]);
  const visibleDiff = virtualized ? diff.slice(virtual.start, virtual.end) : diff;
  const renderedStart = virtualized ? virtual.start + 1 : diff.length > 0 ? 1 : 0;
  const renderedEnd = virtualized ? virtual.end : diff.length;

  return (
    <div className={cn("space-y-3", className)}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <GitCompareArrows aria-hidden="true" className="h-3.5 w-3.5 text-muted-foreground" />
          <h3 className="font-mono text-[11px] uppercase tracking-[0.13em] text-muted-foreground">
            Unified diff
          </h3>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-1.5 font-mono text-[10px]">
          <StatusPill tone="neutral" className="border-success/20 bg-success/[0.06] text-success">
            +{stats.additions}
          </StatusPill>
          <StatusPill
            tone="neutral"
            className="border-destructive/20 bg-destructive/[0.06] text-destructive"
          >
            −{stats.removals}
          </StatusPill>
          <CopyCodeButton
            text={copyText}
            label="Copy complete diff"
            disabled={diff.length === 0}
            disabledTitle="There is no diff content to copy"
          />
        </div>
      </div>

      {stats.additions === 0 && stats.removals === 0 ? (
        <p className="rounded-md border border-border bg-background/35 px-3 py-2 text-xs text-muted-foreground">
          The proposed code is textually identical to the original source.
        </p>
      ) : (
        <>
          <div className="flex min-h-8 items-center rounded-md border border-border bg-background/35 px-2 py-1">
            <CodeSearchBar
              query={search.query}
              onQueryChange={handleQueryChange}
              matchCount={matches.length}
              activeIndex={safeSearchIndex}
              onPrevious={() => moveMatch(-1)}
              onNext={() => moveMatch(1)}
              label="Find in unified diff"
            />
          </div>
          <p className="text-[10px] leading-relaxed text-muted-foreground">
            Find and copy operate on the complete diff. Text selection is limited to mounted rows in
            large diffs.
          </p>
          <div
            ref={containerRef}
            role="region"
            aria-label="Unified diff between original and proposed code"
            aria-describedby={virtualized ? noteId : undefined}
            data-virtualized={virtualized ? "true" : "false"}
            data-total-lines={diff.length}
            data-rendered-start={renderedStart}
            data-rendered-end={renderedEnd}
            data-total-height={Math.round(virtual.totalHeight)}
            data-search-active-line={activeLine === null ? undefined : activeLine + 1}
            tabIndex={0}
            onScroll={handleScroll}
            className={cn(
              "overflow-auto rounded-lg border border-border bg-background/45",
              maxHeightClassName,
            )}
          >
            {virtualized ? (
              <p id={noteId} className="sr-only">
                This large diff mounts only visible lines. Use the find field to search all{" "}
                {diff.length} rows. The copy action copies the complete diff, including rows that
                are not mounted. Text selection is limited to the rows currently rendered.
              </p>
            ) : null}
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
                  <span
                    aria-hidden="true"
                    className="block"
                    style={{ height: `${virtual.top}px` }}
                  />
                ) : null}
                {visibleDiff.map((line, offset) => {
                  const index = virtualized ? virtual.start + offset : offset;
                  return (
                    <DiffRow
                      key={`${line.type}-${index}`}
                      line={line}
                      index={index}
                      searchMatch={matchLines.has(index)}
                      activeMatch={activeLine === index}
                    />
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
          </div>
        </>
      )}
    </div>
  );
}
