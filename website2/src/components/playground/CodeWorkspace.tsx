import {
  AlertTriangle,
  ArrowRight,
  Check,
  FileCode2,
  FileUp,
  GitCompareArrows,
  Link2,
  Loader2,
  Maximize2,
  Minimize2,
  Minus,
  MinusCircle,
  PanelRight,
  PlugZap,
  Plus,
  ShieldCheck,
  Sparkles,
  WrapText,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode, type Ref } from "react";

import { UnifiedDiffView } from "@/components/playground/DiffView";
import { CodeSearchBar } from "@/components/playground/CodeSearch";
import {
  CopyCodeButton,
  DownloadCodeButton,
  EmptyState,
  Spinner,
  StatusPill,
} from "@/components/playground/PlaygroundUi";
import { CodeSurface } from "@/components/playground/SourceCode";
import { proposedFileName, splitCodeLines, detectLineEnding } from "@/lib/playground/file";
import {
  clampSearchIndex,
  findLineMatches,
  moveSearchIndex,
  type PlaygroundSearchState,
} from "@/lib/playground/search";
import type {
  PlaygroundAnalysisErrorReason,
  PlaygroundAnalysisState,
  PlaygroundDiffLine,
  PlaygroundSource,
} from "@/lib/playground/types";
import { cn } from "@/lib/utils";

type StageState = "pending" | "active" | "complete" | "error" | "skipped";
type MobileView = "original" | "proposed" | "diff";

const ERROR_TITLES: Record<PlaygroundAnalysisErrorReason, string> = {
  syntax: "Invalid Python syntax",
  "too-large": "Source exceeds analysis limits",
  "invalid-request": "Analysis request rejected",
  unavailable: "Backend unavailable",
  server: "Analysis service error",
  request: "Analysis failed",
  timeout: "Analysis timed out",
};

function isRetryable(reason: PlaygroundAnalysisErrorReason): boolean {
  return (
    reason === "unavailable" || reason === "server" || reason === "request" || reason === "timeout"
  );
}

const STAGES = ["Source", "Analyze", "Transform", "Review"] as const;
const MOBILE_VIEWS: ReadonlyArray<{ id: MobileView; label: string }> = [
  { id: "original", label: "Original" },
  { id: "proposed", label: "Proposed" },
  { id: "diff", label: "Diff" },
];
const MIN_FONT_SIZE = 11;
const MAX_FONT_SIZE = 18;

function workflowStates(
  source: PlaygroundSource | null,
  analysis: PlaygroundAnalysisState,
  hasProposal: boolean,
  backendConfigured: boolean,
): StageState[] {
  const sourceState: StageState = source ? "complete" : "active";
  let analyzeState: StageState = "pending";
  let transformState: StageState = "pending";
  let reviewState: StageState = "pending";

  if (source) {
    if (analysis.status === "ready") analyzeState = "complete";
    else if (analysis.status === "error" || analysis.status === "not-connected")
      analyzeState = "error";
    else if (analysis.status === "idle" && !backendConfigured) analyzeState = "error";
    else analyzeState = "active";
  }

  if (analysis.status === "ready") {
    transformState = hasProposal ? "complete" : "skipped";
    if (hasProposal) reviewState = "active";
  }

  return [sourceState, analyzeState, transformState, reviewState];
}

function stageStatusText(state: StageState): string {
  if (state === "complete") return "complete";
  if (state === "active") return "current stage";
  if (state === "error") return "unavailable";
  if (state === "skipped") return "no transformation applied";
  return "waiting";
}

function WorkflowIndicator({
  source,
  analysis,
  hasProposal,
  backendConfigured,
}: {
  source: PlaygroundSource | null;
  analysis: PlaygroundAnalysisState;
  hasProposal: boolean;
  backendConfigured: boolean;
}) {
  const states = workflowStates(source, analysis, hasProposal, backendConfigured);

  return (
    <div className="px-1">
      <h3 className="sr-only">Analysis workflow</h3>
      <ol className="flex items-center justify-between gap-1 overflow-x-auto pb-0.5 sm:justify-start">
        {STAGES.map((stage, index) => {
          const state = states[index] ?? "pending";
          return (
            <li
              key={stage}
              aria-current={state === "active" ? "step" : undefined}
              className="flex min-w-0 flex-1 items-center gap-1.5 last:flex-none"
            >
              <span
                className={cn(
                  "grid h-5 w-5 shrink-0 place-items-center rounded-full border font-mono text-[9px]",
                  state === "complete" && "border-primary/50 bg-accent text-accent-foreground",
                  state === "active" && "border-primary bg-primary/15 text-foreground",
                  state === "error" && "border-destructive/50 bg-destructive/10 text-destructive",
                  state === "skipped" && "border-warning/40 bg-warning/10 text-warning",
                  state === "pending" && "border-border bg-surface-2 text-muted-foreground",
                )}
              >
                {state === "complete" ? (
                  <Check aria-hidden="true" className="h-3 w-3" />
                ) : state === "error" ? (
                  <AlertTriangle aria-hidden="true" className="h-2.5 w-2.5" />
                ) : (
                  index + 1
                )}
              </span>
              <span
                className={cn(
                  "shrink-0 text-[10px] font-medium sm:text-[11px]",
                  state === "active" || state === "complete"
                    ? "text-foreground"
                    : state === "error"
                      ? "text-destructive"
                      : state === "skipped"
                        ? "text-warning"
                        : "text-muted-foreground",
                )}
              >
                {stage}
              </span>
              <span className="sr-only">: {stageStatusText(state)}</span>
              {index < STAGES.length - 1 ? (
                <span
                  aria-hidden="true"
                  className={cn(
                    "mx-1 hidden h-px min-w-2 flex-1 sm:block",
                    state === "complete" ? "bg-primary/40" : "bg-border",
                  )}
                />
              ) : null}
            </li>
          );
        })}
      </ol>
    </div>
  );
}

function CodePanel({
  id,
  title,
  meta,
  code,
  empty,
  addedLineNumbers,
  removedLineNumbers,
  badge,
  actions,
  busy,
  mobileActive,
  wrap,
  fontSize,
  heightClassName,
  containerRef,
  onScroll,
}: {
  id: string;
  title: string;
  meta: string;
  code: string | null;
  empty: ReactNode;
  addedLineNumbers?: ReadonlySet<number>;
  removedLineNumbers?: ReadonlySet<number>;
  badge?: ReactNode;
  actions: ReactNode;
  busy?: boolean;
  mobileActive: boolean;
  wrap: boolean;
  fontSize: number;
  heightClassName: string;
  containerRef: Ref<HTMLDivElement>;
  onScroll: () => void;
}) {
  const lines = useMemo(() => (code === null ? [] : splitCodeLines(code)), [code]);
  const [searchQuery, setSearchQuery] = useState("");
  const [activeSearchIndex, setActiveSearchIndex] = useState(0);
  const matches = useMemo(() => findLineMatches(lines, searchQuery), [lines, searchQuery]);
  const safeSearchIndex = clampSearchIndex(activeSearchIndex, matches.length);
  const activeSearchLine = matches[safeSearchIndex] ?? null;
  const findLabel = `Find in ${title.toLocaleLowerCase()}`;

  useEffect(() => {
    setSearchQuery("");
    setActiveSearchIndex(0);
  }, [code]);

  const handleSearchQueryChange = (nextQuery: string) => {
    setSearchQuery(nextQuery);
    setActiveSearchIndex(0);
  };

  return (
    <section
      aria-labelledby={id}
      data-mobile-active={mobileActive ? "true" : "false"}
      className={cn(
        "min-w-0 shrink-0 flex-col overflow-hidden rounded-xl border border-border bg-surface lg:flex",
        mobileActive ? "flex" : "hidden",
        heightClassName,
      )}
    >
      <div className="flex min-h-12 shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border px-3 py-2 sm:px-4">
        <div className="flex min-w-0 items-center gap-2">
          <span aria-hidden="true" className="h-1.5 w-1.5 shrink-0 rounded-full bg-primary" />
          <div className="min-w-0">
            <h2 id={id} className="truncate text-[13px] font-medium text-foreground">
              {title}
            </h2>
            <p className="mt-0.5 truncate font-mono text-[10px] text-muted-foreground">{meta}</p>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          {badge}
          {actions}
        </div>
      </div>
      {code !== null ? (
        <div className="flex min-h-9 shrink-0 items-center border-b border-border bg-background/35 px-2 py-1">
          <CodeSearchBar
            query={searchQuery}
            onQueryChange={handleSearchQueryChange}
            matchCount={matches.length}
            activeIndex={safeSearchIndex}
            onPrevious={() =>
              setActiveSearchIndex((index) => moveSearchIndex(index, matches.length, -1))
            }
            onNext={() =>
              setActiveSearchIndex((index) => moveSearchIndex(index, matches.length, 1))
            }
            label={findLabel}
          />
        </div>
      ) : null}
      <CodeSurface
        code={code}
        label={`${title}, read-only code viewer`}
        empty={empty}
        {...(addedLineNumbers ? { addedLineNumbers } : {})}
        {...(removedLineNumbers ? { removedLineNumbers } : {})}
        {...(busy !== undefined ? { busy } : {})}
        wrap={wrap}
        fontSize={fontSize}
        containerRef={containerRef}
        onScroll={onScroll}
        searchMatchLines={matches}
        activeSearchLine={activeSearchLine}
      />
    </section>
  );
}

function ProposedEmptyState({
  source,
  analysis,
  backendConfigured,
}: {
  source: PlaygroundSource | null;
  analysis: PlaygroundAnalysisState;
  backendConfigured: boolean;
}) {
  if (!source) {
    return (
      <EmptyState icon={FileUp} title="No source loaded">
        Choose or drop a .py file to populate the original source. Proposed code appears only after
        an analysis result exists.
      </EmptyState>
    );
  }

  if (analysis.status === "analyzing") {
    return (
      <EmptyState
        icon={Sparkles}
        title="Waiting for analysis"
        action={<Spinner className="h-4 w-4 text-accent-foreground" />}
      >
        The analysis request is in progress. This panel will stay empty until a response arrives.
      </EmptyState>
    );
  }

  if (analysis.status === "not-connected" || (analysis.status === "idle" && !backendConfigured)) {
    return (
      <EmptyState icon={PlugZap} title="Backend not connected">
        The source is available locally, but no proposal can be generated until a Kimiko analysis
        endpoint is connected. Nothing is simulated here.
      </EmptyState>
    );
  }

  if (analysis.status === "error") {
    return (
      <EmptyState icon={AlertTriangle} title={ERROR_TITLES[analysis.reason]}>
        {analysis.message}
      </EmptyState>
    );
  }

  if (analysis.status === "ready") {
    return (
      <EmptyState
        icon={MinusCircle}
        title={
          analysis.result.outcome === "blocked"
            ? "Transformation blocked"
            : "No transformation returned"
        }
      >
        {analysis.result.outcome === "blocked"
          ? "The engine rejected every candidate it considered. Review the Safety and Findings tabs for the reported hazards."
          : "The analysis returned no proposed rewrite. Review the Safety and Findings tabs before assuming why no change was offered."}
      </EmptyState>
    );
  }

  return (
    <EmptyState icon={Sparkles} title="Awaiting analysis">
      Run analysis to see whether Kimiko proposes a transformation. Nothing is generated by this
      page.
    </EmptyState>
  );
}

function MobileDiffPane({
  source,
  analysis,
  proposedCode,
  diff,
  active,
  heightClassName,
  searchState,
  onSearchStateChange,
  initialScrollTop,
  onScrollTopChange,
  lineEnding,
}: {
  source: PlaygroundSource | null;
  analysis: PlaygroundAnalysisState;
  proposedCode: string | null;
  diff: PlaygroundDiffLine[] | null;
  active: boolean;
  heightClassName: string;
  searchState: PlaygroundSearchState;
  onSearchStateChange: (state: PlaygroundSearchState) => void;
  initialScrollTop: number;
  onScrollTopChange: (scrollTop: number) => void;
  lineEnding: string;
}) {
  let content: ReactNode;
  if (!active) {
    content = null;
  } else if (!source) {
    content = (
      <EmptyState icon={GitCompareArrows} title="No source loaded">
        Choose a Python file before a comparison can be made.
      </EmptyState>
    );
  } else if (analysis.status === "analyzing") {
    content = (
      <EmptyState icon={Loader2} title="Waiting for a diff">
        The analysis request is in progress. A diff appears only after a real response arrives.
      </EmptyState>
    );
  } else if (analysis.status === "ready" && (proposedCode === null || proposedCode.length === 0)) {
    content = (
      <EmptyState
        icon={GitCompareArrows}
        title={analysis.result.outcome === "blocked" ? "No applied changes" : "No proposed change"}
      >
        {analysis.result.outcome === "blocked"
          ? "The engine blocked every candidate it considered, so no diff exists."
          : "The analysis returned no proposed code, so there is no diff to display."}
      </EmptyState>
    );
  } else if (analysis.status !== "ready" || diff === null) {
    content = (
      <EmptyState icon={GitCompareArrows} title="No diff yet">
        A diff appears only after the engine returns proposed code. No placeholder comparison is
        shown.
      </EmptyState>
    );
  } else {
    content = (
      <div className="p-3 sm:p-4">
        <UnifiedDiffView
          diff={diff}
          maxHeightClassName="max-h-none"
          searchState={searchState}
          onSearchStateChange={onSearchStateChange}
          initialScrollTop={initialScrollTop}
          onScrollTopChange={onScrollTopChange}
          lineEnding={lineEnding}
        />
      </div>
    );
  }

  return (
    <section
      aria-labelledby="mobile-diff-heading"
      data-mobile-active={active ? "true" : "false"}
      className={cn(
        "min-w-0 shrink-0 flex-col overflow-hidden rounded-xl border border-border bg-surface lg:hidden",
        active ? "flex" : "hidden",
        heightClassName,
      )}
    >
      <div className="flex min-h-12 shrink-0 items-center justify-between gap-2 border-b border-border px-3 py-2 sm:px-4">
        <div className="flex min-w-0 items-center gap-2">
          <span
            aria-hidden="true"
            className="grid h-5 w-5 shrink-0 place-items-center rounded border border-primary/20 bg-accent text-accent-foreground"
          >
            <GitCompareArrows className="h-3 w-3" />
          </span>
          <div>
            <h2 id="mobile-diff-heading" className="text-[13px] font-medium text-foreground">
              Diff
            </h2>
            <p className="font-mono text-[10px] text-muted-foreground">
              Original and proposed source
            </p>
          </div>
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-auto overscroll-contain">{content}</div>
    </section>
  );
}

export function CodeWorkspace({
  source,
  analysis,
  proposedCode,
  diff,
  hasProposal,
  backendConfigured,
  inspectorOpen,
  onOpenInspector,
  onAnalyze,
}: {
  source: PlaygroundSource | null;
  analysis: PlaygroundAnalysisState;
  proposedCode: string | null;
  diff: PlaygroundDiffLine[] | null;
  hasProposal: boolean;
  backendConfigured: boolean;
  inspectorOpen: boolean;
  onOpenInspector: () => void;
  onAnalyze: () => void;
}) {
  const [fontSize, setFontSize] = useState(14);
  const [wrap, setWrap] = useState(false);
  const [syncScroll, setSyncScroll] = useState(true);
  const [mobileView, setMobileView] = useState<MobileView>("original");
  const [focusMode, setFocusMode] = useState(false);
  const [mobileDiffSearch, setMobileDiffSearch] = useState<PlaygroundSearchState>({
    query: "",
    activeIndex: 0,
  });
  const mobileDiffScrollTop = useRef(0);
  const diffLineEnding = useMemo(() => detectLineEnding(source?.content), [source?.content]);

  useEffect(() => {
    setMobileDiffSearch({ query: "", activeIndex: 0 });
    mobileDiffScrollTop.current = 0;
  }, [diff]);

  const originalRef = useRef<HTMLDivElement>(null);
  const proposedRef = useRef<HTMLDivElement>(null);
  const lastScrollSync = useRef(0);
  const focusButtonRef = useRef<HTMLButtonElement>(null);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setMobileView("original");
  }, [source]);

  useEffect(() => {
    if (hasProposal) setMobileView("proposed");
  }, [hasProposal]);

  useEffect(() => {
    if (!source) setFocusMode(false);
  }, [source]);

  useEffect(() => {
    if (!focusMode) return;

    const previousOverflow = document.body.style.overflow;
    const focusButton = focusButtonRef.current;
    document.body.style.overflow = "hidden";
    focusButton?.focus();

    const focusableSelector =
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    const getFocusable = () =>
      Array.from(rootRef.current?.querySelectorAll<HTMLElement>(focusableSelector) ?? []).filter(
        (element) => element.getClientRects().length > 0,
      );

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setFocusMode(false);
        return;
      }
      if (event.key !== "Tab") return;

      const focusable = getFocusable();
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement;
      if (!first || !last) return;

      if (!rootRef.current?.contains(active)) {
        event.preventDefault();
        first.focus();
      } else if (event.shiftKey && active === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && active === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", handleKeyDown);

    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      document.body.style.overflow = previousOverflow;
      if (focusButton?.isConnected) focusButton.focus();
    };
  }, [focusMode]);

  const handlePaneScroll = useCallback(
    (origin: "original" | "proposed") => {
      if (!syncScroll) return;
      const from = origin === "original" ? originalRef.current : proposedRef.current;
      const to = origin === "original" ? proposedRef.current : originalRef.current;
      if (!from || !to) return;

      const now = Date.now();
      if (now - lastScrollSync.current < 80) return;

      const fromScrollable = from.scrollHeight - from.clientHeight;
      const toScrollable = to.scrollHeight - to.clientHeight;
      if (fromScrollable <= 0 || toScrollable <= 0) return;

      const next = Math.round((from.scrollTop / fromScrollable) * toScrollable);
      if (Math.abs(to.scrollTop - next) < 1) return;
      lastScrollSync.current = now;
      to.scrollTop = next;
    },
    [syncScroll],
  );

  const addedLineNumbers = useMemo(() => {
    if (!diff) return null;
    const lines = new Set<number>();
    for (const line of diff) {
      if (line.type === "add" && line.newLine !== null) lines.add(line.newLine);
    }
    return lines;
  }, [diff]);

  const removedLineNumbers = useMemo(() => {
    if (!diff) return null;
    const lines = new Set<number>();
    for (const line of diff) {
      if (line.type === "remove" && line.oldLine !== null) lines.add(line.oldLine);
    }
    return lines;
  }, [diff]);

  const codeHeightClassName = focusMode
    ? "h-[calc(100vh-180px)] min-h-[280px]"
    : "h-[min(62vh,600px)] min-h-[360px] lg:h-[clamp(420px,70vh,900px)] lg:min-h-0";

  const analyzeDisabled = !source || !backendConfigured || analysis.status === "analyzing";
  const analyzeLabel =
    analysis.status === "ready"
      ? "Re-analyze source"
      : analysis.status === "error" && isRetryable(analysis.reason)
        ? "Try analysis again"
        : "Analyze source";

  const handleResultsOpen = () => {
    if (focusMode) setFocusMode(false);
    onOpenInspector();
    window.requestAnimationFrame(() => {
      const results = document.getElementById("playground-results");
      if (!results) return;
      const reduceMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
      results.scrollIntoView?.({
        behavior: reduceMotion ? "auto" : "smooth",
        block: "start",
      });
      results.focus({ preventScroll: true });
    });
  };

  return (
    <div
      ref={rootRef}
      data-testid="code-comparison"
      data-active-view={mobileView}
      data-focus-mode={focusMode ? "true" : "false"}
      role={focusMode ? "dialog" : undefined}
      aria-label={focusMode ? "Expanded code comparison" : undefined}
      aria-modal={focusMode ? "true" : undefined}
      className={cn(
        "space-y-3",
        focusMode && "fixed inset-0 z-[60] flex flex-col overflow-y-auto bg-background p-3 sm:p-4",
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-foreground">Code comparison</h2>
          <p className="mt-0.5 text-[11px] text-muted-foreground">
            Read the original and proposed source at full readability.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={onAnalyze}
            disabled={analyzeDisabled}
            title={
              !source
                ? "Load a Python file before running analysis"
                : !backendConfigured
                  ? "Connect a Kimiko analysis endpoint to run analysis"
                  : undefined
            }
            className="inline-flex h-8 items-center gap-1.5 rounded border border-primary/40 bg-accent px-2.5 text-[11px] font-medium text-accent-foreground transition-colors hover:border-primary/60 hover:bg-primary/15 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {analysis.status === "analyzing" ? (
              <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Sparkles aria-hidden="true" className="h-3.5 w-3.5" />
            )}
            {analysis.status === "analyzing" ? "Analyzing…" : analyzeLabel}
          </button>
          <button
            type="button"
            aria-controls="playground-results"
            onClick={handleResultsOpen}
            className={cn(
              "inline-flex h-8 items-center gap-1.5 rounded border px-2.5 text-[11px] transition-colors",
              inspectorOpen
                ? "border-primary/30 bg-accent text-accent-foreground"
                : "border-border bg-surface-2 text-muted-foreground hover:border-border-strong hover:text-foreground",
            )}
          >
            <PanelRight aria-hidden="true" className="h-3.5 w-3.5" />
            Results
          </button>
        </div>
      </div>

      {!focusMode ? (
        <WorkflowIndicator
          source={source}
          analysis={analysis}
          hasProposal={hasProposal}
          backendConfigured={backendConfigured}
        />
      ) : null}

      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-surface/70 px-2 py-1.5">
        <div
          role="group"
          aria-label="Code view"
          className="flex items-center rounded border border-border bg-background/45 p-0.5 lg:hidden"
        >
          {MOBILE_VIEWS.map((view) => {
            const selected = mobileView === view.id;
            return (
              <button
                key={view.id}
                type="button"
                aria-pressed={selected}
                onClick={() => setMobileView(view.id)}
                className={cn(
                  "rounded px-2 py-1 text-[10px] font-medium transition-colors",
                  selected
                    ? "bg-accent text-accent-foreground"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                {view.label}
              </button>
            );
          })}
        </div>

        <div
          role="group"
          aria-label="Code font size"
          className="flex items-center rounded border border-border bg-background/45 p-0.5"
        >
          <button
            type="button"
            aria-label="Decrease code font size"
            disabled={fontSize <= MIN_FONT_SIZE}
            onClick={() => setFontSize((size) => Math.max(MIN_FONT_SIZE, size - 1))}
            className="grid h-6 w-6 place-items-center rounded text-muted-foreground transition-colors hover:bg-surface-2 hover:text-foreground disabled:cursor-not-allowed disabled:opacity-35"
          >
            <Minus aria-hidden="true" className="h-3 w-3" />
          </button>
          <span
            aria-live="polite"
            className="min-w-8 text-center font-mono text-[9px] tabular-nums text-muted-foreground"
          >
            {fontSize}px
          </span>
          <button
            type="button"
            aria-label="Increase code font size"
            disabled={fontSize >= MAX_FONT_SIZE}
            onClick={() => setFontSize((size) => Math.min(MAX_FONT_SIZE, size + 1))}
            className="grid h-6 w-6 place-items-center rounded text-muted-foreground transition-colors hover:bg-surface-2 hover:text-foreground disabled:cursor-not-allowed disabled:opacity-35"
          >
            <Plus aria-hidden="true" className="h-3 w-3" />
          </button>
        </div>

        <button
          type="button"
          aria-pressed={wrap}
          onClick={() => setWrap((current) => !current)}
          className={cn(
            "inline-flex h-7 items-center gap-1.5 rounded border px-2 text-[10px] transition-colors",
            wrap
              ? "border-primary/35 bg-accent text-accent-foreground"
              : "border-border bg-background/45 text-muted-foreground hover:text-foreground",
          )}
        >
          <WrapText aria-hidden="true" className="h-3.5 w-3.5" />
          <span>Wrap</span>
        </button>

        <button
          type="button"
          aria-pressed={syncScroll}
          onClick={() => setSyncScroll((current) => !current)}
          className={cn(
            "inline-flex h-7 items-center gap-1.5 rounded border px-2 text-[10px] transition-colors",
            syncScroll
              ? "border-primary/35 bg-accent text-accent-foreground"
              : "border-border bg-background/45 text-muted-foreground hover:text-foreground",
          )}
        >
          <Link2 aria-hidden="true" className="h-3.5 w-3.5" />
          <span>Sync scroll</span>
        </button>

        <button
          ref={focusButtonRef}
          type="button"
          aria-pressed={focusMode}
          aria-label={focusMode ? "Exit expanded comparison" : "Expand comparison"}
          disabled={!source}
          onClick={() => setFocusMode((current) => !current)}
          className="inline-flex h-7 items-center gap-1.5 rounded border border-border bg-background/45 px-2 text-[10px] text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground disabled:cursor-not-allowed disabled:opacity-35"
        >
          {focusMode ? (
            <Minimize2 aria-hidden="true" className="h-3.5 w-3.5" />
          ) : (
            <Maximize2 aria-hidden="true" className="h-3.5 w-3.5" />
          )}
          <span>{focusMode ? "Exit focus" : "Focus"}</span>
        </button>
      </div>

      <div className="relative grid min-w-0 gap-3 lg:grid-cols-2">
        <CodePanel
          id="original-code-heading"
          title="Original Code"
          meta={
            source
              ? `${source.name} · ${source.lineCount} ${source.lineCount === 1 ? "line" : "lines"}`
              : "No source loaded"
          }
          code={source?.content ?? null}
          mobileActive={mobileView === "original"}
          wrap={wrap}
          fontSize={fontSize}
          heightClassName={codeHeightClassName}
          containerRef={originalRef}
          onScroll={() => handlePaneScroll("original")}
          {...(removedLineNumbers ? { removedLineNumbers } : {})}
          badge={
            source ? (
              <StatusPill tone="neutral" className="hidden sm:inline-flex">
                Read-only
              </StatusPill>
            ) : null
          }
          actions={
            <CopyCodeButton
              text={source?.content ?? ""}
              label="Copy original code"
              disabled={source === null}
              disabledTitle="Load a Python file before copying its source"
            />
          }
          empty={
            <EmptyState icon={FileCode2} title="No source loaded">
              The original file appears here after you choose a local Python file. Its contents are
              never rewritten in place.
            </EmptyState>
          }
        />

        <span
          aria-hidden="true"
          className="pointer-events-none absolute left-1/2 top-6 z-10 hidden -translate-x-1/2 -translate-y-1/2 items-center justify-center rounded-full border border-primary/30 bg-background p-1.5 text-accent-foreground shadow-[0_0_20px_-6px_var(--color-primary)] lg:flex"
        >
          <ArrowRight className="h-3 w-3" />
        </span>

        <CodePanel
          id="proposed-code-heading"
          title="Proposed Code"
          meta={hasProposal ? "Returned for review" : "No proposal yet"}
          code={hasProposal ? proposedCode : null}
          mobileActive={mobileView === "proposed"}
          wrap={wrap}
          fontSize={fontSize}
          heightClassName={codeHeightClassName}
          containerRef={proposedRef}
          onScroll={() => handlePaneScroll("proposed")}
          busy={analysis.status === "analyzing"}
          badge={
            hasProposal ? (
              <StatusPill tone="accent" className="hidden sm:inline-flex">
                Awaiting review
              </StatusPill>
            ) : (
              <StatusPill tone="neutral" className="hidden sm:inline-flex">
                Not generated
              </StatusPill>
            )
          }
          actions={
            <>
              <DownloadCodeButton
                text={proposedCode ?? ""}
                fileName={source ? proposedFileName(source.name) : "source.proposed.py"}
                label="Download proposed .py"
                disabled={!hasProposal || source === null}
                disabledTitle="Available only after the engine returns proposed code"
              />
              <CopyCodeButton
                text={proposedCode ?? ""}
                label="Copy proposed code"
                disabled={!hasProposal}
                disabledTitle="Available after the engine returns proposed code"
              />
            </>
          }
          {...(addedLineNumbers ? { addedLineNumbers } : {})}
          empty={
            <ProposedEmptyState
              source={source}
              analysis={analysis}
              backendConfigured={backendConfigured}
            />
          }
        />

        <MobileDiffPane
          source={source}
          analysis={analysis}
          proposedCode={proposedCode}
          diff={diff}
          active={mobileView === "diff"}
          heightClassName={codeHeightClassName}
          searchState={mobileDiffSearch}
          onSearchStateChange={setMobileDiffSearch}
          initialScrollTop={mobileDiffScrollTop.current}
          onScrollTopChange={(scrollTop) => {
            mobileDiffScrollTop.current = scrollTop;
          }}
          lineEnding={diffLineEnding}
        />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 px-1">
        <p className="flex items-start gap-1.5 text-[10px] leading-relaxed text-muted-foreground">
          <ShieldCheck aria-hidden="true" className="mt-0.5 h-3 w-3 shrink-0 text-warning" />
          Returned code is a proposal. The original file is never modified, and nothing runs
          automatically.
        </p>
        {!wrap && source ? (
          <p className="font-mono text-[10px] text-muted-foreground/80">
            Long lines scroll horizontally. Enable Wrap to fit them.
          </p>
        ) : null}
        {source && source.lineCount > 500 ? (
          <p className="text-[10px] leading-relaxed text-muted-foreground">
            Large files are virtualized. Find and Copy cover the complete content; text selection
            covers the rows currently mounted.
          </p>
        ) : null}
      </div>
    </div>
  );
}
