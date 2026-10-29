import {
  AlertTriangle,
  ChevronDown,
  CircleHelp,
  FileSearch,
  GitCompareArrows,
  Info,
  Loader2,
  PanelRight,
  ShieldCheck,
  Sparkles,
  Upload,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";

import { UnifiedDiffView } from "@/components/playground/DiffView";
import { EmptyState, playgroundPanelClass, Spinner } from "@/components/playground/PlaygroundUi";
import { AnalysisPipeline, SafetyMetrics } from "@/components/playground/SidePanels";
import { detectLineEnding } from "@/lib/playground/file";
import type { PlaygroundSearchState } from "@/lib/playground/search";
import type {
  PlaygroundAnalysisErrorReason,
  PlaygroundAnalysisState,
  PlaygroundDiffLine,
  PlaygroundFinding,
  PlaygroundFindingKind,
  PlaygroundSafetyCounts,
  PlaygroundSource,
  PlaygroundTabId,
} from "@/lib/playground/types";
import { cn } from "@/lib/utils";

const TABS: ReadonlyArray<{ id: PlaygroundTabId; label: string }> = [
  { id: "analysis", label: "Analysis" },
  { id: "diff", label: "Diff" },
  { id: "safety", label: "Safety" },
  { id: "findings", label: "Findings" },
];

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

const FINDING_META: Record<
  PlaygroundFindingKind,
  { icon: typeof AlertTriangle; label: string; text: string; border: string; background: string }
> = {
  hazard: {
    icon: AlertTriangle,
    label: "Hazard",
    text: "text-destructive",
    border: "border-destructive/25",
    background: "bg-destructive/[0.06]",
  },
  applied: {
    icon: Sparkles,
    label: "Applied in output",
    text: "text-accent-foreground",
    border: "border-primary/30",
    background: "bg-accent/50",
  },
  unsupported: {
    icon: CircleHelp,
    label: "Unsupported / not evaluated",
    text: "text-warning",
    border: "border-warning/25",
    background: "bg-warning/[0.05]",
  },
  info: {
    icon: Info,
    label: "Information",
    text: "text-muted-foreground",
    border: "border-border",
    background: "bg-background/35",
  },
};

function AnalyzeButton({
  onAnalyze,
  children = "Analyze source",
}: {
  onAnalyze: () => void;
  children?: string;
}) {
  return (
    <button
      type="button"
      onClick={onAnalyze}
      className="inline-flex items-center justify-center gap-2 rounded-md border border-primary/40 bg-accent px-3.5 py-2 text-xs font-medium text-accent-foreground transition-colors hover:border-primary/60 hover:bg-primary/15"
    >
      <Sparkles aria-hidden="true" className="h-3.5 w-3.5" />
      {children}
    </button>
  );
}

function AnalysisTab({
  source,
  analysis,
  backendConfigured,
  onAnalyze,
  pipelineOpen,
  onPipelineOpenChange,
}: {
  source: PlaygroundSource | null;
  analysis: PlaygroundAnalysisState;
  backendConfigured: boolean;
  onAnalyze: () => void;
  pipelineOpen: boolean;
  onPipelineOpenChange: (open: boolean) => void;
}) {
  let content: ReactNode;

  if (!source) {
    content = (
      <EmptyState icon={Upload} title="Choose a Python file">
        The playground has not received source code. Nothing has been analyzed, and no proposal or
        safety result exists.
      </EmptyState>
    );
  } else if (analysis.status === "analyzing") {
    content = (
      <EmptyState
        icon={Loader2}
        title="Waiting for analysis"
        action={<Spinner className="h-4 w-4 text-accent-foreground" />}
      >
        The request is in progress. Results are not shown until the analysis service responds.
      </EmptyState>
    );
  } else if (analysis.status === "ready") {
    const result = analysis.result;
    const proposed = result.proposedCode !== null && result.proposedCode.length > 0;
    const ReadyIcon =
      result.outcome === "proposed"
        ? Sparkles
        : result.outcome === "blocked"
          ? ShieldCheck
          : FileSearch;
    const readyTitle =
      result.outcome === "proposed"
        ? "Proposal returned"
        : result.outcome === "blocked"
          ? "Transformations blocked"
          : "No transformation returned";
    content = (
      <div className="space-y-3">
        <div className="flex items-start gap-3">
          <span className="mt-0.5 grid h-8 w-8 shrink-0 place-items-center rounded-md border border-primary/25 bg-accent text-accent-foreground">
            <ReadyIcon aria-hidden="true" className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <p className="text-sm font-medium">{readyTitle}</p>
            <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
              {result.summary ??
                "The service returned a result. Review the Diff, Safety, and Findings views before using anything."}
            </p>
          </div>
        </div>

        <dl className="grid gap-px overflow-hidden rounded-lg border border-border bg-border sm:grid-cols-3">
          <div className="bg-background/55 p-3">
            <dt className="text-[10px] text-muted-foreground">Proposed output</dt>
            <dd className="mt-1 font-mono text-xs text-foreground">
              {proposed ? "Available" : "None returned"}
            </dd>
          </div>
          <div className="bg-background/55 p-3">
            <dt className="text-[10px] text-muted-foreground">Findings</dt>
            <dd className="mt-1 font-mono text-xs text-foreground">{result.findings.length}</dd>
          </div>
          <div className="bg-background/55 p-3">
            <dt className="text-[10px] text-muted-foreground">Application</dt>
            <dd className="mt-1 font-mono text-xs text-foreground">Not applied</dd>
          </div>
        </dl>

        <p className="text-[10px] leading-relaxed text-muted-foreground">
          Returned code is a proposal for review. It is not written back to your original file, and
          no verification result is implied beyond the findings listed here.
        </p>
      </div>
    );
  } else if (analysis.status === "not-connected" || !backendConfigured) {
    content = (
      <EmptyState icon={ShieldCheck} title="Analysis backend not connected">
        The file is loaded locally, but no analysis can run until the Kimiko service is connected.
        Configure{" "}
        <code className="font-mono text-[10px] text-foreground">VITE_KIMIKO_ANALYSIS_URL</code> to
        enable analysis. This page does not simulate results.
      </EmptyState>
    );
  } else if (analysis.status === "error") {
    content = (
      <EmptyState
        icon={AlertTriangle}
        title={ERROR_TITLES[analysis.reason]}
        {...(isRetryable(analysis.reason)
          ? { action: <AnalyzeButton onAnalyze={onAnalyze}>Try analysis again</AnalyzeButton> }
          : {})}
      >
        {analysis.message}
        {analysis.reason === "syntax"
          ? " Correct the Python source and choose the file again."
          : analysis.reason === "too-large"
            ? " Choose a smaller .py file."
            : null}
      </EmptyState>
    );
  } else {
    content = (
      <EmptyState
        icon={Sparkles}
        title="Ready to analyze"
        action={<AnalyzeButton onAnalyze={onAnalyze} />}
      >
        The file is loaded locally and has not been analyzed. No proposed code, diff, or safety
        result exists yet.
      </EmptyState>
    );
  }

  return (
    <div className="space-y-3">
      {content}
      <details
        open={pipelineOpen}
        onToggle={(event) => onPipelineOpenChange(event.currentTarget.open)}
        className="group rounded-lg border border-border bg-background/30"
      >
        <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3 py-2.5 text-[11px] text-muted-foreground transition-colors hover:text-foreground">
          <span className="flex items-center gap-2">
            <Sparkles aria-hidden="true" className="h-3.5 w-3.5" />
            Analysis pipeline
          </span>
          <ChevronDown
            aria-hidden="true"
            className="h-3.5 w-3.5 transition-transform group-open:rotate-180"
          />
        </summary>
        <div className="border-t border-border px-3 py-3">
          <AnalysisPipeline
            sourceLoaded={source !== null}
            analysis={analysis}
            backendConfigured={backendConfigured}
          />
        </div>
      </details>
    </div>
  );
}

function DiffTab({
  source,
  analysis,
  proposedCode,
  diff,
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
  searchState: PlaygroundSearchState;
  onSearchStateChange: (state: PlaygroundSearchState) => void;
  initialScrollTop: number;
  onScrollTopChange: (scrollTop: number) => void;
  lineEnding: string;
}) {
  if (!source) {
    return (
      <EmptyState icon={FileSearch} title="No source loaded">
        Choose a Python file before a comparison can be made.
      </EmptyState>
    );
  }

  if (analysis.status === "analyzing") {
    return (
      <EmptyState icon={Loader2} title="Waiting for a diff">
        The analysis request is in progress. A diff appears only after a real response arrives.
      </EmptyState>
    );
  }

  if (analysis.status === "not-connected") {
    return (
      <EmptyState icon={GitCompareArrows} title="No diff available">
        No analysis backend is connected, so no proposed change exists to compare.
      </EmptyState>
    );
  }

  if (analysis.status === "error") {
    return (
      <EmptyState icon={AlertTriangle} title="No diff available">
        {analysis.message}
      </EmptyState>
    );
  }

  if (analysis.status === "ready" && (proposedCode === null || proposedCode.length === 0)) {
    return (
      <EmptyState
        icon={GitCompareArrows}
        title={analysis.result.outcome === "blocked" ? "No applied changes" : "No proposed change"}
      >
        {analysis.result.outcome === "blocked"
          ? "The engine blocked every candidate it considered, so the proposed output is unchanged."
          : "The analysis returned no proposed code, so there is no diff to display."}
      </EmptyState>
    );
  }

  if (analysis.status !== "ready" || diff === null) {
    return (
      <EmptyState icon={GitCompareArrows} title="No diff yet">
        A diff appears only after the engine returns proposed code. No placeholder comparison is
        shown.
      </EmptyState>
    );
  }

  return (
    <UnifiedDiffView
      diff={diff}
      searchState={searchState}
      onSearchStateChange={onSearchStateChange}
      initialScrollTop={initialScrollTop}
      onScrollTopChange={onScrollTopChange}
      lineEnding={lineEnding}
    />
  );
}

function FindingRow({ finding }: { finding: PlaygroundFinding }) {
  const meta = FINDING_META[finding.kind];
  const Icon = meta.icon;
  return (
    <li className="flex items-start gap-2.5 px-1 py-2.5">
      <span
        className={cn(
          "mt-0.5 grid h-6 w-6 shrink-0 place-items-center rounded border",
          meta.border,
          meta.background,
          meta.text,
        )}
      >
        <Icon aria-hidden="true" className="h-3.5 w-3.5" />
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
          <span className={cn("font-mono text-[9px] uppercase tracking-[0.12em]", meta.text)}>
            {meta.label}
          </span>
          <span className="text-xs font-medium text-foreground">{finding.title}</span>
        </div>
        {finding.detail ? (
          <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">{finding.detail}</p>
        ) : null}
        {finding.line !== undefined || finding.ruleId ? (
          <p className="mt-1 font-mono text-[9px] text-muted-foreground">
            {finding.line !== undefined ? `line ${finding.line}` : null}
            {finding.line !== undefined && finding.ruleId ? " · " : null}
            {finding.ruleId ?? null}
          </p>
        ) : null}
      </div>
    </li>
  );
}

function SafetyCategory({
  kind,
  findings,
}: {
  kind: PlaygroundFindingKind;
  findings: PlaygroundFinding[];
}) {
  const meta = FINDING_META[kind];
  const Icon = meta.icon;
  return (
    <section className={cn("rounded-lg border p-3", meta.border, meta.background)}>
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Icon aria-hidden="true" className={cn("h-3.5 w-3.5", meta.text)} />
          <h4 className={cn("font-mono text-[10px] uppercase tracking-[0.12em]", meta.text)}>
            {kind === "hazard"
              ? "Detected hazards"
              : kind === "applied"
                ? "Applied in output"
                : kind === "unsupported"
                  ? "Unsupported cases"
                  : "Information"}
          </h4>
        </div>
        <span className="font-mono text-[10px] text-muted-foreground">{findings.length}</span>
      </div>
      {findings.length > 0 ? (
        <ul className="mt-2 divide-y divide-border/70">
          {findings.map((finding, index) => (
            <li key={`${kind}-${index}`} className="py-1.5 text-[11px] leading-relaxed">
              <span className="font-medium text-foreground">{finding.title}</span>
              {finding.detail ? (
                <span className="mt-0.5 block text-muted-foreground">{finding.detail}</span>
              ) : null}
              {finding.line !== undefined || finding.ruleId ? (
                <span className="mt-1 block font-mono text-[9px] text-muted-foreground/80">
                  {finding.line !== undefined ? `line ${finding.line}` : null}
                  {finding.line !== undefined && finding.ruleId ? " · " : null}
                  {finding.ruleId ?? null}
                </span>
              ) : null}
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-2 text-[10px] text-muted-foreground">None in this result.</p>
      )}
    </section>
  );
}

function SafetyTab({
  analysis,
  counts,
}: {
  analysis: PlaygroundAnalysisState;
  counts: PlaygroundSafetyCounts | null;
}) {
  const ready = analysis.status === "ready" && counts !== null;
  const findings: PlaygroundFinding[] =
    analysis.status === "ready" && counts !== null ? analysis.result.findings : [];

  return (
    <div className="space-y-3">
      <SafetyMetrics counts={counts} analysis={analysis} />

      {!ready ? (
        <EmptyState icon={ShieldCheck} title="No safety results have run">
          Hazards and applied transformations appear only after the engine returns. This interface
          never reports a passing check that the backend did not return.
        </EmptyState>
      ) : findings.length === 0 ? (
        <EmptyState icon={ShieldCheck} title="No findings returned">
          The analysis service returned an empty findings list. This is not a blanket claim that
          every possible check passed.
        </EmptyState>
      ) : (
        <>
          <p className="flex items-start gap-2 rounded-md border border-border bg-background/35 px-3 py-2 text-[10px] leading-relaxed text-muted-foreground">
            <Info aria-hidden="true" className="mt-0.5 h-3 w-3 shrink-0" />
            Categories are kept separate: a hazard was detected, or a rule actually changed the
            proposed output. An applied entry is not a verification claim, and unsupported cases are
            not counted as successes.
          </p>
          <div className="grid gap-2 sm:grid-cols-3">
            {(["hazard", "applied", "unsupported"] as const).map((kind) => (
              <SafetyCategory
                key={kind}
                kind={kind}
                findings={findings.filter((finding) => finding.kind === kind)}
              />
            ))}
          </div>
          {findings.some((finding) => finding.kind === "info") ? (
            <SafetyCategory kind="info" findings={findings.filter((f) => f.kind === "info")} />
          ) : null}
        </>
      )}
    </div>
  );
}

function FindingsTab({ analysis }: { analysis: PlaygroundAnalysisState }) {
  if (analysis.status !== "ready") {
    return (
      <EmptyState icon={FileSearch} title="No findings to display">
        Findings appear only after the analysis service returns a result. None are pre-populated.
      </EmptyState>
    );
  }

  const findings = analysis.result.findings;
  if (findings.length === 0) {
    return (
      <EmptyState icon={FileSearch} title="No findings returned">
        The findings list is empty. No passing checks or successful transformations are assumed from
        an empty response.
      </EmptyState>
    );
  }

  return (
    <div className="space-y-2">
      <p className="text-[10px] text-muted-foreground">
        {findings.length} {findings.length === 1 ? "finding" : "findings"} returned by the analysis
        service.
      </p>
      <ul className="divide-y divide-border rounded-lg border border-border bg-background/35 px-3">
        {findings.map((finding, index) => (
          <FindingRow key={`${finding.kind}-${index}`} finding={finding} />
        ))}
      </ul>
    </div>
  );
}

function inspectorStatusText(analysis: PlaygroundAnalysisState): string {
  if (analysis.status === "ready") return "Analysis returned";
  if (analysis.status === "analyzing") return "Analysis in progress";
  if (analysis.status === "not-connected") return "Backend not connected";
  if (analysis.status === "error") return ERROR_TITLES[analysis.reason];
  return "Waiting for analysis";
}

export function AnalysisTabs({
  activeTab,
  onChange,
  source,
  analysis,
  backendConfigured,
  proposedCode,
  diff,
  counts,
  onAnalyze,
  open,
  onToggleOpen,
}: {
  activeTab: PlaygroundTabId;
  onChange: (tab: PlaygroundTabId) => void;
  source: PlaygroundSource | null;
  analysis: PlaygroundAnalysisState;
  backendConfigured: boolean;
  proposedCode: string | null;
  diff: PlaygroundDiffLine[] | null;
  counts: PlaygroundSafetyCounts | null;
  onAnalyze: () => void;
  open: boolean;
  onToggleOpen: () => void;
}) {
  const tabRefs = useRef<Partial<Record<PlaygroundTabId, HTMLButtonElement | null>>>({});
  const [pipelineOpen, setPipelineOpen] = useState(false);
  const [diffSearch, setDiffSearch] = useState<PlaygroundSearchState>({
    query: "",
    activeIndex: 0,
  });
  const diffScrollTop = useRef(0);
  const diffLineEnding = useMemo(() => detectLineEnding(source?.content), [source?.content]);

  useEffect(() => {
    setDiffSearch({ query: "", activeIndex: 0 });
    diffScrollTop.current = 0;
  }, [diff]);

  const handleKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") {
      nextIndex = (index + 1) % TABS.length;
    } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
      nextIndex = (index - 1 + TABS.length) % TABS.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = TABS.length - 1;
    }

    if (nextIndex === null) return;
    event.preventDefault();
    const nextTab = TABS[nextIndex];
    if (!nextTab) return;
    onChange(nextTab.id);
    tabRefs.current[nextTab.id]?.focus();
  };

  const panelFor = (tab: PlaygroundTabId) => {
    if (tab === "analysis") {
      return (
        <AnalysisTab
          source={source}
          analysis={analysis}
          backendConfigured={backendConfigured}
          onAnalyze={onAnalyze}
          pipelineOpen={pipelineOpen}
          onPipelineOpenChange={setPipelineOpen}
        />
      );
    }
    if (tab === "diff") {
      return (
        <DiffTab
          source={source}
          analysis={analysis}
          proposedCode={proposedCode}
          diff={diff}
          searchState={diffSearch}
          onSearchStateChange={setDiffSearch}
          initialScrollTop={diffScrollTop.current}
          onScrollTopChange={(scrollTop) => {
            diffScrollTop.current = scrollTop;
          }}
          lineEnding={diffLineEnding}
        />
      );
    }
    if (tab === "safety") {
      return <SafetyTab analysis={analysis} counts={counts} />;
    }
    return <FindingsTab analysis={analysis} />;
  };

  return (
    <section
      id="playground-results"
      aria-labelledby="playground-results-heading"
      tabIndex={-1}
      className={playgroundPanelClass}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 sm:px-4">
        <div className="flex min-w-0 items-center gap-2.5">
          <span className="grid h-8 w-8 shrink-0 place-items-center rounded-md border border-border bg-surface-2 text-muted-foreground">
            <PanelRight aria-hidden="true" className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <h2 id="playground-results-heading" className="text-sm font-semibold">
              Results inspector
            </h2>
            <p className="mt-0.5 text-[10px] text-muted-foreground">
              <span aria-live="polite">{inspectorStatusText(analysis)}</span>
              {counts ? ` · ${counts.total} ${counts.total === 1 ? "finding" : "findings"}` : null}
            </p>
          </div>
        </div>
        <button
          type="button"
          aria-label={open ? "Collapse results inspector" : "Expand results inspector"}
          aria-expanded={open}
          aria-controls="playground-inspector-body"
          onClick={onToggleOpen}
          className="inline-flex h-8 items-center gap-1.5 rounded border border-border bg-surface-2 px-2.5 text-[11px] text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground"
        >
          <span>{open ? "Hide" : "Show"}</span>
          <ChevronDown
            aria-hidden="true"
            className={cn("h-3.5 w-3.5 transition-transform", open && "rotate-180")}
          />
        </button>
      </div>

      {open ? (
        <div id="playground-inspector-body" className="border-t border-border">
          <div className="border-b border-border px-2">
            <div
              role="tablist"
              aria-label="Playground analysis results"
              className="flex min-w-0 items-center overflow-x-auto"
            >
              {TABS.map((tab, index) => {
                const selected = activeTab === tab.id;
                const hazardCount = tab.id === "safety" ? (counts?.hazards ?? 0) : 0;
                const findingCount = tab.id === "findings" ? (counts?.total ?? 0) : 0;
                return (
                  <button
                    key={tab.id}
                    ref={(node) => {
                      tabRefs.current[tab.id] = node;
                    }}
                    id={`playground-tab-${tab.id}`}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    aria-controls={`playground-panel-${tab.id}`}
                    tabIndex={selected ? 0 : -1}
                    onClick={() => onChange(tab.id)}
                    onKeyDown={(event) => handleKeyDown(event, index)}
                    className={cn(
                      "-mb-px inline-flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-3 text-xs font-medium transition-colors",
                      selected
                        ? "border-primary text-foreground"
                        : "border-transparent text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {tab.label}
                    {hazardCount > 0 ? (
                      <span className="rounded-full border border-destructive/25 bg-destructive/10 px-1.5 py-0.5 font-mono text-[9px] text-destructive">
                        {hazardCount}
                      </span>
                    ) : null}
                    {findingCount > 0 ? (
                      <span className="rounded-full border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[9px] text-muted-foreground">
                        {findingCount}
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </div>
          </div>

          {TABS.map((tab) => (
            <div
              key={tab.id}
              id={`playground-panel-${tab.id}`}
              role="tabpanel"
              aria-labelledby={`playground-tab-${tab.id}`}
              tabIndex={0}
              hidden={activeTab !== tab.id}
              className="min-h-[180px] p-3 focus-visible:outline-offset-[-2px] sm:p-4"
            >
              {activeTab === tab.id ? panelFor(tab.id) : null}
            </div>
          ))}
        </div>
      ) : null}
    </section>
  );
}
