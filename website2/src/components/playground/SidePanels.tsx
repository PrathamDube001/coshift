import { Link } from "@tanstack/react-router";
import { Check, CircleHelp, Info, Loader2 } from "lucide-react";

import type { PlaygroundAnalysisState, PlaygroundSafetyCounts } from "@/lib/playground/types";
import { cn } from "@/lib/utils";

const PIPELINE_STAGES = [
  {
    title: "Parse and understand source",
    detail: "Build a Python AST and locate eligible structures.",
  },
  {
    title: "Evaluate rules and hazards",
    detail: "Check the applicable rule and its safety guardrails.",
  },
  {
    title: "Propose transformations",
    detail: "Return changed code only after the safety and static checks agree.",
  },
  {
    title: "Generate diff and safety report",
    detail: "Summarize the proposed change and returned findings.",
  },
] as const;

export function AnalysisPipeline({
  sourceLoaded,
  analysis,
  backendConfigured,
}: {
  sourceLoaded: boolean;
  analysis: PlaygroundAnalysisState;
  backendConfigured: boolean;
}) {
  const returned = analysis.status === "ready";
  const blocked = analysis.status === "error" || analysis.status === "not-connected";
  const stageText = returned
    ? "Returned"
    : blocked
      ? "Not run"
      : analysis.status === "analyzing"
        ? "Waiting for response"
        : sourceLoaded
          ? "Waiting for analysis"
          : "Waiting for a file";

  const overallText =
    analysis.status === "analyzing"
      ? "Waiting for analysis response"
      : returned
        ? "Analysis returned"
        : analysis.status === "error"
          ? "Analysis request failed"
          : analysis.status === "not-connected"
            ? "Backend not connected"
            : backendConfigured
              ? "Backend configured · waiting for analysis"
              : "Backend not connected";

  return (
    <div className="space-y-3">
      <ol className="grid gap-x-5 gap-y-3 sm:grid-cols-2">
        {PIPELINE_STAGES.map((stage, index) => (
          <li key={stage.title} className="flex gap-2.5">
            <span
              className={cn(
                "mt-0.5 grid h-5 w-5 shrink-0 place-items-center rounded-full border font-mono text-[9px]",
                returned
                  ? "border-primary/45 bg-accent text-accent-foreground"
                  : "border-border bg-background text-muted-foreground",
              )}
            >
              {returned ? (
                <Check aria-hidden="true" className="h-2.5 w-2.5" />
              ) : (
                <span aria-hidden="true">{index + 1}</span>
              )}
            </span>
            <div className="min-w-0">
              <p className="text-[11px] font-medium leading-4 text-foreground">{stage.title}</p>
              <p className="mt-0.5 text-[10px] leading-relaxed text-muted-foreground">
                {stage.detail}
              </p>
              <p className="mt-1 font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground/80">
                {stageText}
              </p>
            </div>
          </li>
        ))}
      </ol>

      <div className="flex items-center gap-2 border-t border-border pt-2.5">
        {analysis.status === "analyzing" ? (
          <Loader2 aria-hidden="true" className="h-3 w-3 animate-spin text-accent-foreground" />
        ) : (
          <span
            aria-hidden="true"
            className={cn(
              "h-1.5 w-1.5 rounded-full",
              returned
                ? "bg-primary"
                : blocked || !backendConfigured
                  ? "bg-warning"
                  : "bg-border-strong",
            )}
          />
        )}
        <span
          className={cn(
            "font-mono text-[10px]",
            blocked || !backendConfigured ? "text-warning" : "text-muted-foreground",
          )}
        >
          {overallText}
        </span>
      </div>
    </div>
  );
}

const SAFETY_METRICS = [
  { key: "hazards", label: "Detected hazards", tone: "text-destructive" },
  { key: "applied", label: "Applied in output", tone: "text-accent-foreground" },
  { key: "unsupported", label: "Unsupported cases", tone: "text-warning" },
  { key: "total", label: "Total findings", tone: "text-foreground" },
] as const;

export function SafetyMetrics({
  counts,
  analysis,
}: {
  counts: PlaygroundSafetyCounts | null;
  analysis: PlaygroundAnalysisState;
}) {
  const hasResult = analysis.status === "ready" && counts !== null;
  const allZero = hasResult && counts.total === 0;

  return (
    <div className="space-y-3">
      <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {SAFETY_METRICS.map((metric) => {
          const value = counts ? counts[metric.key] : null;
          return (
            <div
              key={metric.key}
              className="rounded-md border border-border bg-background/40 p-2.5"
            >
              <dt className="text-[10px] leading-3 text-muted-foreground">{metric.label}</dt>
              <dd
                className={cn(
                  "mt-1.5 font-mono text-xl tabular-nums",
                  value === null ? "text-muted-foreground" : metric.tone,
                )}
              >
                {value === null ? "—" : value}
                {value === null ? <span className="sr-only"> Not available</span> : null}
              </dd>
            </div>
          );
        })}
      </dl>

      <div className="flex items-start gap-2 rounded-md border border-border bg-background/35 px-3 py-2">
        <Info aria-hidden="true" className="mt-0.5 h-3 w-3 shrink-0 text-muted-foreground" />
        <p className="text-[10px] leading-relaxed text-muted-foreground">
          {allZero
            ? "The analysis returned no findings. That does not automatically mean every possible check succeeded."
            : hasResult
              ? "Counts reflect the findings returned by the analysis service. A check that did not run is not counted as successful."
              : "No analysis has run. Hazard and applied-transformation counts are not estimated or simulated."}
        </p>
      </div>

      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-[10px] text-muted-foreground">
          <CircleHelp aria-hidden="true" className="h-3 w-3" />
          Not performed ≠ successful
        </span>
        <Link
          to="/safety"
          className="text-[10px] text-accent-foreground transition-colors hover:text-foreground"
        >
          Safety model
        </Link>
      </div>
    </div>
  );
}
