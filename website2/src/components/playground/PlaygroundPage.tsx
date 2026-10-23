import { FlaskConical, Info } from "lucide-react";
import { useEffect, useState } from "react";

import { AnalysisTabs } from "@/components/playground/AnalysisTabs";
import { CodeWorkspace } from "@/components/playground/CodeWorkspace";
import { FilePanel } from "@/components/playground/FilePanel";
import { StatusPill } from "@/components/playground/PlaygroundUi";
import { usePlaygroundWorkspace } from "@/hooks/use-playground-workspace";
import type { PlaygroundAnalysisState, PlaygroundSource } from "@/lib/playground/types";

function WorkspaceStatus({
  source,
  analysis,
  backendConfigured,
}: {
  source: PlaygroundSource | null;
  analysis: PlaygroundAnalysisState;
  backendConfigured: boolean;
}) {
  if (analysis.status === "analyzing") {
    return <StatusPill tone="accent">Analyzing source</StatusPill>;
  }
  if (analysis.status === "ready") {
    return <StatusPill tone="accent">Analysis returned</StatusPill>;
  }
  if (analysis.status === "error") {
    const label =
      analysis.reason === "syntax"
        ? "Invalid Python syntax"
        : analysis.reason === "too-large"
          ? "Source too large"
          : analysis.reason === "invalid-request"
            ? "Request rejected"
            : analysis.reason === "unavailable"
              ? "Backend unavailable"
              : analysis.reason === "server"
                ? "Backend error"
                : analysis.reason === "timeout"
                  ? "Analysis timed out"
                  : "Analysis failed";
    return (
      <StatusPill
        tone={
          analysis.reason === "unavailable" || analysis.reason === "timeout" ? "warning" : "danger"
        }
      >
        {label}
      </StatusPill>
    );
  }
  if (analysis.status === "not-connected" || !backendConfigured) {
    return <StatusPill tone="warning">Backend not connected</StatusPill>;
  }
  if (source) {
    return <StatusPill tone="neutral">Ready to analyze</StatusPill>;
  }
  return <StatusPill tone="neutral">Waiting for a file</StatusPill>;
}

export function PlaygroundPage() {
  const workspace = usePlaygroundWorkspace();
  const [inspectorOpen, setInspectorOpen] = useState(true);

  useEffect(() => {
    if (
      workspace.analysis.status === "ready" ||
      workspace.analysis.status === "error" ||
      workspace.analysis.status === "not-connected"
    ) {
      setInspectorOpen(true);
    }
  }, [workspace.analysis.status]);

  const handleAnalyze = () => {
    setInspectorOpen(true);
    void workspace.analyze();
  };

  return (
    <div className="relative min-h-[calc(100vh-3.5rem)] overflow-x-clip">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 h-[420px] bg-[radial-gradient(ellipse_at_50%_-10%,var(--color-accent),transparent_66%)]"
      />
      <div className="relative mx-auto w-full max-w-[1480px] px-4 pb-10 pt-5 sm:px-5 sm:pt-6">
        <header className="flex flex-wrap items-end justify-between gap-3 border-b border-border pb-4">
          <div className="min-w-0">
            <p className="eyebrow flex items-center gap-2">
              <FlaskConical aria-hidden="true" className="h-3.5 w-3.5" />
              Playground
            </p>
            <h1 className="mt-1.5 text-xl font-semibold tracking-tight sm:text-2xl">
              Transformation Lab
            </h1>
            <p className="mt-1 max-w-2xl text-sm leading-relaxed text-muted-foreground">
              Compare complete Python source with the proposed transformation, then review the
              returned analysis, diff, and safety findings.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2" aria-live="polite">
            <WorkspaceStatus
              source={workspace.source}
              analysis={workspace.analysis}
              backendConfigured={workspace.backendConfigured}
            />
          </div>
        </header>

        <div className="mt-4 space-y-3">
          <FilePanel
            source={workspace.source}
            isReading={workspace.isReading}
            feedback={workspace.feedback}
            onSelectFile={(file) => {
              void workspace.selectFile(file);
            }}
            onRemove={workspace.removeFile}
            resetArmed={workspace.resetArmed}
            onRequestReset={workspace.requestReset}
            onCancelReset={workspace.cancelReset}
            onReset={workspace.resetWorkspace}
          />

          <CodeWorkspace
            source={workspace.source}
            analysis={workspace.analysis}
            proposedCode={workspace.proposedCode}
            diff={workspace.diff}
            hasProposal={workspace.hasProposal}
            backendConfigured={workspace.backendConfigured}
            inspectorOpen={inspectorOpen}
            onOpenInspector={() => setInspectorOpen(true)}
            onAnalyze={handleAnalyze}
          />

          <AnalysisTabs
            activeTab={workspace.activeTab}
            onChange={workspace.setActiveTab}
            source={workspace.source}
            analysis={workspace.analysis}
            backendConfigured={workspace.backendConfigured}
            proposedCode={workspace.proposedCode}
            diff={workspace.diff}
            counts={workspace.safetyCounts}
            onAnalyze={handleAnalyze}
            open={inspectorOpen}
            onToggleOpen={() => setInspectorOpen((current) => !current)}
          />

          <p className="flex items-center gap-2 font-mono text-[10px] leading-relaxed text-muted-foreground">
            <Info aria-hidden="true" className="h-3 w-3 shrink-0 text-muted-foreground" />
            {workspace.backendConfigured
              ? "A Kimiko analysis endpoint is configured. Files are sent only when you press Analyze source."
              : "No analysis backend is configured. File selection is local, and no analysis is simulated."}
          </p>
        </div>
      </div>
    </div>
  );
}
