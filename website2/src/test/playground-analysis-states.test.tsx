import { fireEvent, render, screen } from "@testing-library/react";
import { useState, type ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

vi.mock("@tanstack/react-router", () => ({
  Link: ({ children, to }: { children: ReactNode; to: string }) => <a href={to}>{children}</a>,
}));

import { AnalysisTabs } from "@/components/playground/AnalysisTabs";
import type {
  PlaygroundAnalysisResult,
  PlaygroundAnalysisState,
  PlaygroundSafetyCounts,
  PlaygroundSource,
  PlaygroundTabId,
} from "@/lib/playground/types";

const SOURCE: PlaygroundSource = {
  name: "example.py",
  size: 60,
  content: "result = []\nfor x in items:\n    result.append(x * 2)\n",
  lineCount: 3,
};

function StatefulTabs({
  analysis,
  proposedCode,
  counts,
}: {
  analysis: PlaygroundAnalysisState;
  proposedCode: string | null;
  counts: PlaygroundSafetyCounts | null;
}) {
  const [activeTab, setActiveTab] = useState<PlaygroundTabId>("analysis");
  return (
    <AnalysisTabs
      activeTab={activeTab}
      onChange={setActiveTab}
      source={SOURCE}
      analysis={analysis}
      backendConfigured
      proposedCode={proposedCode}
      diff={null}
      counts={counts}
      onAnalyze={() => undefined}
      open
      onToggleOpen={() => undefined}
    />
  );
}

function renderTabs(
  analysis: PlaygroundAnalysisState,
  proposedCode: string | null = null,
  counts: PlaygroundSafetyCounts | null = null,
) {
  render(<StatefulTabs analysis={analysis} proposedCode={proposedCode} counts={counts} />);
}

function readyResult(overrides: Partial<PlaygroundAnalysisResult> = {}): PlaygroundAnalysisResult {
  return {
    proposedCode: "result = [x * 2 for x in items]\n",
    findings: [
      {
        kind: "applied",
        title: "Convert a for-loop with list.append() into a list comprehension",
        detail: "The LOOP_TO_COMP rule changed the proposed output.",
        line: 1,
        ruleId: "LOOP_TO_COMP",
      },
    ],
    diff: null,
    summary: "1 transformation applied to the proposed output.",
    outcome: "proposed",
    ...overrides,
  };
}

describe("Playground analysis state labels", () => {
  it("shows a real loading state", () => {
    renderTabs({ status: "analyzing" });
    expect(screen.getByText("Waiting for analysis")).toBeInTheDocument();
  });

  it("labels applied findings without claiming a passing check", () => {
    const result = readyResult();
    renderTabs({ status: "ready", result }, result.proposedCode, {
      hazards: 0,
      applied: 1,
      unsupported: 0,
      total: 1,
    });

    expect(screen.getByText("Proposal returned")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Safety" }));

    expect(screen.getAllByText("Applied in output").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/changed the proposed output/).length).toBeGreaterThan(0);
    expect(screen.queryByText("Passed check")).not.toBeInTheDocument();
    expect(screen.queryByText("Passed checks")).not.toBeInTheDocument();
    expect(screen.queryByText(/verified/i)).not.toBeInTheDocument();
  });

  it("shows blocked transformations as blocked, not as a selected proposal", () => {
    renderTabs(
      {
        status: "ready",
        result: readyResult({
          proposedCode: null,
          outcome: "blocked",
          summary: "No transformation was applied. The engine returned 1 blocked candidate.",
          findings: [
            {
              kind: "hazard",
              title: "Blocked by Scope leak",
              detail: "Loop variable 'x' is used after the loop.",
              line: 1,
              ruleId: "LOOP_TO_COMP",
            },
          ],
        }),
      },
      null,
      { hazards: 1, applied: 0, unsupported: 0, total: 1 },
    );

    expect(screen.getByText("Transformations blocked")).toBeInTheDocument();
    expect(screen.getByText(/blocked candidate/)).toBeInTheDocument();
    expect(screen.queryByText("Proposal returned")).not.toBeInTheDocument();
  });

  it("shows a clear no-op state", () => {
    renderTabs(
      {
        status: "ready",
        result: readyResult({
          proposedCode: null,
          outcome: "none",
          findings: [],
          summary: "The engine returned no applicable transformations and no blocked candidates.",
        }),
      },
      null,
      { hazards: 0, applied: 0, unsupported: 0, total: 0 },
    );

    expect(screen.getByText("No transformation returned")).toBeInTheDocument();
    expect(screen.getByText(/no applicable transformations/)).toBeInTheDocument();
  });

  it("names syntax, size, and backend failures distinctly", () => {
    const { unmount } = render(
      <AnalysisTabs
        activeTab="analysis"
        onChange={() => undefined}
        source={SOURCE}
        analysis={{ status: "error", reason: "syntax", message: "Invalid syntax at line 2." }}
        backendConfigured
        proposedCode={null}
        diff={null}
        counts={null}
        onAnalyze={() => undefined}
        open
        onToggleOpen={() => undefined}
      />,
    );
    expect(screen.getAllByText("Invalid Python syntax").length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: "Try analysis again" })).not.toBeInTheDocument();
    unmount();

    renderTabs({
      status: "error",
      reason: "too-large",
      message: "Source exceeds the 512 KiB UTF-8 limit.",
    });
    expect(screen.getAllByText("Source exceeds analysis limits").length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: "Try analysis again" })).not.toBeInTheDocument();
  });

  it("offers retry only for recoverable backend failures", () => {
    renderTabs({
      status: "error",
      reason: "unavailable",
      message: "The analysis service could not be reached.",
    });

    expect(screen.getAllByText("Backend unavailable").length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "Try analysis again" })).toBeInTheDocument();
  });

  it("shows a timeout distinctly and allows retry", () => {
    renderTabs({
      status: "error",
      reason: "timeout",
      message: "The analysis request timed out after 60 seconds. No result was applied.",
    });

    expect(screen.getAllByText("Analysis timed out").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/No result was applied/).length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "Try analysis again" })).toBeInTheDocument();
  });
});
