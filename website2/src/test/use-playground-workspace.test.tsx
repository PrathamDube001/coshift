import { act, renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { PlaygroundAnalysisResult, PlaygroundSource } from "@/lib/playground/types";

const mocks = vi.hoisted(() => {
  class PlaygroundAnalysisError extends Error {
    readonly reason: string;
    readonly status: number | null;

    constructor(message: string, options: { reason?: string; status?: number | null } = {}) {
      super(message);
      this.name = "PlaygroundAnalysisError";
      this.reason = options.reason ?? "request";
      this.status = options.status ?? null;
    }
  }

  class BackendNotConnectedError extends PlaygroundAnalysisError {
    constructor() {
      super("The Kimiko analysis backend is not connected.", { reason: "unavailable" });
      this.name = "BackendNotConnectedError";
    }
  }

  return {
    analyzePlaygroundSource: vi.fn(),
    readPythonFile: vi.fn(),
    isAnalysisBackendConfigured: vi.fn(() => true),
    PlaygroundAnalysisError,
    BackendNotConnectedError,
  };
});

vi.mock("@/lib/playground/api", () => ({
  analyzePlaygroundSource: mocks.analyzePlaygroundSource,
  isAnalysisBackendConfigured: mocks.isAnalysisBackendConfigured,
  PlaygroundAnalysisError: mocks.PlaygroundAnalysisError,
  BackendNotConnectedError: mocks.BackendNotConnectedError,
}));

vi.mock("@/lib/playground/file", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/playground/file")>();
  return {
    ...actual,
    readPythonFile: mocks.readPythonFile,
  };
});

import { usePlaygroundWorkspace } from "@/hooks/use-playground-workspace";

const SOURCE_CONTENT = "result = []\nfor x in items:\n    result.append(x * 2)\n";

const SOURCE: PlaygroundSource = {
  name: "example.py",
  size: SOURCE_CONTENT.length,
  content: SOURCE_CONTENT,
  lineCount: 3,
};

function result(overrides: Partial<PlaygroundAnalysisResult> = {}): PlaygroundAnalysisResult {
  return {
    proposedCode: "result = [x * 2 for x in items]\n",
    findings: [
      {
        kind: "applied",
        title: "Convert a for-loop with list.append() into a list comprehension",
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

async function loadWorkspace() {
  mocks.readPythonFile.mockResolvedValue(SOURCE);
  const hook = renderHook(() => usePlaygroundWorkspace());
  await act(async () => {
    await hook.result.current.selectFile(new File([SOURCE_CONTENT], "example.py"));
  });
  await waitFor(() => {
    expect(hook.result.current.source?.content).toBe(SOURCE_CONTENT);
  });
  return hook;
}

describe("usePlaygroundWorkspace", () => {
  beforeEach(() => {
    mocks.analyzePlaygroundSource.mockReset();
    mocks.readPythonFile.mockReset();
    mocks.isAnalysisBackendConfigured.mockReturnValue(true);
  });

  it("exposes a loading state and then the actual proposed result", async () => {
    let resolveAnalysis!: (value: PlaygroundAnalysisResult) => void;
    mocks.analyzePlaygroundSource.mockReturnValue(
      new Promise<PlaygroundAnalysisResult>((resolve) => {
        resolveAnalysis = resolve;
      }),
    );
    const { result: hook } = await loadWorkspace();

    act(() => {
      void hook.current.analyze();
    });
    expect(hook.current.analysis.status).toBe("analyzing");

    await act(async () => {
      resolveAnalysis(result());
    });

    await waitFor(() => {
      expect(hook.current.analysis.status).toBe("ready");
    });
    if (hook.current.analysis.status !== "ready") throw new Error("expected a ready analysis");
    expect(hook.current.analysis.result.outcome).toBe("proposed");
    expect(hook.current.proposedCode).toBe("result = [x * 2 for x in items]\n");
    expect(hook.current.hasProposal).toBe(true);
    expect(hook.current.diff).not.toBeNull();
    expect(hook.current.safetyCounts).toMatchObject({ applied: 1, hazards: 0, total: 1 });
  });

  it("ignores a late result after the source changes", async () => {
    let resolveAnalysis!: (value: PlaygroundAnalysisResult) => void;
    mocks.analyzePlaygroundSource.mockReturnValue(
      new Promise<PlaygroundAnalysisResult>((resolve) => {
        resolveAnalysis = resolve;
      }),
    );
    const { result: hook } = await loadWorkspace();

    act(() => {
      void hook.current.analyze();
    });
    expect(hook.current.analysis.status).toBe("analyzing");

    const replacement: PlaygroundSource = {
      ...SOURCE,
      name: "replacement.py",
      content: "result = [x for x in items]\n",
    };
    mocks.readPythonFile.mockResolvedValueOnce(replacement);

    await act(async () => {
      await hook.current.selectFile(new File([replacement.content], replacement.name));
    });

    const signal = mocks.analyzePlaygroundSource.mock.calls[0]?.[1]?.signal as
      AbortSignal | undefined;
    expect(signal?.aborted).toBe(true);
    expect(hook.current.analysis.status).toBe("idle");
    expect(hook.current.source?.name).toBe("replacement.py");

    await act(async () => {
      resolveAnalysis(result());
    });

    expect(hook.current.analysis.status).toBe("idle");
    expect(hook.current.source?.name).toBe("replacement.py");
  });

  it("ignores a late result after a 10,000-line source is replaced", async () => {
    let resolveAnalysis!: (value: PlaygroundAnalysisResult) => void;
    mocks.analyzePlaygroundSource.mockReturnValue(
      new Promise<PlaygroundAnalysisResult>((resolve) => {
        resolveAnalysis = resolve;
      }),
    );

    const largeContent = Array.from(
      { length: 10_000 },
      (_, index) => `value_${index} = ${index}`,
    ).join("\n");
    const largeSource: PlaygroundSource = {
      name: "large.py",
      size: largeContent.length,
      content: largeContent,
      lineCount: 10_000,
    };
    mocks.readPythonFile.mockResolvedValueOnce(largeSource);
    const { result: hook } = renderHook(() => usePlaygroundWorkspace());
    await act(async () => {
      await hook.current.selectFile(new File([largeContent], "large.py"));
    });
    expect(hook.current.source?.lineCount).toBe(10_000);

    act(() => {
      void hook.current.analyze();
    });
    expect(hook.current.analysis.status).toBe("analyzing");

    const replacement: PlaygroundSource = {
      ...SOURCE,
      name: "replacement.py",
      content: "result = [x for x in items]\n",
    };
    mocks.readPythonFile.mockResolvedValueOnce(replacement);
    await act(async () => {
      await hook.current.selectFile(new File([replacement.content], replacement.name));
    });

    const signal = mocks.analyzePlaygroundSource.mock.calls[0]?.[1]?.signal as
      AbortSignal | undefined;
    expect(signal?.aborted).toBe(true);
    expect(hook.current.analysis.status).toBe("idle");

    await act(async () => {
      resolveAnalysis(result());
    });
    expect(hook.current.analysis.status).toBe("idle");
    expect(hook.current.source?.name).toBe("replacement.py");
  });

  it("does not submit duplicate analysis requests while one is pending", async () => {
    let resolveAnalysis!: (value: PlaygroundAnalysisResult) => void;
    mocks.analyzePlaygroundSource.mockReturnValue(
      new Promise<PlaygroundAnalysisResult>((resolve) => {
        resolveAnalysis = resolve;
      }),
    );
    const { result: hook } = await loadWorkspace();

    act(() => {
      void hook.current.analyze();
      void hook.current.analyze();
    });

    expect(mocks.analyzePlaygroundSource).toHaveBeenCalledTimes(1);

    await act(async () => {
      resolveAnalysis(result());
    });
  });

  it("keeps blocked and empty results distinct", async () => {
    mocks.analyzePlaygroundSource
      .mockResolvedValueOnce(
        result({
          proposedCode: null,
          findings: [
            {
              kind: "hazard",
              title: "Blocked by Scope leak",
              line: 1,
              ruleId: "LOOP_TO_COMP",
            },
          ],
          summary: "No transformation was applied. The engine returned 1 blocked candidate.",
          outcome: "blocked",
        }),
      )
      .mockResolvedValueOnce(
        result({
          proposedCode: null,
          findings: [],
          summary: "The engine returned no applicable transformations and no blocked candidates.",
          outcome: "none",
        }),
      );
    const { result: hook } = await loadWorkspace();

    await act(async () => {
      await hook.current.analyze();
    });
    expect(hook.current.proposedCode).toBeNull();
    expect(hook.current.safetyCounts).toMatchObject({ applied: 0, hazards: 1, total: 1 });
    if (hook.current.analysis.status !== "ready") throw new Error("expected a ready analysis");
    expect(hook.current.analysis.result.outcome).toBe("blocked");

    await act(async () => {
      await hook.current.analyze();
    });
    expect(hook.current.proposedCode).toBeNull();
    expect(hook.current.safetyCounts).toMatchObject({ applied: 0, hazards: 0, total: 0 });
    if (hook.current.analysis.status !== "ready") throw new Error("expected a ready analysis");
    expect(hook.current.analysis.result.outcome).toBe("none");
  });

  it("preserves the backend error reason for unrecoverable and recoverable failures", async () => {
    mocks.analyzePlaygroundSource
      .mockRejectedValueOnce(
        new mocks.PlaygroundAnalysisError("Invalid Python syntax at line 2: invalid syntax", {
          reason: "syntax",
          status: 400,
        }),
      )
      .mockRejectedValueOnce(
        new mocks.PlaygroundAnalysisError("The analysis service could not be reached.", {
          reason: "unavailable",
        }),
      )
      .mockRejectedValueOnce(new mocks.BackendNotConnectedError());
    const { result: hook } = await loadWorkspace();

    await act(async () => {
      await hook.current.analyze();
    });
    expect(hook.current.analysis).toMatchObject({
      status: "error",
      reason: "syntax",
      message: "Invalid Python syntax at line 2: invalid syntax",
    });

    await act(async () => {
      await hook.current.analyze();
    });
    expect(hook.current.analysis).toMatchObject({
      status: "error",
      reason: "unavailable",
    });

    await act(async () => {
      await hook.current.analyze();
    });
    expect(hook.current.analysis.status).toBe("not-connected");
  });
});
