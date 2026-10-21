import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { PlaygroundSource } from "@/lib/playground/types";

const SOURCE: PlaygroundSource = {
  name: "example.py",
  size: 92,
  content: "result = []\nfor x in items:\n    result.append(x * 2)\n",
  lineCount: 3,
};

async function loadApi() {
  return import("@/lib/playground/api");
}

function jsonResponse(payload: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => payload,
  } as Response;
}

describe("playground API boundary", () => {
  beforeEach(() => {
    vi.resetModules();
    vi.stubEnv("VITE_KIMIKO_ANALYSIS_URL", "");
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it("stays disconnected without a configured endpoint and never calls fetch", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const { analyzePlaygroundSource, BackendNotConnectedError } = await loadApi();

    await expect(analyzePlaygroundSource(SOURCE)).rejects.toBeInstanceOf(BackendNotConnectedError);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("normalizes the existing engine response instead of inventing results", async () => {
    vi.stubEnv("VITE_KIMIKO_ANALYSIS_URL", "http://engine.test/api/analyze");
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse({
        transformed_code: "result = [x * 2 for x in items]\n",
        diff: "--- original\n+++ proposed\n@@ -1,3 +1,1 @@\n",
        applied: [
          {
            rule: "LOOP_TO_COMP",
            line: 1,
            description: "Convert a for-loop with list.append() into a list comprehension",
          },
        ],
        blocked: [
          {
            rule: "LIST_TO_SET_IN",
            line: 8,
            hazard: "SCOPE_LEAK",
            description: "The loop variable would remain visible after the rewrite.",
          },
        ],
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const { analyzePlaygroundSource } = await loadApi();

    const result = await analyzePlaygroundSource(SOURCE);

    expect(fetchMock).toHaveBeenCalledWith(
      "http://engine.test/api/analyze",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ code: SOURCE.content }),
      }),
    );
    expect(result.proposedCode).toBe("result = [x * 2 for x in items]\n");
    expect(result.diff).toBeNull();
    expect(result.summary).toContain("1 proposed transformation");
    expect(result.findings).toEqual([
      expect.objectContaining({
        kind: "passed",
        line: 1,
        ruleId: "LOOP_TO_COMP",
      }),
      expect.objectContaining({
        kind: "hazard",
        line: 8,
        ruleId: "LIST_TO_SET_IN",
        title: "Blocked by Scope leak",
      }),
    ]);
  });

  it("surfaces a real engine error and rejects malformed success payloads", async () => {
    vi.stubEnv("VITE_KIMIKO_ANALYSIS_URL", "http://engine.test/api/analyze");
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse({ detail: "Invalid Python syntax: unexpected EOF" }, 400),
      );
    vi.stubGlobal("fetch", fetchMock);
    const { analyzePlaygroundSource } = await loadApi();

    await expect(analyzePlaygroundSource(SOURCE)).rejects.toThrow("Invalid Python syntax");

    fetchMock.mockResolvedValueOnce(jsonResponse({ transformed_code: "x = 1" }));
    await expect(analyzePlaygroundSource(SOURCE)).rejects.toThrow("missing its diff");
  });
});
