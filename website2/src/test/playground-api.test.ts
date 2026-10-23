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
    expect(result.outcome).toBe("proposed");
    expect(result.summary).toContain("1 transformation applied");
    expect(result.findings).toEqual([
      expect.objectContaining({
        kind: "applied",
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

  it("maps HTTP failures to distinct user-visible reasons", async () => {
    vi.stubEnv("VITE_KIMIKO_ANALYSIS_URL", "http://engine.test/api/analyze");
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ detail: "Source is too large." }, 413))
      .mockResolvedValueOnce(jsonResponse({ detail: "Unknown rule." }, 422))
      .mockResolvedValueOnce(jsonResponse({ detail: "Backend unavailable." }, 503));
    vi.stubGlobal("fetch", fetchMock);
    const { analyzePlaygroundSource } = await loadApi();

    await expect(analyzePlaygroundSource(SOURCE)).rejects.toMatchObject({
      reason: "too-large",
      status: 413,
      message: "Source is too large.",
    });
    await expect(analyzePlaygroundSource(SOURCE)).rejects.toMatchObject({
      reason: "invalid-request",
      status: 422,
    });
    await expect(analyzePlaygroundSource(SOURCE)).rejects.toMatchObject({
      reason: "unavailable",
      status: 503,
    });
  });

  it("reports a fetch failure as backend unavailable", async () => {
    vi.stubEnv("VITE_KIMIKO_ANALYSIS_URL", "http://engine.test/api/analyze");
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("network down")));
    const { analyzePlaygroundSource } = await loadApi();

    await expect(analyzePlaygroundSource(SOURCE)).rejects.toMatchObject({
      reason: "unavailable",
      status: null,
    });
  });

  it("stops a stalled request with an explicit timeout reason", async () => {
    vi.useFakeTimers();
    try {
      vi.stubEnv("VITE_KIMIKO_ANALYSIS_URL", "http://engine.test/api/analyze");
      const fetchMock = vi.fn(
        (_url: string, init?: RequestInit) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener(
              "abort",
              () => reject(new DOMException("Aborted", "AbortError")),
              { once: true },
            );
          }),
      );
      vi.stubGlobal("fetch", fetchMock);
      const { analyzePlaygroundSource } = await loadApi();

      const request = analyzePlaygroundSource(SOURCE, { timeoutMs: 25 });
      const rejection = expect(request).rejects.toMatchObject({
        reason: "timeout",
        status: null,
        message: expect.stringContaining("timed out"),
      });
      await vi.advanceTimersByTimeAsync(30);
      await rejection;
    } finally {
      vi.useRealTimers();
    }
  });

  it("distinguishes blocked results from no-op results", async () => {
    vi.stubEnv("VITE_KIMIKO_ANALYSIS_URL", "http://engine.test/api/analyze");
    const blockedResponse = {
      transformed_code: SOURCE.content,
      diff: "",
      applied: [],
      blocked: [
        {
          rule: "LOOP_TO_COMP",
          line: 1,
          hazard: "SCOPE_LEAK",
          description: "The loop variable is used after the loop.",
        },
      ],
    };
    const emptyResponse = {
      transformed_code: SOURCE.content,
      diff: "",
      applied: [],
      blocked: [],
    };
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(jsonResponse(blockedResponse))
        .mockResolvedValueOnce(jsonResponse(emptyResponse)),
    );
    const { analyzePlaygroundSource } = await loadApi();

    const blocked = await analyzePlaygroundSource(SOURCE);
    expect(blocked.outcome).toBe("blocked");
    expect(blocked.proposedCode).toBeNull();
    expect(blocked.summary).toContain("blocked candidate");

    const empty = await analyzePlaygroundSource(SOURCE);
    expect(empty.outcome).toBe("none");
    expect(empty.proposedCode).toBeNull();
    expect(empty.findings).toEqual([]);
  });

  it("rejects responses whose applied list does not match the source change", async () => {
    vi.stubEnv("VITE_KIMIKO_ANALYSIS_URL", "http://engine.test/api/analyze");
    const applied = [
      {
        rule: "LOOP_TO_COMP",
        line: 1,
        description: "Convert a loop.",
      },
    ];
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse({
          transformed_code: SOURCE.content,
          diff: "",
          applied,
          blocked: [],
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          transformed_code: "result = [x for x in items]\n",
          diff: "",
          applied: [],
          blocked: [],
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          transformed_code: "result = [x for x in items]\n",
          diff: "",
          applied,
          blocked: [],
        }),
      );
    vi.stubGlobal("fetch", fetchMock);
    const { analyzePlaygroundSource } = await loadApi();

    await expect(analyzePlaygroundSource(SOURCE)).rejects.toThrow(
      "reported applied transformations but returned unchanged source",
    );
    await expect(analyzePlaygroundSource(SOURCE)).rejects.toThrow(
      "returned changed source without identifying the applied transformation",
    );
    await expect(analyzePlaygroundSource(SOURCE)).rejects.toThrow(
      "returned changed source without a corresponding diff",
    );
  });
});
