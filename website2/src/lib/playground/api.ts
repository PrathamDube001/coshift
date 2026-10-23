import type {
  PlaygroundAnalysisErrorReason,
  PlaygroundAnalysisResult,
  PlaygroundFinding,
  PlaygroundSource,
} from "./types";

/**
 * Frontend/backend boundary for the Playground.
 *
 * The endpoint is intentionally unset by default. Selecting a file never sends
 * it anywhere; `analyzePlaygroundSource` is called only after the user presses
 * Analyze. It targets the existing Kimiko FastAPI service:
 *
 *   POST {VITE_KIMIKO_ANALYSIS_URL}
 *   body:  { code: string }
 *   reply: {
 *     transformed_code: string,
 *     diff: string,
 *     applied: [{ rule, line, description }],
 *     blocked: [{ rule, line, hazard, description }]
 *   }
 *
 * This module normalizes that engine response into the UI model. It never
 * synthesizes a successful result: invalid or missing data is rejected.
 */
const configuredEndpoint = (() => {
  const value = import.meta.env["VITE_KIMIKO_ANALYSIS_URL"];
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
})();

const ANALYSIS_TIMEOUT_MS = 60_000;

function combineAbortSignals(signals: AbortSignal[]): {
  signal: AbortSignal;
  dispose: () => void;
} {
  const controller = new AbortController();
  const listeners: Array<() => void> = [];
  const abort = () => controller.abort();

  for (const signal of signals) {
    if (signal.aborted) {
      abort();
      break;
    }
    const listener = () => abort();
    signal.addEventListener("abort", listener, { once: true });
    listeners.push(() => signal.removeEventListener("abort", listener));
  }

  return {
    signal: controller.signal,
    dispose: () => {
      for (const remove of listeners) remove();
    },
  };
}

export class PlaygroundAnalysisError extends Error {
  readonly reason: PlaygroundAnalysisErrorReason;
  readonly status: number | null;

  constructor(
    message: string,
    options: { reason?: PlaygroundAnalysisErrorReason; status?: number | null } = {},
  ) {
    super(message);
    this.name = "PlaygroundAnalysisError";
    this.reason = options.reason ?? "request";
    this.status = options.status ?? null;
  }
}

export class BackendNotConnectedError extends PlaygroundAnalysisError {
  constructor() {
    super("The Kimiko analysis backend is not connected.", { reason: "unavailable" });
    this.name = "BackendNotConnectedError";
  }
}

function reasonForStatus(status: number): PlaygroundAnalysisErrorReason {
  if (status === 400) return "syntax";
  if (status === 413) return "too-large";
  if (status === 422) return "invalid-request";
  if (status === 502 || status === 503 || status === 504) return "unavailable";
  if (status >= 500) return "server";
  return "request";
}

export function isAnalysisBackendConfigured(): boolean {
  return configuredEndpoint !== null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPositiveInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0;
}

function requiredString(record: Record<string, unknown>, key: string, context: string): string {
  const value = record[key];
  if (typeof value !== "string") {
    throw new PlaygroundAnalysisError(`${context} is missing a valid ${key}.`);
  }
  return value;
}

function humanizeIdentifier(value: string): string {
  const words = value.replace(/_/g, " ").trim().toLowerCase();
  return words.length > 0 ? words.charAt(0).toUpperCase() + words.slice(1) : "Unknown hazard";
}

function parseEngineEntry(
  value: unknown,
  index: number,
  collection: "applied" | "blocked",
): { rule: string; line: number; description: string; hazard: string | null } {
  if (!isRecord(value)) {
    throw new PlaygroundAnalysisError(`The engine's ${collection} entry ${index + 1} is invalid.`);
  }

  const rule = requiredString(value, "rule", `${collection} entry ${index + 1}`);
  const description = requiredString(value, "description", `${collection} entry ${index + 1}`);
  const line = value["line"];
  if (!isPositiveInteger(line)) {
    throw new PlaygroundAnalysisError(
      `The engine's ${collection} entry ${index + 1} has an invalid line number.`,
    );
  }

  let hazard: string | null = null;
  if (collection === "blocked") {
    hazard = requiredString(value, "hazard", `${collection} entry ${index + 1}`);
  }

  return { rule, line, description, hazard };
}

function parseAnalysisResponse(value: unknown, source: PlaygroundSource): PlaygroundAnalysisResult {
  if (!isRecord(value)) {
    throw new PlaygroundAnalysisError("The analysis service returned an unexpected response.");
  }

  const transformedCode = requiredString(value, "transformed_code", "The engine response");
  const rawDiff = value["diff"];
  if (typeof rawDiff !== "string") {
    throw new PlaygroundAnalysisError("The engine response is missing its diff.");
  }

  const appliedRaw = value["applied"];
  const blockedRaw = value["blocked"];
  if (!Array.isArray(appliedRaw) || !Array.isArray(blockedRaw)) {
    throw new PlaygroundAnalysisError(
      "The engine response is missing its applied or blocked results.",
    );
  }

  const applied = appliedRaw.map((entry, index) => parseEngineEntry(entry, index, "applied"));
  const blocked = blockedRaw.map((entry, index) => parseEngineEntry(entry, index, "blocked"));

  const changed = transformedCode !== source.content;
  if (applied.length > 0 && !changed) {
    throw new PlaygroundAnalysisError(
      "The engine reported applied transformations but returned unchanged source.",
      { reason: "server" },
    );
  }
  if (applied.length === 0 && changed) {
    throw new PlaygroundAnalysisError(
      "The engine returned changed source without identifying the applied transformation.",
      { reason: "server" },
    );
  }
  if (changed && rawDiff.trim().length === 0) {
    throw new PlaygroundAnalysisError(
      "The engine returned changed source without a corresponding diff.",
      { reason: "server" },
    );
  }

  const findings: PlaygroundFinding[] = [];
  for (const entry of applied) {
    findings.push({
      kind: "applied",
      title: entry.description,
      detail: `The ${entry.rule} rule changed the proposed output. This is an application result, not a verification or equivalence claim.`,
      line: entry.line,
      ruleId: entry.rule,
    });
  }
  for (const entry of blocked) {
    findings.push({
      kind: "hazard",
      title: `Blocked by ${humanizeIdentifier(entry.hazard ?? "hazard")}`,
      detail: entry.description,
      line: entry.line,
      ruleId: entry.rule,
    });
  }

  const outcome = applied.length > 0 ? "proposed" : blocked.length > 0 ? "blocked" : "none";
  const summary =
    applied.length > 0
      ? `${applied.length} transformation${applied.length === 1 ? "" : "s"} applied to the proposed output${
          blocked.length > 0
            ? `, with ${blocked.length} blocked candidate${blocked.length === 1 ? "" : "s"}`
            : ""
        }. Review the diff and findings before use.`
      : blocked.length > 0
        ? `No transformation was applied. The engine returned ${blocked.length} blocked candidate${
            blocked.length === 1 ? "" : "s"
          }.`
        : "The engine returned no applicable transformations and no blocked candidates. This is not a blanket verification claim.";

  return {
    proposedCode: changed ? transformedCode : null,
    findings,
    // The diff is derived in the workspace from the actual source and engine
    // output. The engine's unified diff string is validated above but not
    // rendered directly, so the UI keeps consistent line-number semantics.
    diff: null,
    summary,
    outcome,
  };
}

async function errorDetail(response: Response): Promise<string | null> {
  try {
    const payload: unknown = await response.json();
    if (!isRecord(payload)) return null;
    const detail = payload["detail"] ?? payload["error"];
    if (typeof detail === "string" && detail.trim().length > 0) return detail.trim();
  } catch {
    // The HTTP status still gives an honest failure message.
  }
  return null;
}

export async function analyzePlaygroundSource(
  source: PlaygroundSource,
  options: { signal?: AbortSignal; timeoutMs?: number } = {},
): Promise<PlaygroundAnalysisResult> {
  if (configuredEndpoint === null) {
    throw new BackendNotConnectedError();
  }

  const timeoutMs = Math.max(1, options.timeoutMs ?? ANALYSIS_TIMEOUT_MS);
  const timeoutController = new AbortController();
  let timedOut = false;
  const timeoutId = setTimeout(() => {
    timedOut = true;
    timeoutController.abort();
  }, timeoutMs);
  const combined = combineAbortSignals(
    options.signal ? [options.signal, timeoutController.signal] : [timeoutController.signal],
  );

  const request: RequestInit = {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ code: source.content }),
    signal: combined.signal,
  };

  try {
    const response = await fetch(configuredEndpoint, request);

    if (!response.ok) {
      const detail = await errorDetail(response);
      throw new PlaygroundAnalysisError(
        detail ?? `The analysis service returned HTTP ${response.status}.`,
        { reason: reasonForStatus(response.status), status: response.status },
      );
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch (error) {
      if (timedOut) throw error;
      throw new PlaygroundAnalysisError("The analysis service did not return valid JSON.", {
        reason: "server",
        status: response.status,
      });
    }

    try {
      return parseAnalysisResponse(payload, source);
    } catch (error) {
      if (error instanceof PlaygroundAnalysisError) {
        throw new PlaygroundAnalysisError(error.message, {
          reason: error.reason === "request" ? "server" : error.reason,
          status: response.status,
        });
      }
      throw error;
    }
  } catch (error) {
    if (timedOut) {
      throw new PlaygroundAnalysisError(
        `The analysis request timed out after ${Math.max(1, Math.round(timeoutMs / 1000))} seconds. No result was applied. Check the backend and try again.`,
        { reason: "timeout" },
      );
    }
    if (error instanceof PlaygroundAnalysisError) throw error;
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new PlaygroundAnalysisError(
      "The analysis service could not be reached. Check the connection and try again.",
      { reason: "unavailable" },
    );
  } finally {
    clearTimeout(timeoutId);
    combined.dispose();
  }
}
