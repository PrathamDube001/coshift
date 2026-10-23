export const MAX_PYTHON_FILE_BYTES = 512 * 1024;
export const MAX_PYTHON_FILE_LABEL = "512 KB";

export type PlaygroundFindingKind = "hazard" | "applied" | "unsupported" | "info";

export interface PlaygroundFinding {
  kind: PlaygroundFindingKind;
  title: string;
  detail?: string;
  line?: number;
  ruleId?: string;
}

export interface PlaygroundDiffLine {
  type: "context" | "add" | "remove";
  text: string;
  oldLine: number | null;
  newLine: number | null;
}

export interface PlaygroundSafetyCounts {
  hazards: number;
  applied: number;
  unsupported: number;
  total: number;
}

export type PlaygroundAnalysisOutcome = "proposed" | "blocked" | "none";

export interface PlaygroundAnalysisResult {
  proposedCode: string | null;
  findings: PlaygroundFinding[];
  diff: PlaygroundDiffLine[] | null;
  summary: string | null;
  outcome: PlaygroundAnalysisOutcome;
}

export type PlaygroundAnalysisErrorReason =
  "syntax" | "too-large" | "invalid-request" | "unavailable" | "server" | "request" | "timeout";

export interface PlaygroundSource {
  name: string;
  size: number;
  content: string;
  lineCount: number;
}

export type PlaygroundAnalysisState =
  | { status: "idle" }
  | { status: "analyzing" }
  | { status: "not-connected"; message: string }
  | { status: "error"; message: string; reason: PlaygroundAnalysisErrorReason }
  | { status: "ready"; result: PlaygroundAnalysisResult };

export type PlaygroundTabId = "analysis" | "diff" | "safety" | "findings";

export interface PlaygroundFileFeedback {
  tone: "error" | "status";
  message: string;
}
