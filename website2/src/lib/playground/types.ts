export const MAX_PYTHON_FILE_BYTES = 512 * 1024;
export const MAX_PYTHON_FILE_LABEL = "512 KB";

export type PlaygroundFindingKind = "hazard" | "passed" | "unsupported" | "info";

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
  passed: number;
  unsupported: number;
  total: number;
}

export interface PlaygroundAnalysisResult {
  proposedCode: string | null;
  findings: PlaygroundFinding[];
  diff: PlaygroundDiffLine[] | null;
  summary: string | null;
}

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
  | { status: "error"; message: string }
  | { status: "ready"; result: PlaygroundAnalysisResult };

export type PlaygroundTabId = "analysis" | "diff" | "safety" | "findings";

export interface PlaygroundFileFeedback {
  tone: "error" | "status";
  message: string;
}
