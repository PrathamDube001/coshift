import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  analyzePlaygroundSource,
  BackendNotConnectedError,
  isAnalysisBackendConfigured,
  PlaygroundAnalysisError,
} from "@/lib/playground/api";
import { computeLineDiff } from "@/lib/playground/diff";
import { PythonFileError, readPythonFile } from "@/lib/playground/file";
import type {
  PlaygroundAnalysisState,
  PlaygroundFileFeedback,
  PlaygroundSafetyCounts,
  PlaygroundSource,
  PlaygroundTabId,
} from "@/lib/playground/types";

function messageForError(error: unknown): string {
  if (error instanceof PythonFileError) return error.message;
  if (error instanceof Error && error.message.trim().length > 0) return error.message;
  return "The file could not be read. Try choosing it again.";
}

export function usePlaygroundWorkspace() {
  const [source, setSource] = useState<PlaygroundSource | null>(null);
  const [analysis, setAnalysis] = useState<PlaygroundAnalysisState>({ status: "idle" });
  const [activeTab, setActiveTab] = useState<PlaygroundTabId>("analysis");
  const [feedback, setFeedback] = useState<PlaygroundFileFeedback | null>(null);
  const [isReading, setIsReading] = useState(false);
  const [resetArmed, setResetArmed] = useState(false);

  const requestRef = useRef<AbortController | null>(null);
  const selectionRef = useRef(0);

  useEffect(() => {
    return () => {
      selectionRef.current += 1;
      requestRef.current?.abort();
    };
  }, []);

  const selectFile = useCallback(async (file: File) => {
    const selection = selectionRef.current + 1;
    selectionRef.current = selection;
    setIsReading(true);
    setFeedback(null);

    try {
      const parsed = await readPythonFile(file);
      if (selectionRef.current !== selection) return;

      requestRef.current?.abort();
      requestRef.current = null;
      setSource(parsed);
      setAnalysis({ status: "idle" });
      setActiveTab("analysis");
      setResetArmed(false);
      setFeedback({
        tone: "status",
        message: `${parsed.name} loaded locally. Analysis has not run.`,
      });
    } catch (error) {
      if (selectionRef.current !== selection) return;
      setFeedback({ tone: "error", message: messageForError(error) });
    } finally {
      if (selectionRef.current === selection) setIsReading(false);
    }
  }, []);

  const removeFile = useCallback(() => {
    selectionRef.current += 1;
    requestRef.current?.abort();
    requestRef.current = null;
    setSource(null);
    setAnalysis({ status: "idle" });
    setActiveTab("analysis");
    setResetArmed(false);
    setIsReading(false);
    setFeedback({ tone: "status", message: "The file was removed from this workspace." });
  }, []);

  const analyze = useCallback(async () => {
    if (!source || requestRef.current) return;

    const controller = new AbortController();
    requestRef.current = controller;
    setAnalysis({ status: "analyzing" });
    setActiveTab("analysis");
    setResetArmed(false);
    setFeedback(null);

    try {
      const result = await analyzePlaygroundSource(source, { signal: controller.signal });
      if (controller.signal.aborted) return;
      setAnalysis({ status: "ready", result });
    } catch (error) {
      if (controller.signal.aborted) return;

      if (error instanceof BackendNotConnectedError) {
        setAnalysis({ status: "not-connected", message: error.message });
      } else {
        const reason = error instanceof PlaygroundAnalysisError ? error.reason : "request";
        setAnalysis({
          status: "error",
          reason,
          message:
            error instanceof Error && error.message.trim().length > 0
              ? error.message
              : "The analysis request failed. Try again.",
        });
      }
    } finally {
      if (requestRef.current === controller) requestRef.current = null;
    }
  }, [source]);

  const requestReset = useCallback(() => {
    if (source) setResetArmed(true);
  }, [source]);

  const cancelReset = useCallback(() => setResetArmed(false), []);

  const resetWorkspace = useCallback(() => {
    selectionRef.current += 1;
    requestRef.current?.abort();
    requestRef.current = null;
    setSource(null);
    setAnalysis({ status: "idle" });
    setActiveTab("analysis");
    setFeedback({ tone: "status", message: "The playground workspace was reset." });
    setIsReading(false);
    setResetArmed(false);
  }, []);

  const proposedCode = analysis.status === "ready" ? analysis.result.proposedCode : null;
  const hasProposal = typeof proposedCode === "string" && proposedCode.length > 0;

  const diff = useMemo(() => {
    if (analysis.status !== "ready" || !source || !hasProposal || proposedCode === null) {
      return null;
    }
    return analysis.result.diff ?? computeLineDiff(source.content, proposedCode);
  }, [analysis, hasProposal, proposedCode, source]);

  const safetyCounts = useMemo<PlaygroundSafetyCounts | null>(() => {
    if (analysis.status !== "ready") return null;
    const counts: PlaygroundSafetyCounts = { hazards: 0, applied: 0, unsupported: 0, total: 0 };
    for (const finding of analysis.result.findings) {
      counts.total += 1;
      if (finding.kind === "hazard") counts.hazards += 1;
      else if (finding.kind === "applied") counts.applied += 1;
      else if (finding.kind === "unsupported") counts.unsupported += 1;
    }
    return counts;
  }, [analysis]);

  return {
    source,
    analysis,
    activeTab,
    setActiveTab,
    feedback,
    isReading,
    resetArmed,
    backendConfigured: isAnalysisBackendConfigured(),
    proposedCode,
    hasProposal,
    diff,
    safetyCounts,
    selectFile,
    removeFile,
    analyze,
    requestReset,
    cancelReset,
    resetWorkspace,
  };
}

export type PlaygroundWorkspace = ReturnType<typeof usePlaygroundWorkspace>;
