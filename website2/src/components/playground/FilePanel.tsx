import {
  AlertTriangle,
  ChevronDown,
  FileCode2,
  Loader2,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  UploadCloud,
  X,
} from "lucide-react";
import { useEffect, useId, useRef, useState, type DragEvent } from "react";

import { formatFileSize } from "@/lib/playground/file";
import {
  MAX_PYTHON_FILE_LABEL,
  type PlaygroundFileFeedback,
  type PlaygroundSource,
} from "@/lib/playground/types";
import { cn } from "@/lib/utils";

export function FilePanel({
  source,
  isReading,
  feedback,
  onSelectFile,
  onRemove,
  resetArmed,
  onRequestReset,
  onCancelReset,
  onReset,
}: {
  source: PlaygroundSource | null;
  isReading: boolean;
  feedback: PlaygroundFileFeedback | null;
  onSelectFile: (file: File) => void;
  onRemove: () => void;
  resetArmed: boolean;
  onRequestReset: () => void;
  onCancelReset: () => void;
  onReset: () => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const inputId = useId();
  const headingId = useId();
  const detailsId = useId();
  const limitId = useId();
  const [dragActive, setDragActive] = useState(false);
  const [expanded, setExpanded] = useState(true);

  useEffect(() => {
    setExpanded(source === null);
  }, [source]);

  useEffect(() => {
    if (feedback?.tone === "error") setExpanded(true);
  }, [feedback]);

  const openPicker = () => {
    if (!isReading) inputRef.current?.click();
  };

  const hasFiles = (event: DragEvent<HTMLButtonElement>) =>
    Array.from(event.dataTransfer.types).includes("Files");

  const handleDrop = (event: DragEvent<HTMLButtonElement>) => {
    event.preventDefault();
    setDragActive(false);
    if (isReading) return;
    const file = event.dataTransfer.files[0];
    if (file) onSelectFile(file);
  };

  return (
    <section
      aria-labelledby={headingId}
      className="overflow-hidden rounded-xl border border-border bg-surface shadow-[0_20px_60px_-54px_var(--color-primary)]"
    >
      <h2 id={headingId} className="sr-only">
        Python file
      </h2>

      <input
        ref={inputRef}
        id={inputId}
        data-testid="python-file-input"
        type="file"
        accept=".py,text/x-python"
        tabIndex={-1}
        className="sr-only"
        onChange={(event) => {
          const file = event.target.files?.[0];
          if (file) onSelectFile(file);
          event.target.value = "";
        }}
      />

      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 px-3 py-2.5 sm:px-4">
        <button
          type="button"
          aria-label={`${expanded ? "Collapse" : "Expand"} file panel${source ? ` for ${source.name}` : ""}`}
          aria-expanded={expanded}
          aria-controls={detailsId}
          onClick={() => setExpanded((current) => !current)}
          className="group flex w-full min-w-0 flex-1 items-center gap-2.5 rounded text-left focus-visible:outline-offset-4 sm:w-auto"
        >
          <span className="grid h-8 w-8 shrink-0 place-items-center rounded-md border border-primary/25 bg-accent text-accent-foreground">
            <FileCode2 aria-hidden="true" className="h-4 w-4" />
          </span>
          <span className="min-w-0">
            <span className="flex min-w-0 items-center gap-2">
              <span className="truncate font-mono text-xs font-medium text-foreground">
                {source?.name ?? "Python source"}
              </span>
              <ChevronDown
                aria-hidden="true"
                className={cn(
                  "h-3.5 w-3.5 shrink-0 text-muted-foreground transition-transform",
                  expanded && "rotate-180",
                )}
              />
            </span>
            <span className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[10px] text-muted-foreground">
              {source ? (
                <>
                  <span>{formatFileSize(source.size)}</span>
                  <span aria-hidden="true">·</span>
                  <span>
                    {source.lineCount} {source.lineCount === 1 ? "line" : "lines"}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>UTF-8</span>
                </>
              ) : (
                <span>No file selected · .py only · {MAX_PYTHON_FILE_LABEL} max</span>
              )}
              <span className="inline-flex items-center gap-1 text-warning">
                <ShieldCheck aria-hidden="true" className="h-3 w-3" />
                Original stays untouched
              </span>
            </span>
          </span>
        </button>

        <div className="flex w-full shrink-0 flex-wrap items-center justify-end gap-1.5 sm:w-auto">
          <button
            type="button"
            onClick={openPicker}
            disabled={isReading}
            className="inline-flex h-8 items-center gap-1.5 rounded border border-border bg-surface-2 px-2.5 text-[11px] font-medium text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground disabled:cursor-wait disabled:opacity-60"
          >
            {isReading ? (
              <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
            ) : source ? (
              <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />
            ) : (
              <UploadCloud aria-hidden="true" className="h-3.5 w-3.5" />
            )}
            {isReading ? "Reading…" : source ? "Replace" : "Choose .py"}
          </button>

          {source ? (
            <button
              type="button"
              aria-label={`Remove ${source.name}`}
              title="Remove file"
              onClick={onRemove}
              className="grid h-8 w-8 place-items-center rounded border border-border text-muted-foreground transition-colors hover:border-border-strong hover:bg-surface-2 hover:text-foreground"
            >
              <X aria-hidden="true" className="h-3.5 w-3.5" />
            </button>
          ) : null}

          <button
            type="button"
            aria-label="Reset workspace"
            disabled={!source}
            onClick={onRequestReset}
            title={source ? "Reset workspace" : "Load a file before resetting the workspace"}
            className="inline-flex h-8 items-center gap-1.5 rounded border border-border px-2.5 text-[11px] text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground disabled:cursor-not-allowed disabled:opacity-40"
          >
            <RotateCcw aria-hidden="true" className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Reset</span>
          </button>
        </div>
      </div>

      {!expanded ? (
        <div className="sr-only" aria-live="polite" aria-atomic="true">
          {feedback?.message ?? ""}
        </div>
      ) : null}

      {resetArmed ? (
        <div
          role="alert"
          aria-label="Reset workspace confirmation"
          className="border-t border-destructive/20 bg-destructive/[0.05] px-3 py-3 sm:px-4"
        >
          <div className="flex flex-wrap items-start gap-3">
            <span className="mt-0.5 grid h-7 w-7 shrink-0 place-items-center rounded border border-destructive/25 bg-destructive/10 text-destructive">
              <AlertTriangle aria-hidden="true" className="h-3.5 w-3.5" />
            </span>
            <div className="min-w-0 flex-1">
              <p className="text-xs font-medium text-foreground">Reset this workspace?</p>
              <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">
                This clears the selected file, proposed code, and returned results. Your original
                file on disk is not changed.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onReset}
                className="inline-flex h-8 items-center gap-1.5 rounded border border-destructive/40 bg-destructive/10 px-3 text-[11px] font-medium text-destructive transition-colors hover:bg-destructive/15"
              >
                Reset
              </button>
              <button
                type="button"
                onClick={onCancelReset}
                className="inline-flex h-8 items-center gap-1.5 rounded border border-border px-3 text-[11px] font-medium text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground"
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      ) : null}

      <div id={detailsId} hidden={!expanded} className="border-t border-border px-3 py-3 sm:px-4">
        <button
          type="button"
          aria-label="Choose a Python file"
          aria-describedby={limitId}
          aria-busy={isReading}
          disabled={isReading}
          onClick={openPicker}
          onDragEnter={(event) => {
            if (!hasFiles(event)) return;
            event.preventDefault();
            setDragActive(true);
          }}
          onDragOver={(event) => {
            if (!hasFiles(event)) return;
            event.preventDefault();
            event.dataTransfer.dropEffect = "copy";
            setDragActive(true);
          }}
          onDragLeave={(event) => {
            const nextTarget = event.relatedTarget;
            if (nextTarget instanceof Node && event.currentTarget.contains(nextTarget)) return;
            setDragActive(false);
          }}
          onDrop={handleDrop}
          className={cn(
            "group flex w-full flex-wrap items-center justify-center gap-x-3 gap-y-2 rounded-lg border border-dashed px-4 py-4 text-left transition-colors sm:flex-nowrap sm:justify-start",
            dragActive
              ? "border-primary bg-accent text-foreground"
              : "border-border-strong bg-background/40 hover:border-primary/40 hover:bg-accent/40",
            isReading && "cursor-wait opacity-70",
          )}
        >
          <span
            className={cn(
              "grid h-8 w-8 shrink-0 place-items-center rounded-md border bg-surface text-muted-foreground transition-colors",
              dragActive
                ? "border-primary/50 text-accent-foreground"
                : "border-border group-hover:text-accent-foreground",
            )}
          >
            {isReading ? (
              <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin" />
            ) : (
              <UploadCloud aria-hidden="true" className="h-4 w-4" />
            )}
          </span>
          <span className="min-w-0">
            <span className="block text-xs font-medium">
              {isReading
                ? "Reading file…"
                : dragActive
                  ? "Drop to load this file"
                  : source
                    ? "Drop a .py file to replace"
                    : "Drop a .py file here"}
            </span>
            <span className="mt-0.5 block text-[11px] text-muted-foreground">
              {source ? "or click to choose a different file" : "or click to browse"} ·{" "}
              <span id={limitId}>.py only, {MAX_PYTHON_FILE_LABEL} max, UTF-8</span>
            </span>
          </span>
        </button>

        {feedback ? (
          <div
            role={feedback.tone === "error" ? "alert" : "status"}
            className={cn(
              "mt-2.5 rounded-md border px-3 py-2 text-[11px] leading-relaxed",
              feedback.tone === "error"
                ? "border-destructive/30 bg-destructive/10 text-destructive"
                : "border-border bg-background/40 text-muted-foreground",
            )}
          >
            {feedback.message}
          </div>
        ) : null}

        <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 border-t border-border pt-3 text-[11px] sm:grid-cols-3 lg:grid-cols-5">
          <div className="min-w-0">
            <dt className="text-muted-foreground">Name</dt>
            <dd className="mt-0.5 truncate font-mono text-foreground" title={source?.name}>
              {source?.name ?? "No file selected"}
            </dd>
          </div>
          <div>
            <dt className="text-muted-foreground">Size</dt>
            <dd className="mt-0.5 font-mono text-foreground">
              {source ? formatFileSize(source.size) : `— / ${MAX_PYTHON_FILE_LABEL} max`}
            </dd>
          </div>
          <div>
            <dt className="text-muted-foreground">Type</dt>
            <dd className="mt-0.5 font-mono text-foreground">Python (.py)</dd>
          </div>
          <div>
            <dt className="text-muted-foreground">Encoding</dt>
            <dd className="mt-0.5 font-mono text-foreground">UTF-8</dd>
          </div>
          <div>
            <dt className="text-muted-foreground">Limit</dt>
            <dd className="mt-0.5 font-mono text-foreground">{MAX_PYTHON_FILE_LABEL}</dd>
          </div>
        </dl>

        <div
          role="note"
          className="mt-3 flex items-start gap-2 rounded-md border border-warning/20 bg-warning/[0.06] px-3 py-2.5 text-[10px] leading-relaxed text-muted-foreground"
        >
          <ShieldCheck aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warning" />
          <p>
            The original file is never overwritten. Any proposed result is a separate download, and
            nothing is applied automatically.
          </p>
        </div>
      </div>
    </section>
  );
}
