import { useState } from "react";
import { motion, AnimatePresence } from "motion/react";
import { CodeLines, CopyButton, IllustrativeTag } from "./Code";
import { cn } from "@/lib/utils";

export function DiffViewer({
  before,
  after,
  file = "sample.py",
}: {
  before: string;
  after: string;
  file?: string;
}) {
  const [mode, setMode] = useState<"before" | "after" | "split">("split");
  return (
    <div className="overflow-hidden rounded-lg border border-border bg-surface">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
        <div
          role="tablist"
          aria-label="Diff view"
          className="flex rounded-md border border-border p-0.5"
        >
          {(["before", "split", "after"] as const).map((m) => (
            <button
              key={m}
              role="tab"
              aria-selected={mode === m}
              onClick={() => setMode(m)}
              className={cn(
                "relative rounded-sm px-3 py-1 font-mono text-[11px] capitalize transition-colors",
                mode === m ? "text-foreground" : "text-muted-foreground hover:text-foreground",
              )}
            >
              {mode === m && (
                <motion.span
                  layoutId={`diff-pill-${file}`}
                  className="absolute inset-0 rounded-sm bg-surface-2"
                />
              )}
              <span className="relative">{m}</span>
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <span className="hidden font-mono text-[11px] text-muted-foreground sm:inline">
            {file}
          </span>
          <IllustrativeTag />
          <CopyButton text={mode === "before" ? before : after} />
        </div>
      </div>
      <AnimatePresence mode="wait">
        <motion.div
          key={mode}
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.2 }}
          className={cn("grid", mode === "split" && "md:grid-cols-2")}
        >
          {(mode === "before" || mode === "split") && (
            <div
              className={cn(
                "py-3",
                mode === "split" && "border-b border-border md:border-b-0 md:border-r",
              )}
            >
              <CodeLines code={before} variant={mode === "split" ? "remove" : undefined} />
            </div>
          )}
          {(mode === "after" || mode === "split") && (
            <div className="py-3">
              <CodeLines code={after} variant={mode === "split" ? "add" : undefined} />
            </div>
          )}
        </motion.div>
      </AnimatePresence>
    </div>
  );
}
