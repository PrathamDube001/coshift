import { useEffect, useState } from "react";
import { motion, AnimatePresence, useReducedMotion } from "motion/react";
import { Pause, Play, RotateCcw } from "lucide-react";
import { CodeLines, IllustrativeTag } from "./Code";
import { cn } from "@/lib/utils";

export const BEFORE = `result = []
for item in items:
    result.append(item * 2)`;
export const AFTER = `result = [item * 2 for item in items]`;

const STAGES = [
  { key: "PARSE", log: "Parsing source into AST… Module → Assign, For" },
  { key: "ANALYZE", log: "Matched pattern: list-append loop on `result`" },
  {
    key: "VALIDATE",
    log: "Evaluating guardrails: SCOPE_LEAK · SELF_REFERENCE · SIDE_EFFECT_HAZARD",
  },
  { key: "PROPOSE", log: "Proposal ready for review" },
] as const;

const HL: number[][] = [[], [1, 2], [1, 2], []];

export function TransformDemo() {
  const reduce = useReducedMotion();
  const [stage, setStage] = useState(reduce ? 3 : 0);
  const [playing, setPlaying] = useState(!reduce);

  useEffect(() => {
    if (!playing) return;
    if (stage >= 3) {
      setPlaying(false);
      return;
    }
    const t = setTimeout(() => setStage((s) => s + 1), 1700);
    return () => clearTimeout(t);
  }, [stage, playing]);

  return (
    <div className="relative overflow-hidden rounded-xl border border-border bg-surface shadow-[0_30px_80px_-30px_oklch(0.627_0.265_303.9/35%)]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
        <div className="flex items-center gap-3 font-mono text-[11px] text-muted-foreground">
          <span className="flex gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-border-strong" />
            <span className="h-2.5 w-2.5 rounded-full bg-border-strong" />
            <span className="h-2.5 w-2.5 rounded-full bg-border-strong" />
          </span>
          examples/sample.py
        </div>
        <div className="flex items-center gap-2">
          <IllustrativeTag />
          <button
            type="button"
            aria-label={playing ? "Pause demo" : "Play demo"}
            onClick={() => {
              if (stage >= 3) setStage(0);
              setPlaying((p) => !p);
            }}
            className="grid h-6 w-6 place-items-center rounded-sm border border-border text-muted-foreground hover:text-foreground"
          >
            {playing ? <Pause className="h-3 w-3" /> : <Play className="h-3 w-3" />}
          </button>
          <button
            type="button"
            aria-label="Replay demo"
            onClick={() => {
              setStage(0);
              setPlaying(true);
            }}
            className="grid h-6 w-6 place-items-center rounded-sm border border-border text-muted-foreground transition-transform hover:-rotate-45 hover:text-foreground"
          >
            <RotateCcw className="h-3 w-3" />
          </button>
        </div>
      </div>

      {/* stage rail */}
      <div className="grid grid-cols-4 border-b border-border">
        {STAGES.map((s, i) => (
          <button
            key={s.key}
            type="button"
            onClick={() => {
              setStage(i);
              setPlaying(false);
            }}
            className={cn(
              "relative px-2 py-2.5 font-mono text-[10px] tracking-widest transition-colors sm:text-[11px]",
              i <= stage ? "text-foreground" : "text-muted-foreground",
            )}
          >
            <span
              className={cn(
                "mr-1.5 inline-block h-1.5 w-1.5 rounded-full",
                i < stage
                  ? "bg-primary"
                  : i === stage
                    ? "animate-pulse-dot bg-primary"
                    : "bg-border-strong",
              )}
            />
            {s.key}
            {i === stage && (
              <motion.span
                layoutId="stage-bar"
                className="absolute inset-x-0 bottom-0 h-px bg-primary"
              />
            )}
          </button>
        ))}
      </div>

      <div className="grid md:grid-cols-2">
        <div className="relative border-b border-border py-4 md:border-b-0 md:border-r">
          <p className="px-4 pb-2 font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
            Before
          </p>
          <CodeLines code={BEFORE} highlight={HL[stage]} />
          {stage === 0 && !reduce && (
            <motion.div
              key="scan"
              className="pointer-events-none absolute inset-x-0 h-6 bg-gradient-to-b from-transparent via-primary/15 to-transparent"
              initial={{ top: 24 }}
              animate={{ top: 110 }}
              transition={{ duration: 1.4, ease: "easeInOut" }}
            />
          )}
        </div>
        <div className="py-4">
          <p className="px-4 pb-2 font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
            Proposed
          </p>
          <AnimatePresence mode="wait">
            {stage === 3 ? (
              <motion.div
                key="after"
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.5 }}
              >
                <CodeLines code={AFTER} variant="add" />
              </motion.div>
            ) : stage === 2 ? (
              <motion.ul
                key="checks"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                className="space-y-1.5 px-4 font-mono text-[12px]"
              >
                {["SCOPE_LEAK", "SELF_REFERENCE", "SIDE_EFFECT_HAZARD"].map((h, i) => (
                  <motion.li
                    key={h}
                    initial={{ opacity: 0, x: -6 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ delay: i * 0.3 }}
                    className="flex items-center gap-2 text-muted-foreground"
                  >
                    <span className="h-1.5 w-1.5 animate-pulse-dot rounded-full bg-primary" />
                    checking {h}
                  </motion.li>
                ))}
              </motion.ul>
            ) : (
              <motion.p
                key="wait"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                className="px-4 font-mono text-[12px] text-syn-com"
              >
                # awaiting analysis…
              </motion.p>
            )}
          </AnimatePresence>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border bg-background/40 px-4 py-3">
        <AnimatePresence mode="wait">
          <motion.p
            key={stage}
            initial={{ opacity: 0, y: 4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            className="font-mono text-[11px] text-muted-foreground"
          >
            <span className="text-accent-foreground">›</span> {STAGES[stage]!.log}
          </motion.p>
        </AnimatePresence>
        {stage === 3 && (
          <span className="rounded-sm border border-primary/50 bg-accent px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-accent-foreground">
            Review required
          </span>
        )}
      </div>
    </div>
  );
}
