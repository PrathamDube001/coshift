import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { motion, AnimatePresence, useReducedMotion } from "motion/react";
import { AlertTriangle, Ban, Check, FileCode2, ShieldOff } from "lucide-react";
import { PageHero, Reveal, SectionHeading } from "@/components/site/Motion";
import { CodePanel, IllustrativeTag } from "@/components/site/Code";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/safety")({
  head: () => ({
    meta: [
      { title: "Safety — Kimiko" },
      {
        name: "description",
        content:
          "AST preconditions, hazard guardrails, conservative decisions and a fail-closed philosophy.",
      },
      { property: "og:title", content: "Safety — Kimiko" },
      { property: "og:description", content: "Safety isn't a checkbox. It's the architecture." },
    ],
  }),
  component: Safety,
});

const HAZARDS = [
  {
    id: "SCOPE_LEAK",
    text: "A loop variable that is used after the loop. A comprehension has its own scope, so rewriting would change what that name refers to.",
    code: `result = []\nfor item in items:\n    result.append(item * 2)\nprint(item)  # depends on loop variable`,
    hl: [3],
  },
  {
    id: "SELF_REFERENCE",
    text: "The loop body reads the list it is building. A comprehension can't refer to itself while being constructed.",
    code: `result = []\nfor item in items:\n    result.append(item + len(result))`,
    hl: [2],
  },
  {
    id: "SIDE_EFFECT_HAZARD",
    text: "The appended expression mutates the collection being iterated over. Moving that mutation into a comprehension changes when and how often it runs.",
    code: `result = []\nfor item in items:\n    result.append(items.pop())`,
    hl: [2],
  },
];

const DECISIONS = [
  {
    icon: Check,
    tone: "text-success",
    border: "border-success/30",
    t: "Applied",
    d: "A candidate passed the safety and static checks. The changed source is returned for review; the original file is untouched.",
  },
  {
    icon: AlertTriangle,
    tone: "text-warning",
    border: "border-warning/30",
    t: "Blocked",
    d: "A hazard or failed static check rejected the candidate. The reason is returned instead of applying the change.",
  },
  {
    icon: Ban,
    tone: "text-destructive",
    border: "border-destructive/30",
    t: "Not evaluated",
    d: "The rule is disabled or no candidate matched. This is not counted as a successful check.",
  },
];

function Safety() {
  const [h, setH] = useState(0);
  const reduce = useReducedMotion();
  return (
    <>
      <PageHero
        eyebrow="Safety"
        title={
          <>
            Safety isn't a checkbox.{" "}
            <span className="text-muted-foreground">It's the architecture.</span>
          </>
        }
        text="Kimiko uses structural checks and conservative guardrails to identify cases where a refactoring may be unsafe or cannot be statically checked."
      />

      <section className="mx-auto grid max-w-6xl gap-12 px-5 py-24 md:grid-cols-2">
        <SectionHeading
          eyebrow="AST precondition"
          title="No valid tree, no analysis."
          text="Source must parse into a valid AST before AST-based analysis can proceed. This is a precondition, not a proof of behavioral equivalence."
        />
        <Reveal delay={0.1} className="space-y-3 font-mono text-[12px]">
          {[
            { ok: true, t: "ast.parse(source) → Module", s: "continue" },
            { ok: false, t: "ast.parse(source) → SyntaxError", s: "stop" },
          ].map((r) => (
            <div
              key={r.t}
              className="flex items-center justify-between rounded-lg border border-border bg-surface px-4 py-3"
            >
              <span className="flex items-center gap-2">
                <FileCode2 className="h-3.5 w-3.5 text-muted-foreground" />
                {r.t}
              </span>
              <span className={r.ok ? "text-accent-foreground" : "text-destructive"}>{r.s}</span>
            </div>
          ))}
        </Reveal>
      </section>

      <section className="border-y border-border bg-surface/40">
        <div className="mx-auto max-w-6xl px-5 py-24">
          <SectionHeading
            eyebrow="Hazard guardrails"
            title="Three hazards Kimiko watches for."
            text="Select a hazard to see the kind of code that triggers it."
          />
          <div className="mt-12 grid gap-6 lg:grid-cols-[1fr_1.4fr]">
            <div role="tablist" aria-label="Hazards" className="space-y-2">
              {HAZARDS.map((z, i) => (
                <button
                  key={z.id}
                  role="tab"
                  aria-selected={h === i}
                  onClick={() => setH(i)}
                  className={cn(
                    "block w-full rounded-lg border p-5 text-left transition-all",
                    h === i
                      ? "border-primary/50 bg-accent"
                      : "border-border bg-background hover:border-border-strong",
                  )}
                >
                  <span className="flex items-center gap-2 font-mono text-xs tracking-wider">
                    <ShieldOff
                      className={cn(
                        "h-3.5 w-3.5",
                        h === i ? "text-accent-foreground" : "text-muted-foreground",
                      )}
                    />
                    {z.id}
                  </span>
                  <span className="mt-2 block text-sm leading-relaxed text-muted-foreground">
                    {z.text}
                  </span>
                </button>
              ))}
            </div>
            <AnimatePresence mode="wait">
              <motion.div
                key={h}
                initial={reduce ? false : { opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 0.3 }}
              >
                <CodePanel
                  title={`hazard_${HAZARDS[h]!.id.toLowerCase()}.py`}
                  code={HAZARDS[h]!.code}
                  highlight={HAZARDS[h]!.hl}
                  badge={<IllustrativeTag />}
                />
                <div className="mt-3 flex items-center gap-2 rounded-lg border border-warning/30 bg-surface px-4 py-3 font-mono text-[12px] text-warning">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  {HAZARDS[h]!.id} — candidate blocked; source unchanged
                </div>
              </motion.div>
            </AnimatePresence>
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-5 py-24">
        <SectionHeading
          eyebrow="Conservative decision-making"
          title="Three outcomes, clearly separated."
          text="A conceptual model of how outcomes are distinguished — illustrating the design intent."
        />
        <div className="relative mt-12 grid gap-4 md:grid-cols-3">
          {DECISIONS.map((d, i) => (
            <Reveal
              key={d.t}
              delay={i * 0.12}
              className={cn("card-lift rounded-lg border bg-surface p-7", d.border)}
            >
              <d.icon className={cn("h-5 w-5", d.tone)} />
              <h3 className="mt-5 font-medium">{d.t}</h3>
              <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{d.d}</p>
            </Reveal>
          ))}
        </div>
      </section>

      <section className="border-t border-border">
        <div className="mx-auto grid max-w-6xl gap-16 px-5 py-24 md:grid-cols-2">
          <SectionHeading
            eyebrow="Source preservation"
            title="Leave the rest alone."
            text="The intention is to preserve unrelated source code, formatting and comments where supported — editing only the region a proposal targets."
          />
          <Reveal delay={0.1} className="rounded-lg border border-primary/30 bg-accent p-8">
            <p className="eyebrow">Fail-closed philosophy</p>
            <p className="mt-4 text-2xl font-medium leading-snug tracking-tight">
              When a required safety or static check fails, the candidate is not applied.
            </p>
            <p className="mt-4 text-sm leading-relaxed text-muted-foreground">
              A clear explanation — or no proposal at all — is preferred over unsupported
              confidence.
            </p>
          </Reveal>
        </div>
      </section>
    </>
  );
}
