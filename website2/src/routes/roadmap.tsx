import { createFileRoute } from "@tanstack/react-router";
import { motion, useReducedMotion } from "motion/react";
import { PageHero } from "@/components/site/Motion";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/roadmap")({
  head: () => ({
    meta: [
      { title: "Roadmap — Kimiko" },
      {
        name: "description",
        content:
          "Kimiko's intended direction: stronger safety tests, more patterns, better explanations and review workflows.",
      },
      { property: "og:title", content: "Roadmap — Kimiko" },
      { property: "og:description", content: "A careful path toward safer refactoring." },
    ],
  }),
  component: Roadmap,
});

type Status = "Current" | "In progress" | "Planned";
const ITEMS: { s: Status; t: string; d: string }[] = [
  {
    s: "Current",
    t: "AST analysis & guardrails",
    d: "Parse-first analysis with SCOPE_LEAK, SELF_REFERENCE and SIDE_EFFECT_HAZARD checks for the list-append pattern.",
  },
  {
    s: "Planned",
    t: "Strengthen safety tests",
    d: "Broaden test coverage around each guardrail and its edge cases.",
  },
  {
    s: "Planned",
    t: "Expand supported patterns",
    d: "Carefully add more Python transformation patterns, one tested rule at a time.",
  },
  {
    s: "Planned",
    t: "Improve explanations",
    d: "Clearer reasoning for why a change was proposed — or declined.",
  },
  {
    s: "Planned",
    t: "Behavioral regression suites",
    d: "Larger test suites that execute representative fixed samples before and after transformations.",
  },
  {
    s: "Planned",
    t: "Developer review workflows",
    d: "Better tooling for inspecting, accepting and rejecting proposals.",
  },
  { s: "Planned", t: "Additional languages", d: "Explore support beyond Python in the future." },
];

const TONE: Record<Status, string> = {
  Current: "border-primary/60 bg-accent text-accent-foreground",
  "In progress": "border-warning/40 text-warning",
  Planned: "border-border text-muted-foreground",
};

function Roadmap() {
  const reduce = useReducedMotion();
  return (
    <>
      <PageHero
        eyebrow="Roadmap"
        title="A careful path toward safer refactoring."
        text="Build trust through small, verifiable improvements before expanding the scope of automated transformations."
      >
        <div className="mt-8 flex flex-wrap gap-2">
          {(["Current", "In progress", "Planned"] as Status[]).map((s) => (
            <span
              key={s}
              className={cn(
                "rounded-sm border px-2 py-1 font-mono text-[10px] uppercase tracking-wider",
                TONE[s],
              )}
            >
              {s}
            </span>
          ))}
        </div>
      </PageHero>
      <section className="mx-auto max-w-3xl px-5 py-24">
        <ol className="relative">
          <motion.span
            className="absolute bottom-0 left-[7px] top-0 w-px origin-top bg-gradient-to-b from-primary via-border-strong to-transparent"
            initial={reduce ? false : { scaleY: 0 }}
            whileInView={{ scaleY: 1 }}
            viewport={{ once: true }}
            transition={{ duration: 1.4, ease: "easeInOut" }}
          />
          {ITEMS.map((it, i) => (
            <motion.li
              key={it.t}
              className="relative pb-12 pl-10 last:pb-0"
              initial={reduce ? false : { opacity: 0, x: -10 }}
              whileInView={{ opacity: 1, x: 0 }}
              viewport={{ once: true, margin: "-40px" }}
              transition={{ duration: 0.5, delay: 0.05 * i }}
            >
              <span
                className={cn(
                  "absolute left-0 top-1.5 h-[15px] w-[15px] rounded-full border-2 bg-background",
                  it.s === "Current" ? "border-primary shadow-glow" : "border-border-strong",
                )}
              />
              <span
                className={cn(
                  "rounded-sm border px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider",
                  TONE[it.s],
                )}
              >
                {it.s}
              </span>
              <h3 className="mt-3 text-lg font-medium">{it.t}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground">{it.d}</p>
            </motion.li>
          ))}
        </ol>
        <p className="mt-16 font-mono text-[11px] text-muted-foreground">
          No release dates are committed. Planned items describe intended direction only.
        </p>
      </section>
    </>
  );
}
