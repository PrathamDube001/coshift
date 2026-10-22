import { createFileRoute } from "@tanstack/react-router";
import { motion, useReducedMotion } from "motion/react";
import { PageHero, Reveal, SectionHeading } from "@/components/site/Motion";
import { CodePanel, CopyButton, IllustrativeTag } from "@/components/site/Code";
import { DiffViewer } from "@/components/site/DiffViewer";
import { BEFORE, AFTER } from "@/components/site/TransformDemo";

export const Route = createFileRoute("/features")({
  head: () => ({
    meta: [
      { title: "Features — Kimiko" },
      {
        name: "description",
        content:
          "AST-based analysis, conservative refactoring, safety guardrails, surgical source edits and a review-first CLI.",
      },
      { property: "og:title", content: "Features — Kimiko" },
      {
        property: "og:description",
        content:
          "Precision before transformation: how Kimiko analyzes and proposes Python refactorings.",
      },
    ],
  }),
  component: Features,
});

const TREE = [
  { d: 0, t: "Module" },
  { d: 1, t: "Assign  target=result  value=List[]" },
  { d: 1, t: "For  target=item  iter=items" },
  { d: 2, t: "Expr" },
  { d: 3, t: "Call  func=result.append" },
  { d: 4, t: "BinOp  item * 2" },
];

function AstTree() {
  const reduce = useReducedMotion();
  return (
    <div className="rounded-lg border border-border bg-surface p-5 font-mono text-[12px]">
      <div className="mb-4 flex items-center justify-between">
        <span className="text-muted-foreground">ast.parse(source)</span>
        <IllustrativeTag />
      </div>
      <ul className="space-y-1.5">
        {TREE.map((n, i) => (
          <motion.li
            key={i}
            style={{ paddingLeft: n.d * 18 }}
            initial={reduce ? false : { opacity: 0, x: -8 }}
            whileInView={{ opacity: 1, x: 0 }}
            viewport={{ once: true }}
            transition={{ delay: i * 0.12 }}
            className="flex items-center gap-2"
          >
            <span className="text-syn-com">{n.d > 0 ? "└─" : "◆"}</span>
            <span className={i >= 2 ? "text-accent-foreground" : "text-foreground"}>{n.t}</span>
          </motion.li>
        ))}
      </ul>
    </div>
  );
}

const CLI = `$ uv run kimiko path/to/file.py`;

function Features() {
  return (
    <>
      <PageHero
        eyebrow="Features"
        title="Precision before transformation."
        text="Every useful refactoring begins with understanding the structure and the risks of changing it."
      />

      <section className="mx-auto grid max-w-6xl items-center gap-12 px-5 py-24 md:grid-cols-2">
        <SectionHeading
          eyebrow="01 · AST-based analysis"
          title="Structure, not string matching."
          text="Python source is parsed into an Abstract Syntax Tree before any transformation is considered. Patterns are recognized by their structural shape — assignments, loops, calls — rather than by text."
        />
        <Reveal delay={0.1}>
          <AstTree />
        </Reveal>
      </section>

      <section className="border-y border-border bg-surface/40">
        <div className="mx-auto grid max-w-6xl gap-px px-5 py-24 md:grid-cols-3 md:gap-6">
          {[
            {
              k: "02",
              t: "Conservative refactoring",
              d: "Kimiko focuses on transformations whose required conditions can actually be checked. If a precondition can't be established, the transformation isn't proposed.",
            },
            {
              k: "03",
              t: "Safety guardrails",
              d: "Hazard detection — SCOPE_LEAK, SELF_REFERENCE, SIDE_EFFECT_HAZARD — prevents unsafe transformations from being casually proposed.",
            },
            {
              k: "04",
              t: "Surgical source editing",
              d: "The goal is to change only the intended source region, preserving surrounding formatting and comments where supported.",
            },
          ].map((f, i) => (
            <Reveal
              key={f.k}
              delay={i * 0.1}
              className="card-lift rounded-lg border border-border bg-background p-7"
            >
              <p className="font-mono text-xs text-accent-foreground">{f.k}</p>
              <h3 className="mt-4 text-lg font-medium">{f.t}</h3>
              <p className="mt-3 text-sm leading-relaxed text-muted-foreground">{f.d}</p>
            </Reveal>
          ))}
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-5 py-24">
        <div className="grid gap-12 md:grid-cols-[1fr_1.4fr] md:items-center">
          <SectionHeading
            eyebrow="05 · Review-first workflow"
            title="You inspect the diff. You decide."
            text="Proposals are presented as a diff for a developer to read, question and accept or ignore. Nothing is applied behind your back."
          />
          <Reveal delay={0.1}>
            <DiffViewer before={BEFORE} after={AFTER} file="review.py" />
          </Reveal>
        </div>
      </section>

      <section id="cli" className="scroll-mt-20 border-t border-border">
        <div className="mx-auto grid max-w-6xl items-center gap-12 px-5 py-24 md:grid-cols-2">
          <SectionHeading
            eyebrow="06 · CLI workflow"
            title="Run it from your terminal."
            text="Run a preview for any Python file from your terminal. The default command does not rewrite the file."
          />
          <Reveal delay={0.1}>
            <div className="overflow-hidden rounded-lg border border-border bg-surface">
              <div className="flex items-center justify-between border-b border-border px-4 py-2.5">
                <span className="font-mono text-[11px] text-muted-foreground">terminal</span>
                <div className="flex items-center gap-2">
                  <IllustrativeTag />
                  <CopyButton text="uv run kimiko path/to/file.py" label="Copy command" />
                </div>
              </div>
              <pre className="overflow-x-auto p-4 font-mono text-[12.5px] leading-6">
                <span className="text-foreground">{CLI}</span>
                {"\n"}
                <span className="text-syn-com">› parsed path/to/file.py</span>
                {"\n"}
                <span className="text-syn-com">› pattern: list-append loop (line 2)</span>
                {"\n"}
                <span className="text-syn-com">› guardrails evaluated</span>
                {"\n"}
                <span className="text-accent-foreground">› proposal (preview only):</span>
                {"\n"}
                <span className="text-destructive">- result = []</span>
                {"\n"}
                <span className="text-destructive">- for item in items:</span>
                {"\n"}
                <span className="text-destructive">{"-     result.append(item * 2)"}</span>
                {"\n"}
                <span className="text-success">+ result = [item * 2 for item in items]</span>
              </pre>
            </div>
          </Reveal>
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-5 pb-24">
        <Reveal>
          <CodePanel
            title="your_script.py"
            code={`# Comments around the edited region are kept where supported\nitems = load_items()\n\nresult = []\nfor item in items:\n    result.append(item * 2)\n\nprint(result)  # untouched`}
            highlight={[3, 4, 5]}
            badge={<IllustrativeTag />}
          />
          <p className="mt-3 font-mono text-[11px] text-muted-foreground">
            Highlighted: the only region a proposal would target.
          </p>
        </Reveal>
      </section>
    </>
  );
}
