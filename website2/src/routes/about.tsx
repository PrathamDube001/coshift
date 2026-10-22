import { createFileRoute } from "@tanstack/react-router";
import { PageHero, Reveal } from "@/components/site/Motion";
import { PrimaryLink } from "@/components/site/Buttons";

export const Route = createFileRoute("/about")({
  head: () => ({
    meta: [
      { title: "About — Kimiko" },
      {
        name: "description",
        content:
          "Why Kimiko exists: deterministic, reviewable, conservative code transformations with developers in control.",
      },
      { property: "og:title", content: "About — Kimiko" },
      { property: "og:description", content: "Useful automation. Explicit boundaries." },
    ],
  }),
  component: About,
});

const WHY = [
  {
    q: "Why deterministic, rule-based analysis?",
    a: "The same input should produce the same proposal. Rules can be read, tested and reasoned about — which makes their output something you can trust or reject on its merits.",
  },
  {
    q: "Why behavior before brevity?",
    a: "Shorter code is only an improvement if it does the same thing. Preserving observable behavior is the first requirement; concision comes second.",
  },
  {
    q: "Why explicit safeguards?",
    a: "Some changes look harmless and aren't. Named guardrails make those risks visible instead of leaving them to chance.",
  },
  {
    q: "Why keep developers in control?",
    a: "You know your codebase and its context. A tool should inform your decision, not make it for you.",
  },
  {
    q: "Why explain — and admit uncertainty?",
    a: "A trustworthy tool says what it proposes, why, and when it can't proceed with confidence.",
  },
];

function About() {
  return (
    <>
      <PageHero
        eyebrow="About Kimiko"
        title="Useful automation. Explicit boundaries."
        text="Kimiko is built around a simple idea: code transformations should be understandable, reviewable and conservative."
      />
      <section className="mx-auto max-w-4xl px-5 py-24">
        <dl className="divide-y divide-border border-y border-border">
          {WHY.map((w, i) => (
            <Reveal
              key={w.q}
              delay={i * 0.05}
              className="grid gap-3 py-8 md:grid-cols-[1fr_1.4fr] md:gap-10"
            >
              <dt className="font-medium">
                <span className="mr-3 font-mono text-xs text-accent-foreground">0{i + 1}</span>
                {w.q}
              </dt>
              <dd className="text-sm leading-relaxed text-muted-foreground">{w.a}</dd>
            </Reveal>
          ))}
        </dl>
      </section>
      <section className="relative overflow-hidden border-t border-border">
        <div className="glow-ambient pointer-events-none absolute left-1/2 top-1/2 h-[300px] w-[700px] -translate-x-1/2 -translate-y-1/2" />
        <Reveal className="relative mx-auto max-w-3xl px-5 py-28 text-center">
          <p className="eyebrow">Philosophy</p>
          <blockquote className="mt-5 text-3xl font-semibold tracking-tight text-balance sm:text-5xl">
            Optimize only when the transformation can be justified.
          </blockquote>
          <div className="mt-10 flex justify-center">
            <PrimaryLink to="/safety">See the safety model</PrimaryLink>
          </div>
        </Reveal>
      </section>
    </>
  );
}
