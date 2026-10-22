import { createFileRoute, Link } from "@tanstack/react-router";
import { motion, useReducedMotion } from "motion/react";
import {
  ArrowUpRight,
  GitBranch,
  ShieldCheck,
  UserCheck,
  AlertTriangle,
  Ban,
  Check,
} from "lucide-react";
import { TransformDemo, BEFORE, AFTER } from "@/components/site/TransformDemo";
import { DiffViewer } from "@/components/site/DiffViewer";
import { Pipeline } from "@/components/site/Pipeline";
import { Reveal, SectionHeading } from "@/components/site/Motion";
import { PrimaryLink, GhostLink } from "@/components/site/Buttons";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Kimiko — Code evolves. Behavior stays." },
      {
        name: "description",
        content:
          "Kimiko analyzes Python code and proposes conservative, reviewable refactorings with explicit safety checks.",
      },
      { property: "og:title", content: "Kimiko — Code evolves. Behavior stays." },
      {
        property: "og:description",
        content:
          "Deterministic, AST-based Python refactoring with safety guardrails and developers in control.",
      },
    ],
  }),
  component: Home,
});

const PRINCIPLES = [
  {
    icon: GitBranch,
    title: "Structural analysis",
    text: "Source is parsed into Python's AST so patterns are matched on structure, not text.",
  },
  {
    icon: ShieldCheck,
    title: "Conservative transformations",
    text: "A refactoring is proposed only when its required conditions can be checked.",
  },
  {
    icon: UserCheck,
    title: "Human-controlled review",
    text: "Every proposal is a preview. You decide what becomes part of your codebase.",
  },
];

const STEPS = [
  {
    n: "01",
    title: "Parse the source",
    text: "Build an AST. If the source doesn't parse, analysis stops.",
  },
  {
    n: "02",
    title: "Analyze the structure",
    text: "Look for eligible patterns, such as list-append loops.",
  },
  {
    n: "03",
    title: "Check safety",
    text: "Evaluate guardrails like scope leaks and side-effect hazards.",
  },
  {
    n: "04",
    title: "Present a proposal",
    text: "Show a reviewable diff — or explain why no change is proposed.",
  },
];

const EXPLORE = [
  { to: "/features", title: "Features", text: "What Kimiko does, and how." },
  { to: "/safety", title: "Safety", text: "Guardrails and the fail-closed design." },
  {
    to: "/examples",
    title: "Playground",
    text: "Choose a .py file and review results from the backend.",
  },
  { to: "/roadmap", title: "Roadmap", text: "Where the project is heading." },
] as const;

function Home() {
  const reduce = useReducedMotion();
  const item = (d: number) => ({
    initial: reduce ? false : { opacity: 0, y: 18 },
    animate: { opacity: 1, y: 0 },
    transition: { duration: 0.7, delay: d, ease: [0.22, 1, 0.36, 1] as const },
  });

  return (
    <>
      <section className="relative overflow-hidden border-b border-border">
        <div className="bg-grid pointer-events-none absolute inset-0" />
        <div className="glow-ambient pointer-events-none absolute left-1/2 top-[-180px] h-[480px] w-[900px] -translate-x-1/2" />
        <div className="relative mx-auto max-w-6xl px-5 pb-20 pt-20 sm:pt-28">
          <div className="mx-auto max-w-3xl text-center">
            <motion.p className="eyebrow" {...item(0)}>
              Deterministic code optimization
            </motion.p>
            <motion.h1
              className="mt-5 text-5xl font-semibold tracking-tight text-balance sm:text-7xl"
              {...item(0.08)}
            >
              Code evolves.
              <br />
              <span className="text-muted-foreground">Behavior stays.</span>
            </motion.h1>
            <motion.p
              className="mx-auto mt-6 max-w-xl text-lg leading-relaxed text-muted-foreground"
              {...item(0.22)}
            >
              Kimiko analyzes Python code and proposes conservative refactorings with safety checks,
              transparent reasoning, and developers in control.
            </motion.p>
            <motion.div className="mt-8 flex flex-wrap justify-center gap-3" {...item(0.34)}>
              <PrimaryLink to="/features">Explore Features</PrimaryLink>
              <GhostLink to="/" hash="how">
                See How It Works
              </GhostLink>
            </motion.div>
            <motion.p className="mt-6 font-mono text-[11px] text-muted-foreground" {...item(0.44)}>
              AST-based analysis · Safety-first refactoring · Human-reviewed changes
            </motion.p>
          </div>
          <motion.div
            className="mx-auto mt-16 max-w-4xl"
            initial={reduce ? false : { opacity: 0, y: 40, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            transition={{ duration: 0.9, delay: 0.5, ease: [0.22, 1, 0.36, 1] }}
          >
            <TransformDemo />
          </motion.div>
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-5 py-24">
        <SectionHeading eyebrow="Principles" title="Built for code you can trust." />
        <div className="mt-12 grid gap-px overflow-hidden rounded-lg border border-border bg-border md:grid-cols-3">
          {PRINCIPLES.map((p, i) => (
            <Reveal
              key={p.title}
              delay={i * 0.1}
              className="group bg-background p-8 transition-colors hover:bg-surface"
            >
              <p.icon className="h-5 w-5 text-accent-foreground transition-transform group-hover:-translate-y-0.5" />
              <h3 className="mt-6 font-medium">{p.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{p.text}</p>
            </Reveal>
          ))}
        </div>
      </section>

      <section id="how" className="scroll-mt-20 border-y border-border bg-surface/40">
        <div className="mx-auto max-w-6xl px-5 py-24">
          <SectionHeading
            eyebrow="Process"
            title="How Kimiko works."
            text="Four stages. A proposal is never automatic — and sometimes the correct output is no proposal at all."
          />
          <div className="mt-14">
            <Pipeline steps={STEPS} />
          </div>
        </div>
      </section>

      <section className="mx-auto grid max-w-6xl items-center gap-12 px-5 py-24 md:grid-cols-2">
        <SectionHeading
          eyebrow="Safety"
          title="Safety is part of the design."
          text="Kimiko requires a valid AST, evaluates hazard guardrails, and conservatively declines to transform code when the applicable checks can't justify the change."
        />
        <Reveal delay={0.1} className="space-y-3">
          {[
            {
              icon: Check,
              label: "Applied",
              text: "Proposal returned for review",
              tone: "text-success",
            },
            {
              icon: AlertTriangle,
              label: "Blocked",
              text: "Reason returned; source unchanged",
              tone: "text-warning",
            },
            {
              icon: Ban,
              label: "No candidates",
              text: "No transformation returned",
              tone: "text-destructive",
            },
          ].map((r) => (
            <div
              key={r.label}
              className="card-lift flex items-center gap-4 rounded-lg border border-border bg-surface p-4"
            >
              <r.icon className={`h-4 w-4 ${r.tone}`} />
              <span className="font-mono text-xs uppercase tracking-wider">{r.label}</span>
              <span className="ml-auto text-sm text-muted-foreground">{r.text}</span>
            </div>
          ))}
          <Link
            to="/safety"
            className="inline-flex items-center gap-1 pt-2 text-sm text-accent-foreground hover:underline"
          >
            Read about the safety model <ArrowUpRight className="h-3.5 w-3.5" />
          </Link>
        </Reveal>
      </section>

      <section className="mx-auto max-w-6xl px-5 pb-24">
        <SectionHeading
          eyebrow="Comparison"
          title="See the transformation."
          text="Toggle between the original source and the proposed refactoring."
        />
        <Reveal delay={0.1} className="mt-10">
          <DiffViewer before={BEFORE} after={AFTER} file="home.py" />
        </Reveal>
      </section>

      <section className="mx-auto max-w-6xl px-5 pb-24">
        <SectionHeading eyebrow="Explore" title="Go deeper." />
        <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {EXPLORE.map((e, i) => (
            <Reveal key={e.to} delay={i * 0.08}>
              <Link
                to={e.to}
                className="card-lift group block h-full rounded-lg border border-border bg-surface p-6 hover:shadow-glow"
              >
                <div className="flex items-center justify-between">
                  <h3 className="font-medium">{e.title}</h3>
                  <ArrowUpRight className="h-4 w-4 text-muted-foreground transition-transform group-hover:-translate-y-0.5 group-hover:translate-x-0.5 group-hover:text-accent-foreground" />
                </div>
                <p className="mt-3 text-sm text-muted-foreground">{e.text}</p>
              </Link>
            </Reveal>
          ))}
        </div>
      </section>

      <section className="relative overflow-hidden border-t border-border">
        <div className="glow-ambient pointer-events-none absolute bottom-[-200px] left-1/2 h-[400px] w-[800px] -translate-x-1/2" />
        <Reveal className="relative mx-auto max-w-3xl px-5 py-28 text-center">
          <h2 className="text-4xl font-semibold tracking-tight sm:text-5xl">
            Your code. Your control.
          </h2>
          <p className="mx-auto mt-5 max-w-md text-muted-foreground">
            Understand every proposed change before it becomes part of your codebase.
          </p>
          <div className="mt-8 flex justify-center">
            <PrimaryLink to="/features">Explore Kimiko</PrimaryLink>
          </div>
        </Reveal>
      </section>
    </>
  );
}
