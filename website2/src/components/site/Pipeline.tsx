import { motion, useReducedMotion } from "motion/react";

export type Step = { n: string; title: string; text: string };

export function Pipeline({ steps }: { steps: Step[] }) {
  const reduce = useReducedMotion();
  return (
    <div className="relative">
      <div className="absolute left-0 right-0 top-[19px] hidden h-px bg-border md:block" />
      <motion.div
        className="absolute left-0 top-[19px] hidden h-px origin-left bg-primary md:block"
        style={{ right: 0 }}
        initial={reduce ? false : { scaleX: 0 }}
        whileInView={{ scaleX: 1 }}
        viewport={{ once: true, margin: "-80px" }}
        transition={{ duration: 1.6, ease: "easeInOut" }}
      />
      <ol className="relative grid gap-8 md:grid-cols-4">
        {steps.map((s, i) => (
          <motion.li
            key={s.n}
            initial={reduce ? false : { opacity: 0, y: 14 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, margin: "-80px" }}
            transition={{ delay: 0.25 + i * 0.3, duration: 0.5 }}
          >
            <div className="grid h-10 w-10 place-items-center rounded-md border border-primary/50 bg-background font-mono text-xs text-accent-foreground">
              {s.n}
            </div>
            <h3 className="mt-5 font-medium">{s.title}</h3>
            <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{s.text}</p>
          </motion.li>
        ))}
      </ol>
    </div>
  );
}
