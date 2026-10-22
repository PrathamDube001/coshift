import { motion, useReducedMotion } from "motion/react";
import type { ReactNode } from "react";

export function Reveal({
  children,
  delay = 0,
  className,
  y = 16,
}: {
  children: ReactNode;
  delay?: number;
  className?: string;
  y?: number;
}) {
  const reduce = useReducedMotion();
  return (
    <motion.div
      className={className}
      initial={reduce ? false : { opacity: 0, y }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, margin: "-60px" }}
      transition={{ duration: 0.6, delay, ease: [0.22, 1, 0.36, 1] }}
    >
      {children}
    </motion.div>
  );
}

export function SectionHeading({
  eyebrow,
  title,
  text,
  align = "left",
}: {
  eyebrow: string;
  title: ReactNode;
  text?: ReactNode;
  align?: "left" | "center";
}) {
  return (
    <Reveal className={align === "center" ? "mx-auto max-w-2xl text-center" : "max-w-2xl"}>
      <p className="eyebrow">{eyebrow}</p>
      <h2 className="mt-3 text-3xl font-semibold tracking-tight text-balance sm:text-4xl">
        {title}
      </h2>
      {text && <p className="mt-4 text-base leading-relaxed text-muted-foreground">{text}</p>}
    </Reveal>
  );
}

export function PageHero({
  eyebrow,
  title,
  text,
  children,
}: {
  eyebrow: string;
  title: ReactNode;
  text: ReactNode;
  children?: ReactNode;
}) {
  const reduce = useReducedMotion();
  const item = (d: number) => ({
    initial: reduce ? false : { opacity: 0, y: 18 },
    animate: { opacity: 1, y: 0 },
    transition: { duration: 0.65, delay: d, ease: [0.22, 1, 0.36, 1] as const },
  });
  return (
    <section className="relative overflow-hidden border-b border-border">
      <div className="bg-grid pointer-events-none absolute inset-0" />
      <div className="glow-ambient pointer-events-none absolute left-1/2 top-[-200px] h-[400px] w-[700px] -translate-x-1/2" />
      <div className="relative mx-auto max-w-6xl px-5 pb-20 pt-24 sm:pt-32">
        <motion.p className="eyebrow" {...item(0)}>
          {eyebrow}
        </motion.p>
        <motion.h1
          className="mt-4 max-w-3xl text-4xl font-semibold tracking-tight text-balance sm:text-6xl"
          {...item(0.08)}
        >
          {title}
        </motion.h1>
        <motion.p
          className="mt-6 max-w-xl text-lg leading-relaxed text-muted-foreground"
          {...item(0.2)}
        >
          {text}
        </motion.p>
        {children && <motion.div {...item(0.32)}>{children}</motion.div>}
      </div>
    </section>
  );
}
