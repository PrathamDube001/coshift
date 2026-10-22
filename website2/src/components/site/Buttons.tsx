import { Link } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

type To = "/" | "/features" | "/safety" | "/examples" | "/roadmap" | "/about";

const base =
  "group inline-flex items-center justify-center gap-2 rounded-md px-4 py-2.5 text-sm font-medium transition-all duration-200 hover:-translate-y-0.5 active:translate-y-0 disabled:pointer-events-none disabled:opacity-50";

export function PrimaryLink({
  to,
  hash,
  children,
  className,
}: {
  to: To;
  hash?: string | undefined;
  children: ReactNode;
  className?: string | undefined;
}) {
  return (
    <Link
      to={to}
      {...(hash ? { hash } : {})}
      className={cn(
        base,
        "bg-primary text-primary-foreground hover:brightness-110 hover:shadow-glow",
        className,
      )}
    >
      {children}
      <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-0.5" />
    </Link>
  );
}

export function GhostLink({
  to,
  hash,
  children,
  className,
}: {
  to: To;
  hash?: string | undefined;
  children: ReactNode;
  className?: string | undefined;
}) {
  return (
    <Link
      to={to}
      {...(hash ? { hash } : {})}
      className={cn(
        base,
        "border border-border text-foreground hover:border-border-strong hover:bg-surface",
        className,
      )}
    >
      {children}
    </Link>
  );
}
