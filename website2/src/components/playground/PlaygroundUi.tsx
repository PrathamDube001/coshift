import type { LucideIcon } from "lucide-react";
import { Check, Copy, Download, Loader2 } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";

import { cn } from "@/lib/utils";

export const playgroundPanelClass =
  "overflow-hidden rounded-xl border border-border bg-surface shadow-[0_24px_70px_-58px_var(--color-primary)]";

type PillTone = "neutral" | "accent" | "warning" | "danger";

const pillTones: Record<PillTone, { wrapper: string; dot: string }> = {
  neutral: {
    wrapper: "border-border bg-surface-2 text-muted-foreground",
    dot: "bg-border-strong",
  },
  accent: {
    wrapper: "border-primary/30 bg-accent text-accent-foreground",
    dot: "bg-primary",
  },
  warning: {
    wrapper: "border-warning/25 bg-warning/10 text-warning",
    dot: "bg-warning",
  },
  danger: {
    wrapper: "border-destructive/30 bg-destructive/10 text-destructive",
    dot: "bg-destructive",
  },
};

export function StatusPill({
  tone = "neutral",
  children,
  className,
}: {
  tone?: PillTone;
  children: ReactNode;
  className?: string;
}) {
  const styles = pillTones[tone];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[10px] uppercase tracking-[0.12em]",
        styles.wrapper,
        className,
      )}
    >
      <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", styles.dot)} />
      {children}
    </span>
  );
}

export function PanelHeader({
  icon: Icon,
  title,
  trailing,
}: {
  icon: LucideIcon;
  title: string;
  trailing?: ReactNode;
}) {
  return (
    <div className="flex min-h-11 items-center justify-between gap-2 border-b border-border px-3.5 py-2.5">
      <div className="flex min-w-0 items-center gap-2">
        <span className="grid h-6 w-6 shrink-0 place-items-center rounded border border-primary/20 bg-accent text-accent-foreground">
          <Icon aria-hidden="true" className="h-3.5 w-3.5" />
        </span>
        <h2 className="truncate font-mono text-[11px] font-medium uppercase tracking-[0.14em]">
          {title}
        </h2>
      </div>
      {trailing ? <div className="flex shrink-0 items-center gap-2">{trailing}</div> : null}
    </div>
  );
}

export function EmptyState({
  icon: Icon,
  title,
  children,
  action,
  className,
}: {
  icon: LucideIcon;
  title: string;
  children: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex h-full min-h-56 flex-col items-center justify-center px-5 py-8 text-center",
        className,
      )}
    >
      <span className="grid h-10 w-10 place-items-center rounded-lg border border-border bg-surface-2 text-muted-foreground">
        <Icon aria-hidden="true" className="h-4 w-4" />
      </span>
      <p className="mt-3 text-sm font-medium">{title}</p>
      <div className="mt-1.5 max-w-[42ch] text-xs leading-relaxed text-muted-foreground">
        {children}
      </div>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 aria-hidden="true" className={cn("h-3.5 w-3.5 animate-spin", className)} />;
}

export function CopyCodeButton({
  text,
  label,
  disabled = false,
  disabledTitle = "No code available to copy",
}: {
  text: string;
  label: string;
  disabled?: boolean;
  disabledTitle?: string;
}) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const status = copied ? "Copied" : failed ? "Copy failed" : "Copy";

  return (
    <button
      type="button"
      aria-label={copied ? "Copied" : failed ? `${label} failed` : label}
      aria-live="polite"
      disabled={disabled}
      title={disabled ? disabledTitle : label}
      onClick={async () => {
        if (disabled) return;
        setFailed(false);
        try {
          if (!navigator.clipboard?.writeText) {
            throw new Error("Clipboard API unavailable");
          }
          await navigator.clipboard.writeText(text);
          setCopied(true);
          if (timerRef.current !== null) window.clearTimeout(timerRef.current);
          timerRef.current = window.setTimeout(() => setCopied(false), 1600);
        } catch {
          setCopied(false);
          setFailed(true);
        }
      }}
      className="inline-flex h-8 items-center gap-1.5 rounded border border-border bg-surface-2 px-2 font-mono text-[10px] text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:border-border disabled:hover:text-muted-foreground"
    >
      {copied ? (
        <Check aria-hidden="true" className="h-3 w-3 text-success" />
      ) : (
        <Copy aria-hidden="true" className="h-3 w-3" />
      )}
      <span className={cn(copied || failed ? "inline" : "hidden sm:inline")}>{status}</span>
      <span className="sr-only" role={failed ? "alert" : "status"}>
        {copied
          ? "Copied to clipboard"
          : failed
            ? "Copy failed. Clipboard access was unavailable."
            : ""}
      </span>
    </button>
  );
}

export function DownloadCodeButton({
  text,
  fileName,
  label,
  disabled = false,
  disabledTitle = "Available only after real proposed code exists",
}: {
  text: string;
  fileName: string;
  label: string;
  disabled?: boolean;
  disabledTitle?: string;
}) {
  const [status, setStatus] = useState<{ tone: "status" | "error"; text: string } | null>(null);

  const handleDownload = () => {
    if (disabled) return;
    setStatus(null);

    try {
      const blob = new Blob([text], { type: "text/x-python;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = fileName;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setStatus({ tone: "status", text: `Download started for ${fileName}.` });
    } catch {
      setStatus({ tone: "error", text: "The proposed file could not be downloaded." });
    }
  };

  return (
    <>
      <button
        type="button"
        aria-label={label}
        disabled={disabled}
        title={disabled ? disabledTitle : label}
        onClick={handleDownload}
        className="inline-flex h-8 items-center gap-1.5 rounded border border-border bg-surface-2 px-2 font-mono text-[10px] text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:border-border disabled:hover:text-muted-foreground"
      >
        <Download aria-hidden="true" className="h-3 w-3" />
        <span className="hidden md:inline">Download</span>
      </button>
      <span
        aria-live="polite"
        role={status?.tone === "error" ? "alert" : "status"}
        className="sr-only"
      >
        {status?.text ?? ""}
      </span>
    </>
  );
}
