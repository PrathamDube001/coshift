import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { cn } from "@/lib/utils";

const KW = new Set([
  "for",
  "in",
  "if",
  "else",
  "elif",
  "return",
  "def",
  "class",
  "import",
  "from",
  "as",
  "while",
  "with",
  "not",
  "and",
  "or",
  "is",
  "None",
  "True",
  "False",
  "lambda",
  "yield",
  "try",
  "except",
  "finally",
  "global",
  "nonlocal",
  "pass",
  "break",
  "continue",
]);

export function highlightLine(line: string) {
  const parts: { t: string; c: string }[] = [];
  const re =
    /(#.*$)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(\b\d+(?:\.\d+)?\b)|([A-Za-z_][A-Za-z0-9_]*)|(\s+)|(.)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line))) {
    if (m[1]) parts.push({ t: m[1], c: "text-syn-com italic" });
    else if (m[2]) parts.push({ t: m[2], c: "text-syn-str" });
    else if (m[3]) parts.push({ t: m[3], c: "text-syn-num" });
    else if (m[4]) {
      const after = line.slice(re.lastIndex);
      if (KW.has(m[4])) parts.push({ t: m[4], c: "text-syn-kw" });
      else if (after.startsWith("(")) parts.push({ t: m[4], c: "text-syn-fn" });
      else parts.push({ t: m[4], c: "text-syn-id" });
    } else parts.push({ t: m[0], c: "text-muted-foreground" });
  }
  return parts.map((p, i) => (
    <span key={i} className={p.c}>
      {p.t}
    </span>
  ));
}

export function CodeLines({
  code,
  highlight = [],
  variant,
}: {
  code: string;
  highlight?: number[] | undefined;
  variant?: "add" | "remove" | undefined;
}) {
  const lines = code.split("\n");
  return (
    <pre className="overflow-x-auto font-mono text-[12.5px] leading-6 sm:text-[13px]">
      <code>
        {lines.map((l, i) => (
          <div
            key={i}
            className={cn(
              "flex px-4 transition-colors duration-300",
              highlight.includes(i) && "bg-accent",
              variant === "add" && "bg-success/5",
              variant === "remove" && "bg-destructive/5",
            )}
          >
            <span className="mr-4 w-5 shrink-0 select-none text-right text-syn-com">
              {variant === "add" ? "+" : variant === "remove" ? "−" : i + 1}
            </span>
            <span className="whitespace-pre">
              {highlightLine(l)}
              {l === "" ? " " : null}
            </span>
          </div>
        ))}
      </code>
    </pre>
  );
}

export function CopyButton({ text, label = "Copy code" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      aria-label={copied ? "Copied" : label}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setCopied(true);
          setTimeout(() => setCopied(false), 1600);
        } catch {
          setCopied(false);
        }
      }}
      className="inline-flex items-center gap-1.5 rounded-sm border border-border px-2 py-1 font-mono text-[11px] text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground"
    >
      {copied ? <Check className="h-3 w-3 text-success" /> : <Copy className="h-3 w-3" />}
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

export function CodePanel({
  title,
  code,
  badge,
  copy = true,
  highlight,
  variant,
  className,
}: {
  title: string;
  code: string;
  badge?: React.ReactNode | undefined;
  copy?: boolean;
  highlight?: number[] | undefined;
  variant?: "add" | "remove" | undefined;
  className?: string | undefined;
}) {
  return (
    <div className={cn("overflow-hidden rounded-lg border border-border bg-surface", className)}>
      <div className="flex items-center justify-between gap-2 border-b border-border px-4 py-2.5">
        <div className="flex items-center gap-2 font-mono text-[11px] text-muted-foreground">
          <span className="h-2 w-2 rounded-full bg-border-strong" />
          {title}
        </div>
        <div className="flex items-center gap-2">
          {badge}
          {copy && <CopyButton text={code} />}
        </div>
      </div>
      <div className="py-3">
        <CodeLines code={code} highlight={highlight} variant={variant} />
      </div>
    </div>
  );
}

export function IllustrativeTag() {
  return (
    <span className="rounded-sm border border-border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
      Illustrative example
    </span>
  );
}
