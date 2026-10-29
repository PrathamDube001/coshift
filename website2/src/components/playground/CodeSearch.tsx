import { ChevronDown, ChevronUp, Search, X } from "lucide-react";
import { useId, type KeyboardEvent } from "react";

import { searchStatusText } from "@/lib/playground/search";
import { cn } from "@/lib/utils";

export function CodeSearchBar({
  query,
  onQueryChange,
  matchCount,
  activeIndex,
  onPrevious,
  onNext,
  label,
  disabled = false,
}: {
  query: string;
  onQueryChange: (query: string) => void;
  matchCount: number;
  activeIndex: number;
  onPrevious: () => void;
  onNext: () => void;
  label: string;
  disabled?: boolean;
}) {
  const statusId = useId();
  const status = searchStatusText(query, matchCount, activeIndex);
  const hasQuery = query.length > 0;
  const hasMatches = matchCount > 0;

  const handleKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "Enter") {
      event.preventDefault();
      if (event.shiftKey) onPrevious();
      else onNext();
      return;
    }
    if (event.key === "Escape" && hasQuery) {
      event.preventDefault();
      onQueryChange("");
    }
  };

  return (
    <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
      <label className="relative flex min-w-0 flex-1 items-center">
        <span className="sr-only">{label}</span>
        <Search
          aria-hidden="true"
          className="pointer-events-none absolute left-2 h-3 w-3 text-muted-foreground"
        />
        <input
          type="search"
          value={query}
          disabled={disabled}
          placeholder="Find in complete file"
          aria-label={label}
          aria-describedby={statusId}
          onChange={(event) => onQueryChange(event.target.value)}
          onKeyDown={handleKeyDown}
          className="h-7 w-full min-w-0 rounded border border-border bg-background/55 py-1 pl-7 pr-6 font-mono text-[10px] text-foreground placeholder:text-muted-foreground/70 focus:border-primary/50 focus:outline-none focus-visible:ring-1 focus-visible:ring-primary/30 disabled:cursor-not-allowed disabled:opacity-45"
        />
        {hasQuery ? (
          <button
            type="button"
            aria-label={`Clear ${label.toLocaleLowerCase()}`}
            onClick={() => onQueryChange("")}
            className="absolute right-1 grid h-5 w-5 place-items-center rounded text-muted-foreground transition-colors hover:bg-surface-2 hover:text-foreground"
          >
            <X aria-hidden="true" className="h-3 w-3" />
          </button>
        ) : null}
      </label>

      <span
        id={statusId}
        aria-live="polite"
        data-search-status={hasQuery ? (hasMatches ? "match" : "empty") : "idle"}
        className={cn(
          "min-w-[4.5rem] shrink-0 text-right font-mono text-[9px] tabular-nums",
          hasQuery && !hasMatches ? "text-warning" : "text-muted-foreground",
        )}
      >
        {status || "Find all lines"}
      </span>

      <div className="flex shrink-0 items-center rounded border border-border bg-background/45 p-0.5">
        <button
          type="button"
          aria-label={`Previous match in ${label.toLocaleLowerCase()}`}
          disabled={!hasMatches}
          onClick={onPrevious}
          className="grid h-5 w-5 place-items-center rounded text-muted-foreground transition-colors hover:bg-surface-2 hover:text-foreground disabled:cursor-not-allowed disabled:opacity-35"
        >
          <ChevronUp aria-hidden="true" className="h-3 w-3" />
        </button>
        <button
          type="button"
          aria-label={`Next match in ${label.toLocaleLowerCase()}`}
          disabled={!hasMatches}
          onClick={onNext}
          className="grid h-5 w-5 place-items-center rounded text-muted-foreground transition-colors hover:bg-surface-2 hover:text-foreground disabled:cursor-not-allowed disabled:opacity-35"
        >
          <ChevronDown aria-hidden="true" className="h-3 w-3" />
        </button>
      </div>
    </div>
  );
}
