export interface PlaygroundSearchState {
  query: string;
  activeIndex: number;
}

export const EMPTY_SEARCH_STATE: PlaygroundSearchState = {
  query: "",
  activeIndex: 0,
};

/**
 * Finds one match per line so navigation is line-oriented and works for both
 * source panes and the unified diff. The search scans the complete in-memory
 * document, not just the rows that are currently mounted by virtualization.
 */
export function findLineMatches(lines: readonly string[], query: string): number[] {
  const needle = query.toLocaleLowerCase();
  if (needle.length === 0) return [];

  const matches: number[] = [];
  for (let index = 0; index < lines.length; index += 1) {
    if ((lines[index] ?? "").toLocaleLowerCase().includes(needle)) {
      matches.push(index);
    }
  }
  return matches;
}

export function clampSearchIndex(index: number, matchCount: number): number {
  if (matchCount <= 0) return 0;
  if (!Number.isFinite(index)) return 0;
  return Math.min(Math.max(0, Math.trunc(index)), matchCount - 1);
}

export function moveSearchIndex(index: number, matchCount: number, direction: 1 | -1): number {
  if (matchCount <= 0) return 0;
  const current = clampSearchIndex(index, matchCount);
  return (current + direction + matchCount) % matchCount;
}

export function searchStatusText(query: string, matchCount: number, activeIndex: number): string {
  if (query.length === 0) return "";
  if (matchCount === 0) return "No matches";
  return `${clampSearchIndex(activeIndex, matchCount) + 1} of ${matchCount}`;
}
