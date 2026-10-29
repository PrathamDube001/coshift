import { splitCodeLines } from "./file";
import type { PlaygroundDiffLine } from "./types";

const MAX_LCS_CELLS = 1_000_000;

function context(text: string, oldLine: number, newLine: number): PlaygroundDiffLine {
  return { type: "context", text, oldLine, newLine };
}

function remove(text: string, oldLine: number): PlaygroundDiffLine {
  return { type: "remove", text, oldLine, newLine: null };
}

function add(text: string, newLine: number): PlaygroundDiffLine {
  return { type: "add", text, oldLine: null, newLine };
}

/**
 * Produces an honest, line-based comparison between two strings. Large changes
 * fall back to a coarse replacement block rather than allocating an unbounded
 * LCS table. This never changes either source string.
 */
export function computeLineDiff(before: string, after: string): PlaygroundDiffLine[] {
  const oldLines = splitCodeLines(before);
  const newLines = splitCodeLines(after);

  let prefix = 0;
  while (
    prefix < oldLines.length &&
    prefix < newLines.length &&
    oldLines[prefix] === newLines[prefix]
  ) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < oldLines.length - prefix &&
    suffix < newLines.length - prefix &&
    oldLines[oldLines.length - 1 - suffix] === newLines[newLines.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const oldMiddle = oldLines.slice(prefix, oldLines.length - suffix);
  const newMiddle = newLines.slice(prefix, newLines.length - suffix);
  const operations: Array<{ type: "context" | "add" | "remove"; text: string }> = [];

  if (oldMiddle.length * newMiddle.length > MAX_LCS_CELLS) {
    for (const line of oldMiddle) operations.push({ type: "remove", text: line });
    for (const line of newMiddle) operations.push({ type: "add", text: line });
  } else {
    const width = newMiddle.length + 1;
    const table = new Uint32Array((oldMiddle.length + 1) * width);
    const cell = (row: number, column: number) => table[row * width + column] ?? 0;

    for (let row = oldMiddle.length - 1; row >= 0; row -= 1) {
      for (let column = newMiddle.length - 1; column >= 0; column -= 1) {
        table[row * width + column] =
          oldMiddle[row] === newMiddle[column]
            ? cell(row + 1, column + 1) + 1
            : Math.max(cell(row + 1, column), cell(row, column + 1));
      }
    }

    let row = 0;
    let column = 0;
    while (row < oldMiddle.length && column < newMiddle.length) {
      if (oldMiddle[row] === newMiddle[column]) {
        operations.push({ type: "context", text: oldMiddle[row] ?? "" });
        row += 1;
        column += 1;
      } else if (cell(row + 1, column) >= cell(row, column + 1)) {
        operations.push({ type: "remove", text: oldMiddle[row] ?? "" });
        row += 1;
      } else {
        operations.push({ type: "add", text: newMiddle[column] ?? "" });
        column += 1;
      }
    }

    while (row < oldMiddle.length) {
      operations.push({ type: "remove", text: oldMiddle[row] ?? "" });
      row += 1;
    }

    while (column < newMiddle.length) {
      operations.push({ type: "add", text: newMiddle[column] ?? "" });
      column += 1;
    }
  }

  const diff: PlaygroundDiffLine[] = [];
  for (let index = 0; index < prefix; index += 1) {
    diff.push(context(oldLines[index] ?? "", index + 1, index + 1));
  }

  let oldNumber = prefix + 1;
  let newNumber = prefix + 1;
  for (const operation of operations) {
    if (operation.type === "context") {
      diff.push(context(operation.text, oldNumber, newNumber));
      oldNumber += 1;
      newNumber += 1;
    } else if (operation.type === "remove") {
      diff.push(remove(operation.text, oldNumber));
      oldNumber += 1;
    } else {
      diff.push(add(operation.text, newNumber));
      newNumber += 1;
    }
  }

  const suffixOldStart = oldLines.length - suffix + 1;
  const suffixNewStart = newLines.length - suffix + 1;
  for (let index = 0; index < suffix; index += 1) {
    diff.push(
      context(
        oldLines[oldLines.length - suffix + index] ?? "",
        suffixOldStart + index,
        suffixNewStart + index,
      ),
    );
  }

  return diff;
}

export function diffStats(diff: PlaygroundDiffLine[]): { additions: number; removals: number } {
  return diff.reduce(
    (counts, line) => {
      if (line.type === "add") counts.additions += 1;
      if (line.type === "remove") counts.removals += 1;
      return counts;
    },
    { additions: 0, removals: 0 },
  );
}

/**
 * Reconstructs the complete unified diff for copying. Virtualized views only
 * mount a window of rows, so clipboard output must be built from the full diff
 * model instead of the DOM. Rows use ASCII diff markers and the source's
 * dominant line ending.
 */
export function formatDiffForClipboard(diff: readonly PlaygroundDiffLine[], eol = "\n"): string {
  if (diff.length === 0) return "";
  const ending = eol.length > 0 ? eol : "\n";
  return (
    diff
      .map((line) => {
        const marker = line.type === "add" ? "+" : line.type === "remove" ? "-" : " ";
        return `${marker}${line.text}`;
      })
      .join(ending) + ending
  );
}
