import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { UnifiedDiffView } from "@/components/playground/DiffView";
import { CodeSurface } from "@/components/playground/SourceCode";
import type { PlaygroundDiffLine } from "@/lib/playground/types";

describe("large playground render windows", () => {
  it("renders only a window of a 10,000-line source", () => {
    const code = Array.from({ length: 10_000 }, (_, index) => `value_${index} = ${index}`).join(
      "\n",
    );

    const { container } = render(<CodeSurface code={code} label="Large source" empty={<span />} />);

    const region = screen.getByRole("region", { name: "Large source" });
    expect(region).toHaveAttribute("data-virtualized", "true");
    expect(region).toHaveTextContent("value_0 = 0");
    expect(region).not.toHaveTextContent("value_9999 = 9999");

    const renderedRows = container.querySelectorAll("code > span.flex");
    expect(renderedRows.length).toBeGreaterThan(0);
    expect(renderedRows.length).toBeLessThan(100);
  });

  it("virtualizes a large unified diff", () => {
    const diff: PlaygroundDiffLine[] = Array.from({ length: 10_000 }, (_, index) => ({
      type: index === 0 ? "add" : "context",
      text: `line ${index}`,
      oldLine: index === 0 ? null : index,
      newLine: index,
    }));

    const { container } = render(<UnifiedDiffView diff={diff} />);

    const region = screen.getByRole("region", {
      name: "Unified diff between original and proposed code",
    });
    expect(region).toHaveAttribute("data-virtualized", "true");

    const renderedRows = container.querySelectorAll("code > span.flex");
    expect(renderedRows.length).toBeGreaterThan(0);
    expect(renderedRows.length).toBeLessThan(100);
  });
});
