import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState, type ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@tanstack/react-router", () => ({
  Link: ({ children, to }: { children: ReactNode; to: string }) => <a href={to}>{children}</a>,
}));

import { AnalysisTabs } from "@/components/playground/AnalysisTabs";
import { UnifiedDiffView } from "@/components/playground/DiffView";
import { CodeSurface } from "@/components/playground/SourceCode";
import { CodeWorkspace } from "@/components/playground/CodeWorkspace";
import { formatDiffForClipboard } from "@/lib/playground/diff";
import type {
  PlaygroundAnalysisState,
  PlaygroundDiffLine,
  PlaygroundSource,
  PlaygroundTabId,
} from "@/lib/playground/types";

function largeSource(lineCount = 10_000): PlaygroundSource {
  const content = Array.from({ length: lineCount }, (_, index) => `value_${index} = ${index}`).join(
    "\n",
  );
  return {
    name: "large.py",
    size: content.length,
    content,
    lineCount,
  };
}

function largeDiff(lineCount = 10_000): PlaygroundDiffLine[] {
  return Array.from({ length: lineCount }, (_, index) => ({
    type: index === 0 ? "add" : "context",
    text: `line ${index}`,
    oldLine: index === 0 ? null : index,
    newLine: index,
  }));
}

function mockClipboard(writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValue()) {
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText },
  });
  return writeText;
}

const clipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");
const clientWidthDescriptor = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "clientWidth");
const clientHeightDescriptor = Object.getOwnPropertyDescriptor(
  HTMLElement.prototype,
  "clientHeight",
);

afterEach(() => {
  cleanup();
  if (clipboardDescriptor) {
    Object.defineProperty(navigator, "clipboard", clipboardDescriptor);
  } else {
    Reflect.deleteProperty(navigator, "clipboard");
  }
  if (clientWidthDescriptor) {
    Object.defineProperty(HTMLElement.prototype, "clientWidth", clientWidthDescriptor);
  } else {
    Reflect.deleteProperty(HTMLElement.prototype, "clientWidth");
  }
  if (clientHeightDescriptor) {
    Object.defineProperty(HTMLElement.prototype, "clientHeight", clientHeightDescriptor);
  } else {
    Reflect.deleteProperty(HTMLElement.prototype, "clientHeight");
  }
  vi.unstubAllGlobals();
});

describe("large-file playground usability", () => {
  it("searches and copies the complete 10,000-line source while keeping the DOM windowed", async () => {
    const source = largeSource();
    const writeText = mockClipboard();
    const { container } = render(
      <CodeWorkspace
        source={source}
        analysis={{ status: "idle" }}
        proposedCode={null}
        diff={null}
        hasProposal={false}
        backendConfigured={false}
        inspectorOpen
        onOpenInspector={() => undefined}
        onAnalyze={() => undefined}
      />,
    );

    const region = screen.getByRole("region", {
      name: "Original Code, read-only code viewer",
    });
    expect(region).toHaveAttribute("data-virtualized", "true");
    expect(region).toHaveAttribute("data-total-lines", "10000");
    expect(region).not.toHaveTextContent("value_9999 = 9999");

    const renderedRows = () => container.querySelectorAll("code > span.flex");
    expect(renderedRows().length).toBeGreaterThan(0);
    expect(renderedRows().length).toBeLessThan(100);

    fireEvent.click(screen.getByRole("button", { name: "Copy original code" }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(source.content);
    });
    expect(writeText.mock.calls[0]?.[0]).toContain("value_9999 = 9999");

    const find = screen.getByRole("searchbox", { name: "Find in original code" });
    fireEvent.change(find, { target: { value: "value_9999 = 9999" } });

    expect(await screen.findByText("1 of 1")).toBeInTheDocument();
    await waitFor(() => {
      expect(region).toHaveTextContent("value_9999 = 9999");
    });
    expect(region).toHaveAttribute("data-search-active-line", "10000");
    expect(renderedRows().length).toBeLessThan(100);
  });

  it("navigates matches with Enter and Shift+Enter without rendering the whole file", async () => {
    const source = largeSource();
    render(
      <CodeWorkspace
        source={source}
        analysis={{ status: "idle" }}
        proposedCode={null}
        diff={null}
        hasProposal={false}
        backendConfigured={false}
        inspectorOpen
        onOpenInspector={() => undefined}
        onAnalyze={() => undefined}
      />,
    );
    const region = screen.getByRole("region", {
      name: "Original Code, read-only code viewer",
    });

    const find = screen.getByRole("searchbox", { name: "Find in original code" });
    fireEvent.change(find, { target: { value: "value_" } });
    expect(await screen.findByText("1 of 10000")).toBeInTheDocument();
    expect(region).toHaveAttribute("data-search-active-line", "1");

    fireEvent.keyDown(find, { key: "Enter" });
    expect(await screen.findByText("2 of 10000")).toBeInTheDocument();
    expect(region).toHaveAttribute("data-search-active-line", "2");

    fireEvent.keyDown(find, { key: "Enter", shiftKey: true });
    expect(await screen.findByText("1 of 10000")).toBeInTheDocument();
    expect(region).toHaveAttribute("data-search-active-line", "1");
  });

  it("copies the complete diff even when only a window is mounted", async () => {
    const diff = largeDiff();
    const writeText = mockClipboard();
    const { container } = render(<UnifiedDiffView diff={diff} lineEnding={"\r\n"} />);

    const region = screen.getByRole("region", {
      name: "Unified diff between original and proposed code",
    });
    expect(region).toHaveAttribute("data-virtualized", "true");
    expect(region).not.toHaveTextContent("line 9999");

    fireEvent.click(screen.getByRole("button", { name: "Copy complete diff" }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledTimes(1);
    });

    const copied = writeText.mock.calls[0]?.[0] ?? "";
    expect(copied.startsWith("+line 0\r\n")).toBe(true);
    expect(copied).toContain("\r\n line 9999\r\n");
    expect(copied.split("\r\n")).toHaveLength(10_001);

    const find = screen.getByRole("searchbox", { name: "Find in unified diff" });
    fireEvent.change(find, { target: { value: "line 9999" } });
    expect(await screen.findByText("1 of 1")).toBeInTheDocument();
    await waitFor(() => {
      expect(region).toHaveTextContent("line 9999");
    });
    expect(container.querySelectorAll("code > span.flex").length).toBeLessThan(100);
  });

  it("reports clipboard failure for complete diff copies", async () => {
    const writeText = mockClipboard(vi.fn().mockRejectedValue(new Error("denied")));
    render(<UnifiedDiffView diff={largeDiff(20)} />);

    fireEvent.click(screen.getByRole("button", { name: "Copy complete diff" }));

    expect(
      await screen.findByRole("button", { name: "Copy complete diff failed" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Copy failed");
    expect(writeText).toHaveBeenCalledTimes(1);
  });

  it("recalculates wrapped row heights when width, font size, wrapping, or content changes", async () => {
    let viewportWidth = 400;
    let resizeCallback: ResizeObserverCallback | null = null;

    class FakeResizeObserver {
      constructor(callback: ResizeObserverCallback) {
        resizeCallback = callback;
      }
      observe() {}
      unobserve() {}
      disconnect() {}
    }

    Object.defineProperty(HTMLElement.prototype, "clientWidth", {
      configurable: true,
      get: () => viewportWidth,
    });
    Object.defineProperty(HTMLElement.prototype, "clientHeight", {
      configurable: true,
      get: () => 420,
    });
    vi.stubGlobal("ResizeObserver", FakeResizeObserver);

    const longCode = Array.from({ length: 700 }, (_, index) => `${index}: ${"x".repeat(120)}`).join(
      "\n",
    );
    const { container, rerender } = render(
      <CodeSurface code={longCode} label="Wrapped source" empty={<span />} wrap fontSize={13} />,
    );
    const region = screen.getByRole("region", { name: "Wrapped source" });
    await waitFor(() => {
      const height = Number(region.getAttribute("data-total-height"));
      expect(height).toBeGreaterThan(700 * 22);
      expect(height).toBeLessThan(100_000);
    });
    const initialHeight = Number(region.getAttribute("data-total-height"));
    expect(container.querySelectorAll("code > span.flex").length).toBeLessThan(100);

    viewportWidth = 200;
    act(() => {
      resizeCallback?.([], {} as ResizeObserver);
    });
    await waitFor(() => {
      expect(Number(region.getAttribute("data-total-height"))).toBeGreaterThan(initialHeight);
    });
    const narrowHeight = Number(region.getAttribute("data-total-height"));

    rerender(
      <CodeSurface code={longCode} label="Wrapped source" empty={<span />} wrap fontSize={20} />,
    );
    await waitFor(() => {
      expect(Number(region.getAttribute("data-total-height"))).toBeGreaterThan(narrowHeight);
    });
    const largerFontHeight = Number(region.getAttribute("data-total-height"));

    rerender(
      <CodeSurface
        code={longCode}
        label="Wrapped source"
        empty={<span />}
        wrap={false}
        fontSize={20}
      />,
    );
    await waitFor(() => {
      expect(Number(region.getAttribute("data-total-height"))).toBeLessThan(largerFontHeight);
    });

    rerender(
      <CodeSurface
        code={`${longCode}\nextra = 1`}
        label="Wrapped source"
        empty={<span />}
        wrap={false}
        fontSize={20}
      />,
    );
    expect(region).toHaveAttribute("data-total-lines", "701");
    expect(container.querySelectorAll("code > span.flex").length).toBeLessThan(100);
  });

  it("preserves mobile diff search when switching code views", async () => {
    const source = largeSource(600);
    const diff = largeDiff(600);
    render(
      <CodeWorkspace
        source={source}
        analysis={{
          status: "ready",
          result: {
            proposedCode: source.content,
            findings: [],
            diff,
            summary: "A proposal is available.",
            outcome: "proposed",
          },
        }}
        proposedCode={source.content}
        diff={diff}
        hasProposal
        backendConfigured
        inspectorOpen
        onOpenInspector={() => undefined}
        onAnalyze={() => undefined}
      />,
    );

    const viewGroup = screen.getByRole("group", { name: "Code view" });
    fireEvent.click(within(viewGroup).getByRole("button", { name: "Diff" }));

    const find = screen.getByRole("searchbox", { name: "Find in unified diff" });
    fireEvent.change(find, { target: { value: "line 599" } });
    expect(await screen.findByText("1 of 1")).toBeInTheDocument();

    fireEvent.click(within(viewGroup).getByRole("button", { name: "Original" }));
    expect(
      screen.queryByRole("region", {
        name: "Unified diff between original and proposed code",
      }),
    ).not.toBeInTheDocument();

    fireEvent.click(within(viewGroup).getByRole("button", { name: "Diff" }));
    expect(screen.getByRole("searchbox", { name: "Find in unified diff" })).toHaveValue("line 599");
    await waitFor(() => {
      expect(
        screen.getByRole("region", {
          name: "Unified diff between original and proposed code",
        }),
      ).toHaveTextContent("line 599");
    });
  });

  it("preserves diff search and scroll when switching tabs without keeping both panes mounted", async () => {
    const source = largeSource(600);
    const diff = largeDiff(600);
    const analysis: PlaygroundAnalysisState = {
      status: "ready",
      result: {
        proposedCode: source.content,
        findings: [],
        diff,
        summary: "A proposal is available.",
        outcome: "proposed",
      },
    };

    function StatefulTabs({ children }: { children?: ReactNode }) {
      const [activeTab, setActiveTab] = useState<PlaygroundTabId>("analysis");
      return (
        <>
          <AnalysisTabs
            activeTab={activeTab}
            onChange={setActiveTab}
            source={source}
            analysis={analysis}
            backendConfigured
            proposedCode={source.content}
            diff={diff}
            counts={{ hazards: 0, applied: 0, unsupported: 0, total: 0 }}
            onAnalyze={() => undefined}
            open
            onToggleOpen={() => undefined}
          />
          {children}
        </>
      );
    }

    render(<StatefulTabs />);

    fireEvent.click(screen.getByRole("tab", { name: "Diff" }));
    const firstRegion = screen.getByRole("region", {
      name: "Unified diff between original and proposed code",
    });
    firstRegion.scrollTop = 321;
    fireEvent.scroll(firstRegion);

    fireEvent.click(screen.getByRole("tab", { name: "Safety" }));
    expect(
      screen.queryByRole("region", {
        name: "Unified diff between original and proposed code",
      }),
    ).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Diff" }));
    const restoredRegion = screen.getByRole("region", {
      name: "Unified diff between original and proposed code",
    });
    expect(restoredRegion.scrollTop).toBe(321);

    const find = screen.getByRole("searchbox", { name: "Find in unified diff" });
    fireEvent.change(find, { target: { value: "line 599" } });
    expect(await screen.findByText("1 of 1")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Findings" }));
    fireEvent.click(screen.getByRole("tab", { name: "Diff" }));

    expect(screen.getByRole("searchbox", { name: "Find in unified diff" })).toHaveValue("line 599");
    await waitFor(() => {
      expect(
        screen.getByRole("region", {
          name: "Unified diff between original and proposed code",
        }),
      ).toHaveTextContent("line 599");
    });
  });
});

describe("unified diff clipboard formatting", () => {
  it("uses ASCII markers and the requested line ending", () => {
    expect(
      formatDiffForClipboard(
        [
          { type: "context", text: "same()", oldLine: 1, newLine: 1 },
          { type: "remove", text: "old()", oldLine: 2, newLine: null },
          { type: "add", text: "new()", oldLine: null, newLine: 2 },
        ],
        "\n",
      ),
    ).toBe(" same()\n-old()\n+new()\n");
  });
});
