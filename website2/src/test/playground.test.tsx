import { QueryClient } from "@tanstack/react-query";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import { act, configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { routeTree } from "@/routeTree.gen";
import { MAX_PYTHON_FILE_BYTES } from "@/lib/playground/types";

configure({ asyncUtilTimeout: 3000 });

async function renderPlayground() {
  const queryClient = new QueryClient();
  const router = createRouter({
    routeTree,
    context: { queryClient },
    history: createMemoryHistory({ initialEntries: ["/examples"] }),
  });

  await act(async () => {
    await router.load();
  });
  render(<RouterProvider router={router} />);
  await screen.findByRole("heading", { name: "Transformation Lab" });
  return router;
}

async function chooseFile(file: File) {
  fireEvent.change(screen.getByTestId("python-file-input"), {
    target: { files: [file] },
  });
}

function pythonFile(source: string, name = "example.py") {
  return new File([source], name, { type: "text/x-python" });
}

function originalRegion() {
  return screen.getByRole("region", { name: "Original Code, read-only code viewer" });
}

function proposedRegion() {
  return screen.getByRole("region", { name: "Proposed Code, read-only code viewer" });
}

describe("Kimiko Transformation Lab playground", () => {
  it("renders at the existing Examples route with Playground navigation and active state", async () => {
    await renderPlayground();

    const nav = screen.getByRole("navigation", { name: "Main" });
    const playgroundLink = within(nav).getByRole("link", { name: "Playground" });

    expect(playgroundLink).toHaveAttribute("href", "/examples");
    expect(playgroundLink).toHaveAttribute("aria-current", "page");
    expect(playgroundLink).toHaveAttribute("data-status", "active");
    expect(within(nav).queryByRole("link", { name: "Examples" })).not.toBeInTheDocument();
    for (const [label, href] of [
      ["Home", "/"],
      ["Features", "/features"],
      ["Safety", "/safety"],
      ["Roadmap", "/roadmap"],
      ["About", "/about"],
    ] as const) {
      expect(within(nav).getByRole("link", { name: label })).toHaveAttribute("href", href);
    }
  });

  it("shows honest empty states and disabled proposal actions before any file exists", async () => {
    await renderPlayground();

    expect(originalRegion()).toHaveTextContent("No source loaded");
    expect(proposedRegion()).toHaveTextContent("No source loaded");

    const activePanel = screen.getByRole("tabpanel");
    expect(activePanel).toHaveTextContent("Upload a Python file");
    expect(activePanel).toHaveTextContent("Nothing has been analyzed");

    expect(screen.getByRole("button", { name: "Download proposed .py" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Copy proposed code" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Copy original code" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Reset workspace" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Analyze source" })).toBeDisabled();

    const comparison = screen.getByTestId("code-comparison");
    expect(comparison).toHaveAttribute("data-active-view", "original");
    expect(comparison).toHaveAttribute("data-focus-mode", "false");
  });

  it("accepts a valid .py file locally, collapses the file panel, and does not analyze automatically", async () => {
    await renderPlayground();
    await chooseFile(pythonFile("def double(value):\n    return value * 2\n", "maths.py"));

    expect(await screen.findByRole("button", { name: "Remove maths.py" })).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: /Expand file panel/ })).toBeInTheDocument();
    expect(originalRegion()).toHaveTextContent("def double(value)");
    expect(proposedRegion()).toHaveTextContent("Backend not connected");
    expect(screen.getByRole("tabpanel")).toHaveTextContent("Analysis backend not connected");
    expect(screen.getByRole("button", { name: "Download proposed .py" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Copy proposed code" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Analyze source" })).toBeDisabled();
  });

  it("expands and collapses the compact file panel without losing the loaded source", async () => {
    await renderPlayground();
    await chooseFile(pythonFile("value = 1\n", "collapsible.py"));
    await screen.findByRole("button", { name: "Remove collapsible.py" });
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Expand file panel/ })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Expand file panel/ }));

    expect(screen.getByRole("button", { name: /Collapse file panel/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Upload a Python file" })).toBeInTheDocument();
    expect(screen.getByText("Python (.py)")).toBeInTheDocument();
    expect(originalRegion()).toHaveTextContent("value = 1");

    fireEvent.click(screen.getByRole("button", { name: /Collapse file panel/ }));
    expect(screen.getByRole("button", { name: /Expand file panel/ })).toBeInTheDocument();
    expect(originalRegion()).toHaveTextContent("value = 1");
  });

  it("rejects unsupported file types", async () => {
    await renderPlayground();
    await chooseFile(new File(["print('no')"], "notes.txt", { type: "text/plain" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Only Python files with a .py extension",
    );
    expect(screen.queryByRole("button", { name: /Remove notes\.txt/i })).not.toBeInTheDocument();
  });

  it("rejects empty files", async () => {
    await renderPlayground();
    await chooseFile(new File([], "empty.py", { type: "text/x-python" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("This file is empty");
  });

  it("rejects files over the visible size limit", async () => {
    await renderPlayground();
    await chooseFile(
      new File([new Uint8Array(MAX_PYTHON_FILE_BYTES + 1)], "large.py", {
        type: "text/x-python",
      }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent("512 KB");
  });

  it("handles invalid text encoding without displaying source", async () => {
    await renderPlayground();
    await chooseFile(
      new File([new Uint8Array([0x70, 0x72, 0x69, 0x6e, 0x74, 0xff])], "invalid.py", {
        type: "text/x-python",
      }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent("not valid UTF-8 text");
    expect(screen.queryByRole("button", { name: /Remove invalid\.py/i })).not.toBeInTheDocument();
  });

  it("accepts a dropped .py file", async () => {
    await renderPlayground();
    const dropzone = screen.getByRole("button", { name: "Upload a Python file" });
    const file = pythonFile("value = 1\n", "dropped.py");

    fireEvent.drop(dropzone, {
      dataTransfer: { files: [file], types: ["Files"] },
    });

    expect(await screen.findByRole("button", { name: "Remove dropped.py" })).toBeInTheDocument();
  });

  it("removes and replaces the selected file", async () => {
    await renderPlayground();
    await chooseFile(pythonFile("a = 1\n", "first.py"));
    expect(await screen.findByRole("button", { name: "Remove first.py" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Remove first.py" }));
    await waitFor(() => {
      expect(screen.queryByRole("button", { name: "Remove first.py" })).not.toBeInTheDocument();
    });
    expect(screen.getByText("The file was removed from this workspace.")).toBeInTheDocument();

    await chooseFile(pythonFile("b = 2\n", "second.py"));
    expect(await screen.findByRole("button", { name: "Remove second.py" })).toBeInTheDocument();

    await chooseFile(pythonFile("c = 3\n", "replacement.py"));
    expect(
      await screen.findByRole("button", { name: "Remove replacement.py" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove second.py" })).not.toBeInTheDocument();
  });

  it("resets the workspace only after confirmation", async () => {
    await renderPlayground();
    await chooseFile(pythonFile("value = 1\n", "reset-me.py"));
    expect(await screen.findByRole("button", { name: "Remove reset-me.py" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Reset workspace" }));
    expect(screen.getByText("Reset this workspace?")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));

    await waitFor(() => {
      expect(screen.queryByRole("button", { name: "Remove reset-me.py" })).not.toBeInTheDocument();
    });
    expect(screen.getByText("The playground workspace was reset.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reset workspace" })).toBeDisabled();
  });

  it("opens and collapses the results inspector while keeping accessible tabs", async () => {
    await renderPlayground();

    expect(screen.getByRole("tab", { name: "Analysis" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Collapse results inspector" }));

    expect(screen.queryByRole("tab", { name: "Analysis" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Expand results inspector" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Results" })).toHaveAttribute(
      "aria-controls",
      "playground-results",
    );

    fireEvent.click(screen.getByRole("button", { name: "Results" }));
    expect(screen.getByRole("button", { name: "Collapse results inspector" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Analysis" })).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByRole("region", { name: "Results inspector" })).toHaveFocus();
    });
  });

  it("implements roving tab focus and arrow-key tab selection", async () => {
    await renderPlayground();

    const analysisTab = screen.getByRole("tab", { name: "Analysis" });
    const diffTab = screen.getByRole("tab", { name: "Diff" });

    expect(analysisTab).toHaveAttribute("aria-selected", "true");
    expect(analysisTab).toHaveAttribute("aria-controls", "playground-panel-analysis");
    expect(diffTab).toHaveAttribute("tabindex", "-1");

    analysisTab.focus();
    fireEvent.keyDown(analysisTab, { key: "ArrowRight" });

    expect(diffTab).toHaveFocus();
    expect(diffTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel")).toHaveAttribute("aria-labelledby", "playground-tab-diff");

    fireEvent.keyDown(diffTab, { key: "End" });
    const findingsTab = screen.getByRole("tab", { name: "Findings" });
    expect(findingsTab).toHaveFocus();
    expect(findingsTab).toHaveAttribute("aria-selected", "true");

    fireEvent.keyDown(findingsTab, { key: "Home" });
    expect(analysisTab).toHaveFocus();
    expect(analysisTab).toHaveAttribute("aria-selected", "true");
  });

  it("switches Original, Proposed, and Diff views for narrow layouts", async () => {
    await renderPlayground();
    await chooseFile(pythonFile("value = 1\n", "views.py"));
    await screen.findByRole("button", { name: "Remove views.py" });

    const viewGroup = screen.getByRole("group", { name: "Code view" });
    const comparison = screen.getByTestId("code-comparison");
    const viewButton = (name: string) => within(viewGroup).getByRole("button", { name });

    expect(viewButton("Original")).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(viewButton("Proposed"));
    await waitFor(() => {
      expect(viewButton("Proposed")).toHaveAttribute("aria-pressed", "true");
    });
    expect(comparison).toHaveAttribute("data-active-view", "proposed");
    expect(proposedRegion().closest("section")).toHaveAttribute("data-mobile-active", "true");

    fireEvent.click(viewButton("Diff"));
    await waitFor(() => {
      expect(viewButton("Diff")).toHaveAttribute("aria-pressed", "true");
    });
    expect(comparison).toHaveAttribute("data-active-view", "diff");
    const mobileDiff = screen.getByRole("region", { name: "Diff" });
    expect(within(mobileDiff).getByRole("heading", { name: "Diff" })).toBeInTheDocument();
    expect(within(mobileDiff).getByText("No diff yet")).toBeInTheDocument();

    fireEvent.click(viewButton("Original"));
    await waitFor(() => {
      expect(viewButton("Original")).toHaveAttribute("aria-pressed", "true");
    });
    expect(comparison).toHaveAttribute("data-active-view", "original");
    expect(originalRegion()).toHaveTextContent("value = 1");
  });

  it("keeps long source intact and supports font size, wrapping, and sync controls", async () => {
    const longLine = `value = "${"x".repeat(220)}"\n`;
    await renderPlayground();
    await chooseFile(pythonFile(longLine, "long.py"));
    await screen.findByRole("button", { name: "Remove long.py" });

    const region = originalRegion();
    const pre = region.querySelector("pre");
    expect(pre).not.toBeNull();
    expect(region).toHaveTextContent("x".repeat(220));
    expect(region.className).toContain("overflow-auto");
    expect(pre?.style.fontSize).toBe("14px");

    fireEvent.click(screen.getByRole("button", { name: "Increase code font size" }));
    expect(pre?.style.fontSize).toBe("15px");

    const wrapButton = screen.getByRole("button", { name: "Wrap" });
    expect(wrapButton).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(wrapButton);
    expect(wrapButton).toHaveAttribute("aria-pressed", "true");
    expect(region).toHaveAttribute("data-wrap", "true");
    expect(region.querySelector(".whitespace-pre-wrap")).not.toBeNull();

    const syncButton = screen.getByRole("button", { name: "Sync scroll" });
    expect(syncButton).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(syncButton);
    expect(syncButton).toHaveAttribute("aria-pressed", "false");
  });

  it("opens and closes expanded comparison mode with keyboard support", async () => {
    await renderPlayground();
    await chooseFile(pythonFile("value = 1\n", "focus.py"));
    await screen.findByRole("button", { name: "Remove focus.py" });

    fireEvent.click(screen.getByRole("button", { name: "Expand comparison" }));
    const comparison = screen.getByTestId("code-comparison");
    expect(comparison).toHaveAttribute("data-focus-mode", "true");
    expect(screen.getByRole("dialog", { name: "Expanded code comparison" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Exit expanded comparison" })).toHaveFocus();

    fireEvent.keyDown(document, { key: "Escape" });
    expect(comparison).toHaveAttribute("data-focus-mode", "false");
  });
});
