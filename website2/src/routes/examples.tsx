import { createFileRoute } from "@tanstack/react-router";

import { PlaygroundPage } from "@/components/playground/PlaygroundPage";

export const Route = createFileRoute("/examples")({
  head: () => ({
    meta: [
      { title: "Playground — Kimiko" },
      {
        name: "description",
        content:
          "Choose a local Python file, send it to the connected Kimiko backend for analysis, and review the returned proposal, findings, and diff before copying anything.",
      },
      { property: "og:title", content: "Playground — Kimiko" },
      {
        property: "og:description",
        content: "A review workspace for the actual analysis results returned by Kimiko's backend.",
      },
    ],
  }),
  component: PlaygroundPage,
});
