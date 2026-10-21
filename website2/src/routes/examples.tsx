import { createFileRoute } from "@tanstack/react-router";

import { PlaygroundPage } from "@/components/playground/PlaygroundPage";

export const Route = createFileRoute("/examples")({
  head: () => ({
    meta: [
      { title: "Playground — Kimiko" },
      {
        name: "description",
        content:
          "Upload a local Python file to inspect the Kimiko analysis workflow and review proposed transformations before applying anything.",
      },
      { property: "og:title", content: "Playground — Kimiko" },
      {
        property: "og:description",
        content: "A local workspace for reviewing Kimiko's Python analysis and proposed changes.",
      },
    ],
  }),
  component: PlaygroundPage,
});
