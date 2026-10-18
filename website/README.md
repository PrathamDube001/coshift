# Kimiko — Product Website

Frontend for the Kimiko marketing site. It is a **frontend-only** project: no
backend, no authentication, no external API calls.

This directory is self-contained and does not modify the Python package, tests,
CLI, or configuration at the repository root.

> **Status: the Home page has been built against the approved reference.**
> The previous design was retired on purpose — its page sections, components,
> theme tokens and styling rules were removed rather than patched. The Home page
> was then rebuilt to match `../design-reference/kimiko-01-home.png` at a
> 1440 × 1000 desktop viewport. `Examples`, `Roadmap` and `About` are nav
> targets for pages that have not been built yet, so those links 404 by design.

## Stack

| Concern    | Choice                                                       |
| ---------- | ------------------------------------------------------------ |
| Framework  | React 19 + TypeScript                                        |
| Build tool | Vite 8                                                       |
| Styling    | Tailwind CSS v4 (CSS-first `@import "tailwindcss"`)          |
| Font       | Inter, self-hosted with `@fontsource/inter`                  |
| Icons      | lucide-react, plus hand-drawn glyphs in `FeatureIcons.tsx`   |
| Animation  | Framer Motion via the `motion/react` API (installed, unused) |

`lucide-react` supplies the icons that have an exact library equivalent
(`CircleCheck`, `Menu`, `X`, `ShieldCheck`). The other four feature glyphs in
`src/components/FeatureIcons.tsx` are hand-drawn strokes, because no library
shape matched the reference closely enough. `motion` is installed but not
imported by any source file yet; it is kept deliberately, since removing it
would only mean reinstalling it when a page needs motion.

Inter is bundled by Vite from `@fontsource/inter` (three latin subsets: 400,
600 and 700) and imported at the top of `src/main.tsx`. Nothing is fetched from
a third-party origin at runtime. **To drop the dependency:** delete those three
imports from `src/main.tsx` and point `--font-sans` in `src/index.css` back at a
system stack.

## Scripts

```bash
npm install
npm run dev        # dev server (default http://localhost:5173)
npm run build      # tsc --noEmit && vite build
npm run preview    # preview the production build
npm run typecheck  # tsc --noEmit
```

## Structure

```
src/
├─ main.tsx                   # entry point — mounts App, imports the fonts
├─ App.tsx                    # Home page composition
├─ index.css                  # Tailwind import, @theme tokens, a11y baseline
├─ data/
│  └─ home.ts                 # all Home copy: nav, hero, diff sample, features
├─ lib/
│  ├─ cn.ts                   # class-name joiner
│  ├─ highlight.ts            # small Python tokenizer for the diff window
│  └─ types.ts                # shared component types
└─ components/
   ├─ Container.tsx           # the 1440 px / 72 px-gutter page grid
   ├─ Nav.tsx                 # header + mobile disclosure
   ├─ BrandMark.tsx           # the purple diamond mark
   ├─ Button.tsx              # the two button sizes
   ├─ Hero.tsx                # H1, standfirst, calls to action
   ├─ CodePreview.tsx         # the labelled illustrative diff window
   ├─ FeatureIcons.tsx        # hand-drawn glyphs with no library match
   ├─ Features.tsx            # the "What Kimiko does" row
   └─ SafetyCta.tsx           # the closing safety panel
```

Page copy lives in `src/data/home.ts` rather than in the components, so it can
be reviewed and corrected without touching layout.

`index.html`, `vite.config.ts`, `tsconfig.json` and `public/favicon.svg` are
unchanged from the scaffold.

## Content accuracy rules

These rules are carried forward from the previous build because they were
audited against the Python implementation, not invented. The rebuild must keep
honouring them.

- **Only Python is implemented.** TypeScript, Rust and Go are planned. Any UI
  describing them must mark them as planned / future, never as available.
- **Illustrative visuals must be labelled.** Any simulated terminal, diff or
  pipeline output must be marked as illustrative and must not be presented as
  live output from the analyzer.
- **An AST match is not a proof.** Structural pattern matching does not by
  itself establish behavioural equivalence. Do not let a match, or a hazard
  check, read as a verification result.
- **A proposal is not a verified result.** Keep "proposed for review" and
  "verified equivalent" clearly distinct.
- **Numbers must be re-measured, not carried over.** The previous build claimed
  a single numeric figure (a passing test count). If the rebuild states a test
  count, re-run `python -m pytest -q` at the repository root and use the actual
  result. Targets-of-truth for rule and hazard names are `kimiko/models.py`
  (`RuleID`) and `kimiko/safety.py` (hazard type strings).
- **No invented credentials.** No customer logos, certifications, testimonials,
  benchmarks or external links that do not exist.

## Accessibility baseline

The retired stylesheet carried these global rules. They are **back** in
`src/index.css`, and the nav implements its own keyboard behaviour:

- Visible keyboard focus (`:focus-visible` outline), applied globally rather
  than per component.
- `prefers-reduced-motion` handling — transitions and animation durations are
  collapsed, not disabled outright.
- Semantic landmarks, a skip link, and labelled nav controls.
- The mobile disclosure under `lg` is a real `<button>` with `aria-expanded`
  and `aria-controls`, and it closes on `Escape`.

## Design reference

`../design-reference/kimiko-01-home.png` is the approved comp, 1440 × 1000. The
Home page was matched to it at that viewport by pixel comparison, so the
spacing values in the components (`pt-[61px]`, `leading-[31px]`, …) are
measurements from the comp rather than round numbers. Changing them will move
the page away from the reference.

## Deployment

The build is a static site: `npm run build` emits `dist/`, which can be served
by any static host. `vite.config.ts` sets no `base`, so asset URLs resolve from
the domain root — this is correct for root-domain hosting and must be changed to
a path prefix if the site is ever served from a subdirectory.
