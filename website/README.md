# Kimiko — Product Website

Frontend for the Kimiko marketing site. It is a **frontend-only** project: no
backend, no authentication, no external API calls.

This directory is self-contained and does not modify the Python package, tests,
CLI, or configuration at the repository root.

> **Status: the Home, Features and Safety pages have been built against the
> approved references.** The previous design was retired on purpose — its page
> sections, components, theme tokens and styling rules were removed rather than
> patched. The Home page was rebuilt to match
> `../design-reference/kimiko-01-home.png`, the Features page to match
> `../design-reference/features.png`, both at a 1440 × 1000 desktop viewport, and
> the Safety page to match `../design-reference/safety.png` (1487 × 1058).
> `Examples`, `Roadmap` and `About` are nav targets for pages that have not been
> built yet, so those links 404 by design.

## Stack

| Concern    | Choice                                                       |
| ---------- | ------------------------------------------------------------ |
| Framework  | React 19 + TypeScript                                        |
| Build tool | Vite 8                                                       |
| Styling    | Tailwind CSS v4 (CSS-first `@import "tailwindcss"`)          |
| Font       | Inter, self-hosted with `@fontsource/inter`                  |
| Icons      | lucide-react, plus hand-drawn SVGs                            |
| Animation  | Framer Motion via the `motion/react` API (installed, unused) |

`lucide-react` supplies the icons that have an exact library equivalent
(`CircleCheck`, `FlaskConical`, `Menu`, `X`, `ShieldCheck`, and the Safety page
glyphs). The four feature glyphs in `src/components/FeatureIcons.tsx` and the
hero shield in `src/components/ShieldVisual.tsx` are hand-drawn SVG, because no
library shape matched the references closely enough. `motion` is installed but
not imported by any source file yet; it is kept deliberately, since removing it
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
├─ App.tsx                    # route switch: /features, /safety, else HomePage
├─ index.css                  # Tailwind import, @theme tokens, a11y baseline
├─ data/
│  ├─ home.ts                 # all Home copy: nav, hero, diff sample, features
│  ├─ features.ts             # all Features copy: hero, six cards, code panels, CTA
│  └─ safety.ts               # all Safety copy: hero, hazards, pipeline, fail-closed
├─ lib/
│  ├─ cn.ts                   # class-name joiner
│  ├─ highlight.ts            # small Python tokenizer for the diff window
│  ├─ router.ts               # pathname hook (no router dependency)
│  └─ types.ts                # shared component types
├─ pages/
│  ├─ HomePage.tsx            # Home composition (unchanged content)
│  ├─ FeaturesPage.tsx        # Features composition
│  └─ SafetyPage.tsx          # Safety composition
└─ components/
   ├─ Container.tsx           # the 1440 px / 72 px-gutter page grid
   ├─ Nav.tsx                 # header + mobile disclosure, path-aware links
   ├─ BrandMark.tsx           # the purple diamond mark
   ├─ Button.tsx              # the button variants (ink text on purple)
   ├─ Hero.tsx                # Home H1, standfirst, calls to action
   ├─ CodePreview.tsx         # the labelled illustrative diff window
   ├─ FeatureIcons.tsx        # hand-drawn glyphs with no library match
   ├─ Features.tsx            # the Home "What Kimiko does" row
   ├─ SafetyCta.tsx           # the Home closing safety panel
   ├─ FeaturesHero.tsx        # eyebrow, H1 and standfirst for Features
   ├─ CodePanel.tsx           # the small editor window used by Features cards
   ├─ FeatureCards.tsx        # the Features capability grid (3 + 2 + 1)
   ├─ FeaturesCta.tsx         # the Features closing panel
   ├─ SafetyHero.tsx          # Safety eyebrow, H1, standfirst and illustration slot
   ├─ ShieldVisual.tsx        # hand-built neon shield/hexagon SVG
   ├─ HazardTypes.tsx         # hazard panel, active/planned cards and ledger
   ├─ SafetyPipeline.tsx      # Parse → Match → Check → Propose → Review
   ├─ FailClosed.tsx          # fail-closed panel with its illustrative warning
   └─ SafetyTagline.tsx       # closing tagline and equivalence disclaimer
```

Page copy lives in `src/data/home.ts`, `src/data/features.ts` and
`src/data/safety.ts` rather than in the components, so it can be reviewed and
corrected without touching layout.

## Routing

There is no router dependency. `App.tsx` switches on `window.location.pathname`
through `usePathname()` (`src/lib/router.ts`):

| Path            | Renders        |
| --------------- | -------------- |
| `/features`     | `FeaturesPage` |
| `/safety`       | `SafetyPage`   |
| everything else | `HomePage`     |

Cross-page navigation is done with plain anchors (`/`, `/features`, `/safety`),
so each link is a normal document load; `usePathname()` only re-reads the path on
back/forward (`popstate`). The dev and preview servers already fall back to
`index.html`; a static host must be configured to do the same (see Deployment).

`navLinks(path)` in `src/data/home.ts` keeps the active item correct on every
built page: `Home`, `Features` and `Safety` can be current, and on each page its
own link targets `#top` while the others use absolute routes. The remaining
targets are the not-yet-built routes listed above.

## Features page notes

The Features page matches `../design-reference/features.png`. Two deliberate
deviations, both visible in review:

- **Six cards, five in the reference.** The reference shows five capability
  cards (a 3-up row and a 2-up row). The brief lists six capabilities, so the
  sixth — "Lightweight Testing" — closes the grid as a full-width card without a
  code window. The five designed cards keep their reference proportions, copy
  and illustrations; the sixth adds no invented test output.
- **Illustrative panels.** Each card's window is hand-authored markup, not a
  captured run. Dots, badge and Apply/Skip pills are non-interactive, the
  window is hidden from assistive technology, and every panel carries a spoken
  caption stating that it is an illustration.

`index.html`, `vite.config.ts`, `tsconfig.json` and `public/favicon.svg` are
unchanged from the scaffold.

## Safety page notes

The Safety page matches `../design-reference/safety.png` (1487 × 1058). Its
hazard vocabulary was audited against `kimiko/safety.py` rather than copied from
the comp:

- **Six active checks, not four.** The source emits `SCOPE_LEAK`,
  `SELF_REFERENCE`, `SIDE_EFFECT_HAZARD`, `UNHASHABLE_ELEMENT`,
  `EAGER_EVALUATION_HAZARD` and `EXPRESSION_REEVALUATION_HAZARD`. The comp
  pictures four of them; the panel keeps the 4 + 3 layout and the ledger below
  it lists all six active names, including the two the comp does not show.
- **Three comp labels are marked planned.** `MUTATION_RISK`, `EXCEPTION_PARTIAL`
  and `BUILTIN_SHADOWING` have no counterpart in the source. They keep their
  comp positions but use dashed borders, a visible "Planned" chip and
  "Proposed check…" descriptions, and the ledger lists them under "Planned, not
  implemented". Nothing on the page claims they run today.
- **The fail-closed message is illustrative.** The warning is a `<figure>` with
  the visible caption "Illustrative message — not a real error format." The
  "View details →" affordance is decorative and `aria-hidden`, not a link.
- **The pipeline is a workflow summary.** The five stages follow the comp's
  sequence; the caption below them states that verification runs after Propose
  and before Review, and that only proposals that are both safe and verified can
  be applied. The closing note keeps a passing check from reading as a proof of
  equivalence.

The page adds three things the comp does not have, all for accuracy rather than
decoration: the hazard ledger, the pipeline verification caption, and the
tagline disclaimer.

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
- Semantic landmarks and labelled nav controls. A skip link is still planned;
  no page renders one yet.
- The mobile disclosure under `lg` is a real `<button>` with `aria-expanded`
  and `aria-controls`, and it closes on `Escape`.

## Design reference

Three approved comps: `../design-reference/kimiko-01-home.png` (Home,
1440 × 1000), `../design-reference/features.png` (Features, 1440 × 1000) and
`../design-reference/safety.png` (Safety, 1487 × 1058). All three pages were
matched to them by pixel comparison, so the spacing values in the components
(`pt-[61px]`, `leading-[31px]`, `h-[22px]`, …) are measurements from the comps
rather than round numbers. Changing them will move the pages away from the
references.

The Safety comp uses a 55 px header with purple active links and a 1228 px
content column. The page deliberately keeps the site's shared 76 px header,
white active-link treatment and 1296 px `Container` instead, so the chrome does
not change between pages; Safety is still marked with the underline and
`aria-current="page"`.

The Features comp does not show a sixth card, so the closing full-width card has
no reference to copy; its proportions follow the existing card (25 px side
padding, 22 px top/bottom padding, 18 px title, 14 px body at 22 px leading).

## Deployment

The build is a static site: `npm run build` emits `dist/`, which can be served
by any static host. `vite.config.ts` sets no `base`, so asset URLs resolve from
the domain root — this is correct for root-domain hosting and must be changed to
a path prefix if the site is ever served from a subdirectory.

`/features` and `/safety` are real URLs, so the host must rewrite unknown paths
to `index.html` (SPA fallback). Vite's dev and preview servers already do this;
most static hosts need an explicit rule. Without it, those routes return a 404
instead of the page.
