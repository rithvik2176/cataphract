---
version: 1
slug: "frontend-index-html"
primary_target: "frontend/index.html"
related_targets: ["frontend/app.css"]
---

## Scope

The Cataphract dashboard shell and every view inside it (`frontend/`). Mode: **Operate**. Audience: AppSec engineers and developers in long daytime triage and review sessions. Task: see what is proven, what is exploited and what to fix first, then act (investigate, validate attack paths, approve fixes). Constraints: vanilla JS, no build step, keep every view's behaviour and terminology.

## Direction contract

THESIS: Proof printed like currency. Every verified claim carries the marks of an authenticated document: serial evidence numbers, a guilloche seal on what was proven, and intaglio-ink hierarchy. It refuses the category default of a near-black console with a neon accent and grey card grids.

OWN-WORLD:
- **Ground and panels:** banknote paper ground `#eef1ea`, with sheet panels `#f8f9f5`.
- **Inks:**
  - intaglio green `#0f3b33` for the rail, primary actions and headings;
  - seal maroon `#7a1f3d` for verification marks only;
  - serial red `#c8102e` for serial numerals and P1/critical;
  - steel blue `#2c4f6e` for links and information.
- **Rules:** 1px hairlines `#cfd6cc`; microprint rules (fine repeating lines) as section dividers; square 3px corners.
- **Badges:** read as stamped ink, outlined small caps.
- **Type:** Libre Franklin for the interface; Red Hat Mono, tabular, only for serials, code and measurements.

STORY: The visitor understands what Cataphract proved, believes it because each claim shows its evidence serial and seal, and acts: opens a finding, runs attack-path validation, approves a verified fix.

FIRST VIEWPORT:
- **Left rail:** 236px in intaglio green, with the guilloche-shield mark and the letterspaced CATAPHRACT wordmark at the top, then the navigation list.
- **Main area:** on paper. A 52px top bar holds the crumb at left and the primary action at right (New scan / Run scan).
- **Below the top bar:** the page title at 22–26px, then the view's work area: tables set as certificate stubs, and the KPI strip as a stub row.
- **Signature move:** the guilloche verification seal, an authored SVG rosette on proven attack paths and confirmed findings, which prints in once (stroke draw, 600ms exponential ease-out; static under reduced motion).

FORM: Intaglio, position 1 on my ordered list (IMPECCABLE’S PICK, chosen by the user), seed:6df2575f1aac0a88.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance.

## Unresolved

- No dark theme in this pass. The scene is daylight desks, so the build is light-first; a dark variant is a later decision.
