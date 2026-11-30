---
name: Cataphract
description: Proof printed like currency. A security console set in the language of banknote and certificate printing.
colors:
  paper: "#eef1ea"
  paper-recessed: "#e6eae2"
  sheet: "#f8f9f5"
  sheet-second: "#f1f4ee"
  hover-wash: "#e9eee6"
  hairline: "#cfd6cc"
  hairline-strong: "#b6c1b7"
  ink: "#13201c"
  ink-2: "#33433d"
  muted: "#56655e"
  dim: "#74817a"
  intaglio: "#0f3b33"
  intaglio-2: "#18504a"
  intaglio-tint: "#dfe8e2"
  seal: "#7a1f3d"
  serial: "#c8102e"
  steel: "#2c4f6e"
  ok: "#2f6b47"
  ok-bg: "#e1ece3"
  warn: "#8a5a00"
  err: "#b3122a"
  critical: "#b3122a"
  high: "#b04e12"
  medium: "#846400"
  info: "#5f6c66"
typography:
  display:
    fontFamily: "Libre Franklin, Segoe UI, system-ui, sans-serif"
    fontSize: "30px"
    fontWeight: 750
    lineHeight: 1.2
    letterSpacing: "-0.02em"
  headline:
    fontFamily: "Libre Franklin, Segoe UI, system-ui, sans-serif"
    fontSize: "24px"
    fontWeight: 750
    lineHeight: 1.2
    letterSpacing: "-0.015em"
  title:
    fontFamily: "Libre Franklin, Segoe UI, system-ui, sans-serif"
    fontSize: "13.5px"
    fontWeight: 700
    lineHeight: 1.4
    letterSpacing: "0.01em"
  body:
    fontFamily: "Libre Franklin, Segoe UI, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.5
    fontFeature: "tnum"
  label:
    fontFamily: "Libre Franklin, Segoe UI, system-ui, sans-serif"
    fontSize: "10.5px"
    fontWeight: 700
    lineHeight: 1.4
    letterSpacing: "0.1em"
  numeral:
    fontFamily: "Libre Franklin, Segoe UI, system-ui, sans-serif"
    fontSize: "25px"
    fontWeight: 750
    lineHeight: 1.2
    letterSpacing: "-0.02em"
  mono:
    fontFamily: "Red Hat Mono, ui-monospace, SFMono-Regular, Consolas, monospace"
    fontSize: "12.5px"
    fontWeight: 400
    lineHeight: 1.5
    fontFeature: "tnum"
rounded:
  stamp: "2px"
  corner: "3px"
spacing:
  xs: "6px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "22px"
  gutter: "28px"
components:
  button-primary:
    backgroundColor: "{colors.intaglio}"
    textColor: "{colors.sheet}"
    rounded: "{rounded.corner}"
    padding: "0 14px"
    height: "34px"
  button-primary-hover:
    backgroundColor: "{colors.intaglio-2}"
  button-secondary:
    backgroundColor: "{colors.sheet}"
    textColor: "{colors.ink}"
    rounded: "{rounded.corner}"
    padding: "0 14px"
    height: "34px"
  button-secondary-hover:
    backgroundColor: "{colors.hover-wash}"
  button-ghost:
    backgroundColor: "transparent"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.corner}"
    padding: "0 14px"
    height: "34px"
  input:
    backgroundColor: "{colors.sheet}"
    textColor: "{colors.ink}"
    rounded: "{rounded.corner}"
    padding: "0 11px"
    height: "36px"
  card:
    backgroundColor: "{colors.sheet}"
    rounded: "{rounded.corner}"
    padding: "16px"
  nav-rail:
    backgroundColor: "{colors.intaglio}"
    textColor: "{colors.sheet}"
    width: "236px"
  severity-badge:
    backgroundColor: "transparent"
    typography: "{typography.label}"
    rounded: "{rounded.stamp}"
    padding: "2px 7px"
  status-pill:
    backgroundColor: "transparent"
    rounded: "{rounded.stamp}"
    padding: "0 9px"
    height: "22px"
  serial-numeral:
    textColor: "{colors.serial}"
    typography: "{typography.mono}"
  proof-mark:
    textColor: "{colors.seal}"
    typography: "{typography.label}"
  chip-on:
    backgroundColor: "{colors.intaglio-tint}"
    textColor: "{colors.intaglio}"
    rounded: "{rounded.corner}"
    height: "30px"
---

# Design System: Cataphract

## Overview

**Creative North Star: "Intaglio"**

Cataphract is a security console printed like a banknote. The ground is pale banknote paper, panels are lighter sheets laid on it, and every structure is drawn in ink: a deep intaglio green that carries the rail, the primary actions and the headings, with hairline rules where other consoles use fills and shadows. Proof is treated the way security printing treats authenticity. Each scan and finding carries a serial number in red mono, and anything actually proven carries a small guilloche seal in maroon. The seal is the system's signature, and its scarcity is what makes it legible as proof.

Density is that of a working ledger: 14px body, tight 10-12px row padding, uppercase letterspaced column heads over a heavy ink rule, tables set as certificate stubs. Colour is mostly ink on paper. Red, maroon and the severity inks are reserved signals, never decoration. The world refuses the category default of a near-black console with a neon accent and grey card grids.

The console defaults to the **Night impression** (dark) theme, with a remembered toggle back to the light Paper impression; the public site stays on paper. Night is the same world on dark stock: green-black paper (#0f1715), sheets #151f1c, jade ink (#86c9b0) for headings and accents, filled surfaces in a deeper engraved green (#1f6e5c), and every reserved ink lifted (seal #dc8ea9, serial #ff7480, steel #8fb8de, severities) so each keeps exactly its meaning. It is defined as explicit overrides under `:root[data-theme="dark"]` in app.css, never by inverting tokens.

**Key Characteristics:**
- Banknote paper ground, sheet panels, intaglio-green rail.
- Hairline rules (1px) and microprint dividers instead of fills and heavy shadows.
- Square 3px corners on containers; 2px on stamped badges.
- Serial numerals (S·/F·) in red mono on every scan and finding row.
- A guilloche seal printed only on what has been proven.
- Outlined, stamped badges: severity, status, tier, grade.
- Libre Franklin for the interface; Red Hat Mono, tabular, for serials, code and measurements.

## Colors

Inks on paper: one deep green carries structure, and three reserved inks (seal maroon, serial red, steel blue) each have exactly one job.

### Primary
- **Intaglio Green** (`intaglio`): the rail background, primary buttons, page and card headings, KPI values, selected chips and tabs, completed step dots, caret and checkbox accent. Its hover/second impression is **Deep Teal Impression** (`intaglio-2`); its wash is **Intaglio Tint** (`intaglio-tint`) for selected chips, segmented controls and avatars.

### Secondary
- **Seal Maroon** (`seal`): verification marks only. The seal rosette, the "Exploit proven / Response matched / Advisory match" proof label, the "N verified" count on scan rows, the `proven` attack-path status and the proven path card's border tint.
- **Serial Red** (`serial`): serial numerals (S·XXXXXX scans, F·XXXXXX findings) and the P1 priority tier.

### Tertiary
- **Steel Blue** (`steel`): links, information, focus ring, running state (pills, module and agent progress), low severity, and source locations.

### Neutral
- **Banknote Paper** (`paper`): the page ground and sticky top bar.
- **Recessed Paper** (`paper-recessed`): disabled inputs, progress and stack tracks.
- **Sheet** (`sheet`): cards, tables, inputs, drawer, buttons at rest.
- **Second Impression** (`sheet-second`): code blocks, console, row hover, nested boxes.
- **Hairline** (`hairline`) and **Strong Hairline** (`hairline-strong`): all rules and borders; the strong one for inputs, buttons and badges.
- **Ink** (`ink`), **Ink 2** (`ink-2`), **Muted** (`muted`), **Dim** (`dim`): text from primary to tertiary.
- **State inks**: `ok`, `warn`, `err`, and severity inks `critical`, `high`, `medium`, `info` (low uses steel). These colour stamped badges, grades, pipeline borders and diff lines.

### Named Rules
**The Seal Ink Rule.** Seal maroon marks verification and nothing else. If an element is not a seal, a proof label or a proven status, it is not maroon.

**The Serial Ink Rule.** Serial red is for serial numerals, P1 and the KEV mark (known exploitation is the one external signal that outranks everything else). KPI corner bands (CVSS bands such as 9.0–10.0, priority score bands such as ≥ 70 · KEV) are muted mono, not serial red, because they are reference data, not identity.

**The Ink-Not-Fill Rule.** Status is shown by coloured ink on an outline with at most a 7-8% tint behind it. No solid-fill status badges.

## Typography

**Display Font:** Libre Franklin (with Segoe UI, system-ui)
**Body Font:** Libre Franklin
**Label/Mono Font:** Red Hat Mono (with ui-monospace, SFMono-Regular, Consolas)

**Character:** A sturdy American grotesque in heavy weights (700-800) gives headings the authority of an engraved title, while Red Hat Mono supplies the numbering-machine voice for serials and measurements. Both are self-hosted woff2 with latin and latin-ext subsets; tabular figures are on globally.

### Hierarchy
- **Display** (750, 30px, -0.02em): the New Scan hero title only, in intaglio green.
- **Headline** (750, 24px, -0.015em; 21px under 760px): the page title, in intaglio green, balanced wrapping. Drawer titles step down to 18px.
- **Title** (700, 13.5px, 0.01em): card headers, in intaglio green.
- **Body** (400, 14px/1.5): all interface text; prose capped at 75ch.
- **Label** (700-750, 10.5-11px, 0.06-0.12em, uppercase): table column heads, meta labels, section heads, badges. Always muted ink, except badges which take their state ink.
- **Numeral** (750, 25px, -0.02em): KPI values in intaglio green; monitoring tiles use 22px.
- **Mono** (400-600, 11-12.5px): serials, code, URLs, key-value data, counts, CVSS scores, timestamps, score bands.
- **Wordmark** (800, 15px, 0.2em tracking): CATAPHRACT in the rail.

### Named Rules
**The Numbering-Machine Rule.** Mono is reserved for machine-produced strings: serials, code, URLs, scores, counts and times. Prose and titles never set in mono.

## Layout

A fixed two-column shell: a 236px intaglio rail (sticky, full height) and the main column on paper. The main column opens with a 54px sticky top bar (crumb left, primary action right, hairline bottom rule), then content padded 26px top and 28px sides, capped at 1400px and centred.

Views stack a page title and sub line (muted, ≤75ch), a KPI stub strip, then cards. KPI strips are grids with 12px gaps whose desktop column count is set per view; they collapse to 3 columns under 1100px and 2 under 760px. Card grids use a 16px gap; the main/aside split is 1.6fr / 1fr.

Spacing follows a tight ledger rhythm: 6 / 8 / 12 / 16 / 22 / 28px. Table cells pad 11px 14px; card bodies 16px.

**Responsive.** Under 1100px, two-column grids become one. Under 760px the rail becomes a top band (brand plus a horizontally scrolling nav; section labels, footer and recent list hidden), side gutters drop to 16px, and tables marked as stub rows stack: the header row hides, and each row becomes a stub with the serial on its own line, then the target, then status, proof, grade, findings and time wrapping beneath, the last cell pushed right.

## Elevation & Depth

Depth is printed, not lifted. Surfaces sit flat on paper and are separated by hairlines and tone (paper, sheet, second impression). Shadows appear only on things that float above the sheet, and they are soft, offset downward, and tinted with intaglio green rather than black.

### Shadow Vocabulary
- **Float** (`box-shadow: 0 10px 30px -18px rgba(15,59,51,.35)`): the New Scan URL bar.
- **Menu** (`box-shadow: 0 18px 36px -18px rgba(15,59,51,.45)`): dropdown menus.
- **Drawer** (`box-shadow: -24px 0 48px -32px rgba(15,59,51,.45)`): the open finding drawer.
- **Toast** (`box-shadow: 0 12px 28px -14px rgba(15,59,51,.6)`): the intaglio toast.
- **Card** (`box-shadow: 0 24px 60px -36px rgba(15,59,51,.55)`): the sign-in card.
- **Focus wash** (`box-shadow: 0 0 0 3px` intaglio at 14%): focused inputs.

### Named Rules
**The Flat Sheet Rule.** Cards and tables never cast shadows. Only floating layers (menus, drawer, toast, URL bar, auth card) do.

## Shapes

Square-cornered and engraved. Containers, buttons, inputs and chips use a 3px corner; stamped badges (severity, pill, tag, tier) use 2px; progress bars, stacks, swatches and scrollbar thumbs are fully square. Circles are reserved for step numbers, path dots, avatars and the seal.

Rules carry the decoration. Every card header has a 1px hairline and, 4px below it, a microprint rule: a repeating 1px line every 3px in strong hairline at 70% opacity. Table heads sit on a 1px full-ink rule. The rail and the auth screen carry a faint horizontal line engraving (1px lines every 4px at 3% opacity). Grades and severity badges use 1-1.5px outlines in their own ink.

## Components

### Buttons
Compact and inked.
- **Shape:** 3px corner, 34px high, 0 14px padding, 600 weight at 13px.
- **Primary:** intaglio green fill, sheet text; hover deepens to intaglio-2.
- **Secondary:** sheet fill, strong hairline border; hover to hover-wash with a darker border.
- **Ghost:** transparent; ink-2 text; hover-wash on hover. Danger is a secondary with error-ink text.
- **Focus:** 2px steel outline, 2px offset (global).

### Badges (stamped ink)
- **Severity:** outlined uppercase 10.5px/750 at 0.08em with a 6px square ink dot, 1px currentColor border, 2px corner. Critical alone adds a 7% tint; info is dashed.
- **Status pill:** 22px outlined uppercase with a round dot; border at 45% of the state ink; running dot pulses.
- **Tag:** sheet background, 20px, outlined; potential/not-assessable dashed where uncertain.
- **Tier:** mono P1-P4; P1 in serial red with full border and 8% tint; P2-P4 in high, medium and muted ink.
- **Grade:** 54px (28px small) square stamp, 1.5px outline in grade ink, 7% tint; unknown grade dashed.

### Cards / Containers
- **Corner Style:** 3px.
- **Background:** sheet.
- **Border:** 1px hairline.
- **Header:** title in intaglio green, hairline plus microprint rule beneath.
- **Internal Padding:** 16px body; 13px 16px header.

### KPI stubs
Certificate stubs in a row: a muted uppercase label with an 8px square severity swatch, a 25px intaglio numeral, and a mono band in the top-right corner (CVSS or score band) in muted ink.

### Tables (certificate stubs)
Uppercase muted column heads over a 1px ink rule, sticky; rows divided by hairlines; clickable rows wash to second impression. The first column is the serial numeral. On mobile, stub-row tables stack as described in Layout.

### Inputs / Fields
- **Style:** 36px, sheet fill, strong hairline border, 3px corner; textareas in mono 12.5px.
- **Focus:** border to intaglio plus a 3px 14% intaglio wash.
- **Disabled:** recessed paper, muted text.

### Navigation
The rail is intaglio green with a faint line engraving. Brand mark (guilloche shield) and CATAPHRACT wordmark at top, then 500-weight links in pale green; hover washes 7% sheet; active washes 11% with a 1px inset sheet outline. Counts are mono. Tabs in views are underlined: active tab in intaglio with a 2px rule.

### The Seal (signature component)
An authored SVG rosette (hypotrochoid inside a double ring, symbol `cp-seal`) inked in seal maroon. It appears only on confirmed findings and proven attack paths: 20-22px inline with a proof label, 44px on a proven attack-path card and in the finding drawer header. The proof label reads "Exploit proven", "Response matched" or "Advisory match", derived from the finding's check and confidence; scan rows aggregate it as "N verified".

**Motion.** Where the seal is shown large (drawer, proven path), it prints in once: the rosette stroke draws from a dash offset of 1000 to 0 over 600ms on the exponential ease-out `cubic-bezier(.16, 1, .3, 1)`. Under `prefers-reduced-motion: reduce` the print is removed and the seal renders static, and all other animation and transitions collapse to 0.01ms. Inline seals in tables never animate.

### Drawer
Right-edge sheet up to 760px, strong hairline left border, slides in over 350ms on the system ease with a 32% ink scrim.

## Do's and Don'ts

### Do:
- **Do** put structure in intaglio green on paper and separate surfaces with 1px hairlines.
- **Do** print a serial numeral (S·/F· plus six hex) in red mono as the first column of every scan and finding table.
- **Do** keep badges outlined and stamped: coloured ink, 1px border, at most a 7-8% tint.
- **Do** use the microprint rule under card headers as the section divider.
- **Do** set KPI corner bands in muted mono.
- **Do** print the seal only on confirmed findings and proven attack paths, with its proof label.
- **Do** keep the seal print animation to a single 600ms draw and render it static under reduced motion.
- **Do** stack wide tables as stub rows under 760px.

### Don't:
- **Don't** use seal maroon for anything but verification marks.
- **Don't** use serial red for anything but serial numerals and P1.
- **Don't** fill status badges with solid colour.
- **Don't** put shadows on cards or tables; shadows belong only to floating layers and stay green-tinted.
- **Don't** round containers beyond 3px.
- **Don't** set prose or titles in mono.
- **Don't** invert tokens for dark: filled surfaces (rail, primary buttons, completed steps, toasts) have their own Night values.
- **Don't** fall back to a near-black console with a neon accent and grey card grids.
