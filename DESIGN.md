---
name: veho Web UI
description: The replication console of veho, at Stripe-dashboard craft; quiet panels, precise type, one indigo accent, and every job's copies made visible.
colors:
  accent-indigo: "#635bff"
  accent-indigo-hover: "#4f46e5"
  accent-ink: "#5851ec"
  accent-tint: "#eeedff"
  accent-tint-ink: "#4b44d6"
  on-accent: "#ffffff"
  cool-grey-ground: "#f6f8fa"
  sidebar-paper: "#fbfcfd"
  panel-white: "#ffffff"
  panel-inset: "#f9fafb"
  row-hover: "#f3f5f8"
  hairline: "#e3e8ee"
  hairline-strong: "#d0d6de"
  navy-ink: "#1a1f36"
  slate: "#5c6474"
  copied-green: "#1f9d55"
  ok-tint: "#d7f7e1"
  ok-ink: "#0b6b3a"
  failure-red: "#df1b41"
  bad-tint: "#ffe4e6"
  bad-ink: "#b42340"
  bad-fill: "#b42340"
  waiting-grey: "#8a93a6"
  warn-amber: "#c67600"
  warn-tint: "#fff1c2"
  warn-ink: "#8a4b00"
  info-tint: "#e1ecff"
  info-ink: "#2f4fb8"
  neutral-tint: "#ebeef1"
  neutral-ink: "#4a5160"
typography:
  display:
    fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif"
    fontSize: "1.75rem"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "-0.02em"
    fontFeature: "tnum"
  headline:
    fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif"
    fontSize: "1.5rem"
    fontWeight: 650
    lineHeight: 1.25
    letterSpacing: "-0.015em"
  title:
    fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif"
    fontSize: "1rem"
    fontWeight: 650
    lineHeight: 1.4
  body:
    fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif"
    fontSize: "0.8125rem"
    fontWeight: 500
    lineHeight: 1.5
  column-head:
    fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif"
    fontSize: "0.75rem"
    fontWeight: 600
    lineHeight: 1.5
  mono:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "0.8125rem"
    fontWeight: 400
    lineHeight: 1.5
rounded:
  seg: "2px"
  xs: "4px"
  sm: "6px"
  md: "8px"
  pill: "999px"
spacing:
  "1": "4px"
  "2": "8px"
  "3": "12px"
  "4": "16px"
  "5": "20px"
  "6": "24px"
  "8": "32px"
  "10": "40px"
components:
  button-primary:
    backgroundColor: "{colors.accent-indigo}"
    textColor: "{colors.on-accent}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    padding: "6px 14px"
    height: "32px"
  button-primary-hover:
    backgroundColor: "{colors.accent-indigo-hover}"
    textColor: "{colors.on-accent}"
  button-secondary:
    backgroundColor: "{colors.panel-white}"
    textColor: "{colors.navy-ink}"
    rounded: "{rounded.sm}"
    padding: "6px 14px"
    height: "32px"
  button-secondary-hover:
    backgroundColor: "{colors.row-hover}"
    textColor: "{colors.navy-ink}"
  button-danger:
    backgroundColor: "{colors.panel-white}"
    textColor: "{colors.bad-ink}"
    rounded: "{rounded.sm}"
    padding: "6px 14px"
    height: "32px"
  button-danger-hover:
    backgroundColor: "{colors.bad-fill}"
    textColor: "{colors.on-accent}"
  input:
    backgroundColor: "{colors.panel-white}"
    textColor: "{colors.navy-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    padding: "7px 10px"
    height: "36px"
  panel:
    backgroundColor: "{colors.panel-white}"
    rounded: "{rounded.md}"
    padding: "20px 24px"
  table-head:
    backgroundColor: "{colors.panel-inset}"
    textColor: "{colors.slate}"
    typography: "{typography.column-head}"
    padding: "10px 16px"
  nav-item:
    textColor: "{colors.slate}"
    rounded: "{rounded.sm}"
    padding: "6px 10px"
  nav-item-active:
    backgroundColor: "{colors.accent-tint}"
    textColor: "{colors.accent-tint-ink}"
  badge-neutral:
    backgroundColor: "{colors.neutral-tint}"
    textColor: "{colors.neutral-ink}"
    rounded: "{rounded.xs}"
    padding: "0 8px"
    height: "20px"
  badge-success:
    backgroundColor: "{colors.ok-tint}"
    textColor: "{colors.ok-ink}"
  badge-danger:
    backgroundColor: "{colors.bad-tint}"
    textColor: "{colors.bad-ink}"
  badge-warning:
    backgroundColor: "{colors.warn-tint}"
    textColor: "{colors.warn-ink}"
  badge-info:
    backgroundColor: "{colors.info-tint}"
    textColor: "{colors.info-ink}"
  meter-segment:
    rounded: "{rounded.seg}"
    width: "12px"
    height: "8px"
---

# Design System: veho Web UI

## Overview

**Creative North Star: "The Replication Ledger"**

The veho Web UI is the category standard for an operations console, executed at Stripe-dashboard craft: a cool grey ground, white panels held by a hairline and the faintest shadow, navy ink, slate secondary text, and one indigo accent that marks what you can act on and where you are. Nothing is decorative. Density is moderate and even: 14px body, tight 4px-step spacing, tables as the main reading surface. The operator reads state; the interface stays out of the way.

The one thing that is veho's own is the copies meter: a row of small segments that makes a job's copies countable at a glance. It appears wherever a job appears (the dashboard's failures, the jobs table, the job page). In lists each segment is a copy the job counts, filled as it lands; on the job page each segment is one destination in its own state (copied, copying, failed, waiting), so the shape of a job's progress is readable before any word is.

Dark is first-class, not a filter: both palettes are complete and the UI follows the system's preference, or the theme the person picks in the account menu (System, Light, Dark), rendered by the server as `data-theme` on `<html>`. The dark palette overrides tokens only; components never carry theme-specific rules. Everything is vendored and served under a strict CSP: system fonts, an inline SVG sprite, no external asset.

**Key Characteristics:**
- Cool grey ground, white hairline panels, one indigo accent.
- System UI sans with tabular figures; monospace only for IDs, paths, codes and JSON.
- Tinted state pills (green, red, amber, blue, neutral), never solid colour blocks.
- A fixed 232px sidebar with icon-plus-label navigation; a 1216px main column with the title and the primary action on one row.
- The copies meter as the signature: one segment per copy in lists, one per destination on the job page.
- Tokens drive both themes; 120ms ease-out on every interactive change; reduced motion turns all of it off.

## Colors

One saturated hue (indigo) on cool neutrals; status colours appear only as tints and as meter segments.

### Primary
- **Accent Indigo** (`accent-indigo`): the fill of primary buttons, the running meter segment, progress values, focus outlines, the text caret and native control accents. The same fill in both themes.
- **Indigo Ink** (`accent-ink`): links and the selected tab's label; a step darker than the fill in light so that text passes AA, lifted to a light violet in dark.
- **Indigo Tint / Tint Ink** (`accent-tint`, `accent-tint-ink`): the selected navigation item, text selection, and the 3px focus halo around fields.

### Neutral
- **Cool Grey Ground** (`cool-grey-ground`): the page behind everything.
- **Sidebar Paper** (`sidebar-paper`): the sidebar, one step off the ground.
- **Panel White** (`panel-white`): panels, the tenant switcher, inputs, secondary buttons.
- **Panel Inset** (`panel-inset`): table header rows, `pre` blocks, read-only inputs.
- **Row Hover** (`row-hover`): hover on rows, nav items, summary cells and menu items.
- **Hairline / Strong Hairline** (`hairline`, `hairline-strong`): every divider and panel border; the stronger one for input and secondary button borders and hovered panels.
- **Navy Ink** (`navy-ink`): primary text.
- **Slate** (`slate`): secondary text, column heads, labels of facts, inactive nav, placeholders. Darker than the direction's #697386 so that it meets AA on the grey ground.

### State
- **Copied Green** (`copied-green`), **Failure Red** (`failure-red`), **Warn Amber** (`warn-amber`), **Waiting Grey** (`waiting-grey`): meter segments, error borders and invalid-field rings.
- Each state also has a tint and an ink (`ok-tint`/`ok-ink`, `bad-tint`/`bad-ink`, `warn-tint`/`warn-ink`, `info-tint`/`info-ink`, `neutral-tint`/`neutral-ink`): the pair for badges, alerts and banners.
- **Bad Fill** (`bad-fill`): the only solid red surface, for the error banner and the hovered danger button.

### Dark palette
Ground #0e1117, sidebar #11151c, panels #161b24, inset #131821, hover #1c2330, hairlines #262d3a / #343c4c, text #e6e9f0 / #9aa3b5. Accent fill stays #635bff; accent ink #8b85ff; tint #232045 with ink #b4adff. State tints become 14-16% alpha washes of the lifted state colour (green #3fcf7f, red #ff6b81, amber #f0a93b, info #7a8cff); bad fill #c4314b; waiting grey #6b7385.

### Named Rules
**The One Voice Rule.** Indigo is the only accent. It marks actions, links, the current place and running work; nothing decorative is ever indigo.

**The Tint, Not Block Rule.** State is shown as a tinted pill or an outlined field with its own ink. Solid status colour is kept for the meter's segments, the error banner and a hovered danger button.

**The Tokens Only Rule.** Colours, type and radii come only from the custom properties on `:root`; the dark palette redefines those tokens and never a component.

## Typography

**Body Font:** system-ui (with -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif)
**Label/Mono Font:** JetBrains Mono, self-hosted from `internal/ui/web/static/fonts` (a variable font, latin and latin-ext subsets, SIL OFL 1.1, pinned in `VERSIONS`), falling back to ui-monospace, SFMono-Regular, Menlo, Consolas, monospace

**Character:** The platform's own sans, set small and firm (weights 500-650), with tabular figures on every number. Monospace is a data type, not a style: it marks what a person would copy into a CLI.

### Hierarchy
- **Display** (600, 1.75rem, 1.2, -0.02em): the dashboard's summary figures only.
- **Headline** (650, 1.5rem, 1.25, -0.015em, balanced): the page title, one per page. An ID inside it is set in mono at 0.75em, slate.
- **Title** (650, 1rem, 1.4): section headings (h2); h3 is 650 at 0.875rem.
- **Body** (400, 0.875rem, 1.5): everything else. Hints cap at 72ch.
- **Label** (500, 0.8125rem): form labels, legends (600), the summary captions, tenant switcher, hints.
- **Column head** (600, 0.75rem): table headers on the inset band, sentence case, never uppercase.
- **Mono** (JetBrains Mono, 0.78125rem, -0.01em, ligatures off): job and object IDs, paths, error codes, label pairs, JSON.

### Named Rules
**The Tabular Figures Rule.** Every cell, figure, count and definition uses tabular numerals so that columns of numbers align.

**The Mono Means Copyable Rule.** Monospace marks IDs, paths, codes and documents only; prose and labels never use it.

## Layout

A two-column shell: a sticky 14.5rem (232px) sidebar and the content. The sidebar stacks the mark, the tenant and role switcher, the grouped navigation (groups divided by an inset hairline) and the account menu at the foot. The main column is a grid capped at 76rem (1216px) with 2rem / 2.5rem / 4rem padding; the page title takes the first column and a lone primary action sits right of it on the same row.

Spacing runs on a 4px step: 4, 8, 12, 16, 20, 24, 32, 40px; control padding takes the 2px half-steps between them (6, 10, 14px). Panels are 20px by 24px inside and 20px apart; sections open with a 32px top margin on their h2. Forms inside panels cap at 44rem; inputs at 40rem.

Under 56rem (896px) the sidebar becomes a wrapping bar above the page (mark, tenant, account, then navigation on its own row), main padding drops to 20px / 16px, the summary strip stacks, fact lists go to one column, and table panels (except the permission matrix) turn into stacked records: the header is hidden, each row becomes a block, its first cell bold as the lead.

### Named Rules
**The Title Row Rule.** A page's title and its single primary action share the first row; the action sits right, never below as its own block.

## Elevation & Depth

Hybrid: depth comes mostly from tone (grey ground, white panel, inset band) and hairlines, with a soft shadow just strong enough to lift a panel off the ground. Floating layers (the account menu, the skip link) get the larger shadow. In dark, shadows turn to black at higher opacity and tone does the work.

### Shadow Vocabulary
- **Rest** (`--shadow-1`, `0 1px 1px rgb(16 24 40 / 4%), 0 1px 3px rgb(16 24 40 / 6%)`): panels, the summary strip, the tenant switcher, secondary and danger buttons.
- **Float** (`--shadow-2`, `0 2px 4px rgb(16 24 40 / 6%), 0 12px 32px rgb(16 24 40 / 14%)`): the account menu panel, the focused skip link.
- **Field inset** (`inset 0 1px 1px rgb(16 24 40 / 4%)`): inputs at rest.
- **Button bevel** (`0 1px 1px rgb(16 24 40 / 8%), inset 0 1px 0 rgb(255 255 255 / 14%)`): the primary button.

### Named Rules
**The No Box In A Box Rule.** A section inside a panel is a legend over a hairline, not a nested bordered box. Panels never sit inside panels.

## Shapes

Gently rounded and consistent: 8px for panels and floating menus, 6px for controls (buttons, inputs, nav items, the tenant switcher, `pre`), 4px for badges, field errors and the focus outline, 2px for meter segments, fully round for progress bars. Borders are 1px hairlines; tabs use a 2px underline. Icons are 16px line drawings on a 24px grid, 1.75 stroke, round caps and joins, drawn in currentColor.

## Components

### Buttons
Firm and compact; the primary is the only filled one.
- **Shape:** 6px radius, 32px tall, 600 weight, no wrap; in table cells 28px at 0.8125rem.
- **Primary:** indigo fill and border, white text, the bevel shadow. Hover deepens to `accent-indigo-hover`.
- **Secondary:** white with a strong hairline border and the rest shadow, navy text; hover takes the row-hover grey.
- **Danger:** looks secondary with red ink at rest; on hover it fills with bad fill and white text, so the colour arrives only with intent.
- **Disabled:** 50% opacity, not-allowed cursor.
- **Focus:** a 2px indigo outline offset 2px.

### Badges
- **Style:** 20px tall, 4px radius, 0.75rem at 600, tint background with its own ink. Neutral by default; success, danger, warning and info variants. Label pairs (`key=value`) are mono badges at 500.

### Cards / Containers
- **Corner Style:** 8px.
- **Background:** panel white, hairline border, rest shadow.
- **Internal Padding:** 20px by 24px; a table panel has no padding and lets its rows reach the border.
- **Danger panel:** the border turns failure red (unreachable endpoints).
- **Summary strip:** one panel split into three linked cells by vertical hairlines; label in slate, figure in display type; a failing count turns `bad-ink`.

### Tables
- Header row on the inset band in column-head type; 10px by 16px cells; hairline between rows, none after the last; rows take the hover grey. IDs and dates never break; numbers align right; the error column takes the room (40%).

### Inputs / Fields
- **Style:** white, strong hairline border, 6px radius, 36px tall, inset shadow; labels above at 0.8125rem/500, hints below in slate.
- **Hover:** border darkens to slate.
- **Focus:** indigo border with a 3px indigo-tint halo, no outline.
- **Error:** red border with a 3px red-tint halo; the message sits below as a small red-tint chip.
- **Read-only:** slate text on panel inset.

### Navigation
- **Style:** icon plus label, 500 weight, slate, 6px radius, 6px by 10px, 1px apart; groups separated by an inset hairline.
- **Hover:** row-hover grey and navy text.
- **Current:** indigo tint background, tint ink, 600 weight, icon in tint ink.
- **Tabs:** text tabs over a hairline; the selected one is indigo ink with a 2px indigo underline.
- **Mobile:** a wrapping row under the bar (see Layout).

### Copies Meter (signature)
12px by 8px segments (20px by 10px on the job page), 2px apart, 2px radius, followed by `done/total` (`done of total` on the job page) in slate tabular figures. In the jobs table and the dashboard there is one segment per copy the job counts, copied or not yet. On the job page there is one segment per destination in its own state; a cancelled destination counts as failed. **Copied:** solid green. **Copying:** solid indigo that breathes between 100% and 40% opacity (1.6s, ease-out-expo, alternate). **Failed:** a red outline with red 135-degree hatching, so failure reads without colour. **Waiting:** a 1.5px grey outline, empty. The meter is an `img` with an accessible name that counts each state ("3 destinations: 1 copied, 1 copying, 1 failed"; a waiting segment is read as "not copied").

## Brand and Print

**The mark.** An indigo (`#635BFF`) rounded tile, 64-unit square with a 15-unit radius, carrying a white v (7.5-unit round strokes) whose right arm ends in a green (`#1F9D55`) dot ringed in indigo: veho carries, and a copy landed. It is flat, two colours and white, and reads from 16px up, on light and dark grounds alike (`internal/ui/web/static/veho-symbol.svg`, also the favicon). The lockup sets it beside the wordmark "veho" in Source Sans 3 Bold, ink `#1A1F36`, 18 units after the tile (`docs/common/artwork/veho-logo.svg`, text outlined). Never recolour, outline, shadow or rotate the mark, and never set the wordmark without it.

**The PDF guides** follow this system in print: Source Sans 3 for text and headings at 11pt, JetBrains Mono for code at 0.85; ink headings with indigo numbers; indigo `#5851EC` links; tables one size smaller with `#F6F8FA` stripes and `#D0D6DE` rules; code on `#F6F8FA`; captions slate. Diagrams use indigo-tinted nodes (`#EEEDFF`, border `#635BFF`), slate lines and grey lifelines; charts draw their series in indigo, green, amber, blue, light indigo and slate, the threshold in `#DF1B41`. The settings live in `docs/common/defaults.yaml`, `mermaid.json` and `plots/latency-envelope.gp`.

## Do's and Don'ts

### Do:
- **Do** take every colour, radius and font from the `:root` tokens, and theme by redefining tokens only.
- **Do** keep indigo for actions, links, the current nav item, focus and running work.
- **Do** show state with a tinted badge or the copies meter, wherever a job appears.
- **Do** set IDs, paths, codes and JSON in mono, and every number in tabular figures; right-align numeric columns (`th.num`, `td.num`: progress, phase, objects, bytes, attempt, size, versions, active keys), left-aligned again in stacked mobile rows.
- **Do** lay a role's permissions out as one panel table per entity: a row per action, four fixed 3.75rem columns for the rungs none, own, granted and tenant, a radio per rung, and the rungs an action lacks as an empty `--surface-2` cell. The tables flow into CSS columns (three at desktop width, `break-inside: avoid`), ordered server-side so the columns balance by rows with `job` first; an entity whose every action the author lacks carries a lock icon in a round neutral bubble, and its locked rows are dimmed and disabled.
- **Do** put one primary action on the title row, and secondary actions as white buttons.
- **Do** separate sections inside a panel with a legend over a hairline.
- **Do** keep transitions to 120ms ease-out on colour, border and shadow, and honour reduced motion.

### Don't:
- **Don't** add a second accent hue or use status colours decoratively.
- **Don't** nest a bordered box inside a panel, or wrap every block in a card.
- **Don't** uppercase column heads or labels, or add eyebrow text above titles.
- **Don't** load external fonts, icons or images; icons come from the inline sprite.
- **Don't** fill a danger button red at rest; red arrives on hover or in the error banner.
- **Don't** show a destination's state only by colour; the meter's failed hatching and outlines carry it too.
