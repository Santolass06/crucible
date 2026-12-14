# Visual design inspiration for Crucible

**Status:** research + design direction. No code, assets, services, or host
configuration were changed. Tokens below are proposals, not implemented values.

**Scope:** aesthetics for the Tauri 2 + React 19 desktop surface: palette,
typography, layout, hierarchy, motion, iconography, density, brand. Accessibility
is treated as a hard constraint but is not the subject of this note. The target
is 1920×1080 and smaller, including 1366×768 and 200% zoom on 1080p (960×540 CSS
pixels). The product runs in WebKitGTK through Tauri on Omarchy/Arch.

**What this is for:** M0 needs a shell, drawer navigation, Safety Mode, settings,
and a Doctor page. M1 adds the terminal, dashboard, and Nmap. Those six screens
should look like one instrument, not six dashboards.

**Contents**

- [1. What "serious native Linux tool" means here](#1-what-serious-native-linux-tool-means-here)
- [2. Three directions](#2-three-directions)
- [3. Recommendation for Crucible](#3-recommendation-for-crucible)
- [4. Layout grammar](#4-layout-grammar)
- [5. Visual hierarchy for security semantics](#5-visual-hierarchy-for-security-semantics)
- [6. Brand system](#6-brand-system)
- [7. Inspiration table](#7-inspiration-table)
- [8. A concrete first visual slice for M0/M1](#8-a-concrete-first-visual-slice-for-m0m1)
- [9. Implementation notes](#9-implementation-notes)
- [10. Visual QA](#10-visual-qa)

---

## 0. The short version

Three directions are developed in §2:

1. **Graphite Ledger** — dark graphite, hairline rules, steel-blue interaction,
   copper brand mark; the only warm saturated colors in the working UI are safety
   states. A calibrated bench instrument.
2. **Alumina** — warm porcelain, ink, kiln orange, deep green; an editorial
   technical manual in daylight. The teaching theme.
3. **Signal Room** — blue-black, ice blue, telemetry strip and timeline first; a
   quiet operations console. The incident-response theme.

**Recommendation:** Graphite Ledger as the default; Alumina's warm porcelain
surfaces and document margins as the light theme, keeping the steel accent so both
modes are one system. Borrow Signal Room's telemetry strip and event timeline as
components. The core move is to keep the **interactive accent cool** (steel blue)
and reserve warm hues for safety semantics; copper becomes a brand-only color.
This avoids the classic security-UI failure where an orange "Run" button looks
like a warning.

The first visual slice is: token sheet → shell → Safety Mode → command palette →
terminal → Nmap → dashboard. Dashboard comes last because it depends on real tool
data.

---

## 1. What "serious native Linux tool" means here

A native tool is not a web page inside a window. It has stable chrome, a status
bar, resizable panes that remember their sizes, keyboard access to everything,
monospace where the data is monospace, immediate feedback, and platform
conventions for window controls, file dialogs, notifications, and theming.

**Web-dashboard tells to avoid:** a centered hero; three equal cards with icons;
16–24px radii on everything; a gradient blob; glassmorphism; 32px page padding
that wastes a 1366-wide screen; charts used as decoration; "Welcome back";
purple/indigo as the default SaaS accent; a full-page spinner on every route.

**The target feeling:** an instrument you can leave open for an hour. The closest
references are Linear's restraint ([linear.app](https://linear.app/)), Zed's
minimal chrome ([zed.dev](https://zed.dev/)), Warp's command blocks
([warp.dev](https://www.warp.dev/)), Wireshark's inspection grammar
([wireshark.org](https://www.wireshark.org/)), Burp's request/response split
([portswigger.net/burp](https://portswigger.net/burp)), and PortSwigger Academy's
teaching clarity ([portswigger.net/web-security](https://portswigger.net/web-security)).

### Design principles

1. **One surface, one job.** A page is a workspace, not a feed of cards.
2. **Data is the decoration.** When there is no data, show the next action, not
   an illustration of a person.
3. **Color is a label, never the label.** Every colored state also has a word, a
   shape, and a stable position.
4. **Density is respect.** A 1366×768 screen must show a tool list and its output
   without hiding either behind a scroll.
5. **Motion confirms, never performs.** 120–240ms, no bounce, no parallax, no
   scroll-jacking.
6. **The brand is a mark, not a mascot.** Copper and a vessel silhouette, not a
   skull, hoodie, padlock, or glowing green terminal.

### The information budget at 1080p and below

At 1920×1080 the window can hold a 48px rail, a 280px sidebar, a flexible main
pane, and a 440px detail sheet. At 1600×900 the sidebar drops to 240 and the
sheet to 400. At 1366×768 the sidebar is 220, table rows are 28px, the sheet
overlays instead of pushing, and secondary metrics collapse. At 960×540 (200% on
1080p) there is one column, the sidebar is an overlay, the sheet is full-screen,
and only data tables scroll horizontally.

The design should never hide a primary action to make a screenshot look calmer.
Density is adjusted with spacing and type, not by removing controls.

---

## 2. Three directions

Each direction is a complete visual system, not a color swap. The comparison
table at the end of the section is the short form.

### 2.1 Graphite Ledger

**Concept:** a calibrated bench instrument. Near-black graphite surfaces are
separated by 1px hairlines, not shadows. Data is monospace and tabular. A single
steel-blue accent marks interaction; a copper mark carries the brand. Safety
colors are the only warm saturated colors in the working UI; the accent stays
cool.

**Evokes:** Linear and Zed at night; a Fluke multimeter; a lab notebook with a
copper clasp; a machine faceplate with engraved labels.

**Palette**

| Token | Hex | Note |
|---|---|---|
| background | `#0F1114` | graphite, not pure black |
| surface | `#16191E` | cards, panels |
| raised | `#1D2127` | hover, menus |
| border | `#323841` | card and panel edges |
| text | `#E7E9ED` | 15.56:1 on canvas |
| muted | `#8A929E` | 5.61:1 on surface |
| accent | `#7FA7D9` | interaction; 7.59:1 on canvas |
| safe | `#7CC48D` | 9.13:1 on canvas |
| info | `#79C7D6` | informational, not interactive |
| warn | `#E7B75F` | 10.21:1 on canvas |
| danger | `#E97C74` | 6.84:1 on canvas |
| lab | `#B9A0E8` | isolated lab surface |
| brand | `#D08A5C` | mark only |

**Typography:** Inter Variable for UI ([rsms.me/inter](https://rsms.me/inter/));
JetBrains Mono for data, code, and terminal
([jetbrains.com/lp/mono](https://www.jetbrains.com/lp/mono/)). 13/18 UI, 12.5/18
data, 11/14 uppercase labels, 20/26 page titles. Tabular numerals in every table
and metric.

**Radii:** 4px badges, 6px controls, 8px cards, 10px sheets. No pills except
status dots and toggles.

**Spacing:** 4px base; 8px inside a control group, 12px card padding, 16px
between cards, 24px page gutter, 32px between major sections.

**Density:** 28px compact rows, 32px default, 36px comfortable; 13px UI; 24–28px
controls. The default at 1080p is 32px rows, 28px controls.

**Motion:** 120ms hover, 160ms popover, 200ms sheet; standard easing
`cubic-bezier(0.2, 0, 0, 1)`. No scale, no bounce; opacity and 2–4px translate
only.

**Iconography:** Lucide at 16/20px with 1.5px stroke
([lucide.dev](https://lucide.dev/)). Status uses filled geometric shapes (circle,
triangle, octagon) at 12px, not icons.

**Strengths:** quiet, serious, high density, works at 1366; the brand is warm
without confusing the safety palette.

**Risks:** can read austere; empty states must be excellent; copper must never
leak into buttons or status.

### 2.2 Alumina

**Concept:** a glazed porcelain lab bench in daylight. Warm paper background, ink
text, hairline rules, generous margins, and one kiln-orange accent. It reads like
a technical manual you could print. The dark variant is a "night lab" with the
same proportions.

**Evokes:** a Swiss technical manual; a ceramics studio; Obsidian's reading pane
([obsidian.md](https://obsidian.md/)); PortSwigger Academy's lab pages; a teaching
handout with a copper staple.

**Palette**

| Token | Hex | Note |
|---|---|---|
| background | `#F7F4EF` | warm porcelain, not white |
| surface | `#FFFDF9` | cards, sheets |
| border | `#D2C9BB` | warm hairline |
| text | `#1B1A17` | ink; 15.86:1 on canvas |
| muted | `#6B655B` | 5.22:1 on canvas |
| accent | `#97491B` | kiln orange; 5.83:1 on canvas |
| safe | `#2C7448` | deep green; 5.18:1 |
| info | `#1D5C9E` | 6.22:1 |
| warn | `#7E5200` | dark amber; 6.19:1 |
| danger | `#A02727` | 6.80:1 |
| lab | `#694A9B` | violet |
| brand | `#9A4E1E` | mark only |

**Typography:** IBM Plex Sans and IBM Plex Mono
([ibm.com/plex](https://www.ibm.com/plex/)). 14/20 UI, 12/16 labels, 36px rows.
Plex's humanist details keep it from feeling like a default startup font. Source
Sans 3 is the fallback if Plex feels too mannered
([adobe-fonts.github.io/source-sans](https://adobe-fonts.github.io/source-sans/)).

**Radii:** 8px controls, 10px cards, 12px sheets. Slightly softer than Graphite,
still square enough to read as a tool.

**Spacing:** 8px base; 16px card padding, 24px between cards, 32px page gutter,
48px section gaps. Prose max 720px; forms max 640px.

**Density:** 36px rows default, 32px compact; 14px UI; 28–32px controls. At
1366×768 the 36px row costs vertical space; use 32px there.

**Motion:** 160ms hover, 200ms popover, 240ms sheet; a 2px rise and fade on enter.
No elastic easing.

**Iconography:** Lucide at 20px with 1.5px stroke; 1px technical line diagrams in
empty states and teaching pages.

**Strengths:** teaching, projection, long reading, printable reports, first-run
documentation. The warm surface is easier on the eyes than pure white in a lit
room.

**Risks:** less "instrument" than Graphite; the warm accent competes with the
warning amber; 36px rows are expensive at 768px height.

### 2.3 Signal Room

**Concept:** a quiet operations console at 03:00. Blue-black surfaces, ice-blue
accent, a telemetry strip across the top of data pages, a histogram above every
table, and a timeline as the default narrative for a session. Dense but not
cramped; the chrome disappears and the signal remains.

**Evokes:** CrowdStrike Falcon's dark console
([crowdstrike.com/platform](https://www.crowdstrike.com/platform/)); Kibana
Discover ([elastic.co](https://www.elastic.co/)); a mission-control desk; Shodan's
search-first results ([shodan.io](https://www.shodan.io/)).

**Palette**

| Token | Hex | Note |
|---|---|---|
| background | `#0A0E13` | blue-black |
| surface | `#101720` | panels |
| border | `#223040` | cool hairline |
| text | `#DCE6F2` | 15.34:1 on canvas |
| muted | `#8190A5` | 5.96:1 on canvas |
| accent | `#6FA8E8` | instrument blue; 7.78:1 |
| safe | `#6FCB9A` | 9.85:1 |
| info | `#63C2D6` | cyan |
| warn | `#E0B15C` | 9.78:1 |
| danger | `#E06C75` | 6.06:1 |
| lab | `#B39BE0` | violet |
| brand | `#D08A5C` | mark only |

**Typography:** Geist Sans and Geist Mono
([vercel.com/font](https://vercel.com/font)). 13/18 UI, 11/14 labels, 12/17 data.
Geist's tighter apertures and mono are more "console" than Inter.

**Radii:** 2px badges, 4px controls, 6px cards, 8px sheets. Sharper than Graphite.

**Spacing:** 4px base; 8px control gaps, 12px card padding, 16px gutters, 24px
section gaps. The telemetry strip is 96px tall and bleeds to the pane edges.

**Density:** 28px rows, 24px controls, 13px UI; a density toggle in the table
footer switches to 32/36.

**Motion:** 100ms hover, 140ms popover, 180ms panel. Live capture uses a 2s
opacity pulse on a single 6px dot, disabled under reduced motion.

**Iconography:** 16px Lucide, 1.5px stroke; filled 8px status dots; tiny sparklines
and histograms as data, not decoration.

**Strengths:** feels like security operations; excellent for timelines, graphs,
and live output; dark and focused.

**Risks:** closest to the "cyber" cliché; cyan-on-navy fatigues over hours; weak
for teaching and light rooms.

### Comparison

| | Graphite Ledger | Alumina | Signal Room |
|---|---|---|---|
| Default mode | dark | light | dark |
| Accent | steel blue `#7FA7D9` | kiln orange `#97491B` | ice blue `#6FA8E8` |
| Brand mark | copper | copper | copper |
| Radii | 4/6/8/10 | 8/10/12 | 2/4/6/8 |
| Default row | 32px | 36px | 28px |
| Best surface | Toolkit, Nmap, terminal | Lab authoring, teaching, reports | Timeline, graphs, live ops |
| Biggest risk | austere | warm accent vs warning | cliché and fatigue |

All three share the same semantic colors for safe/info/warn/danger/lab. Only the
neutral ramp, accent, type, radius, and density change. That is deliberate: the
semantics must survive a theme change.

---

## 3. Recommendation for Crucible

**Adopt Graphite Ledger as the default; use Alumina's warm porcelain surfaces and
document margins as the light theme, with the steel accent so both modes remain one
system. Borrow Signal Room's telemetry strip and event timeline as components.**
The design system can be called **Ledger** internally; the product is still
Crucible.

### Why this one

- **Long sessions.** A security workbench is open for an hour at a time. A
  low-chroma graphite surface lets status color carry meaning; a blue-black or
  purple console makes every hue compete.
- **Safety semantics.** The interactive accent is cool, so green, amber, red, and
  violet are unambiguous. This is the main correction to a copper-accent sketch:
  copper is beautiful, but an orange primary button next to an amber warning is a
  design bug in a tool whose job is to distinguish safe from destructive.
- **1366×768.** 13px UI and 28–32px rows fit a tool list, a form, and live output
  without hiding anything. 36px rows and 14px type are comfortable but expensive
  on a 768px-tall screen.
- **Native feel.** Hairlines, 1px borders, square-ish radii, and a status bar read
  as a Linux instrument. Large shadows, blur, and 20px radii read as a web app.
- **WebKitGTK cost.** Borders and flat surfaces are cheap. Backdrop blur and large
  shadows are not. The aesthetic and the runtime agree.
- **Brand without noise.** Copper lives in the mark, the wordmark, and technical
  diagrams. The UI stays quiet; the brand is remembered as a warm mark on a
  graphite tool, not as an orange button.

**What to borrow from the other two:** Alumina's warm porcelain light surface,
document-like margins for teaching pages, and Plex-like labels for long reading;
Signal Room's telemetry strip (a 96px band of counts and sparklines above a data
table) and its session timeline. Do not take Signal Room's cyan accent or its
28px-everywhere density.

### Token table

The table is the contract. Hex values are sRGB. Contrast ratios are measured with
the WCAG 2.x relative-luminance formula
([w3.org/WAI/WCAG22](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html)).
High-contrast (HC) is a separate theme, not a filter.

#### Core surfaces and text

| Token | Dark | Light | HC dark | HC light | Use |
|---|---|---|---|---|---|
| `--cr-canvas` | `#0F1114` | `#F6F3EE` | `#000000` | `#FFFFFF` | window background |
| `--cr-sunken` | `#0A0C0F` | `#ECE7DE` | `#000000` | `#F2F2F2` | terminal, wells |
| `--cr-surface` | `#16191E` | `#FFFDF9` | `#0B0D10` | `#FFFFFF` | cards, panels |
| `--cr-raised` | `#1D2127` | `#FFFFFF` | `#14171C` | `#F2F2F2` | hover, menus |
| `--cr-overlay` | `#232830` | `#FFFFFF` | `#1A1E24` | `#FFFFFF` | popovers, sheets |
| `--cr-border-subtle` | `#252A31` | `#E6E0D5` | `#3A3F46` | `#D0D0D0` | separators |
| `--cr-border` | `#323841` | `#D2C9BB` | `#555B64` | `#B8B8B8` | cards, panels |
| `--cr-border-strong` | `#4A515C` | `#AFA492` | `#7A828D` | `#8A8A8A` | emphasis |
| `--cr-border-control` | `#626B79` | `#8C8171` | `#8A94A3` | `#4A4A4A` | inputs; ≥3:1 |
| `--cr-text` | `#E7E9ED` | `#1B1A17` | `#FFFFFF` | `#000000` | primary text |
| `--cr-text-secondary` | `#A8AFB9` | `#55514A` | `#DCE1E8` | `#2A2A2A` | secondary |
| `--cr-text-muted` | `#8A929E` | `#6B655B` | `#B6BDC7` | `#4A4A4A` | labels, meta |
| `--cr-text-disabled` | `#6C7480` | `#8A8377` | `#8A919B` | `#6A6A6A` | disabled |

#### Interaction

| Token | Dark | Light | HC dark | HC light | Use |
|---|---|---|---|---|---|
| `--cr-accent` | `#7FA7D9` | `#2F5F96` | `#A9CCFF` | `#0B4C8C` | primary action, selected |
| `--cr-accent-hover` | `#93B8E6` | `#244C7A` | `#C2DCFF` | `#083A6B` | hover |
| `--cr-accent-pressed` | `#6A90C2` | `#1C3D63` | `#8FB8E8` | `#062C52` | active |
| `--cr-on-accent` | `#0C1420` | `#FFFFFF` | `#000000` | `#FFFFFF` | text on accent |
| `--cr-accent-muted` | `#1A2534` | `#DCE8F5` | `#172A42` | `#D6E6F7` | selected rows |
| `--cr-accent-muted-text` | `#B7CBE6` | `#1F4A78` | `#D6E6F7` | `#0B3A66` | text on muted |
| `--cr-focus` | `#93C0F5` | `#2C6CB0` | `#C2DCFF` | `#0B4C8C` | focus ring |
| `--cr-link` | `#8FB8E8` | `#1F5FA8` | `#C2DCFF` | `#0B4C8C` | links |
| `--cr-selection` | `#26364B` | `#D6E4F3` | `#33475F` | `#CFE3F7` | text selection |

#### Safety and state

| Token | Dark | Light | HC dark | HC light | Use |
|---|---|---|---|---|---|
| `--cr-safe` | `#7CC48D` | `#2C7448` | `#93E6A6` | `#145C33` | safe |
| `--cr-safe-muted` | `#16291C` | `#DDEDE3` | `#0E2414` | `#DDF2E3` | safe badge bg |
| `--cr-safe-muted-text` | `#9BD8A8` | `#1F5C36` | `#C8F5D2` | `#0B4A27` | text on badge |
| `--cr-info` | `#79C7D6` | `#146C7A` | `#A6E0EA` | `#0B5560` | information |
| `--cr-info-muted` | `#122A2E` | `#D9EEF1` | `#0B2225` | `#D9F2F5` | info bg |
| `--cr-info-muted-text` | `#A6E0E8` | `#0E5561` | `#D6F5F9` | `#08434C` | text on info |
| `--cr-warn` | `#E7B75F` | `#7E5200` | `#FFD27A` | `#5C3A00` | warning |
| `--cr-warn-muted` | `#2E2413` | `#F4E8CC` | `#2A1E08` | `#F7E9C9` | warn bg |
| `--cr-warn-muted-text` | `#F0CD8A` | `#6B4500` | `#FFE3A8` | `#4A2E00` | text on warn |
| `--cr-danger` | `#E97C74` | `#A02727` | `#FF9E96` | `#8A1414` | destructive, error |
| `--cr-danger-muted` | `#331818` | `#F6DEDC` | `#2E0F0F` | `#F7DEDC` | danger bg |
| `--cr-danger-muted-text` | `#F2A09A` | `#841F1F` | `#FFD0CC` | `#6E0F0F` | text on danger |
| `--cr-lab` | `#B9A0E8` | `#694A9B` | `#D0B8FF` | `#4B2E7A` | lab / isolated surface |
| `--cr-lab-muted` | `#241C33` | `#E9E1F4` | `#1E1430` | `#EDE4F7` | lab bg |
| `--cr-lab-muted-text` | `#CDB8F3` | `#543A7E` | `#E6D8FF` | `#3E2466` | text on lab |
| `--cr-isolation` | `#9BA9BC` | `#55606F` | `#C3CCD9` | `#3A3A3A` | isolation state |
| `--cr-brand` | `#D08A5C` | `#9A4E1E` | `#F0B183` | `#7A3A10` | mark only |
| `--cr-scrim` | `rgba(5,7,10,.55)` | `rgba(27,26,23,.32)` | `rgba(0,0,0,.7)` | `rgba(0,0,0,.4)` | modal scrim |
| `--cr-shadow-overlay` | `0 12px 32px rgba(0,0,0,.45)` | `0 12px 32px rgba(27,26,23,.12)` | none | none | overlays only |

**Measured contrast, dark:** text/canvas 15.56:1, secondary 8.55:1, muted/surface
5.61:1, accent/canvas 7.59:1, on-accent/accent 7.42:1, focus/canvas 9.99:1,
border-control/surface 3.27:1, safe 9.13:1, warn 10.21:1, danger 6.84:1, lab
8.33:1.

**Measured contrast, light:** text/canvas 15.72:1, secondary 7.13:1, muted/surface
5.68:1, accent/canvas 5.93:1, on-accent/accent 6.57:1, focus/canvas 4.89:1,
border-control/surface 3.76:1, safe 5.18:1, warn 6.19:1, danger 6.80:1, lab
6.21:1.

### Why these colors

**Steel blue, not copper, for interaction.** `#7FA7D9` is cool, desaturated, and
far enough from safe green, warn amber, and danger red that a primary button never
reads as a warning. In light mode `#2F5F96` is dark enough for white text (6.57:1)
and quiet enough for a toolbar. The accent is functional, not expressive; the
brand carries the warmth.

**Copper is the brand.** `#D08A5C` on graphite (6.73:1) and `#9A4E1E` on porcelain
(5.45:1). Use it in the mark, the wordmark, the About screen, and 1px diagram
accents. Never in a button, never in a status, never as a chart series that could
be confused with warning.

**Green means safe, not success.** A successful run gets a check icon and
`--cr-text`, not green. This keeps green single-purpose. The same rule applies to
red: red is destructive/error, not "delete this row" when the action is reversible.
Reversible removal uses neutral text and an undo toast.

**Violet means lab.** It is the one place where "this is a different, disposable
world" is allowed to be colorful. The Lab surface header can carry a 2px violet
rule; the rest of the app does not.

**Isolation is slate, not a hue.** Sealed/bridged/host is a state, not a severity.
A neutral chip with a container icon and a word is enough; it should not compete
with safety.

**Warm light, cool dark.** The dark theme is neutral-cool graphite so it recedes;
the light theme is warm porcelain so it reads as paper. This asymmetry is
intentional. Pure `#000` and `#FFF` are reserved for high contrast.

### Typography scale

| Role | Size/line | Weight | Family | Use |
|---|---|---|---|---|
| `label` | 11/14 | 600 | Inter | uppercase, 0.06em; table headers, badges |
| `caption` | 12/16 | 400 | Inter | meta, helper text |
| `ui` | 13/18 | 400/500 | Inter | default UI |
| `body` | 14/20 | 400 | Inter | prose, docs, first run |
| `title-sm` | 16/22 | 600 | Inter | card and section titles |
| `title` | 20/26 | 600 | Inter | page titles |
| `title-lg` | 24/30 | 600 | Inter | first run only |
| `mono-ui` | 12/16 | 400 | JetBrains Mono | IDs, hashes, paths |
| `mono-data` | 12.5/18 | 400 | JetBrains Mono | tables, metrics |
| `mono-code` | 13/20 | 400 | JetBrains Mono | code, diff |
| `mono-term` | 13/19 | 400 | JetBrains Mono | terminal |

Rules: `font-variant-numeric: tabular-nums` on every numeric column, metric,
timer, and hash; `slashed-zero` in code and hashes. Titles use `-0.01em`
tracking; uppercase labels use `+0.06em`. Never use monospace for prose. Never
use 700 except the wordmark; 600 is the heaviest UI weight.

Why Inter: it is designed for screens, has a tall x-height, is OFL, and is
already familiar to Linux developers. Why JetBrains Mono: it has a clear
`0/O` and `1/l/I`, is OFL, and is the mono most developers already have. IBM Plex
Mono is the fallback for the Alumina direction; Geist Mono for Signal Room.

**Alternatives:** IBM Plex Sans/Mono for Alumina; Geist Sans/Mono for Signal Room;
Source Sans 3 if Plex feels too mannered; Iosevka for a narrow mono (OFL, less
familiar to users, so not the default); Berkeley Mono only as an optional
user-installed font (commercial, cannot be bundled). Do not mix two UI sans faces
in one theme; pick one and use weight/size for hierarchy.

**Density table**

| Context | 1366×768 | 1600×900 | 1920×1080 |
|---|---|---|---|
| Table row | 28 | 32 | 32–36 |
| Control height | 24 | 28 | 28–32 |
| Toolbar | 36 | 40 | 40 |
| Page header | 48 | 56 | 56 |
| Page gutter | 16 | 24 | 24–32 |
| Sidebar | 220 | 240 | 280 |
| Detail sheet | 360 overlay | 400 | 440 push |
| Card padding | 12 | 16 | 16 |

Density is a user setting (`compact`, `default`, `comfortable`) and a viewport
default, not a hard-coded per-page choice. The table and terminal remember their
own density.

**Radii:** 0 for table cells and rules; 4 badges; 6 controls; 8 cards; 10 sheets;
999 pills and status dots. Do not use 12px+ except the first-run panel (12px).

**Spacing scale:** 2, 4, 6, 8, 12, 16, 20, 24, 32, 40, 48, 64. Base 4; 6 is
allowed only for optical icon/text alignment. Page gutters use 16/24/32; card
padding 12/16; control gaps 8; section gaps 24/32.

**Elevation:** dark uses surface steps plus a 1px border; shadows only on
overlays. Light uses a 1px border plus `0 1px 2px rgba(27,26,23,.06)` on cards and
the overlay shadow on sheets. No glow, no colored shadow, no blur.

**Z-index:** base 0; sticky 10; dropdown 20; sheet 30; palette 40; toast 50;
tooltip 60. The palette is above the sheet but below tooltips; a tooltip inside
the palette must still render.

---

## 4. Layout grammar

### 4.1 App shell

```
┌────────────────────────────────────────────────────────────────────┐
│ native window decoration (OS)                                      │
├──────┬─────────────────────┬───────────────────────────────────────┤
│ rail │ contextual sidebar  │ toolbar 40: crumb · actions · SAFE    │
│ 48   │ 280 / 240 / 220     ├───────────────────────────────────────┤
│      │                     │ page header 56                        │
│      │                     ├───────────────────────────┬───────────┤
│      │                     │ content                   │ sheet 400 │
│      │                     │                           │           │
├──────┴─────────────────────┴───────────────────────────┴───────────┤
│ status bar 24: isolation · scope · tools · version                 │
└────────────────────────────────────────────────────────────────────┘
```

**Window:** keep native decorations. Omarchy/Hyprland users expect native window
controls, Super+drag, and tiling. A custom titlebar with fake traffic lights is a
web-app tell and breaks tiling expectations. If a custom toolbar is used, it is
inside the native frame at 40px, not a replacement for the titlebar.

**Rail (48px):** six items: Dashboard, Toolkit, Lab, Projects, Evidence, Settings.
20px icons, 8px vertical gap, active state is `surface.raised` plus a 2px left
accent rule. Tooltip on hover and focus. The rail never scrolls. At 960px it
shrinks to 44px, icons 18px.

**Contextual sidebar (240/280/220):** sections with 11px uppercase labels, 32px
items, 12px section gaps, a 1px right border. It holds the current surface's
navigation, not global navigation: Toolkit → CVE Pack, Arsenal, Nuclei,
SearchSploit; Lab → Catalog, Sessions, Authoring; Projects → list and search.
Collapse with `Ctrl+B`; at <1366px it overlays the content with a scrim and closes
on navigation.

**Page header (56/48):** breadcrumb 12px, title 20/26 600, optional one-line
description 13/18 muted (max 80ch), actions on the right at 28px. A 1px rule
separates it from content. No hero, no giant title, no illustration.

**Toolbar (40/36):** the row above the page header in dense pages: view switcher,
search, filter, density, overflow. The global Safety Mode chip sits at the far
right of the toolbar, always visible. On pages without a toolbar, the chip sits in
the page header actions.

**Status bar (24):** 11px mono, separated by 1px rules: isolation state, current
scope, tool count, version. It is the instrument's telltale panel. Do not put
marketing or tips here.

### 4.2 Navigation and command palette

**Rule:** global navigation is the rail plus sidebar; page-level navigation is
tabs or a segmented control; the command palette is the keyboard path to
everything. Do not add a top tab bar for global sections; it wastes vertical space
and reads as a web app.

**Command palette:** `Ctrl+K` toggles. 640px wide, max 70vh, top 12vh, 10px
radius, 1px border, overlay shadow. Scrim `--cr-scrim`. Search row 48px with a
16px icon, 14px input, `Esc` hint. Groups: Actions, Go to, Tools, Recent. Group
labels 11px uppercase. Rows 36px: 16px icon, 13px label, optional 11px mono
detail, right-aligned shortcut and any gated badge. Arrow keys move, Enter runs,
`Tab` completes, `Esc` closes, focus is trapped while open. Empty state: "No
matches. Try a tool, target, or CVE." plus one action. Loading: three skeleton
rows, no spinner. Fuzzy highlighting uses weight 600 and a 2px left accent bar,
not color alone. Results that need a higher Safety Mode show the mode badge and
the reason; selecting one opens the Safety Mode sheet rather than failing silently.

**Shortcuts:** `Ctrl+K` palette; `Ctrl+B` sidebar; `Ctrl+Shift+T` new terminal tab;
`Ctrl+W` close tab; `Esc` close overlay; `?` shortcuts sheet. Single-letter
shortcuts are allowed for navigation only (`g d` dashboard, `g t` toolkit), never
for destructive actions. Every shortcut is discoverable in the palette and the
`?` sheet.

### 4.3 Cards and metric tiles

- Card: `surface`, 1px `border`, 8px radius, 16px padding; header 40px with a
  16px title and 28px actions; body 13/18; footer 40px with a 1px top rule.
- No nested cards. Use sections with a 1px rule inside a card.
- Metric tile: 11px uppercase label, 24/30 600 value with tabular numerals, 11px
  mono delta, optional 32px sparkline. The value is the largest thing in the tile;
  the icon is 16px and muted.
- A card is a grouping, not a page. Three equal cards in a row is the web-dashboard
  tell; use a 2:1 or 3:2 split with one primary pane.

### 4.4 Data tables

- Header 32px, 11px uppercase labels, sticky, 1px bottom border; sort indicator
  12px.
- Row 32px default (28 compact, 36 comfortable), 12.5/16 body, 1px `border-subtle`
  between rows, no zebra in dark; light may use a 2% warm tint on alternate rows.
- Numeric columns right-aligned, tabular; status columns 120px min; actions
  column 32px, revealed on hover and always on focus.
- Selection: 24px checkbox column; selected row uses `accent-muted` plus a 2px
  left accent rule. Hover uses `surface.raised`, not a blue tint.
- Column resize: 8px hit area, 1px indicator; double-click fits content.
- Truncation: ellipsis with a tooltip; hashes and paths use mono and a copy button.
- Footer 32px: "142 rows · 12 selected", density toggle, pagination or "Load
  more" (no infinite scroll without a count).
- Empty: 120px row with a 24px icon, one sentence, one action.
- Virtualize above 200 rows; keep the header and selection state outside the
  virtualized body.
- On narrow screens, tables scroll horizontally inside their pane; the first
  column and header stay sticky. Do not turn every table into cards.

### 4.5 Split panes

Wireshark's three-pane grammar is the model: list → detail → bytes, or profiles →
form → output. The divider is 1px `border`, with an 8px invisible hit area; hover
turns the divider `accent` at 1px; drag uses `col-resize`. Minimum pane 240px;
double-click resets to the default ratio; sizes persist per page. At 1366px,
Nmap switches from three columns to two: profiles left, form and output stacked in
the main pane. At 960px, one pane at a time with a segmented control.

### 4.6 Detail sheet

- Right side, 400px default (440 at ≥1600, 360 overlay at ≤1366). Header 56px:
  type icon, title 16/22 600, close 28px. Meta grid 2 columns, 12/16 label and
  value. Tabs 36px. Body scrolls; footer 48px sticky with actions.
- Single click "peeks" (transient); a pin button keeps the sheet open. `Esc`
  closes. The sheet is non-modal at ≥1440, so focus is not trapped; at <1440 it
  overlays with a scrim and traps focus.
- On a 960px-wide window, the sheet becomes full-screen with a back button.
- Do not use a modal for information that can live in a sheet. Reserve modals for
  destructive confirmations and first-run gates.

### 4.7 Terminal

- Tab strip 32px: 160px max tab, 12px label, 16px close, `+` at the end, overflow
  menu. Split button on the right.
- xterm.js fills the pane, 12px padding, 13/19 JetBrains Mono, cursor block,
  scrollback 10,000, `allowTransparency: false` for WebKit performance.
- Status line 24px below: shell path, PID, cwd, exit code, duration. Exit code is
  mono; non-zero uses `danger` text plus "exit 1", not a red background.
- Root shell: a 20px `root` badge (warn-muted, `terminal` icon) and a one-line
  command preview before launch. The badge stays visible for the life of the tab.
  Do not use the destructive octagon for root; root is elevated privilege, not a
  destructive action.
- Copy/paste: `Ctrl+Shift+C/V`, middle-click paste, copy-on-select off by default.
  Search `Ctrl+Shift+F`. Clear `Ctrl+Shift+K`. No fake typewriter effect, no
  splash screen.
- Theme: dark by default in both app themes; a setting allows "Terminal follows
  theme" for a light terminal. ANSI colors are a separate palette from app
  semantics. Do not map ANSI red/green to `--cr-danger`/`--cr-safe`; terminal
  output needs conventional ANSI, and the app's safety chips must remain
  unambiguous.

### 4.8 Code and diff viewer

- Header 40px: file path mono 12, stats `+12 −4`, unified/split toggle, copy,
  wrap toggle.
- Unified: line-number gutter 40px, marker gutter 16px, code 13/20 mono. Added
  line background `rgba(124,196,141,.10)`, removed `rgba(233,124,116,.10)`;
  word-level highlight at 20% alpha. The `+`/`−` glyph and the line background are
  both present; color is never the only signal.
- Split: 50/50, synchronized scroll optional, each side has its own line numbers.
- Collapse unchanged regions with "12 lines hidden"; expand on click.
- Long lines scroll horizontally; never wrap code by default. A wrap toggle is
  allowed.
- Syntax highlighting: a restrained 8-color palette derived from the theme, not a
  rainbow. Keywords use accent, strings use a warm neutral, comments use muted
  italic. No background highlighting of whole scopes.

### 4.9 Timeline

- 1px vertical rail at x=12; 8px node; 11px mono timestamp in a 64px column;
  13px event title; 12px muted detail; 48px minimum event height; sticky group
  headers (28px) by minute or phase.
- Node shapes: circle for an event, square for a state change, diamond for a
  finding, octagon for a destructive action. Color follows the event's semantic,
  but the shape is always present.
- Live marker: a 1px accent line with an 8px dot and "now" label; no pulsing
  unless capture is live, and disabled under reduced motion.
- Lab replay: a 32px scrubber below the timeline with event ticks, play/pause,
  speed 1×/2×/4×, and a timestamp. Scrubbing updates the detail sheet, not the
  whole page.
- Virtualize above 500 events; keep the rail continuous.

### 4.10 Evidence viewer

- Header 64px: filename mono 14, type badge, short hash mono 12 with copy,
  verify action. The full hash is in the metadata tab.
- Tabs: Preview, Raw, Metadata, Chain.
- Preview: images fit with a checkerboard for alpha and a 100% toggle; text/code
  with line numbers; binary as a hex dump with ASCII gutter.
- Metadata: 28px key/value rows: source, captured at, tool, command, target,
  hash, size, redaction state. Values are mono where they are data.
- Chain: a compact timeline of collected → hashed → attached → exported, with
  timestamps and actor (user/tool).
- Redaction: a toggle; redacted regions render as a 45° hatch with the word
  "redacted", not a solid black bar. Black reads as censorship and hides the
  extent; hatch shows that something was removed.
- Export: a single button with a format menu (Markdown, JSON, ZIP). The bundle
  preview lists every file and its hash before writing.

### 4.11 Progress and learning paths

- Track progress is a 4px bar plus "3 of 12 labs · 2 evidence artifacts". The bar
  is determinate; the label carries the numbers.
- A path is a vertical list of 48px modules: 16px state icon, 13px title, 11px
  meta, optional 1px right rule for the current item. States: done (check),
  current (2px left accent + "Current"), locked (muted + reason), optional
  (outline).
- No XP, no streaks, no confetti, no mascots, no "level up". A completed module
  gets a plain check and a mono date. Motivation comes from visible progress and
  real evidence, not from a cartoon.
- A certificate or completion badge is a 1px bordered card with the Crucible mark,
  the path name, the date, and a verification ID. It looks like a lab certificate,
  not a game achievement.

### 4.12 Empty, error, and loading states

**Empty:** 240px min height, 1px dashed `border`, 8px radius, centered 24px icon,
14px title, 13px body max 48ch, one primary 28px action and one text link. The
empty state names the missing thing and the next action: "No external adapter
detected. Connect one to test monitor mode." — "Open Doctor". No people, no
cartoons.

**Error banner:** 48px, `danger-muted` background, 1px `danger` border, 16px icon,
13px title, 13px message, actions "Retry" and "Copy diagnostics", 11px mono error
code. It appears inline, near the failed thing. Fatal errors use a 480px panel
with the error code, log path, and a "Copy diagnostics" button; never a red
full-screen.

**Loading:** under 200ms, show nothing. 200–1000ms, show a skeleton that matches
the final shape (no spinner). Over 1000ms, show a determinate progress bar with a
label and elapsed time. Streaming output appends; if the user scrolls up,
auto-scroll pauses and a "Jump to live" button appears. No full-page spinner on
navigation; the shell stays, only the pane updates.

**Skeletons:** `raised` blocks at 60% opacity, 8px radius, no shimmer in reduced
motion. A skeleton never replaces a control the user needs.

### 4.13 Badges

Height 20px compact, 24px default; padding 0 6px; 11/14 600; 12px icon; 4px
radius; 1px border. Uppercase only for modes (`SAFE`, `LAB`, `DESTRUCTIVE`);
sentence case for statuses.

| Badge | Anatomy | Notes |
|---|---|---|
| Safety | shape icon + mode word + 1px border | always in the toolbar; never only a dot |
| Lab | flask + "Lab" + double left rule | marks the disposable surface, not a severity |
| Destructive | octagon + "Destructive" + 45° hatch on the left 3px | appears on the row, the run bar, and the confirm sheet |
| Isolation | 8px shape + word | status bar only; slate |
| Scope | bracket corners + word | target chips; out-of-scope adds hatch and disables actions |
| Confidence | 4 segments + word | evidence rows and finding detail |
| Evidence | `E2` mono + 4 segments | artifact rows; full label in the tooltip |

### 4.14 Density by resolution

| Resolution | Rail | Sidebar | Sheet | Rows | Gutter | Hidden |
|---|---|---|---|---|---|---|
| 1920×1080 | 48 | 280 | 440 push | 32–36 | 32 | nothing |
| 1600×900 | 48 | 240 | 400 push | 32 | 24 | secondary metrics |
| 1366×768 | 48 | 220 | 360 overlay | 28 | 16 | descriptions, sparklines |
| 1280×720 | 44 | overlay | 360 overlay | 28 | 16 | sidebar by default |
| 960×540 (200%) | 44 | overlay | full | 28 | 12 | columns, not actions |

The minimum supported window is 960×540. Below that, show a calm panel: "Crucible
needs at least 960×540. Resize the window or reduce zoom." Do not render a broken
layout.

---

## 5. Visual hierarchy for security semantics

### 5.1 The rule

**Label first, shape second, color third, position fourth.** A user with
deuteranopia, a monochrome screenshot, or a bad projector should still know
whether an action is safe, intrusive, or destructive. Color is a reinforcement,
never the carrier.

Every semantic state has:

1. a word (`Safe`, `Intrusive`, `Destructive`, `Sealed`, `In scope`);
2. a shape (circle, triangle, octagon, square, bracket);
3. an icon or glyph;
4. a stable position (toolbar, row left edge, status bar);
5. optionally, a pattern (hatch, double rule).

### 5.2 Safety Mode

| Mode | Color | Shape | Icon | Pattern | Placement |
|---|---|---|---|---|---|
| Safe | green `--cr-safe` | filled circle | `circle-check` | solid 1px | toolbar chip |
| Intrusive | amber `--cr-warn` | filled triangle | `triangle-alert` | dashed left rule on gated rows | toolbar chip, run bar |
| Destructive | red `--cr-danger` | filled octagon | `octagon-alert` | 45° hatch on the left 3px | toolbar chip, run bar, confirm sheet |

Safe is the default and is never hidden. Intrusive and Destructive are global
states, not per-target prompts; the AGENTS rule is explicit that there is no
per-action consent. The UI still shows the state everywhere it matters: the
toolbar chip, the run bar, the command palette results, and the destructive confirm
sheet. When Destructive is on, a 2px hatched rule runs across the top of the
window content, under the toolbar. This is a persistent, non-color signal that
survives a screenshot.

The three-state control in Settings is a segmented control, not a dropdown:
`Safe | Intrusive | Destructive`. Each segment has its shape and word. The middle
segment is the mode described elsewhere as "Lab (intrusive)"; the Lab surface
still has its own violet badge, because the surface and the global mode are
different things. Changing to Intrusive or Destructive opens a 400px sheet that
explains what changes, lists the affected variants, and requires an explicit
"Enable" button. Disabling back to Safe is immediate and does not require
confirmation.

`Lab` is a separate badge, not a fourth safety mode. The Lab surface is always
violet and double-ruled; Safety Mode can be Safe while the Lab is open, because
the lab is isolated. This distinction prevents the common confusion between "lab
mode" and "intrusive mode".

### 5.3 Confidence and status

Confidence is the likelihood that a finding is real; evidence is the proof. They
are separate columns and separate glyphs.

| Confidence | Segments | Glyph | Label |
|---|---|---|---|
| Confirmed | 4/4 filled | check | `Confirmed` |
| Probable | 3/4 filled | dot | `Probable` |
| Possible | 2/4 filled | dot | `Possible` |
| Unconfirmed | 1/4 outline | dot | `Unconfirmed` |

The segments are 8×4px, 2px gap, `text` color for filled, `border-strong` for
empty. The label is always present in the table; the meter is the compact form.
Do not use stars, flames, or a red/yellow/green traffic light for confidence.

Status is a separate vocabulary: `Queued` (dashed circle), `Running` (progress
arc plus "Running 00:12"), `Succeeded` (check), `Failed` (x), `Cancelled` (slash),
`Blocked` (ban). Success uses text + check, not green. Failure uses danger text +
x; a failed row does not get a red background.

### 5.4 Evidence levels

Crucible's CVE entries require a probe and false-positive evidence. The UI should
make the strength of that evidence visible without a paragraph.

| Level | Meaning | UI |
|---|---|---|
| E0 | Claim only; no artifact | outline chip, muted `E0` |
| E1 | Banner or version string | 1 filled segment, `E1` |
| E2 | Vulnerable/patched differential | 2 filled segments, `E2` |
| E3 | Captured artifact with hash | 3 filled segments, `E3` |
| E4 | Replayable bundle with expected output | 4 filled segments, `E4` |

The chip is `E3` in mono plus a 4-segment meter; the tooltip gives the full label
("Captured artifact, SHA-256 recorded"). Evidence never uses green/amber/red; it
is a strength scale, not a severity. A finding can be High severity with E1
evidence, and the UI should show both without conflating them.

### 5.5 Isolation state

| State | Icon | Label | Color | Placement |
|---|---|---|---|---|
| Sealed | `container` | `Sealed` | slate | status bar, run bar |
| Bridged | `link` | `Bridged` | slate + 1px link | status bar |
| Host | `monitor` | `Host` | muted | status bar |

Isolation is a state, not a warning. The status bar always shows it. When the
attack namespace is active, the status bar reads `Sealed · crucible-attack` and
the WiFi page shows a 1px boundary diagram with the internal interface outside
and the external interface inside. When the namespace is torn down, the chip
crossfades to `Sealed` (no color flash) and the audit log gets an entry. Do not
animate a lock or a shield; those are clichés and they imply security theater.

### 5.6 Target scope

| Scope | Visual | Behavior |
|---|---|---|
| In scope | corner brackets around the target chip, accent 1px | actions enabled; summary line shows CIDR/host count |
| Local lab | violet `Lab` badge + house icon | actions enabled inside the lab; target is a container name, not an IP |
| Out of scope | 45° hatch + `ban` icon + "Out of scope" | actions disabled with a tooltip explaining how to add scope |

The run bar always states the scope in words: `Scope: 10.10.14.0/24 · 12 targets ·
Lab`. A scan cannot start without a scope line. The scope chip uses bracket
corners drawn with pseudo-elements, not a border radius; this is a shape signal
that survives a grayscale screenshot.

### 5.7 Destructive confirmation sheet

A destructive variant opens a 480px sheet, not a browser-style `confirm()`:

- Title: "Run destructive variant?"
- Target: name, address, and scope badge.
- Variant: CVE ID, variant name, and the `Destructive` badge.
- Impact: one sentence, specific ("May interrupt the SMB service; the target may
  need a reboot").
- Evidence: what the probe will collect, and what it will not do (no persistence,
  no credential exfiltration).
- A checkbox: "I understand this may interrupt the target."
- Actions: "Cancel" (neutral) and "Run destructive variant" (danger). The danger
  button is not the default focus; Cancel is.
- The sheet repeats the target and variant in the button area so a screenshot
  cannot be ambiguous.

No typed target name for the first release; the checkbox plus the explicit target
and variant is enough. If a future variant is irreversible on a real device, add
typed confirmation for that variant only.

### 5.8 Color-vision reality check

The semantic colors were simulated with protanopia, deuteranopia, and tritanopia
matrices (Machado et al.; practical emulation is available in Chrome DevTools,
[developer.chrome.com/docs/chromium/cvd](https://developer.chrome.com/docs/chromium/cvd)).
Under deuteranopia, the dark theme's safe, info, warn, and danger colors all
collapse to a similar light khaki with L* between roughly 67 and 79. Hue is
nearly useless at that point. Under protanopia, danger drops to L* ~59 while safe
rises to ~75, so lightness helps a little, but not enough to identify the state.

This is the empirical reason for the shape/label rule. A red badge and a green
badge that differ only in hue are indistinguishable to a deuteranope; a red
octagon labeled "Destructive" and a green circle labeled "Safe" are not.

The same check applies to the light theme: all semantic colors sit around L*
36–43, so they are similar in lightness as well as hue. The label and shape are
not a nice-to-have; they are the only reliable channel.

### 5.9 Rules of thumb

- Red is destructive or error. It is never "high severity" alone, never a
  decorative accent, never a hover state.
- Green is safe or verified. It is never "success" in general, never "go".
- Amber is intrusive or warning. It is never a brand color.
- Violet is lab. Slate is isolation. Neither is a severity.
- A whole row never gets a semantic background. Use a 3px left rule, a chip, and
  a label.
- Hover is never the only way to reach an action. Row actions appear on focus and
  on selection.
- A destructive action never sits next to a primary action without a 16px gap and
  a different shape.

---

## 6. Brand system

### 6.1 The idea

A crucible is a vessel for controlled heat: it holds the material, takes the
temperature, and lets the test happen without spreading the fire. That is a better
metaphor for authorized security testing than a hoodie, a skull, or a matrix.

**Positioning line:** "Test under controlled conditions."

**Brand attributes:** measured, legible, warm, unglamorous, exact. The voice of a
lab technician who has done the test before, not a hype reel.

### 6.2 Wordmark

- Set "Crucible" in Inter Display 600 (or Inter 600 with `-0.015em` tracking),
  sentence case, no italic, no gradient, no bevel.
- The wordmark is separate from the mark; do not replace the "C" with the mark in
  v1. Custom lettering is expensive and ages badly; a strong mark plus a clean
  wordmark is enough.
- Clear space: the height of the mark's rim on all sides. Minimum wordmark width:
  96px. Minimum mark: 16px.
- On dark: `--cr-text` wordmark, copper mark. On light: ink wordmark, burnt-copper
  mark. In high contrast: monochrome, currentColor.

### 6.3 Monogram / app icon

**The Vessel Mark.** A 24×24 construction:

- a flat rim across the top, 2px thick, with a 4px pour notch on the right;
- a U-shaped body that tapers from 16px wide at the rim to 12px at the base;
- a 1.5px gap between the rim and the body on the left, so the negative space
  reads as a "C";
- a 1px inner fill line at 40% height, which doubles as a progress/charge motif;
- solid silhouette at 16px, with the notch and fill line removed; outline at 24px
  and above.

Draw it as two shapes, not a letter: the rim is a horizontal bar with a notch; the
body is a trapezoid with a rounded base. The left gap between rim and body creates
the C. At 16px it reads as a cup and as a C. At 512px it reads as a crucible with a
pour lip. The fill line is the only detail that survives at 32px; keep it.

**App icon:** 512×512, 20% corner radius, graphite `#0F1114` field, 1px inner
border `#2A2F36`, copper `#D08A5C` mark at 60% width, centered. Light variant:
porcelain `#F6F3EE`, ink border `#D2C9BB`, burnt copper `#9A4E1E`. No text, no
glow, no gradient. The icon must be legible at 32px and in a monochrome launcher.

**Monogram alternative:** if the vessel is too detailed at 16px, use a solid
copper square with a 2px notch cut from the top-right and a 2px horizontal fill
line; it reads as a vessel cross-section and as a stamped assay mark. Test both at
16, 24, 32, and 48px before committing.

### 6.4 Iconography

- **Base family:** Lucide, 24px grid, 1.5px stroke, round caps and joins
  ([lucide.dev/guide/design/icon-design-guide](https://lucide.dev/guide/design/icon-design-guide)).
  Sizes 14, 16, 20, 24. Use `absoluteStrokeWidth` so 1.5px stays 1.5px at every
  size.
- **Custom surface icons:** six 24px icons for Dashboard, Toolkit, Lab, Projects,
  Evidence, Settings. Draw them on the same grid with the same stroke; do not mix
  filled and outline in the rail. Examples: gauge, blocks, flask, folder, file-search,
  sliders.
- **Status glyphs:** geometric shapes, not icons: circle (safe/queued), triangle
  (intrusive/warn), octagon (destructive), square (state change), diamond
  (finding), bracket (scope). These are 8–12px and are drawn as CSS or inline SVG.
- **No:** skull, crossbones, hoodie, mask, padlock, shield, crosshair as a logo,
  flame, anvil, hexagon mesh, matrix rain, "PWN" stamp, terminal with glowing green
  text.
- Icon-only buttons always have an `aria-label` and a tooltip. Decorative icons
  are `aria-hidden`.

### 6.5 Illustration and photography

**Illustration:** technical line diagrams only. 1px stroke, 24px grid, two colors
(text + accent), 8% tint fills, 11px labels, 6px arrowheads. Subjects: namespace
boundary, lab topology, RF channel plan, evidence chain, container stack. No
isometric 3D, no glow, no gradients, no people, no "cyber" scenery. An empty state
can show a small diagram of the missing thing (an unplugged adapter, an empty
namespace) but never a cartoon.

**Photography:** real hardware only, used in Doctor, About, and documentation. Macro
of an adapter, antenna, or board on a neutral gray background, soft light, no
people, no dark room, no green screen. A caption states what it is. Do not use
stock "hacker" imagery or AI-generated art.

### 6.6 Voice

| Good | Bad |
|---|---|
| "No external adapter detected. Connect one to test monitor mode." | "Oops! Your hacking rig needs a Wi-Fi dongle!" |
| "Destructive variant. May interrupt the target service." | "💀 DANGER! This will nuke the target!" |
| "Scope: 10.10.14.0/24 · 12 targets" | "Ready to pwn some boxes?" |
| "Evidence E3: captured artifact, SHA-256 recorded." | "Proof secured! 🔥" |
| "The lab was reset. 3 containers removed." | "Cleanup complete, you're a wizard!" |

Rules: sentence case, no exclamation marks, no emoji, no "pwn", no "hack the
planet", no anthropomorphism. Error messages say what happened, what it means, and
the next action. A destructive warning is specific about impact, not dramatic.

### 6.7 Do / don't

| Do | Don't |
|---|---|
| Graphite, porcelain, copper | Neon green on black |
| 1px rules and flat surfaces | Glow, gradient borders, glass |
| Label + shape + color | Color-only status |
| Mono for data, sans for prose | Mono for paragraphs |
| 28–32px rows at 1080p | 20px rows at 13px |
| Native window chrome | Fake macOS traffic lights |
| Real commands and real output | Fake terminal splash |
| Calm, specific copy | "PWNED", skulls, sirens |

### 6.8 Brand assets and licensing

The mark and wordmark are original. Lucide is ISC; Radix is MIT; Tailwind and
shadcn are MIT; xterm.js is MIT. Inter, JetBrains Mono, IBM Plex, Geist, Source
Sans, and Iosevka are OFL and can be bundled with notices. Berkeley Mono is
commercial ([berkeleygraphics.com/typefaces/berkeley-mono](https://berkeleygraphics.com/typefaces/berkeley-mono/));
do not bundle it. SF Pro is Apple-licensed; do not bundle it. No screenshots,
icons, or UI assets from Linear, Burp, Wireshark, or any other product are copied;
the inspiration table is reference, not asset supply.

---

## 7. Inspiration table

The table is grouped by family. "Borrow" is what transfers to Crucible; "Don't
copy" is what would make it look like a generic web dashboard or a dated security
console.

### 7.1 Productivity and developer tools

| Source | Borrow | Don't copy | Why |
|---|---|---|---|
| [Linear](https://linear.app/) | Restrained dark surfaces, 1px borders, dense rows, keyboard-first command menu, quiet status icons | Issue-tracker layout, gradient glows, indigo-everywhere | Best-in-class dark UI that stays legible for hours |
| [Raycast](https://www.raycast.com/) | Command palette structure, grouped results, shortcut hints, compact footer | Blur-heavy translucent window, launcher-first everything | The palette is Crucible's primary keyboard path |
| [Arc](https://arc.net/) | Sidebar-first navigation, spaces, a calm content canvas | Playful gradients, boosts, browser chrome experiments | Sidebar can hold surfaces; a security tool needs a stable hierarchy |
| [Vercel / Geist](https://vercel.com/geist/introduction) | Monochrome discipline, Geist Mono, grid, tight type | Oversized marketing type, pure black/white everywhere | Data density and a native feel |
| [Supabase](https://supabase.com/design-system) | Docs-like clarity, mono labels, dark surfaces with one accent | Emerald brand color (it collides with safe), marketing heroes | Excellent developer documentation patterns |
| [GitHub Primer](https://primer.style/foundations/color) | Semantic token naming (`fg`, `bg`, `border`, emphasis/muted), accessible pairs | GitHub blue, issue-page chrome, dense comment threads | Proven semantic color architecture |
| [Obsidian](https://obsidian.md/) | Content-first panes, themeable surfaces, graph as an optional mode | Plugin-chaos settings, inconsistent community themes | Evidence and notes need a reading-first surface |
| [Notion](https://www.notion.com/) | Typographic hierarchy, block spacing, calm light canvas | Endless white page, emoji as structure | Readability for teaching pages |
| [Figma](https://www.figma.com/) | Canvas + inspector split, property rows, zoom, selection | Floating toolbars everywhere, playful cursor chat | Evidence and map canvases need a precise inspector |
| [Framer](https://www.framer.com/) | Motion restraint, editorial type, confident spacing | Web-marketing animations, scroll effects | Motion inspiration only |
| [Warp](https://www.warp.dev/) | Command blocks (command + output as one unit), status line, modern terminal chrome | AI-chat-first UI, rounded card stack | Terminal is a core M1 surface |
| [Zed](https://zed.dev/) | Minimal chrome, command palette, theme discipline, speed feel | Editor-centric layout, collaborative cursors | The "native tool" benchmark |
| [Ghostty](https://ghostty.org/docs/features/theme) | Theme-file model, light/dark pairing, native behavior | Terminal-only minimalism | Omarchy users expect themeable terminals |
| [Tailwind](https://tailwindcss.com/docs/theme) / [shadcn](https://ui.shadcn.com/docs/theming) | CSS-variable conventions, copy-in primitives, radius scale | The default shadcn look (zinc, 10px, purple charts) | Implementation speed without visual sameness |

### 7.2 Security tools

| Source | Borrow | Don't copy | Why |
|---|---|---|---|
| [Burp Suite](https://portswigger.net/burp) | Request/response split, "send to" actions, severity + confidence columns, Repeater's focus | Swing-era density, tab overload, tiny default fonts | The core security workflow grammar |
| [Wireshark](https://www.wireshark.org/) | Three-pane inspection (list → detail → bytes), filter validity state, stream view, time deltas | 20-button toolbar, 1990s icons, cramped columns | The best data-inspection grammar in security |
| [Ghidra](https://ghidra-sre.org/) | Linked panes, cross-highlighting, decompiler/listing split | Java Swing chrome, modal sprawl, inconsistent spacing | Evidence cross-reference without the chrome |
| [BloodHound](https://bloodhound.specterops.io/) | Graph as a mode, node-type semantics, path highlighting | Neon graph aesthetic, tiny labels, graph-as-homepage | Relationships matter in lab and network views |
| [Shodan](https://www.shodan.io/) | Search-first page, facet counts, result cards with banners | Ad-heavy upsell, cramped cards, aggressive paywalls | CVE and target search should feel like a query |
| [Censys](https://censys.com/) | Host/service detail organization, table view, clear filters | Enterprise marketing chrome, heavy onboarding | Target detail needs a stable inspector |
| [Kali](https://www.kali.org/) | Tool taxonomy, terminal-first culture, category navigation | XFCE icon soup, inconsistent app UIs, blue-on-black cliché | Linux security users expect categories and a terminal |
| [Parrot](https://parrotsec.org/) | Almost nothing visual | Red/black "hacker" branding, aggressive iconography | The cliché to avoid |
| [Nessus](https://www.tenable.com/products/nessus) | Severity rollup, scan policy summary, host and finding rollups | 2010s gradients, two-line cramped rows | Scan results need a rollup, not decoration |
| [Splunk](https://www.splunk.com/) | Search as the primary object, time range picker, field sidebar | Enterprise density at 12px everywhere, modal-heavy flows | Query workflows are a first-class canvas |
| [Elastic / Kibana](https://eui.elastic.co/) | Histogram above table, field list, density control, Discover grammar | Kibana's complex chrome and nested filters | Logs and evidence benefit from a time histogram |
| [CrowdStrike Falcon](https://www.crowdstrike.com/platform/) | Dark ops console, detection timeline, MITRE mapping, "investigate" flow | Marketing "cyber" red/gradients, hero cards | Incident narrative is the model for lab replay |
| [SentinelOne](https://www.sentinelone.com/platform/) | Storyline timeline, one-click context, event grouping | Purple gradient cards, oversized status heroes | Session replay needs a narrative, not a dashboard |
| [Wazuh](https://wazuh.com/) | Module taxonomy, MITRE tags, open-source familiarity | Dense forms, inconsistent spacing, table overload | Familiar module structure for security users |

**What the security-tool landscape gets right and wrong:** the Swing-era tools
(Burp, Wireshark, Ghidra) have excellent information grammar and poor typography;
the enterprise consoles (Splunk, Elastic, Nessus, Wazuh) have good data density
and weak hierarchy; the vendor consoles (CrowdStrike, SentinelOne) have strong
narrative and too much marketing. Crucible should take grammar from the first,
density controls from the second, narrative from the third, and none of the chrome.

### 7.3 Learning platforms

| Source | Borrow | Don't copy | Why |
|---|---|---|---|
| [TryHackMe](https://tryhackme.com/) | Paths, room cards, visible progress | Mascots, streak noise, neon gradients | Onboarding and progress need clarity |
| [HTB Academy](https://academy.hackthebox.com/) | Module/path structure, completion states, lab access | Dark purple marketing, banner clutter | Teaching structure |
| [PortSwigger Academy](https://portswigger.net/web-security) | Docs-first lab pages, clear solved state, "Access the lab" | Plain docs look for the whole app | The best learning clarity in security |
| [pwn.college](https://pwn.college/) | Terminal-native exercises, restrained dojo ranks | Zero visual design, no hierarchy | Hands-on labs need a terminal, not a mascot |
| [Duolingo](https://www.duolingo.com/) / [Brilliant](https://brilliant.org/) | Progress path, mastery, small wins | Confetti, mascots, loud colors, streak guilt | Motivation without gamification |

**Synthesis:** the best learning UI in security is documentation, not a game.
PortSwigger wins because the lab page reads like a doc and the lab status is
obvious; pwn.college wins because the exercise is the interface. Crucible should
borrow progress visibility and module structure, not mascots or XP.

### 7.4 Design systems and themes

| Source | Borrow | Don't copy | Why |
|---|---|---|---|
| [Material 3](https://m3.material.io/styles/color/roles) | Semantic color roles, state layers, motion tokens, type scale | Mobile touch sizes, pills, FAB, dynamic color as brand | Token structure and state model |
| [Apple HIG](https://developer.apple.com/design/human-interface-guidelines/) | Clarity, deference, depth, typographic hierarchy | SF Pro (license), translucency-heavy materials, 44pt targets | Restraint and hierarchy |
| [GNOME HIG](https://developer.gnome.org/hig/) / [Adwaita](https://gnome.pages.gitlab.gnome.org/libadwaita/doc/1-latest/) | Native window behavior, header bars, symbolic icons, 12px spacing | Large paddings, low density, libadwaita's limited table patterns | Native Linux feel |
| [KDE HIG](https://develop.kde.org/hig/) / Breeze | Configurability, split views, native menus, dense tables | Icon-heavy toolbars, settings sprawl | Linux power-user expectations |
| [Radix](https://www.radix-ui.com/colors/docs/palette-composition/understanding-the-scale) | 12-step color scales, focus rings, primitives | Default Radix look, purple accent, uniform medium radius | Accessible primitives and scale discipline |
| [Catppuccin](https://catppuccin.com/palette/) | Ramp discipline, cohesive flavor, pastel restraint | Pastel-on-pastel for dense data, low contrast | Theme craft without the softness |
| [Nord](https://www.nordtheme.com/docs/colors-and-palettes) | Cool restraint, arctic palette, flat surfaces | Low contrast (nord3 on nord0), washed-out text | A cautionary reference |
| [Gruvbox](https://github.com/morhetz/gruvbox) | Warm light palette, retro warmth | Retro beige, high-chroma syntax, nostalgia | Warmth for the light theme |
| [Tokyo Night](https://github.com/folke/tokyonight.nvim) | Blue-violet dark palette, storm/moon variants | Purple haze, low-contrast comments | A dark-theme reference |
| [Rosé Pine](https://rosepinetheme.com/palette/) | Muted elegance, restrained accent | Low contrast, decorative softness | Restraint |
| [Solarized](https://ethanschoonover.com/solarized/) | Equal-lightness design idea, matched hues | Washed-out contrast, retro feel | Color science, not the palette |
| [Omarchy](https://omarchythemes.dev/docs/colors) | `colors.toml` integration, theme switching, light/dark pairing | Arbitrary accent leaking into semantics | Native desktop cohesion |

**Synthesis:** Material 3 and Apple HIG are mobile-first; Adwaita and Breeze are
desktop-native; Radix is web-accessible; the theme communities are palettes, not
systems. Crucible needs M3's roles, Radix's scale discipline, Adwaita/Breeze's
window behavior, and the theme communities' palette craft — without any one
system's chrome.

---

## 8. A concrete first visual slice for M0/M1

The goal is not a full design system; it is one coherent shell plus the four
screens that prove density, keyboard use, and safety semantics. Screenshots at
1920×1080 and 1366×768, dark and light, are the proof.

### 8.1 M0 (3–5 days)

**1. Token sheet and theme switch.** A hidden `/design` route (dev only) renders
every token, type role, badge, and state in dark, light, and high contrast. This is
the visual contract and the Playwright target. It is not shipped in the release
build.

**2. Shell.** Native window decoration; 48px rail; 280px contextual sidebar at
1920 (240 at 1600, 220 at 1366); 56px page header; 24px status bar. Six rail
items: Dashboard, Toolkit, Lab, Projects, Evidence, Settings. The sidebar for
Toolkit: CVE Pack, Arsenal, Nuclei, SearchSploit. The toolbar's right side holds
the Safety chip. The status bar reads
`Sealed · In scope: 10.10.14.0/24 · 12 tools · v0.1.0`.

At 1366×768, the sidebar is 220px and the page header 48px; the status bar stays
24px. At 960×540, the rail is 44px, the sidebar is an overlay, and the status bar
drops the version.

**3. Drawer navigation.** At ≥1366 the sidebar is permanent. Below 1366 it becomes
a 240px drawer over the content with a scrim; it closes on navigation and on `Esc`.
The drawer is for navigation, not a junk drawer for filters. Filters live in a
separate 320px sheet on data pages.

**4. Safety Mode.** Settings → Safety Mode: a three-segment control with shape
icons, a 400px explanation sheet, and an explicit enable button. The persistent
chip is in the toolbar. The destructive state adds the 2px hatched top rule. The
first-run default is Safe. The audit log line is visible in Settings: "Safety Mode
changed to Intrusive by user at 14:02".

**5. Doctor.** A table of tools: name, version, path, status (`Ready`, `Missing`,
`Needs root`, `Wrong version`), last checked. A "Run doctor" button at 28px; a
missing row has a one-line install hint and a "Copy command" action. No auto-install
in M0. The empty state is "No tools detected. Run the doctor or open Setup." The
page proves the table grammar, the status vocabulary, and the monospace data.

**6. Terms gate.** A 720px reading column on the canvas, 16px body, 1.5 line
height, a sticky footer with a checkbox and "Accept and continue". It is a gate,
not a modal; the document is readable, the action is explicit, and there is no
pre-checked box. The accepted version is stored, not re-prompted.

### 8.2 M1 (4–6 days)

**7. Command palette.** 640px, top 12vh, groups, keyboard hints, gated badges.
Test: `Ctrl+K`, type "nmap", Enter opens Nmap; type "safety", Enter opens Safety
Mode; a destructive action shows the Destructive badge and opens the explanation
sheet instead of running.

**8. Terminal.** Full pane, tab strip, xterm, status line. Test: resize, shell exit,
close tab kills the child, root tab shows the `root` badge and command preview.
The terminal is the first place where 13px mono and 1.35 line height are judged;
if it is uncomfortable, the data tables will be too.

**9. Nmap.** Left 220px profile list (Quick, Service, Full TCP, Stealth, Custom),
center 360px form (target, profile, flags, root-only flags, scope line), right
flex output with tabs Output / Ports / Metrics. Run bar 48px: scope chip, profile,
"Run" accent button, "Cancel" when running. Root-only flags carry a `root` badge
and a tooltip. Results table: port, protocol, state, service, version, evidence
chip. Cancel is tested mid-scan. Export XML/text from the footer.
At 1366, the form and output stack; the profile list collapses to a 36px
segmented control.

**10. Dashboard.** Four metric tiles (Tools ready 12/14, Interfaces 2, Captures 3,
Safety Safe), a 2:1 split with recent activity timeline (left) and system health
(right), and a quick-action row (Run Nmap, Open terminal, Doctor). No charts until
there is real data; no fake sparklines. The dashboard is last because it depends
on the runner, the tool registry, and the adapter inventory.

### 8.3 Build order and proof

1. Tokens + `/design` sheet.
2. Shell + drawer + status bar.
3. Safety Mode + audit line.
4. Doctor + Terms gate.
5. Command palette.
6. Terminal.
7. Nmap.
8. Dashboard.

**Visual acceptance checklist:**

- 1920×1080 screenshot: three columns, no horizontal scroll, safety chip visible.
- 1366×768 screenshot: sidebar 220, rows 28, sheet overlays, no clipped action.
- 960×540 screenshot (200% proxy): one column, no clipped content, table scrolls.
- Dark, light, and high-contrast screenshots of the shell and the design sheet.
- Keyboard-only pass: palette, terminal, Nmap run/cancel, sheet close, focus ring
  visible on every control.
- Reduced-motion screenshot: no transform, no pulse, progress still labeled.
- Contrast report for every token pair used in the six screens.
- Color-vision screenshots for safe/intrusive/destructive and scope states.
- Real Tauri window screenshot on Omarchy, captured with `hyprshot` or `grim`.

---

## 9. Implementation notes

### 9.1 Token architecture

Use a `--cr-` prefix to avoid collisions with shadcn/Tailwind. Theme is selected by
`data-theme` on `<html>`; contrast by `data-contrast`; density by `data-density`.
Do not use `prefers-color-scheme` alone; the app has an explicit theme setting that
can follow the desktop.

```css
:root,
[data-theme="dark"] {
  color-scheme: dark;
  --cr-canvas: #0F1114;
  --cr-surface: #16191E;
  --cr-border: #323841;
  --cr-text: #E7E9ED;
  --cr-text-muted: #8A929E;
  --cr-accent: #7FA7D9;
  --cr-on-accent: #0C1420;
  --cr-focus: #93C0F5;
  --cr-safe: #7CC48D;
  --cr-info: #79C7D6;
  --cr-warn: #E7B75F;
  --cr-danger: #E97C74;
  --cr-lab: #B9A0E8;
  --cr-brand: #D08A5C;
  --cr-radius-control: 6px;
  --cr-radius-card: 8px;
  --cr-radius-sheet: 10px;
  --cr-motion-instant: 90ms;
  --cr-motion-fast: 120ms;
  --cr-motion-base: 160ms;
  --cr-motion-panel: 200ms;
  --cr-motion-page: 240ms;
  --cr-ease-standard: cubic-bezier(0.2, 0, 0, 1);
  --cr-ease-enter: cubic-bezier(0.05, 0.7, 0.1, 1);
  --cr-ease-exit: cubic-bezier(0.3, 0, 0.8, 0.15);
}

[data-theme="light"] {
  color-scheme: light;
  --cr-canvas: #F6F3EE;
  --cr-surface: #FFFDF9;
  --cr-border: #D2C9BB;
  --cr-text: #1B1A17;
  --cr-text-muted: #6B655B;
  --cr-accent: #2F5F96;
  --cr-on-accent: #FFFFFF;
  --cr-focus: #2C6CB0;
  --cr-safe: #2C7448;
  --cr-info: #146C7A;
  --cr-warn: #7E5200;
  --cr-danger: #A02727;
  --cr-lab: #694A9B;
  --cr-brand: #9A4E1E;
}

[data-contrast="high"][data-theme="dark"] {
  --cr-canvas: #000000;
  --cr-surface: #0B0D10;
  --cr-text: #FFFFFF;
  --cr-text-muted: #B6BDC7;
  --cr-accent: #A9CCFF;
  --cr-on-accent: #000000;
  --cr-focus: #C2DCFF;
  --cr-safe: #93E6A6;
  --cr-info: #A6E0EA;
  --cr-warn: #FFD27A;
  --cr-danger: #FF9E96;
  --cr-lab: #D0B8FF;
}
```

The full token list is in §3. The snippet shows the pattern, not the whole file.
Use explicit muted tokens rather than runtime `color-mix()` for WebKitGTK
predictability; `color-mix` is supported in modern WebKit, but precomputed values
are easier to audit for contrast.

### 9.2 Tailwind v4 and shadcn bridge

Tailwind v4's CSS-first `@theme` is the cleanest fit
([tailwindcss.com/docs/theme](https://tailwindcss.com/docs/theme)):

```css
@import "tailwindcss";

@theme inline {
  --color-canvas: var(--cr-canvas);
  --color-surface: var(--cr-surface);
  --color-raised: var(--cr-raised);
  --color-border: var(--cr-border);
  --color-text: var(--cr-text);
  --color-muted: var(--cr-text-muted);
  --color-accent: var(--cr-accent);
  --color-on-accent: var(--cr-on-accent);
  --color-safe: var(--cr-safe);
  --color-info: var(--cr-info);
  --color-warn: var(--cr-warn);
  --color-danger: var(--cr-danger);
  --color-lab: var(--cr-lab);
  --font-sans: "Inter", system-ui, sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, monospace;
  --radius-control: 6px;
  --radius-card: 8px;
  --radius-sheet: 10px;
}
```

**shadcn pitfall:** shadcn's `--accent` is a hover surface, not the brand accent.
Map Crucible's accent to shadcn `--primary`, and map shadcn `--accent` to
`--cr-raised` or `--cr-accent-muted`. A naive copy of the default theme will make
every hover look like a primary action.

```css
:root {
  --background: var(--cr-canvas);
  --foreground: var(--cr-text);
  --card: var(--cr-surface);
  --card-foreground: var(--cr-text);
  --popover: var(--cr-overlay);
  --popover-foreground: var(--cr-text);
  --primary: var(--cr-accent);
  --primary-foreground: var(--cr-on-accent);
  --secondary: var(--cr-raised);
  --secondary-foreground: var(--cr-text);
  --muted: var(--cr-surface);
  --muted-foreground: var(--cr-text-muted);
  --accent: var(--cr-raised);
  --accent-foreground: var(--cr-text);
  --destructive: var(--cr-danger);
  --border: var(--cr-border);
  --input: var(--cr-border-control);
  --ring: var(--cr-focus);
  --radius: 6px;
}
```

Use shadcn for copy-in primitives, not as a visual identity. Restyle every
component with the tokens; do not ship the default zinc/10px look.

### 9.3 Radix and focus

Use Radix Primitives (`Dialog`, `AlertDialog`, `Popover`, `Tooltip`, `Tabs`,
`Select`, `DropdownMenu`, `ContextMenu`, `ScrollArea`, `Separator`) rather than
Radix Themes, which imposes its own look
([radix-ui.com/primitives](https://www.radix-ui.com/primitives)). If Radix Themes
is used for speed, override its accent and radius globally and still use the
Crucible semantic components for badges and tables.

Focus ring: `outline: 2px solid var(--cr-focus); outline-offset: 2px;` on
`:focus-visible`. Do not use only `box-shadow`, which disappears in forced-colors
mode. The 2px offset creates a gap so the ring is visible on both filled and
outlined controls. Focus is never removed, only restyled.

### 9.4 Icons

`lucide-react`, tree-shaken, `strokeWidth={1.5}`, `absoluteStrokeWidth`, sizes
14/16/20/24. Icon-only buttons get `aria-label` and a Radix tooltip. Custom icons
live in `src/ui/icons/` as React components using `currentColor`, drawn on the
same 24px grid. Do not use an icon font (FOUT, accessibility, and scaling
problems).

### 9.5 Fonts

Self-host Inter Variable and JetBrains Mono as WOFF2; do not use a CDN in a
desktop app that must work offline. Subset to Latin + Latin Extended + punctuation
with `pyftsubset` (fonttools); keep each file under ~120KB. Preload only the UI
regular and mono regular; load 500/600 on demand. `font-display: swap` with a
system fallback (`system-ui`, `"Noto Sans"`).

Licenses: Inter OFL, JetBrains Mono OFL, IBM Plex OFL, Geist OFL, Source Sans OFL,
Iosevka OFL. Add the notices to `THIRD-PARTY-NOTICES.md`. Do not bundle Berkeley
Mono or SF Pro.

Tabular numerals: `font-variant-numeric: tabular-nums` on numeric cells, metrics,
timers, and hashes; `slashed-zero` in code. Inter's proportional numerals are fine
for prose, not for columns.

### 9.6 Terminal

xterm.js theme is set via the `ITheme` object
([xtermjs.org/docs/api/terminal/interfaces/itheme/](https://xtermjs.org/docs/api/terminal/interfaces/itheme/)).
Use `minimumContrastRatio: 4.5` to keep ANSI output readable on any background.
Font: JetBrains Mono 13, line height 1.35, letter spacing 0. `allowTransparency:
false`; `scrollback: 10000`; `cursorBlink` off by default, user setting. The
terminal background is `--cr-sunken`; cursor is `--cr-accent`; selection is
`--cr-selection`. ANSI red/green are a separate palette, not `--cr-danger`/`--cr-safe`.

Light theme: a light terminal is allowed, but the default for a security tool is
"Always dark" in light mode; expose "Terminal follows theme" in Settings. Test
both with `ls --color`, `git diff`, `nmap`, and `msfconsole` output.

### 9.7 Omarchy theme adapter

Omarchy themes are a `colors.toml` with a documented key set
([omarchythemes.dev/docs/colors](https://omarchythemes.dev/docs/colors)). The
current theme is staged at `~/.local/state/omarchy/current/theme/colors.toml`;
older installs may expose `~/.config/omarchy/current/theme/colors.toml`. The
`omarchy theme current` command returns the name, and
`omarchy theme color --file <colors.toml> --all` returns the resolved palette
including fallbacks
([omarchy.org/manual/making-your-own-theme](https://omarchy.org/manual/making-your-own-theme/)).

Design:
- A Tauri command reads the active `colors.toml` (Rust `toml` crate; no shell).
  Fallback to invoking `omarchy theme color --file <path> --all` with an argv
  array, no shell, only if the file is missing.
- Map `mode` to `data-theme`; `background` to canvas; `lighter_background` to
  surface; `foreground` to text; `dark_foreground` to muted; `accent` to link and
  selection tint.
- **Do not** map theme `red`/`green`/`yellow` to Crucible danger/safe/warn
  blindly. Compute contrast; if a mapped color fails 4.5:1 for text or 3:1 for
  UI, keep the Crucible token. Safety semantics are product invariants, not theme
  variables.
- Settings: "Follow desktop light/dark" (default on), "Match desktop accent"
  (default off; when on, tint links and selection only), "Use desktop terminal
  palette" (default off). This gives native cohesion without letting a random
  theme break the safety language.
- Update on window focus and on the `theme-set` hook; do not poll on a fixed
  timer. The app must not use `useEffect` for this; the theme event goes through
  the same store/event path as other Tauri events.

A desktop theme can be green, copper, or anything else; the adapter should tint
links/selection toward it only when "Match desktop accent" is on. The default
Crucible identity stays graphite/steel/copper, so screenshots are stable across
theme changes.

### 9.8 Motion

Use the tokens in §9.1. Motion rules:

- Hover/focus: color and 1px border only, 90–120ms.
- Popover/tooltip: opacity + 4px translate, 160ms.
- Sheet/drawer: transform 8px + opacity, 200ms; exit 160ms.
- Page/route: opacity 160ms; do not slide the whole page.
- Progress: determinate width 200ms; indeterminate a 1.2s linear translate, with a
  static labeled bar under reduced motion.
- Status change: 120ms opacity crossfade; no color flash, no pulse except live
  capture.
- No spring, no bounce, no scale on press, no parallax, no scroll-driven effects.

```css
@media (prefers-reduced-motion: reduce) {
  :root {
    --cr-motion-instant: 1ms;
    --cr-motion-fast: 1ms;
    --cr-motion-base: 1ms;
    --cr-motion-panel: 1ms;
    --cr-motion-page: 1ms;
  }
  .cr-live-dot { animation: none; }
  .cr-skeleton { animation: none; }
}
```

Reduced motion does not mean "no feedback": the state still changes, the label
still updates, the progress bar still shows a value.

### 9.9 High contrast and forced colors

`[data-contrast="high"]` uses the HC token column in §3. It is a user setting, not
a system-only behavior. In addition:

```css
@media (forced-colors: active) {
  .cr-badge, .cr-card, .cr-input { border: 1px solid CanvasText; }
  .cr-hatch { background: none; border-left: 3px solid CanvasText; }
  .cr-status-dot { forced-color-adjust: none; background: CanvasText; }
}
```

Forced-colors mode removes custom backgrounds; the label, icon, and border must
carry the state. Use system color keywords (`Canvas`, `CanvasText`, `Highlight`,
`ButtonText`, `GrayText`) rather than hard-coded hex. Test the destructive hatch
and the scope brackets in forced colors; both need a solid fallback.

### 9.10 Performance and platform

- No `backdrop-filter`, no `filter: blur`, no animated gradients. WebKitGTK pays
  for them on every frame and the aesthetic does not need them.
- Shadows only on overlays; use 1px borders for cards.
- Virtualize tables above 200 rows and timelines above 500 events.
- Lazy-load Leaflet and the Metasploit module browser.
- Do not re-mount xterm on theme change; update `term.options.theme`.
- Use CSS containment (`contain: layout paint`) on panes and cards.
- Keep the token CSS in one file; no runtime CSS-in-JS for static colors.

### 9.11 Licensing and provenance

Original mark and wordmark. Lucide ISC, Radix MIT, Tailwind MIT, shadcn MIT,
xterm.js MIT. Fonts OFL except Berkeley Mono (commercial) and SF Pro (Apple).
No copied screenshots, icons, or proprietary UI. Omarchy theme files are user
data and are read locally, not redistributed. Keep `THIRD-PARTY-NOTICES.md`
current; GPL-3.0 provenance is unchanged by visual work.

---

## 10. Visual QA

### 10.1 Screenshot matrix

| Dimension | Values |
|---|---|
| Window | 1920×1080, 1600×900, 1366×768, 1280×720, 960×540 |
| Theme | dark, light, high-contrast dark, high-contrast light |
| Density | compact, default, comfortable |
| Motion | normal, reduced |
| Input | mouse, keyboard-only |
| Content | empty, loading, error, long strings, 200+ rows |
| Zoom | 100%, 200% (960×540 proxy) |

Capture the six M0/M1 screens plus the `/design` token sheet in each theme at
1920 and 1366. Do not approve a component from a single screenshot at one size.

### 10.2 Contrast

Run a token audit and a rendered-DOM audit:

- Token audit: parse the CSS variables and compute every foreground/background
  pair used by the component library. Fail text below 4.5:1, large text below
  3:1, and UI/focus below 3:1
  ([WCAG 2.2 contrast](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html)).
- Rendered audit: Playwright + axe-core on the real pages
  ([playwright.dev/docs/accessibility-testing](https://playwright.dev/docs/accessibility-testing),
  [deque.com/axe](https://www.deque.com/axe/)); check computed colors, not only
  tokens.
- Check focus rings against both the control fill and the page background. A ring
  that passes on canvas but disappears on an accent button is a failure.
- Check disabled text separately; disabled is exempt from WCAG but should still be
  readable enough to understand why.

The measured ratios in §3 are the baseline; the build should fail if a token edit
drops below them.

### 10.3 Color-vision check

Use Chrome DevTools' vision-deficiency emulation
([developer.chrome.com/docs/devtools/rendering/apply-effects](https://developer.chrome.com/docs/devtools/rendering/apply-effects))
or the Machado matrices
([inf.ufrgs.br/~oliveira/.../CVD_Simulation.html](https://www.inf.ufrgs.br/~oliveira/pubs_files/CVD_Simulation/CVD_Simulation.html))
to render protanopia, deuteranopia, tritanopia, and achromatopsia screenshots of:

- the Safety Mode chip in all three states;
- a destructive confirm sheet;
- a scope chip in/out/local;
- an evidence row with E0–E4;
- a table with severity and confidence columns.

Pass condition: every state is still identifiable from the word and shape alone.
If a screenshot is ambiguous in grayscale, it fails.

### 10.4 200% zoom

At 200% on 1920×1080 the CSS viewport is 960×540. Test:

- no clipped primary actions;
- sidebar becomes an overlay and closes on navigation;
- detail sheet becomes full-screen with a back button;
- tables scroll horizontally with a sticky first column and header;
- terminal remains usable at 80×24;
- type is in `rem`, so zoom scales it; hairlines stay 1px;
- focus order follows the visual order.

At 1366×768, 200% gives 683×384; this is outside the supported workbench width.
The app should show a compact "window too small" panel that fits the current
viewport (a centered 320px message, not a 960px layout), with the minimum size and
a "Reset zoom" action. That is a deliberate product boundary, not a WCAG failure
for a desktop app.

### 10.5 Reduced motion

Set `prefers-reduced-motion: reduce` in Playwright
([MDN](https://developer.mozilla.org/en-US/docs/Web/CSS/@media/prefers-reduced-motion))
and capture:

- sheet open/close (no transform, instant or 1ms);
- live capture (no pulse, static "Live" label);
- progress (static bar with a value and "Running");
- skeleton (no shimmer);
- route change (no slide).

The screenshot should still communicate state. If removing motion removes the
feedback, the feedback was in the wrong channel.

### 10.6 Visual regression

- Playwright `toHaveScreenshot` with per-theme baselines
  ([playwright.dev/docs/test-snapshots](https://playwright.dev/docs/test-snapshots)).
- Deterministic fixtures: fixed clock, mocked tool output, no random ports, no
  live network.
- Disable animations with `data-motion="off"`; hide the caret; mask timestamps,
  hashes, PIDs, and hostnames that vary.
- `maxDiffPixelRatio: 0.001`; review every diff, do not auto-accept.
- Linux-only baselines for the Tauri/WebKitGTK target; do not compare against
  macOS/Windows font rendering.
- Screenshot the real Tauri window on Omarchy with `hyprshot -m window`
  ([github.com/Gustash/Hyprshot](https://github.com/Gustash/Hyprshot)) or `grim`
  ([github.com/emersion/grim](https://github.com/emersion/grim)); include it in the
  PR proof, per AGENTS rule 7.

### 10.7 Definition of done for a visual change

- A screenshot at 1920×1080 and 1366×768, dark and light.
- A keyboard-only pass with visible focus on every interactive element.
- A contrast report for new or changed token pairs.
- A color-vision screenshot for any new semantic state.
- A reduced-motion screenshot for any new motion.
- No horizontal scroll outside data tables at 960×540.
- No copied assets; licenses updated if a font or icon was added.
- The design token sheet updated; no one-off hex values in components.

---

## Appendix A: key contrast measurements

Computed with the WCAG 2.x relative-luminance formula. These are the pairs that
matter most; the full token table is in §3.

| Pair | Dark | Light | Threshold |
|---|---|---|---|
| text / canvas | 15.56 | 15.72 | 4.5 |
| text-secondary / canvas | 8.55 | 7.13 | 4.5 |
| text-muted / surface | 5.61 | 5.68 | 4.5 |
| accent / canvas | 7.59 | 5.93 | 4.5 |
| on-accent / accent | 7.42 | 6.57 | 4.5 |
| focus / canvas | 9.99 | 4.89 | 3.0 |
| border-control / surface | 3.27 | 3.76 | 3.0 |
| safe / canvas | 9.13 | 5.18 | 4.5 |
| warn / canvas | 10.21 | 6.19 | 4.5 |
| danger / canvas | 6.84 | 6.80 | 4.5 |
| lab / canvas | 8.33 | 6.21 | 4.5 |

The tightest muted pair is light `text-muted` on canvas at 5.22:1; dark
`text-muted` on surface is 5.61:1. Do not lighten the surface without rechecking
both. The light theme's `focus` is 4.89:1 on canvas; the
2px offset keeps the ring off the control fill, so it stays visible on accent and
danger buttons. Verify the gap color as well as the ring.

## Appendix B: M0/M1 visual deliverables

| Day | Deliverable | Proof |
|---|---|---|
| 1 | Token sheet, dark/light/HC | `/design` screenshot, contrast report |
| 2 | Shell, rail, sidebar, status bar | 1920 and 1366 screenshots |
| 3 | Safety Mode, audit line, destructive top rule | three-state screenshots, keyboard pass |
| 4 | Doctor table, Terms gate | empty/error/loading states, 200% zoom |
| 5 | Command palette | keyboard-only recording, gated result |
| 6 | Terminal | resize, exit, root badge, reduced motion |
| 7 | Nmap | run/cancel, scope line, results table |
| 8 | Dashboard | real data, no placeholder charts |

The slice ends with one screenshot of the real Tauri window on Omarchy and a
`/design` sheet that a new contributor can use without reading this report.
