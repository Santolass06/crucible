# Crucible UI/UX Patterns

Research report for a keyboard-first, dense, accessible Linux security workbench.

Date: 2026-12-14. Scope: Tauri 2 + React 19 desktop UI, 1920×1080 and smaller, no VNC, no mobile. This report changes no code and starts no service. It describes patterns, not copied screens or proprietary copy. Product labels proposed here are original; tool names are references, not assets.

The UI problem is not "show every tool". It is: **make risk, scope, evidence, and runtime state legible while a keyboard user moves at terminal speed.** Crucible has four surfaces with different trust models — normal toolkit/CVE pack under Safety Mode, disposable local lab, lab authoring/sharing, and raw Metasploit — and the UI must never blur them.

The recommendations below draw on the existing plan (`plan/architecture.md`, `plan/destructive-mode.md`, `plan/lab-catalog.md`, `plan/features.md`) and on public documentation from desktop tools, learning platforms, design systems, WCAG 2.2, and terminal implementations. Patterns are adapted, not copied.

**Contents:** [Design stance](#design-stance) · [1. Patterns](#1-fifteen-patterns-to-adopt) · [2. Anti-patterns](#2-anti-patterns-to-avoid) · [3. Information architecture](#3-proposed-information-architecture) · [4. Components](#4-component-inventory) · [5. Keyboard](#5-keyboard-model) · [6. Visual semantics](#6-visual-semantics) · [7. Accessibility](#7-accessibility-checklist-for-wcag-22-aa) · [8. Testing](#8-testing-plan) · [9. First slice](#9-recommended-first-ui-slice-for-m0m1) · [10. Sources](#10-source-notes)

**Bottom line.** Adopt 15 patterns built around a persistent safety frame, structural scope, a command palette, a dense inspector-backed table, verifiable evidence, and a terminal that owns its keys. Avoid 10 anti-patterns, especially per-action consent, color-only status, ambiguous "safe", and terminal key theft. The IA is five destinations plus project context, not a 21-item drawer. The keyboard contract reserves `Ctrl+Shift+P`, `F6`, and `` Ctrl+` `` everywhere; the terminal owns the rest of the `Ctrl` and unmodified keys. The first slice is shell + drawer + dashboard + terminal + Nmap + safety badge + palette, with proof on a real Hyprland window.

---

## Design stance

1. **The mode is part of the frame, not a dialog.** A global safety state that is only visible in Settings is a state the user will forget. Persistent chrome is cheaper than per-action consent and safer than a hidden toggle. ([GNOME HIG: Banners](https://developer.gnome.org/hig/patterns/feedback/banners.html))
2. **Consent once, guard structurally.** Terms are accepted once; Safety Mode is global; scope is a project property; destructive variants are filtered. Do not ask "are you sure?" per target. ([Nielsen: confirmation dialogs are overused](https://www.nngroup.com/articles/confirmation-dialog/))
3. **Dense is not small.** Density is information per screen at 13–14 px with 28–32 px rows, not 9 px text in a monospace wall. ([GNOME HIG: Typography](https://developer.gnome.org/hig/guidelines/typography.html))
4. **Keyboard-first means every action has a key path and every focus move is visible.** The pointer is an optional second input. ([GNOME HIG: Keyboard](https://developer.gnome.org/hig/guidelines/keyboard.html))
5. **Evidence is an object.** A result without a command, timestamp, hash, and custody record is a claim, not proof. ([NIST: chain of custody](https://csrc.nist.gov/glossary/term/chain_of_custody))
6. **The terminal is a peer surface, not an embedded toy.** It owns its keys, its selection, its scrollback, and its focus. ([xterm.js: ITerminalOptions](https://xtermjs.org/docs/api/terminal/interfaces/iterminaloptions/))
7. **One next step beats a dashboard of everything.** Show what to do now; keep the full catalog one level away. ([pwn.college](https://pwn.college/), [HTB Academy paths](https://academy.hackthebox.com/catalogue/paths))

---

## 1. Fifteen patterns to adopt

### P1. Put Safety Mode in the frame, not in a dialog

**Problem.** A global mode that lives only in Settings is invisible during the run that matters. Labels like "Safe" are ambiguous: they can mean the mode, the result, or the absence of findings.

**Pattern.** Three persistent pieces of chrome:

- A top-bar badge: `Normal app · Read-only`, `Normal app · Lab`, or `Normal app · Destructive`.
- A matching status-bar chip, always present.
- In Destructive mode, a non-dismissible banner with a diagonal hatch, warning icon, and one sentence: "Normal-app CVE checks can affect availability. The lab and msfconsole are separate."
- Clicking the badge opens a popover that states what the mode gates ("Crucible-authored CVE checks against real devices"), what it does **not** gate (local lab, raw `msfconsole`, user MSF modules), the audit link, and the mode switch.
- The display label for `safe` is **Read-only**, not "Safe". The schema stays `safe|intrusive|destructive`; the UI avoids the overloaded word. If the existing spec requires `LAB` and `DESTRUCTIVE`, keep them and change only `SAFE` to `READ-ONLY`.
- Default installation starts in Read-only (the `safe` enum, i.e. the off position for intrusive/destructive content); Lab and Destructive require a deliberate switch. Switching down is immediate and cancels normal-app jobs above the new mode. Switching up is one deliberate dialog; there is no per-run consent. Running a variant never opens a modal: the warning is inline and the mode badge remains visible.

**Where it applies.** Every route. The CVE Pack is where the gate is most visible; the badge is global and the popover explains exactly what it does and does not gate. Nmap, Nuclei, WiFi, BLE, and MSF show the badge for orientation but keep their own scope/target rules.

**Accessibility.** The badge is a `<button>` whose accessible name is the full phrase, not the visible short label. The popover is a non-modal dialog or popover with focus return. The destructive banner is a persistent `role="status"` on appearance only; do not re-announce it on every route. Icon, text, and hatch pattern carry the meaning; color is redundant. ([WCAG 1.4.1 Use of Color](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color.html), [WCAG 4.1.3 Status Messages](https://www.w3.org/WAI/WCAG22/Understanding/status-messages.html))

**Test.** A pure `modeChrome(mode)` mapping test; Playwright sets each mode and asserts the badge text/icon on every route; axe on the popover and banner; grayscale screenshot; a switch-down test asserts the mocked job receives cancel and the toast says what was cancelled; a copy test asserts the phrase "normal app" appears and "safe for everything" never does.

---

### P2. Filter unavailable content; explain the absence

**Problem.** Disabled or locked rows create a "why can't I click this?" loop and leak the existence of destructive variants. Hiding entries without explanation creates a different dead end.

**Pattern.** A pure filter returns only variants valid for the current mode. Hidden entries are **absent**, not disabled. A footer on the list says: "12 entries hidden by Safety Mode — Read-only · Change mode". Search, the command palette, and direct URLs all use the same filter. A direct URL to a hidden entry shows an explanatory empty state ("This entry has no Read-only variant. It is hidden in Read-only mode.") with a mode link, not a locked page.

**Where it applies.** CVE Pack list, CVE entry page, palette results, global search. The lab catalog is separate and never filtered by Safety Mode.

**Accessibility.** Absence is not a status message by itself. After a mode change, announce the count once via `role="status"`. The "why is this missing?" control is a real button, not a hover tooltip. Do not use `aria-disabled` for entries that are not rendered. ([WCAG 4.1.3](https://www.w3.org/WAI/WCAG22/Understanding/status-messages.html), [WCAG 1.4.13 Content on Hover or Focus](https://www.w3.org/WAI/WCAG22/Understanding/content-on-hover-or-focus.html))

**Test.** Unit table for all three modes (entry with safe only, intrusive only, destructive only, all variants); UI test asserts absent, not disabled; direct-URL test; screen-reader announcement count; axe.

---

### P3. Gate target scope at the point of entry

**Problem.** The highest-cost mistake in a security tool is the wrong target. Per-action consent is explicitly out; scope must be structural.

**Pattern.** A project owns a scope object: CIDRs, hostnames, ports, exclusions, and a free-text authorization note. Every run form shows a scope chip (`Scope: 10.10.0.0/24 · 2 exclusions`). Typing an out-of-scope target produces an inline error before any IPC call: "192.0.2.10 is outside this project's scope. Edit scope in Project → Scope." The run button is disabled with an explanation, not a silent failure. Editing scope is an audited action. `Scratch` has no saved scope and starts from explicit targets (a single host, a user-entered CIDR, or `127.0.0.1` for the Nmap quick start), never an inferred subnet.

**Where it applies.** Nmap, Nuclei, Arsenal, Hydra, Cameradar, CVE checks, local network discovery, lab target guard. WiFi deauth requires an explicit BSSID/client; BLE work is limited to one named device per `LabSession`.

**Accessibility.** The error is `role="alert"` and is also linked with `aria-describedby` to the target field. Focus moves to the error summary or the field. The scope chip has an accessible name that includes the full scope. Status is not color-only: icon + text. No drag-only scope editing. ([WCAG 3.3.1 Error Identification](https://www.w3.org/WAI/WCAG22/Understanding/error-identification.html), [WCAG 3.3.3 Error Suggestion](https://www.w3.org/WAI/WCAG22/Understanding/error-suggestion.html))

**Test.** Unit `validateTarget(scope, target)` for IPv4, IPv6, CIDR, hostname, port, exclusion, and `localhost`; Playwright enters an out-of-scope target, asserts the error and that the mocked IPC command was never invoked; audit event written; keyboard-only path; axe. The pattern mirrors Burp's scope goal: avoid accidentally attacking endpoints you do not have permission to test. ([Burp Suite: Scope](https://portswigger.net/burp/documentation/desktop/tools/target/scope), [NIST SP 800-115](https://doi.org/10.6028/NIST.SP.800-115))

---

### P4. One command palette for verbs and nouns, with terminal-safe keys

**Problem.** Twenty-one pages plus tools is too much for a menu tree. Keyboard users need one entry point, but `Ctrl+K` is "kill to end of line" in readline and must not be stolen from a focused terminal.

**Pattern.** A single palette:

- `Ctrl+Shift+P` opens it **everywhere**, including the terminal. This matches VS Code and avoids readline conflicts.
- `Ctrl+K` is an alias **only when focus is outside a terminal or editable field**. In the terminal it goes to the shell.
- Modes are explicit prefixes: `>` commands, `/` pages, `@` targets, `#` projects, `?` help. With no prefix, results are grouped: Recent, Commands, Pages, Projects, Targets, Findings, Labs, Help.
- The input shows a scope chip (`Project: Acme` / `All projects`) and a toggle. Recent commands and pinned commands come first.
- Footer hints: `↑↓ navigate · Enter open · Shift+Enter open in inspector · Esc close`.
- Safety-aware commands are **staged, never executed**: "Run destructive variant" routes to the entry with the variant selected and the warning visible; it does not run from the palette. Unavailable commands are absent, with a footer note and mode link.

**Where it applies.** Global; also the visible "Search or run a command" button in the top bar.

**Accessibility.** The palette is a modal dialog with focus trapped while open. Implement the APG editable combobox: `role="combobox"`, `aria-expanded`, `aria-controls`, `aria-activedescendant`, `aria-autocomplete="list"`. Keep DOM focus on the input. Announce the result count and the selected option; do not announce every keystroke. Escape closes and returns focus. The result list is a listbox, not a grid. ([APG: Combobox](https://www.w3.org/WAI/ARIA/apg/patterns/combobox/))

**Test.** Open from a table, from a dialog, and from the terminal with `Ctrl+Shift+P`; assert `Ctrl+K` in the terminal writes `\x0b`/kill-line behavior and does **not** open the palette; arrow/Enter/Escape; axe; destructive command does not execute; focus returns to the invoker. ([VS Code: Command Palette](https://code.visualstudio.com/docs/editing/getting-started/userinterface#_command-palette), [Burp: Command palette](https://portswigger.net/burp/documentation/desktop/tools/command-palette), [Obsidian: Command palette](https://obsidian.md/help/plugins/command-palette))

---

### P5. Two-level navigation: five destinations, then a contextual list

**Problem.** A flat 21-page drawer is a scroll bar, not a mental model. A single deep tree is worse. KDE's HIG is blunt: with five or fewer destinations use a navigation bar; otherwise use a global drawer. ([KDE HIG: Layout and navigation](https://develop.kde.org/hig/layout_and_nav))

**Pattern.** A permanent rail with five destinations:

1. **Home** — dashboard, doctor, recent activity.
2. **Project** — overview, targets, runs, findings, evidence, reports, lab sessions.
3. **Toolkit** — network, wireless, exploit, credentials, terminal.
4. **Lab** — catalog, paths, sessions, authoring, review.
5. **System** — toolchain, doctor, logs, settings, about.

A secondary sidebar shows the current destination's list. The top bar carries the project switcher and breadcrumb. `Ctrl+1…5` jumps between destinations. The Home page shows exactly one "next step" card plus recent activity; it does not try to show all 28 labs.

**Where it applies.** App shell, every route. This follows the familiarity/platform-conventions principle in Apple's HIG: use the navigation and keyboard behavior people already know rather than inventing a new one. ([Apple HIG: Design principles](https://developer.apple.com/design/human-interface-guidelines/design-principles)) Kali's category-grouped tool index and Parrot's launcher are useful as discovery layers because they stay close to the real binary, not because they wrap every tool in a wizard; Crucible's Toolkit should do the same. ([Kali: Tools](https://www.kali.org/tools/), [Parrot: Documentation](https://parrotsec.org/docs/))

**Accessibility.** Two navigation landmarks with distinct labels ("Primary", "Project sections" / "Toolkit sections"). `aria-current="page"` on the active item. Roving tabindex and arrow keys inside each nav list. On route change, update `document.title` and move focus to the `<h1 tabindex="-1">`. Keep the rail expanded at desktop widths; collapse to 56 px icons below 1280 px; never a modal drawer at 1920 px. ([VS Code: User interface](https://code.visualstudio.com/docs/editing/getting-started/userinterface), [GNOME HIG: Sidebars](https://developer.gnome.org/hig/patterns/nav/sidebars.html))

**Test.** `Ctrl+1…5` changes route and focus; two landmarks exposed; axe; 1366×768 screenshot with labels; 1100×700 with the icon rail; skip-link test; heading order.

---

### P6. Master–detail with a resizable inspector, not a modal per row

**Problem.** A table row has more detail than fits in a cell. Opening a modal loses the table context and the keyboard position. A new page forces a back-and-forth.

**Pattern.** A right inspector, 380 px default (320–560 px), opens from a row with Enter. Its state is in the URL (`?inspect=run_01J…`), so reload and back/forward work. It has a title, a close button, and at most three tabs (Overview, Evidence, Raw). On wide screens it is a complementary region; at 1280 px and below it becomes an overlay sheet with a scrim and a focus trap; at 1024 px and below it is full-width. Escape closes it and returns focus to the invoking row. There is never a drawer inside a drawer.

**Where it applies.** Hosts, ports, findings, CVE entries, runs, evidence, lab sessions, audit events, logs. Ghidra's CodeBrowser is the heavyweight version of the same idea: listing, decompiler, references, and navigation history stay in one workspace instead of opening a dialog per function. ([Ghidra: Getting Started](https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md))

**Accessibility.** Wide: `<aside role="complementary" aria-labelledby="inspector-title">`, no focus trap, Escape still closes if focus is inside. Narrow: `role="dialog" aria-modal="true"` with a labelled title, focus trap, Escape, and focus return. The resize handle is `role="separator"` with `aria-orientation="vertical"`, `aria-valuenow/min/max`, arrow keys, Home/End reset, and a double-click reset. ([APG: Dialog](https://www.w3.org/WAI/ARIA/apg/patterns/dialog-modal/), [WCAG 2.5.7 Dragging Movements](https://www.w3.org/WAI/WCAG22/Understanding/dragging-movements.html))

**Test.** Open with Enter; URL updates; Escape returns focus; keyboard resize changes width and is announced; 1280 px overlay traps focus and closes; axe in both modes; back/forward restores. ([Wireshark: main window panes](https://www.wireshark.org/docs/wsug_html_chunked/ChUseMainWindowSection.html), [Docker Desktop: container inspect tabs](https://docs.docker.com/desktop/use-desktop/container/))

---

### P7. A dense data table that is bounded, sortable, and keyboard-navigable

**Problem.** Security work is mostly tables: hosts, ports, findings, runs, evidence, audit events. An unbounded table with 10,000 DOM rows and no keyboard model is both slow and unusable.

**Pattern.**

- Use a native `<table>` for read-only data and row-as-link lists. Use the APG **grid** only when cells are interactive and you need arrow-key navigation.
- Row heights: 28 px compact, 32 px default, 40 px comfortable; header matches; sticky header and first column.
- Virtualize above ~200 rows; keep the focused row mounted; expose `aria-rowcount` and `aria-rowindex`.
- Column chooser, saved views, sort indicators, `aria-sort`, and a "Reset columns" action.
- Selection: checkbox column with per-row names; header checkbox with indeterminate state; bulk action bar appears above the table and announces the count.
- Inline actions: at most two; more go in an overflow menu that is visible on hover **and focus**.
- Loading uses skeleton rows, not a spinner that collapses the layout.

**Where it applies.** Nmap hosts/ports, Nuclei findings, CVE entries, targets, evidence, audit, lab catalog. Graph and map views are not exempt: pair a BloodHound-style graph or a GeoMac map with a table/list of the same entities and a detail panel; do not make the canvas the only access path. ([BloodHound documentation](https://bloodhound.readthedocs.io/en/latest/))

**Accessibility.** One tab stop for a grid; arrow keys move cells; Home/End row; Ctrl+Home/End grid; PageUp/Down; Enter opens; Space selects; Shift+Space selects row; Ctrl+A selects all; `/` focuses the filter. Never make each cell a tab stop. Row actions have accessible names including the row identity. ([APG: Grid](https://www.w3.org/WAI/ARIA/apg/patterns/grid/), [APG: Table](https://www.w3.org/WAI/ARIA/apg/patterns/table/), [Carbon: Data table](https://carbondesignsystem.com/components/data-table/usage/))

**Test.** 10,000-row fixture scrolls without dropping focus; sort by keyboard; `aria-sort`; axe; screen reader row/cell counts; column chooser keyboard; no horizontal page scroll (table wrapper only).

---

### P8. Filter bars show counts, active facets, and a way out of zero results

**Problem.** Filters scattered across toolbars make users forget what is applied. A zero-result table with no explanation is a dead end.

**Pattern.** A filter bar above every list: search field, facet chips (mode, severity, confidence, status, date, project scope), a result count (`24 of 312`), "Clear all", and saved views. Filters are in the URL. On narrow widths the bar collapses to a `Filters (3)` button that opens a sheet, but the active count stays visible. Zero results shows: `No findings match “smb” in Acme.` with `Clear filters`, `Search all projects`, and the active chips. Result counts update through a polite status, debounced.

**Where it applies.** All list pages, search results, evidence, audit, lab catalog.

**Accessibility.** Every input has a visible label; chips are buttons with `aria-label="Remove filter: Severity High"`; the count is `role="status"`; focus stays in the search field while typing. Do not move focus when results update. ([Carbon: Filtering](https://carbondesignsystem.com/patterns/filtering/), [GNOME HIG: Search](https://developer.gnome.org/hig/patterns/nav/search.html))

**Test.** Facet counts; zero-result recovery; back/forward restores filters; `/` focuses search; axe; screen reader hears the count once per debounce, not per character.

---

### P9. Separate result, confidence, severity, and mode into distinct badges

**Problem.** One badge cannot say "vulnerable, confirmed, critical, destructive variant". Merging the axes produces a red blob that means different things in different rows. Color-only badges fail for color-vision deficiency and in grayscale.

**Pattern.** Four axes, four badges:

- **Result**: Vulnerable / No vulnerability (confirmed) / Unknown / Error / Skipped.
- **Confidence**: Confirmed / Likely / Unknown.
- **Severity**: Critical 9.0–10.0 / High 7.0–8.9 / Medium 4.0–6.9 / Low 0.1–3.9 / None 0.0, with the score.
- **Mode**: Read-only / Lab / Destructive (only where a variant or run has one).
- **Evidence level**: Minimal / Standard / Full / Custom (separate chip).

Never render "Safe" alone. Use "No vulnerability (confirmed)" only when negative evidence exists; use "Unknown" for timeouts, WAFs, and version-only evidence. The word "Likely" must be visible, not only a half-filled dot.

**Where it applies.** CVE entries, findings, runs, evidence headers, lab cards, reports. Nessus uses Critical/High/Medium/Low/Info; OpenVAS uses Critical/High/Medium/Low/Log. Keep the CVSS bands and show the scanner's informational category beside them, not instead of confidence. ([Tenable: Nessus risk metrics](https://docs.tenable.com/nessus/10_10/Content/RiskMetrics.htm), [Greenbone: managing security information](https://docs.greenbone.net/GSM-Manual/gos-25.0/en/managing-secinfo.html))

**Accessibility.** Every badge has visible text; the accessible name includes the full phrase (`Severity: Critical, 9.8`). Icons and shape differ per axis. Contrast meets 4.5:1 for text and 3:1 for borders; do not use red/green as the only distinction. ([NVD: CVSS qualitative ratings](https://nvd.nist.gov/vuln-metrics/cvss), [FIRST: CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document), [WCAG 1.4.1](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color.html))

**Test.** Pure mapping tests for every status/confidence/severity; axe; grayscale and deuteranopia screenshots; screen-reader names; a copy test rejects the bare string "Safe" in result badges.

---

### P10. Make evidence a verifiable object with custody and redaction

**Problem.** "Proof" often means a screenshot or a log line someone can edit. Redaction is invisible until export; full evidence can leak secrets.

**Pattern.** An evidence card and viewer with:

- ID, captured at (UTC + local), source tool and version, target, argv, exit code, duration.
- SHA-256 of the artifact, a `Verify hash` action, and a manifest on export.
- Evidence level and redaction chip: `Evidence: Standard · Redacted`. The level is a global default with a per-run override; raising it shows the warning, lowering it is allowed, and both are audited.
- Custody events: collected, viewed, exported, verified, with actor and purpose.
- Preview (pretty/raw), copy, download, and "Open raw".
- Full evidence: a red warning, `Contains secrets · local file 0600 · not uploaded`; a `Reveal secrets` toggle; no HTML execution from target content.
- Redacted fields render as `[redacted]` with a lock icon; the original is not in the DOM, tooltip, or search index.

**Where it applies.** CVE results, Nuclei findings, Nmap XML/ports, handshake captures, BLE captures, lab review, reports.

**Accessibility.** Header uses a definition list or table with clear labels. The hash is a text input or code block with a copy button; verification status is `role="status"`, and a mismatch is `role="alert"`. The code viewer is keyboard-scrollable. The custody timeline is an ordered list. ([NIST: chain of custody](https://csrc.nist.gov/glossary/term/chain_of_custody), [NIST SP 800-86](https://doi.org/10.6028/NIST.SP.800-86), [OWASP: Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html))

**Test.** Hash match/mismatch; secret injection is absent from search results, snippets, and default export; full-evidence warning and 0600 fixture; axe; screen reader reads labels and hash; HTML evidence containing `<script>` is rendered as text and never executes.

---

### P11. A terminal pane that behaves like a terminal

**Problem.** A naive embedded terminal steals `Ctrl+C`, breaks copy/paste, traps focus, or closes a tab on Escape. Users then avoid it and lose the fastest surface in the app.

**Pattern.**

- xterm.js over a PTY, with tabs and optional split panes.
- Linux copy/paste: `Ctrl+Shift+C` / `Ctrl+Shift+V`; `Shift+Insert` paste; right-click context menu; no copy-on-select by default.
- Multi-line paste guard when bracketed paste is unavailable: show line count and a short preview; default focus on Cancel.
- Search: `Ctrl+Shift+F`, incremental highlight, Enter next / Shift+Enter previous, Escape closes and returns focus to the terminal.
- Shell integration via OSC 133/633: prompt marks, command status, cwd, jump to previous/next command (`Ctrl+Up/Down`), copy command output.
- Links: only `http(s)`; confirm before opening; never auto-open; a custom `linkHandler` validates the scheme.
- Closing a tab with a running child asks once: "A process is running in this tab. Close and end the process?" It does not kill silently.
- Screen-reader mode is an explicit setting with a status-bar indicator; an accessible output view exposes the buffer as text.
- `minimumContrastRatio: 4.5`; scrollback cap; debounced resize; focus ring around the pane.

**Where it applies.** Terminal, raw `msfconsole`, lab target shell. Nmap/Nuclei output is a log viewer, not a terminal. For MSF, mirror only explicit user choices (preset, module path, session label) in a context strip above the console; do not parse or filter the console, because the prompt is the source of truth and the plan exposes the framework as-is. ([Metasploit: running modules](https://docs.metasploit.com/docs/using-metasploit/basics/using-metasploit.html))

**Accessibility.** The wrapper has a label (`Terminal: build shell`). xterm's `screenReaderMode` exposes the accessibility tree; do not rely on the canvas. Announce command completion, not every line. `Escape` in the terminal always goes to the PTY. ([xterm.js: ITerminalOptions](https://xtermjs.org/docs/api/terminal/interfaces/iterminaloptions/), [VS Code: Terminal basics](https://code.visualstudio.com/docs/terminal/basics), [VS Code: Shell integration](https://code.visualstudio.com/docs/terminal/shell-integration))

**Test.** `echo` round trip; resize changes cols/rows; `Ctrl+C` sends SIGINT; `Ctrl+Shift+C/V` copy/paste; `Ctrl+K` reaches the shell; multi-line paste guard; search; tab cycle; close-with-running-process confirm; screen-reader tree; focus ring; shell integration fallback when OSC is absent.

---

### P12. Job progress is a state machine, not a spinner

**Problem.** A spinner with no elapsed time, no cancel, and no output link is indistinguishable from a hung process. A fake percentage is worse than an indeterminate bar.

**Pattern.** Every long-running action is a `Job` with `queued → starting → running → cancelling → succeeded | failed | cancelled | timed_out`. Show: state pill, elapsed time, target/tool, cancel, "View output", and a link to the job in the global job center. Use a determinate bar only when the tool reports real progress; otherwise use an indeterminate bar and elapsed time. A completion toast links to the job; a failure leaves a persistent inline error, not a toast that disappears.

**Where it applies.** Nmap, Nuclei, Hydra, hashcat, MSF, lab start/stop/reset, CVE checks.

**Accessibility.** `<progress>` with a label and `aria-valuetext`; announce state changes once; do not announce elapsed seconds every tick. Cancel is a real button with an accessible name including the job. Focus is not moved on completion unless the user asked to follow the job. ([WCAG 4.1.3](https://www.w3.org/WAI/WCAG22/Understanding/status-messages.html), [Nielsen: Visibility of system status](https://www.nngroup.com/articles/ten-usability-heuristics/))

**Test.** Fake runner lifecycle; cancel; route change and return; exit event drives terminal state; no percentage when unknown; status announcement count; axe.

---

### P13. A typed timeline for runs, activity, and audit

**Problem.** Raw logs are walls of text with no correlation. Audit logs need to be trustworthy and filterable, not a debug dump.

**Pattern.** One event schema, three views: project activity, run timeline, audit log. Events have `ts`, actor, type, severity, summary, detail, links to job/evidence/target. Group by day with sticky date headers; filter by type and actor; "Jump to evidence"; a live tail with Pause and "Jump to latest". The audit view is append-only and metadata-only for Safety Mode changes (timestamp, previous/new mode, user, cancelled job IDs and tool names; no targets or output). Export JSONL with redaction.

**Where it applies.** Dashboard, project overview, run detail, lab transcript, Logs page, safety audit.

**Accessibility.** Use `<ol>` and `<time datetime>`; virtualize with `aria-posinset`/`aria-setsize`; do not put rapid job output in a live region. The live tail is `role="log"` with `aria-live="off"` for output; state changes get a polite status. ([OWASP: Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html), [VS Code: Timeline view](https://code.visualstudio.com/docs/editing/getting-started/userinterface#_timeline-view))

**Test.** 1,000-event fixture; filter; jump to evidence; pause/resume; audit redaction; screen-reader list; axe.

---

### P14. A concept-first lab path with one next step

**Problem.** A catalog of 28 labs across 10 tracks is a menu, not a curriculum. Learners stall at "what now?"; progress is vague.

**Pattern.** Paths are ordered lists of concept labs with prerequisites, tier, time, and a one-sentence "why this lab". The path header shows `3 of 8 complete`, estimated time, and a single **Resume** action. Each step has Done / Current / Next / Locked + reason. Incompatible labs (wrong arch, insufficient RAM, missing runtime) are hidden, not shown broken. A completed session offers Review and Replay, with a new run id. No streaks, points, or leaderboards.

Inside a lab, lead with the objective and success condition, then a collapsed `Hint` and `Solution` disclosure, then the environment/action. Do not pre-open the solution; the learner should be able to read the goal without being handed the answer. ([PortSwigger: lab page pattern](https://portswigger.net/web-security/sql-injection/lab-retrieve-hidden-data))

Offer role/track entry points and a short "where do I start?" quiz, as LetsDefend does, but let the learner ignore the result and browse the catalog; a recommendation is not a gate. ([LetsDefend](https://letsdefend.io/))

**Where it applies.** Lab catalog, Paths, Lab session, Dashboard "next step".

**Accessibility.** Ordered list; `aria-current="step"`; completed state has a check **and** text; locked state explains the prerequisite; progress uses text plus a native `<progress>`; keyboard links only; no drag reordering. ([pwn.college: ordered dojos and belts](https://pwn.college/), [HTB Academy: paths with modules/sections](https://academy.hackthebox.com/catalogue/paths), [TryHackMe: paths with difficulty](https://tryhackme.com/))

**Test.** Prerequisite gating; resume; hide incompatible; progress text; `aria-current`; keyboard; axe; screen reader.

---

### P15. A read-only review surface that removes actions instead of disabling them

**Problem.** A teaching review bundle that looks like a live lab invites clicks, leaks controls, and can leak secrets. Disabled buttons are still focusable noise.

**Pattern.** A separate read-only surface with a neutral banner: `Teaching review · read-only`. It shows the transcript, commands, exploit source, vulnerable/patched diff, detection notes, screenshots, and expected result. It has **no** Run, Reset, Stop, or terminal. Actions are absent, not disabled. The bundle is static HTML + JSON, no executable lab content, redaction by default; export/print are the only actions. Links are explicit and external links are marked.

**Where it applies.** Project → Export → Review; completed lab session → Review.

**Accessibility.** Static semantic HTML: one `h1`, ordered headings, tables with captions, `<pre><code>` with labels, no JS dependency. Meets AA in both themes; print stylesheet; `lang` set. ([Carbon: Read-only states](https://carbondesignsystem.com/patterns/read-only-states/), [GNOME HIG: Banners](https://developer.gnome.org/hig/patterns/feedback/banners.html))

**Test.** Assert no Run/Reset/Stop/terminal controls; no executable lab content; redaction fixture; axe; screen reader; link check; print snapshot.

---

## 2. Anti-patterns to avoid

### A1. Modal fatigue and per-action consent

Every "are you sure?" trains the user to press Enter. Per-target consent is explicitly out of scope in Crucible and would contradict the global mode. **Do instead:** accept terms once, set the global mode, validate scope structurally, and reserve dialogs for irreversible local data loss or a global escalation. Confirmation text must name the object and the consequence, not ask "Are you sure?". ([NN/g: Confirmation dialogs](https://www.nngroup.com/articles/confirmation-dialog/), [GNOME HIG: Dialogs](https://developer.gnome.org/hig/patterns/feedback/dialogs.html))

### A2. Visual-only status and hidden affordances

A red/green dot with no label fails in grayscale, for deuteranopia, and for screen readers. A tooltip is not a home for essential detail, and an icon-only button with no accessible name is invisible to assistive technology. **Do instead:** icon + text + shape/pattern for status; text in the accessible name; visible labels for primary actions; `aria-label` plus a tooltip for icon buttons; focusable, pinnable detail instead of hover-only. Contrast ≥4.5:1 for text and ≥3:1 for UI; test grayscale. ([WCAG 1.4.1](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color.html), [WCAG 1.4.13](https://www.w3.org/WAI/WCAG22/Understanding/content-on-hover-or-focus.html), [WCAG 2.5.3](https://www.w3.org/WAI/WCAG22/Understanding/label-in-name.html))

### A3. Ambiguous "safe"

"Safe" as a mode, a result, and a confidence is three different claims. Version-only evidence marked "safe" is a false negative. **Do instead:** mode = Read-only; result = No vulnerability (confirmed) only with negative evidence; version-only = Likely; timeout/WAF = Unknown. Put the definitions in a help popover and a copy test. ([Plan: CVE result semantics](../plan/architecture.md), [WCAG 3.3.2 Labels or Instructions](https://www.w3.org/WAI/WCAG22/Understanding/labels-or-instructions.html))

### A4. Tiny monospace walls

8–10 px monospace with no wrap, search, or virtualization is not "dense"; it is unreadable at 1366×768 and impossible at 200% zoom. **Do instead:** 12.5–13 px mono, 1.35 line-height, search, wrap toggle, horizontal scroll inside the code block, line numbers `aria-hidden`, and a copy button. ([GNOME HIG: Typography](https://developer.gnome.org/hig/guidelines/typography.html))

### A5. Unbounded tables and logs

10,000 DOM rows, no sticky header, no column controls, no empty state. **Do instead:** virtualize, cap scrollback, sticky header, saved views, column chooser, zero-result recovery, and a visible row count. ([Carbon: Data table](https://carbondesignsystem.com/components/data-table/usage/))

### A6. Hiding destructive actions, or hiding why they are hidden

Mystery-meat menus and silent filtering both erode trust. **Do instead:** show destructive variants with a clear mode badge and warning when the mode allows them; when the mode does not, omit the entry but show a count and a "Change mode" path. Never show a lock icon that implies a permission the user cannot get. ([Plan: destructive-mode.md](../plan/destructive-mode.md), [NN/g: Progressive disclosure](https://www.nngroup.com/articles/progressive-disclosure/))

### A7. Destructive default focus, Enter-to-destroy, and no undo

A red button focused by default plus a global Enter handler is a data-loss generator. **Do instead:** cancel first, no default on irreversible actions, specific verb labels ("Delete project", not "OK"), typed confirmation only for irreversible bulk loss, and undo/soft delete where possible. ([NN/g: Confirmation dialogs](https://www.nngroup.com/articles/confirmation-dialog/), [GNOME HIG: Dialogs](https://developer.gnome.org/hig/patterns/feedback/dialogs.html))

### A8. Toast-only errors and auto-dismissing actionable messages

A toast that disappears in five seconds is not an error surface. **Do instead:** inline, persistent errors with cause, fix, diagnostic ID, and retry; toasts only for transient success, undo, or "job finished — view". ([GNOME HIG: Toasts](https://developer.gnome.org/hig/patterns/feedback/toasts.html))

### A9. Terminal key theft, focus traps, and drag-only layouts

Stealing `Ctrl+C`, `Ctrl+K`, `Ctrl+W`, `Ctrl+R`, `Escape`, or `Tab` from a focused terminal breaks the tool. The same input trap appears in a split pane that can only be resized by dragging, or a map that can only be panned by dragging. **Do instead:** only `Ctrl+Shift+…` and explicitly reserved function keys; test in bash, zsh, vim, less, htop, tmux; let Escape go to the PTY; return focus deliberately; give every drag a keyboard and single-pointer alternative. ([xterm.js: attachCustomKeyEventHandler](https://xtermjs.org/docs/api/terminal/classes/terminal/#attachcustomkeyeventhandler), [VS Code: Terminal basics](https://code.visualstudio.com/docs/terminal/basics), [WCAG 2.5.7](https://www.w3.org/WAI/WCAG22/Understanding/dragging-movements.html))

### A10. Fake progress, stale "running", and silent cancellation

A percentage that never moves, a spinner after the process died, or a cancel that does nothing. **Do instead:** event-driven state, elapsed time, cancel with SIGINT then SIGKILL under one patience, explicit cancelled/failed/timed-out states, and a job center that survives route changes. ([Nielsen: Visibility of system status](https://www.nngroup.com/articles/ten-usability-heuristics/))

---

## 3. Proposed information architecture

### 3.1 Shell map

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ Top bar: [mark] [Project: Acme ▾] [scope chip] [breadcrumb]                   │
│          [Search or run a command  Ctrl+Shift+P] [Normal app · Read-only ▾]   │
│          [jobs 2] [help]                                                      │
├──────────┬───────────────────┬───────────────────────────────┬───────────────┤
│ Rail     │ Secondary sidebar │ Main page                     │ Inspector     │
│ Home     │ Project sections  │ Page header                   │ Title  [×]    │
│ Project  │ Overview          │ Filter bar                    │ Tabs          │
│ Toolkit  │ Targets           │ Table / content               │ Detail        │
│ Lab      │ Runs              │                               │ Evidence      │
│ System   │ Findings          │                               │               │
│          │ Evidence          │                               │               │
│          │ Reports           │                               │               │
├──────────┴───────────────────┴───────────────────────────────┴───────────────┤
│ Bottom panel: [Terminal] [Job output] [Logs]                         [×][⤢]  │
├──────────────────────────────────────────────────────────────────────────────┤
│ Status: internal wlo1 connected · attack adapter isolated · read-only        │
│         · evidence standard · jobs 2 · v0.1.0                                │
└──────────────────────────────────────────────────────────────────────────────┘
```

The rail and secondary sidebar are one navigation system, not two competing menus. The rail answers "where am I?"; the sidebar answers "what is in here?".

### 3.2 Top-level navigation

| Destination | Purpose | Secondary items | First key |
|---|---|---|---|
| **Home** | Orientation, health, next step | — (single dashboard) | `Ctrl+1` |
| **Project** | The engagement workspace | Overview, Targets, Runs, Findings, Evidence, Reports, Lab sessions, Search | `Ctrl+2` |
| **Toolkit** | Tools against real targets | CVE Pack, Network (Nmap, Local network, Nuclei), Wireless (WiFi, BLE, GeoMac), Exploit (Metasploit, Arsenal, SearchSploit, Hydra, Cameradar), Credentials (Handshakes, Hashcrack, Wordlists), Terminal | `Ctrl+3` |
| **Lab** | Disposable learning surface | Catalog, Paths, Sessions, Authoring, Review | `Ctrl+4` |
| **System** | The workbench itself | Toolchain, Doctor, Logs, Settings, About | `Ctrl+5` |

Why five: it fits KDE's "five or fewer destinations" guidance, keeps a desktop rail readable, and maps to Crucible's four surfaces plus system. The 21 page names from `plan/architecture.md` survive as secondary items, not top-level tabs. ([KDE HIG](https://develop.kde.org/hig/layout_and_nav), [VS Code: Activity Bar and Side Bar](https://code.visualstudio.com/docs/editing/getting-started/userinterface))

Project → Lab sessions and Lab → Sessions are two lenses on one store: the project view is filtered by project, the Lab view is global. The page header states which lens is active.

### 3.3 Project context

The project is the unit of scope, evidence, and redaction. The top bar always shows it.

- **Default:** `Scratch` (`/p/scratch`) — no saved scope; explicit targets (host or user-entered CIDR); ideal for the first Nmap run.
- **Project switcher:** current project, recent projects, "New project", "Manage projects". Changing project resets page filters but keeps global jobs running.
- **Scope chip:** `Scope: 10.10.0.0/24 · 2 exclusions`; click opens Project → Scope. Out-of-scope targets are blocked at entry (P3).
- **Project overview:** scope, targets, open findings, recent runs, evidence level, lab sessions, reports, and one next step.
- **Project search:** default project filter; a `Search all projects` toggle; results are grouped and show the evidence level/redaction.
- **Project deletion:** soft delete with a 30-day trash if possible; otherwise typed confirmation with the project name and evidence count. Never a bare "Are you sure?".

Routes:

```
/                             Home
/search                       Global search
/projects                     All projects / manage
/p/:project                   Project overview
/p/:project/search            Project-scoped search
/p/:project/targets
/p/:project/runs
/p/:project/runs/:runId
/p/:project/findings
/p/:project/evidence
/p/:project/reports
/p/:project/sessions
/toolkit/cve-pack
/toolkit/nmap
/toolkit/nuclei
/toolkit/local-network
/toolkit/wifi
/toolkit/ble
/toolkit/geomac
/toolkit/metasploit
/toolkit/arsenal
/toolkit/searchsploit
/toolkit/hydra
/toolkit/cameradar
/toolkit/handshakes
/toolkit/hashcrack
/toolkit/wordlists
/toolkit/terminal
/lab/catalog
/lab/paths/:pathId
/lab/sessions/:sessionId
/lab/authoring
/lab/review/:sessionId
/system/toolchain
/system/doctor
/system/logs
/system/settings
/system/about
```

`?inspect=<id>` opens the inspector; `?view=<savedView>` restores a table view; filters live in query params so back/forward and links work.

### 3.4 Global search and command palette

Two surfaces, one index:

| Surface | Job | Entry | Result shape |
|---|---|---|---|
| **Command palette** | Jump or act; verbs and nouns | `Ctrl+Shift+P` everywhere; `Ctrl+K` outside terminal/editable | Grouped, recent-first, keyboard-only, no full-text snippets |
| **Search page** | Retrieve and filter; full-text | `Ctrl+Shift+F` or palette `/search` | Facets, snippets, evidence level, "Search all" |

The palette is not a replacement for full search. Obsidian separates the command palette (verbs) from the quick switcher (notes) for exactly this reason; VS Code separates commands from search. ([Obsidian: Command palette](https://obsidian.md/help/plugins/command-palette), [Obsidian: Quick switcher](https://obsidian.md/help/plugins/quick-switcher), [VS Code: Command Palette](https://code.visualstudio.com/docs/editing/getting-started/userinterface#_command-palette))

Palette rules:

- Empty query: Recent (8), Pinned (user), then Commands, Pages.
- Typing: grouped results, max 5 per group, "Show all results" at the bottom.
- Prefixes: `>` commands, `/` pages, `@` targets, `#` projects, `?` help.
- Scope: current project by default; a chip toggles "All projects". Inside a project, full search defaults to project-scoped with a `Search all` toggle, matching the plan.
- No destructive execution from the palette. A command that changes mode, deletes local data, or runs a destructive variant opens the relevant page with the action staged. The palette marks it with the mode badge.
- Empty: `No matches in Acme.` + `Search all projects` + `Clear query`.
- Loading: `aria-busy`, a polite "Searching…", then "12 results". Cancel stale requests.
- Search is redaction-aware: never index or snippet full evidence unless that level is enabled; show `Evidence: Standard · Redacted`.

### 3.5 Page archetypes

| Archetype | Example | Anatomy |
|---|---|---|
| **Dashboard** | Home | Banner stack, "next step" card, health cards, recent activity, quick actions, job center |
| **List + inspector** | Targets, Findings, Evidence, Audit | Page header, filter bar, table, inspector, bulk bar |
| **Runner** | Nmap, Nuclei, Hydra | Form (target/scope, profile, flags, argv preview), run/cancel, live output, results table, history |
| **Detail** | CVE entry, Target, Run | Header with badges, tabs (Overview, Evidence, Notes, History), content, inspector optional |
| **Learning** | Lab catalog, Path | Path header/progress, ordered steps, lesson/lab pane, review/replay |
| **Console** | Terminal, MSF | Tabs, full-height terminal, status line, no page scroll |
| **Read-only** | Teaching review | Banner, transcript, diff, detection, no actions |
| **Settings** | Settings, Toolchain | Two-pane: section nav + form; searchable; save/cancel or instant-apply with undo |

Every page starts with one `h1`; sections use `h2`; cards use `h3`. No page starts with a wall of metrics.

### 3.6 Detail panes, drawers, and sheets

| Surface | Width / height | Use | Behavior |
|---|---|---|---|
| **Inspector** | 380 px (320–560) | Row detail, evidence preview, audit event | URL `?inspect=`; Escape closes; focus returns; wide = complementary, narrow = modal sheet |
| **Bottom panel** | 240 px (120–60vh) | Terminal, job output, logs | `Ctrl+J`; resizable; tabs; maximize; focus stays where invoked |
| **Navigation drawer / sheet** | 280 px; <900 px becomes a sheet | Primary/secondary nav on narrow windows | Non-modal when it displaces content; modal sheet under 900 px; focus trap; Escape; returns focus to the menu button |
| **Filter sheet** | <900 px | Facets on narrow windows | Modal; apply/clear; returns focus to `Filters` |
| **Confirm dialog** | 420–560 px | Irreversible local actions | APG modal; cancel first; no destructive default; return focus |
| **Palette** | 640 px, top-anchored | Commands/nouns | APG combobox; no nested modal |

Rules:

- At most one inspector and one bottom panel. No nested drawers.
- A sheet is a modal with a scrim and a focus trap; a drawer is non-modal when it displaces content. Do not blur the line.
- On 1920×1080 the inspector is persistent; on 1366×768 it overlays; on 1024×640 it is full-width.
- The bottom panel does not push the page below the fold at 768 px height; it overlays or collapses the content, and the page keeps its scroll position.

### 3.7 Responsive and zoom layout

| Width | Rail | Secondary | Inspector | Table |
|---|---|---|---|---|
| ≥1600 | 240 px labels | 220 px | 420 px persistent | All columns |
| 1280–1599 | 220 px labels | 200 px | 400 px overlay | Low-priority columns hidden |
| 1024–1279 | 56 px icons | Collapsible / dropdown | Overlay sheet | Column chooser; horizontal scroll in wrapper |
| 720–1023 | 56 px icons | Sheet | Full-width sheet | Card fallback for some lists; table still scrolls |
| <720 | Hidden | Sheet | Full-width | Single column; data tables scroll inside wrapper |

This is not mobile design. It is the same desktop app at 1366×768, a half-tiled window, or 200% zoom. WCAG 1.4.10 allows two-dimensional scrolling for data tables but not for headings, filters, or pagination; put the table in its own scroll container. ([WCAG 1.4.10 Reflow](https://www.w3.org/WAI/WCAG22/Understanding/reflow.html))

Set a minimum window of 1024×640, default 1440×900, remember size/position. At 200% zoom on 1280×720 the effective viewport is 640×360; the app must still reach every route, open the palette, and read a finding, even if a table scrolls in two dimensions.

### 3.8 Empty, loading, error, and first-run states

- **First run:** a full-window Terms gate with a scrollable text, a checkbox, and `Accept and continue`. One time, versioned. Then a dashboard checklist: run Doctor, select attack adapter, run Nmap on localhost. No tour modal.
- **Empty project:** "No targets yet" + `Add target` + `Import from scan`.
- **Zero results:** "No findings match “smb”" + `Clear filters` + `Search all projects`.
- **Loading:** skeleton rows/cards; `aria-busy`; no layout jump.
- **Error:** what failed, why, what to do, diagnostic ID, `Copy diagnostics`, `Retry`; persistent.
- **Permission/polkit:** "Privilege helper not available" + install `hyprpolkitagent` or use the scoped sudo rule + `Open Doctor`. Never raw stderr as the only message.
- **Offline:** banner "Working offline — updates and lookups paused"; queued actions disabled with explanation.
- **Pack update:** banner with `Verified Ed25519 · vX.Y.Z` or `Refused: signature invalid` / `Refused: app too old`; never silent, never auto-install, never a background toast.
- **Lab isolation degraded:** red banner "Isolation check failed — stop the lab" with `Stop lab` and `Diagnostics`; do not allow a run.

---

## 4. Component inventory

| Component | Anatomy / variants | Where | Accessibility contract | Test |
|---|---|---|---|---|
| **AppShell** | Top bar, rail, secondary, main, inspector, bottom panel, status bar | All routes | Landmarks, skip links, focus on route change, no page-level horizontal scroll | axe, landmarks, 1366×768 |
| **NavigationRail** | 5 destinations, icon+label, active indicator, collapse | All routes | `<nav aria-label="Primary">`, `aria-current="page"`, roving tabindex, arrows | Keyboard, axe |
| **SecondarySidebar** | Section title, list, count badges, collapse | Project/Toolkit/Lab/System | `<nav aria-label="… sections">`, current page, no focus loss on collapse | Keyboard, axe |
| **TopBar** | Mark, project switcher, scope chip, breadcrumb, search button, safety badge, jobs, help | All routes | `banner` role; project switcher is a menu button; safety badge is a button | axe, screen reader |
| **CommandPalette** | Input, scope chip, grouped listbox, footer hints, empty/loading/error | Global | APG combobox; `aria-activedescendant`; count status; focus return | axe, keyboard, terminal conflict |
| **PageHeader** | Breadcrumb, `h1`, description, badges, primary/secondary actions | Every page | `h1` focus target; actions labelled; badges text | axe, headings |
| **Card** | Stat, tool, lab, target, evidence; title, meta, body, footer | Dashboard, catalog, project | Heading level 3; whole card not a button; action links | axe, keyboard |
| **Metric** | Value, unit, label, delta, sparkline | Dashboard | Text alternative; no color-only; tabular numerals | axe, screen reader |
| **DataTable** | Toolbar, caption, header, rows, selection, bulk bar, pagination/virtual scroll, empty/loading/error | Lists | Native table or APG grid; `aria-sort`; `aria-rowcount`; one tab stop in grid mode (native row links follow normal tab order); row names | 10k rows, axe, SR |
| **FilterBar** | Search, facet chips, count, clear all, saved views, `Filters (n)` narrow | Lists | Labels, chip remove names, count `role=status`, no focus steal | axe, keyboard, zero state |
| **SavedViewChip** | Name, dirty indicator, menu (rename/delete) | Lists | Menu button; current view announced | axe, keyboard |
| **StatusPill** | Icon, label, optional detail; queued/running/succeeded/failed/cancelled/timed-out/unknown | Runs, jobs, labs | Text + icon; `aria-label` full; no color-only | Mapping, axe, grayscale |
| **RiskBadge** | Severity, confidence, result, mode, evidence level | Findings, CVE, runs | Visible text; full accessible name; shape/pattern; 4.5:1 | Mapping, axe, CVD |
| **TrustBadge** | Verified / Unsigned / Key changed / Invalid; signer, fingerprint, trust action | Lab import, CVE pack, updates | Text + icon; fingerprint copy; explicit trust action; never auto-run after import | axe, copy, trust fixture |
| **EvidenceViewer** | Header, level/redaction, hash, verify, custody, pretty/raw, copy/download | Evidence, CVE, reports | Definition list/table; hash copy; status/alert; no HTML execution | Hash, redaction, axe |
| **DiffViewer** | Unified/split, file header, line numbers, +/− markers, change list, copy patch | Lab review, retest | `<pre>` labelled; change summary list; F7/Shift+F7; no color-only | axe, keyboard, 200% |
| **Terminal** | xterm canvas, tabs, search, status, paste guard, screen-reader toggle | Terminal, MSF, lab | Wrapper label; xterm `screenReaderMode`; 4.5:1; Escape to PTY | Echo, resize, Ctrl+C, SR |
| **TerminalTabs** | Tab, status dot, close, overflow, new | Terminal | APG tabs; `aria-controls`; close button label; Ctrl+PageUp/Down | axe, keyboard |
| **Timeline** | Date groups, event row, icon, summary, detail, filters, live tail | Activity, audit, run | `<ol>`, `<time>`, `role=log` for output, no chatty live region | 1k events, axe |
| **JobProgress** | State pill, elapsed, target, cancel, output link, progress bar | Runner pages, status bar | `<progress>` label/valuetext; state announced once | Fake runner, axe |
| **PathStepper** | Path header, progress, ordered steps, Done/Current/Next/Locked | Lab paths | `aria-current="step"`; text states; `<progress>` | axe, keyboard |
| **DetailInspector** | Header, close, tabs, body, resize handle | Lists, detail | Complementary or modal; focus return; separator keys | axe, keyboard |
| **Sheet** | Scrim, header, body, footer, close | Narrow filters/nav/detail | Modal dialog; focus trap; Escape; return focus | axe, keyboard |
| **ConfirmDialog** | Title, body, consequence list, cancel, destructive action | Irreversible actions | APG alertdialog; cancel first; no default; return focus | axe, keyboard |
| **Toast** | Icon, title, body, action, close | Success/undo/job done | `role=status`, `aria-atomic`, pause on hover/focus, max 3 | axe, SR, timing |
| **Banner** | Icon, title, body, action, dismiss (optional) | Safety, isolation, read-only | Persistent; `role=status` on appearance; not for events | axe, SR |
| **EmptyState** | Symbolic icon, heading, one sentence, primary/secondary action | Lists, search | Heading level; action labels; no giant illustration | axe, copy |
| **ErrorState** | Title, cause, fix, diagnostic ID, copy, retry | Runs, pages | `role="alert"` if new; focus management; plain language | axe, keyboard |
| **LoadingSkeleton** | Rows/cards, shimmer optional | Lists, cards | `aria-busy`; no focusable skeleton; reduced motion | axe, reduced motion |
| **SplitPane** | Divider, keyboard resize, double-click reset, min/max | Inspector, bottom panel | `role="separator"`, aria values, arrows, Home/End | axe, keyboard |
| **CodeViewer** | Line numbers, syntax, wrap, copy, search | Evidence, diff, scripts | `<pre><code>` labelled; line numbers `aria-hidden`; scroll focus | axe, keyboard |
| **LogViewer** | Virtualized lines, follow tail, pause, filter, timestamps, copy | Job output, logs | `role="log"`, `aria-live="off"` for rapid output; pause; copy all | 100k lines, axe |
| **SafetyModeControl** | Three-way radio group, descriptions, audit link | Settings, popover | `radiogroup`; checked state; destructive warning; no default | axe, keyboard |
| **Tooltip** | Text, arrow, delay, dismiss | Icon buttons, hints | APG tooltip; Escape; hoverable; same text as accessible name | axe, keyboard |
| **ShortcutHint** | `<kbd>` keys, label | Menus, palette, help | Text alternative; not the only label | axe |
| **ScopeChip** | Icon, scope summary, out-of-scope state | Top bar, forms | Button/menu; full accessible name; not color-only | axe, copy |
| **AuditEventRow** | Time, actor, action, target (or redacted), outcome, link | Logs, project | Table row semantics; `<time>`; no color-only | axe, SR |
| **ReadOnlyBanner** | Lock icon, title, explanation | Review bundle | Persistent banner; no dismiss; `role=status` once | axe |

### 4.1 Data table specification

- **Semantics:** native `<table>` for read-only; `role="grid"` only when cells are interactive. If using a grid, all cells are focusable or contain one focusable widget; headers may be non-focusable unless sortable. ([APG: Grid](https://www.w3.org/WAI/ARIA/apg/patterns/grid/))
- **Caption:** visible title or `aria-labelledby`; a description via `aria-describedby`.
- **Sort:** header is a button; `aria-sort="ascending|descending|none"` on the `th`; sort announced.
- **Virtualization:** `aria-rowcount` total, `aria-rowindex` per row; keep the focused row mounted; do not recycle focus.
- **Selection:** checkbox with `aria-label="Select <row>"`; header checkbox `indeterminate`; selected count in a polite status.
- **Row actions:** two inline max; overflow menu with `aria-haspopup="menu"`; visible on hover and focus.
- **Column resize:** pointer drag plus keyboard menu actions (`Wider`, `Narrower`, `Reset`, `Size to content`) — no drag-only. ([WCAG 2.5.7](https://www.w3.org/WAI/WCAG22/Understanding/dragging-movements.html))
- **Empty/loading/error:** distinct; skeleton preserves columns; retry does not clear filters.
- **Density:** 28/32/40 px; text never below 12 px; row actions 24×24 minimum, 32 preferred.

### 4.2 Terminal specification

| Concern | Decision |
|---|---|
| Renderer | xterm.js with the default renderer; optional WebGL only after a rendering test; never rely on canvas text for accessibility |
| Screen reader | `screenReaderMode` toggle, persisted; status-bar indicator; accessible output view |
| Contrast | `minimumContrastRatio: 4.5`; theme tokens for ANSI colors; test 16 colors on both themes |
| Scrollback | 10,000 lines default, configurable; cap memory; xterm virtualizes the viewport; app logs use a virtualized list, not one DOM node per line; "Clear" is explicit |
| Search | `Ctrl+Shift+F`; incremental; highlight all; Enter/Shift+Enter; Escape returns to terminal |
| Copy/paste | `Ctrl+Shift+C/V`, `Shift+Insert`; right-click menu; multi-line paste guard; no copy-on-select by default |
| Links | Only `http(s)`; confirm; custom `linkHandler`; no `javascript:`/`file:` auto-open |
| Shell integration | OSC 133/633 if available; prompt marks, cwd, exit code; graceful fallback |
| Tabs | `Ctrl+Shift+T`, `Ctrl+Shift+W`, `Ctrl+PageUp/Down`; close button; running-process confirm |
| Resize | Debounced; PTY `SIGWINCH`; minimum 20×5; pane separator keyboard resize |
| Focus | Click or `Ctrl+\`` focuses; `Escape` goes to PTY; `Ctrl+Shift+P` still opens the palette |
| Close | Confirm if child running; tab close kills the child per the plan; focus moves to the next tab or main |
| Raw MSF | A terminal profile with a persistent banner "Raw msfconsole — not gated by Safety Mode"; no output parsing/filtering |

The xterm options confirm the relevant controls: `screenReaderMode`, `minimumContrastRatio`, `scrollback`, `ignoreBracketedPasteMode`, `linkHandler`, and `attachCustomKeyEventHandler`. ([xterm.js: ITerminalOptions](https://xtermjs.org/docs/api/terminal/interfaces/iterminaloptions/))

### 4.3 Evidence viewer specification

- **Header:** ID, level, redaction, captured at, source, target, hash, verify.
- **Body:** `Pretty` / `Raw` tabs; JSON tree with expand/collapse; HTTP request/response as text; line numbers; wrap toggle; search.
- **Security:** never inject target HTML into the DOM; render as text; if an HTML preview is added, sandbox it with scripts disabled and no same-origin access.
- **Full evidence:** red banner, `Reveal secrets` toggle, local-only note, no upload. The toggle is a deliberate action, not a default.
- **Custody:** ordered list with actor, action, timestamp, purpose; no edit/delete.
- **Export:** manifest with hash, level, redaction, and custody; redacted by default.

### 4.4 Diff viewer specification

- Unified by default; split optional; labels `Vulnerable` and `Patched`.
- `+`/`−` markers plus `Added`/`Removed` text in the change list; background tint and border, not color alone.
- Line numbers `aria-hidden`; the code block is labelled; a "Changes" list gives each hunk a keyboard target.
- `F7`/`Shift+F7` next/previous change, like VS Code's accessible diff viewer; `Enter` jumps to the line.
- Wrap toggle; horizontal scroll inside the code block; 200% zoom does not clip.
- Copy patch; download; no editing in review mode.

### 4.5 Toast, banner, inline, dialog decision table

| Need | Surface | Example |
|---|---|---|
| Persistent state | Banner | Destructive mode, isolation degraded, read-only review, offline |
| Transient success/undo | Toast | "Project moved to trash — Undo", "Run finished — View" |
| Field problem | Inline | "Target is outside scope" |
| Blocking decision | Dialog | "Delete project and 42 evidence items?" |
| Long-running progress | Inline + status bar | Nmap elapsed/cancel |
| Background completion | Toast + job center | "Nuclei finished with 3 findings" |
| Help | Popover / F1 | "What does Read-only gate?" |

### 4.6 Confirm dialog rules

- Use only for irreversible **local** data loss, lab reset, key-store deletion, unsigned package trust, or a global mode escalation. Do not use for a CVE run, a lab start, or a target-specific action; those are gated structurally.
- Title names the action and object: "Delete project Acme?", not "Are you sure?".
- Body lists the consequence and the count/names: "42 evidence items, 3 captures, and the project scope will be deleted. This cannot be undone."
- Cancel is first; the destructive action is last; neither is the default. Enter does not submit the destructive action.
- Type-to-confirm only when no undo/trash exists and the loss is bulk and irreversible (for example, purge project with evidence); not for every destructive action. ([NN/g: Confirmation dialogs](https://www.nngroup.com/articles/confirmation-dialog/))
- Escape cancels; focus returns to the invoking control; the dialog has `aria-modal`, a labelled title, and a short description. ([APG: Dialog](https://www.w3.org/WAI/ARIA/apg/patterns/dialog-modal/))

---

## 5. Keyboard model

### 5.1 Principles

1. **No unmodified global letter keys.** Single letters belong to the focused control or terminal; function keys are reserved sparingly and documented.
2. **`Ctrl+Shift+…` is the app namespace.** `Ctrl+…` belongs to the shell/terminal when it is focused.
3. **Escape closes the topmost transient layer, never a tab or a job.** The terminal is the exception: Escape goes to the PTY.
4. **Every pointer action has a keyboard path**, including resize, reorder, and dismiss.
5. **Focus is visible and never obscured** by sticky headers, banners, or toasts. ([WCAG 2.4.11](https://www.w3.org/WAI/WCAG22/Understanding/focus-not-obscured-minimum.html))
6. **Shortcuts are discoverable.** F1 opens a searchable cheat sheet; the palette shows hotkeys; Settings → Keyboard allows rebinding and conflict detection.

### 5.2 Global shortcuts

Scope rule: rows marked **terminal** apply only when the terminal is focused. Every other row is inactive while the terminal is focused, so the shell receives the key. The reserved-everywhere exceptions are `Ctrl+Shift+P`, `F6`, and `` Ctrl+` ``.

| Shortcut | Action | Notes |
|---|---|---|
| `Ctrl+Shift+P` | Command palette | Works everywhere (reserved) |
| `Ctrl+K` | Command palette alias | Only outside terminal/editable; in terminal = readline kill |
| `Ctrl+Shift+F` | Full search page | Outside terminal; project-scoped by default |
| `Ctrl+F` | Find in page/table | Outside terminal; shell gets `Ctrl+F` |
| `Ctrl+B` | Toggle navigation rail | Outside terminal; shell gets `Ctrl+B` |
| `Ctrl+J` | Toggle bottom panel | Outside terminal; shell gets `Ctrl+J` (newline) |
| `` Ctrl+` `` | Toggle terminal panel | Works everywhere (reserved); focuses terminal when opening via this key |
| `Ctrl+,` | Settings | Outside terminal; shell gets `Ctrl+,` |
| `F1` | Help / shortcut cheat sheet | Outside terminal; shell gets `F1`; use palette for help |
| `F6` / `Shift+F6` | Next/previous region | Works everywhere (reserved) |
| `Ctrl+1…5` | Home / Project / Toolkit / Lab / System | Outside terminal; shell gets the key |
| `Ctrl+Shift+/` | Shortcut cheat sheet | Outside terminal; alias for F1 |
| `Ctrl+PageUp/Down` | Previous/next terminal tab | When terminal panel focused |
| `Ctrl+Shift+T` | New terminal tab | Terminal-focused |
| `Ctrl+Shift+W` | Close terminal tab | Confirms if child running |
| `Ctrl+Shift+C/V` | Copy/paste in terminal | Linux convention; never plain `Ctrl+C/V` |
| `Ctrl+Shift+F` | Terminal search | When terminal focused; same chord as full search elsewhere |
| `Ctrl+Shift+O` | Open detected link | Terminal; chooses from links in viewport |
| `Ctrl+Up/Down` | Previous/next command | Terminal with shell integration |
| `Shift+PageUp/Down` | Scroll terminal page | Terminal |
| `Ctrl+Shift+Home/End` | Scroll terminal top/bottom | Terminal |
| `Ctrl+Shift+A` | Accessible output view | Terminal; plain text buffer for screen readers |

Avoid: `Alt+Tab`, `Alt+F4`, `Super+…`, `Ctrl+Alt+Delete`, `Ctrl+W` (shell delete-word), `Ctrl+T` (shell transpose), `Ctrl+R` (shell history), `Ctrl+L` (clear), `Ctrl+U` (kill line), `Ctrl+A` (beginning of line), `Ctrl+E` (end of line). GNOME reserves Alt-based shortcuts for access keys; don't build a parallel Alt menu. ([GNOME HIG: Keyboard](https://developer.gnome.org/hig/guidelines/keyboard.html))

### 5.3 Terminal key handling

xterm.js lets the app intercept keys before the terminal sees them. The rule is simple: **return `false` only for the explicit app chords; return `true` for everything else.**

```ts
terminal.attachCustomKeyEventHandler((event) => {
  if (event.type !== "keydown") return true;
  if (event.ctrlKey && event.shiftKey && event.code === "KeyP") {
    openPalette();
    return false;
  }
  if (event.ctrlKey && event.shiftKey && event.code === "KeyF") {
    openTerminalSearch();
    return false;
  }
  if (event.ctrlKey && event.shiftKey && event.code === "KeyC") {
    copySelection();
    return false;
  }
  if (event.ctrlKey && event.shiftKey && event.code === "KeyV") {
    pasteFromClipboard();
    return false;
  }
  return true;
});
```

Do not intercept `Escape`, `Tab`, `Shift+Tab`, `Ctrl+C`, `Ctrl+D`, `Ctrl+Z`, `Ctrl+K`, `Ctrl+W`, `Ctrl+R`, `Ctrl+U`, `Ctrl+A`, `Ctrl+E`, or arrow keys. Test in `bash`, `zsh`, `vim`, `less`, `htop`, and `tmux`. ([xterm.js: attachCustomKeyEventHandler](https://xtermjs.org/docs/api/terminal/classes/terminal/#attachcustomkeyeventhandler))

### 5.4 Table and grid navigation

| Key | Action |
|---|---|
| `Tab` | Enter the grid once; `Shift+Tab` leaves |
| `←/→/↑/↓` | Move one cell |
| `Home` / `End` | First/last cell in the row |
| `Ctrl+Home` / `Ctrl+End` | First/last cell in the grid |
| `PageUp` / `PageDown` | Move a page of rows |
| `Enter` | Open the row in the inspector |
| `Space` | Toggle row selection |
| `Shift+Space` | Select the focused row |
| `Shift+Arrow` | Extend selection |
| `Ctrl+A` | Select all rows (when grid focused) |
| `/` | Focus the filter/search field |
| `Esc` | Exit cell edit; then clear selection; then leave the grid |
| `Shift+F10` | Context menu for the focused row |
| `Enter`/`Space` on header | Sort; `aria-sort` updates |

Do not bind `Delete` to row deletion. Deletion is an explicit action with confirmation/undo. ([APG: Grid keyboard interaction](https://www.w3.org/WAI/ARIA/apg/patterns/grid/#keyboardinteraction))

### 5.5 Escape stack

When focus is not in a terminal, Escape resolves one layer at a time:

1. Close tooltip/popover/menu.
2. Close palette or its empty state.
3. Close inspector overlay/sheet.
4. Exit table cell edit.
5. Clear the search query if the search field is focused.
6. Collapse the bottom panel only if focus is in the panel header, not the terminal.
7. Otherwise do nothing.

Never: close a tab, cancel a job, discard a form, navigate back, or close the window. Those need explicit actions.

### 5.6 Conflict rules and discovery

- A shortcut is allowed only if it works in every focus context or is scoped and documented. `Ctrl+Shift+P`, `F6`, and `` Ctrl+` `` are global; `Ctrl+PageUp/Down` is terminal-only.
- The terminal owns `Ctrl+…` and unmodified keys. The app owns `Ctrl+Shift+…`, `F1` outside terminal, `F6`, `` Ctrl+` ``, and `Ctrl+1…5` outside terminal.
- Settings → Keyboard lists every command, its shortcut, its scope, and conflicts. Rebinding warns if it shadows a terminal key; a "Send key to terminal" escape hatch exists for rare cases.
- The cheat sheet groups by context (Global, Table, Terminal, Lab, Palette) and is searchable. It is reachable from F1 and the palette.
- Show shortcut hints in menus and tooltips, but never rely on them as the only label.

---

## 6. Visual semantics

### 6.1 Token architecture

Use semantic tokens, not raw hex, in components. Themes and modes set token values.

```
--color-bg-canvas        page background
--color-bg-surface       cards, panels
--color-bg-raised        popovers, menus
--color-bg-sunken        code blocks, wells
--color-fg               primary text
--color-fg-muted         secondary text
--color-fg-subtle        metadata
--color-border           decorative dividers
--color-border-strong    control boundaries (3:1 where required)
--color-accent           links, primary actions
--color-accent-fg        text on accent
--color-focus            focus ring
--color-focus-contrast   inner ring for two-color focus
--color-success / -bg
--color-warning / -bg
--color-danger / -bg
--color-info / -bg
--mode-readonly / -bg / -border
--mode-lab / -bg / -border
--mode-destructive / -bg / -border
```

Rules:

- Components consume only semantic tokens. A lint/guard rejects hex colors in feature components.
- Use role pairs (`surface`/`on-surface`, `danger`/`on-danger`) rather than arbitrary foreground/background combinations. ([Material 3: Color roles](https://m3.material.io/styles/color/roles))
- Material 3 supplies color roles, state layers, and motion tokens; GNOME/KDE supply desktop navigation and keyboard conventions. Do not import mobile M3 spacing into a 1920 px desktop surface.
- A token test computes contrast for every text/background and UI/background pair; text ≥4.5:1, large text ≥3:1, UI boundaries/focus ≥3:1. ([WCAG 1.4.3](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html), [WCAG 1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html))
- Light theme: off-white canvas `#F6F5F2`, white surfaces `#FFFFFF`, ink `#1B1A17`, muted `#5C5850`, border `#D9D5CC`.
- Dark theme: canvas `#141312`, surface `#1D1B19`, raised `#262320`, ink `#F2EFE9`, muted `#B8B1A6`, border `#3A3631`. Do not use pure black or pure white for large areas.
- High contrast: 2 px borders, no translucency, 3 px focus ring; honor `prefers-contrast: more` and `forced-colors: active`. ([GNOME HIG: UI Styling](https://developer.gnome.org/hig/guidelines/ui-styling.html))

### 6.2 Safety mode tokens

| Mode | Display label | Icon | Light text / bg / border | Dark text / bg / border | Redundant cue |
|---|---|---|---|---|---|
| `safe` | **Read-only** | shield-check | `#0B5C8A` / `#E3F1FA` / `#5AA9D6` | `#9BD8FF` / `#0E2A3A` / `#2E6E8E` | solid left bar |
| `intrusive` | **Lab** | beaker | `#7A4B00` / `#FFF1D6` / `#D69A2D` | `#FFD08A` / `#3A2A0A` / `#8A5A00` | dashed border |
| `destructive` | **Destructive** | triangle-alert | `#A11B1B` / `#FDE7E5` / `#D93A3A` | `#FFB4AB` / `#3B1513` / `#8C2F2F` | diagonal hatch |

The hex values are starting points; the token test is the source of truth. The semantic contract is fixed even if the visual direction chooses a different hue for Lab (for example, violet): every mode badge has text, icon, and a shape/pattern, and a color never carries meaning without them. Within one axis, no two values share a color. The destructive banner uses the hatch in both themes, so it survives grayscale and CVD.

### 6.3 Result, confidence, severity, evidence

**Result**

| Value | Label | Icon | Tone |
|---|---|---|---|
| `vulnerable` | Vulnerable | triangle-alert | danger |
| `safe` | No vulnerability (confirmed) | shield-check | success, only with negative evidence |
| `unknown` | Unknown | question | warning |
| `error` | Error | x-octagon | danger |
| `skipped` | Skipped | slash | neutral |

**Confidence**

| Value | Label | Visual |
|---|---|---|
| `confirmed` | Confirmed | filled dot + text |
| `likely` | Likely | half-filled dot + text |
| `unknown` | Unknown | hollow dashed dot + text |

**Severity** (CVSS qualitative bands; show the score)

| Band | Range | Label |
|---|---|---|
| Critical | 9.0–10.0 | Critical 9.8 |
| High | 7.0–8.9 | High 8.1 |
| Medium | 4.0–6.9 | Medium 6.4 |
| Low | 0.1–3.9 | Low 3.1 |
| None | 0.0 | None 0.0 |

**Evidence level**

| Value | Label | Visual |
|---|---|---|
| `minimal` | Minimal | one bar |
| `standard` | Standard · Redacted | two bars + lock |
| `full` | Full · Contains secrets | three bars + red lock |
| `custom` | Custom | sliders |

Never merge these into one chip. A finding header can show `Vulnerable` + `Confirmed` + `High 8.1`; a run header can show `Read-only` + `Evidence: Standard`; a table can show severity + confidence and keep result in its own column.

### 6.4 Status and lifecycle

| State | Label | Visual | Use |
|---|---|---|---|
| `queued` | Queued | clock | job created |
| `starting` | Starting | spinner | process spawn |
| `running` | Running | animated ring + elapsed | live |
| `cancelling` | Cancelling | ring + slash | SIGINT sent |
| `succeeded` | Succeeded | check | exit 0 |
| `failed` | Failed | x | non-zero / error |
| `cancelled` | Cancelled | slash | user cancel |
| `timed_out` | Timed out | clock-x | timeout |
| `unknown` | Unknown | question | lost event / reconnect |

Do not use "Success" for a security result. Success is a job state; a finding is vulnerable/no evidence/unknown. The words must not bleed.

### 6.5 Focus, selection, and contrast

- **Focus ring:** 2 px `--color-focus` + 2 px offset + 1 px inner `--color-focus-contrast`; visible on canvas, surface, selected row, and dark/light. Use `:focus-visible`; never `outline: none` without a replacement. The ring must be ≥3:1 against adjacent colors. ([WCAG 1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html))
- **Selection vs focus:** selected row has a left accent bar + check + tint; focused cell has the ring. They must be distinguishable.
- **Hover:** supplemental only; never the sole way to see an action. Row hover keeps contrast.
- **Links:** underline in prose; in dense UI, color + underline on hover/focus; 3:1 against surrounding text if color is the only cue.
- **Disabled:** reduced opacity plus `aria-disabled`, but never use disabled for something that can be enabled by changing mode; use absence + explanation (P2).
- **Scrollbars:** visible, 12 px, thumb ≥3:1; do not hide them.

### 6.6 Typography and density

- **UI:** `system-ui, "Adwaita Sans", "Inter", sans-serif`. Use system fonts to match the desktop and avoid a font payload. ([GNOME HIG: Typography](https://developer.gnome.org/hig/guidelines/typography.html))
- **Mono:** `ui-monospace, "JetBrains Mono", "Source Code Pro", monospace`; terminal 13 px / 1.35; code 12.5 px / 1.45.
- **Scale:** 12 px caption/metadata, 13 px body-small, 14 px body/default, 16 px section title, 20 px page title, 24 px display (onboarding only). Do not go below 12 px for meaningful text.
- **Weights:** 400 body, 500 labels/buttons, 600 headings. Avoid italics; no all-caps. ([GNOME HIG: Typography](https://developer.gnome.org/hig/guidelines/typography.html))
- **Numerals:** tabular (`font-variant-numeric: tabular-nums`) for ports, CVSS, timestamps, counts, hashes.
- **Prose:** max 72 ch; tables full width; code blocks scroll.
- **Density:** compact 28 px rows, default 32 px, comfortable 40 px; 4/8/12/16/24/32 spacing scale; 6/10/12 px radii. Row actions 24×24 minimum, 32 preferred. ([WCAG 2.5.8](https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum.html), [Material 3 target sizes](https://m3.material.io/foundations/designing/structure))
- **1920×1080:** rail 240, sidebar 220, inspector 420, content ≥900. **1366×768:** rail 220, inspector overlay, table hides low-priority columns. **1024×640:** rail 56, inspector sheet, table scrolls.

### 6.7 Motion

- Micro transitions 120 ms; popovers 180 ms; sheets 240 ms; exit 120 ms; standard easing `cubic-bezier(0.2, 0, 0, 1)`.
- No parallax, no large scale/pan, no shimmer on progress, no flashing. Any flash must stay below three per second. ([WCAG 2.3.1](https://www.w3.org/WAI/WCAG22/Understanding/three-flashes-or-below-threshold.html))
- `prefers-reduced-motion: reduce`: durations 0.01 ms, no transforms, no smooth scroll, no cursor blink, no auto-playing animation; progress still updates. ([MDN: prefers-reduced-motion](https://developer.mozilla.org/en-US/docs/Web/CSS/@media/prefers-reduced-motion))
- Respect the GTK/GNOME "Reduced animation" setting through the media query; test it, not just the OS toggle. ([MDN](https://developer.mozilla.org/en-US/docs/Web/CSS/@media/prefers-reduced-motion))

### 6.8 Iconography and illustration

- 16/20 px stroke icons, 1.5 px stroke, consistent family; filled variants for active nav only.
- Icons never carry meaning alone; pair with text or an accessible name and a tooltip with the same name.
- Use symbolic empty-state icons, not colorful illustrations that push content below the fold. ([GNOME HIG: Placeholder pages](https://developer.gnome.org/hig/patterns/feedback/placeholders.html))
- Decorative icons are `aria-hidden`; interactive icons have `aria-label` and a visible tooltip.
- No flag/emoji as a status; flags and emoji have inconsistent screen-reader names.

### 6.9 Lab isolation status

The lab header is a status panel, not a hero image. It shows four checks as text + icon:

| Check | Pass copy | Fail copy |
|---|---|---|
| Network | `Isolated network · no default route` | `Isolation failed · route detected` |
| Host | `No host mounts · no Docker socket` | `Host integration detected` |
| Limits | `2 CPU · 2 GB · 256 PIDs` | `Limits not applied` |
| Target | `Local disposable target · ready` | `Target not reachable` |

- If any check fails, a red banner appears, the Run/Exploit action is disabled with a reason, and `Stop lab` + `Diagnostics` are the primary actions. The banner is not dismissible until the state is resolved.
- The lab is separate from Safety Mode: a persistent note says `Safety Mode — normal app does not gate this lab.` Never reuse the Safety Mode badge as the lab badge.
- State pills: `Starting`, `Ready`, `Running`, `Stopping`, `Resetting`, `Failed`, `Orphaned`; text + icon; transitions announce once via `role="status"`. `Orphaned` gets a `Clean up` action.
- Reset and Stop are always reachable by keyboard. Reset confirms what is deleted (containers, volumes, persistence markers, ports), because it is irreversible for the target; it is not a per-run consent.
- The isolation claim is backed by the same `--internal` semantics the runner uses: no default route and restricted external access. ([Podman: network create --internal](https://docs.podman.io/en/latest/markdown/podman-network-create.1.html))

### 6.10 Sensitive device state (BLE and credentials)

- BLE device headers show `Privacy A/B/C`, `Keys: none / encrypted local`, and `HFP: lab only` as status text; never render account-key material, even in a reveal toggle.
- A delete action removes the local encrypted key store and says exactly what it removes. It is a confirm dialog, not a per-device consent prompt.
- Device addresses and key identifiers are redacted in exports by default; a `Show identifiers` action is explicit and audited.
- The same rule applies to credentials: a secret is a status and a delete action, not a value rendered in a table cell. ([Plan: BLE privacy levels](../plan/architecture.md))

---

## 7. Accessibility checklist for WCAG 2.2 AA

Use this as a release checklist, not a one-time audit. Each item names a success criterion and a test. The full WCAG 2.2 reference is at <https://www.w3.org/TR/WCAG22/>.

### Structure and navigation

- [ ] One `h1` per page; headings descend without skipping. Test: heading outline in axe/devtools. (1.3.1, 2.4.6)
- [ ] Landmarks: `banner`, two labelled `navigation` regions, `main`, `complementary` (inspector), `contentinfo`. Test: screen-reader landmark list. (1.3.1, 2.4.1)
- [ ] Skip links: "Skip to main content", "Skip to terminal", "Skip to filters"; visible on focus; first tab stops. Test: keyboard. (2.4.1)
- [ ] `document.title` updates on route change and includes project + page. Test: Playwright title assertions. (2.4.2)
- [ ] Focus moves to the `h1` (or main) on route change; no focus loss. Test: keyboard. (2.4.3)
- [ ] Breadcrumb is a labelled `nav` with an ordered list; current page is not a link. Test: axe. (1.3.1)
- [ ] Language is set (`<html lang="en">`; pt-PT catalog uses `lang="pt-PT"` where applicable). Test: axe. (3.1.1, 3.1.2)

### Keyboard and focus

- [ ] Every action is reachable by keyboard; no keyboard trap except intentional modals, which close with Escape. Test: keyboard-only pass. (2.1.1, 2.1.2)
- [ ] No `tabindex` > 0. Test: guard script. (2.4.3)
- [ ] Focus is always visible; ring ≥3:1 against adjacent colors; not clipped by overflow. Test: keyboard + screenshot. (2.4.7, 1.4.11)
- [ ] Focus is not entirely hidden by sticky headers, banners, or toasts; `scroll-padding` accounts for the top bar. Test: tab through a long page. (2.4.11)
- [ ] Focus order follows visual order; the inspector/sheet takes focus on open and returns it on close. Test: keyboard. (2.4.3)
- [ ] `Escape` closes only the topmost transient layer; never closes a tab/job. Test: escape-stack test. (2.1.1)
- [ ] Split panes have keyboard resize and reset; no drag-only. Test: separator keys. (2.5.7)
- [ ] Target size ≥24×24 CSS px, or ≥24 px spacing; preferred 32×32. Test: axe/measure. (2.5.8)
- [ ] No path-based or multi-point gesture is required. Test: pointer alternatives. (2.5.1)

### Names, roles, and semantics

- [ ] Every control has an accessible name; icon-only buttons have `aria-label` + tooltip. Test: axe `button-name`, `link-name`. (4.1.2, 2.5.3)
- [ ] Visible label text is contained in the accessible name (Label in Name). Test: `name` vs visible text. (2.5.3)
- [ ] Custom widgets use the correct ARIA pattern: combobox, listbox, grid, tabs, dialog, tree, tooltip. Test: APG examples + screen reader. (4.1.2)
- [ ] State is exposed: `aria-expanded`, `aria-selected`, `aria-checked`, `aria-current`, `aria-sort`, `aria-busy`. Test: accessibility tree. (4.1.2)
- [ ] Decorative images/icons are `aria-hidden`; informative images have alt text. Test: axe. (1.1.1)
- [ ] Form fields have visible labels, not placeholder-only; required fields are programmatically required. Test: axe `label`. (3.3.2, 1.3.1)
- [ ] Error messages identify the field and suggest a fix; `aria-describedby` links them. Test: keyboard + SR. (3.3.1, 3.3.3)

### Tables and grids

- [ ] Native `<table>` for static data; `role="grid"` only for interactive cell navigation. Test: code review. (1.3.1)
- [ ] Caption or `aria-labelledby`; column headers are `<th scope="col">`. Test: axe. (1.3.1)
- [ ] Sortable headers are buttons with `aria-sort`; sort change is announced. Test: keyboard + SR. (4.1.2)
- [ ] Virtualized tables expose `aria-rowcount` and `aria-rowindex`; focused row stays mounted. Test: 10k fixture. (1.3.1, 4.1.2)
- [ ] Grid has one tab stop; arrow keys move cells; Enter opens; Space selects. Test: keyboard. (2.1.1)
- [ ] Row selection checkboxes have names including the row; header checkbox is indeterminate. Test: SR. (4.1.2)
- [ ] Bulk action bar announces the count and is keyboard reachable. Test: keyboard. (4.1.3)
- [ ] Empty/loading/error states keep the table caption and column headers. Test: visual + SR. (1.3.1)

### Dialogs, sheets, and palette

- [ ] Modal has `role="dialog" aria-modal="true"` and a visible title referenced by `aria-labelledby`. Test: axe. (4.1.2)
- [ ] Focus moves inside on open, is trapped, and returns to the invoker on close. Test: keyboard. (2.4.3)
- [ ] Escape closes; cancel is first; destructive action is not the default. Test: keyboard. (2.1.1, 3.3.4)
- [ ] The palette is an editable combobox with `aria-activedescendant`; result count is announced; Escape returns focus. Test: SR. (4.1.2)
- [ ] No nested modals; at most one dialog/sheet at a time. Test: visual. (2.4.3)
- [ ] Dialog content is not announced as one unbroken string; use `tabindex="-1"` on the title for long content instead of `aria-describedby`. Test: SR. ([APG Dialog](https://www.w3.org/WAI/ARIA/apg/patterns/dialog-modal/)) (1.3.1)

### Status, live regions, and time

- [ ] Job state changes use `role="status"` (polite) and announce once. Test: SR. (4.1.3)
- [ ] Errors that appear without focus use `role="alert"`; errors in a dialog are announced by the dialog. Test: SR. (4.1.3)
- [ ] Rapid output is not in a live region; use `role="log"` with `aria-live="off"` and a pause. Test: SR. (4.1.3)
- [ ] Toasts pause on hover/focus, are dismissible, and do not auto-dismiss actionable errors. Test: timing. (2.2.1, 4.1.3)
- [ ] Time limits are adjustable or can be extended; job timeouts show remaining time and a cancel. Test: fake timeout. (2.2.1)
- [ ] Progress bars have a label and `aria-valuetext`; indeterminate progress is not a fake percentage. Test: SR. (4.1.3)
- [ ] `aria-live` regions are not duplicated; one app-level status region, one alert region. Test: SR. (4.1.3)

### Color, contrast, and visual

- [ ] Text ≥4.5:1; large text ≥3:1; UI boundaries and focus ≥3:1. Test: token contrast script. (1.4.3, 1.4.11)
- [ ] Color is never the only means to convey status, severity, mode, or selection. Test: grayscale + CVD. (1.4.1)
- [ ] Dark and light themes both pass; high contrast mode is usable. Test: screenshots + forced-colors. (1.4.3, 1.4.11)
- [ ] Links are distinguishable from text (underline or 3:1 + hover/focus). Test: visual. (1.4.1)
- [ ] Text can be resized 200% without loss of content/function. Test: 200% zoom. (1.4.4)
- [ ] Content reflows at 320 CSS px equivalent; data tables may scroll in two dimensions inside their own container. Test: 640×360 and 320×256. (1.4.10)
- [ ] Text spacing (line height 1.5, letter spacing 0.12em, word spacing 0.16em, paragraph spacing 2em) does not clip. Test: CSS override. (1.4.12)
- [ ] Images of text are avoided; code/terminal text is real text. Test: grep/screenshot. (1.4.5)

### Motion and media

- [ ] `prefers-reduced-motion: reduce` removes non-essential animation. Test: Playwright emulation. (2.3.3)
- [ ] No content flashes more than three times per second. Test: visual review. (2.3.1)
- [ ] Auto-playing media is absent; audio cues are optional. Test: code review. (1.4.2)
- [ ] Terminal cursor blink can be disabled with reduced motion. Test: computed style. (2.3.3)

### Terminal-specific

- [ ] The terminal wrapper has an accessible name including the tab/shell. Test: axe. (4.1.2)
- [ ] `screenReaderMode` is available and persisted; the accessibility tree exposes rows. Test: Orca. (1.3.1, 4.1.2)
- [ ] `Escape` goes to the PTY; app chords are `Ctrl+Shift+…`. Test: bash/vim. (2.1.1)
- [ ] Copy/paste works with `Ctrl+Shift+C/V` and `Shift+Insert`; selection is not lost on focus. Test: keyboard. (2.1.1)
- [ ] Multi-line paste warns when bracketed paste is unavailable. Test: paste fixture. (3.3.4)
- [ ] Links have a purpose in context; external links are marked; only `http(s)` opens, and only after confirmation. Test: malicious link fixture. (2.4.4)
- [ ] Terminal text meets 4.5:1 via `minimumContrastRatio`. Test: theme matrix. (1.4.3)

### Read-only and teaching review

- [ ] Read-only surface has no run/reset/stop/terminal controls; actions are absent, not disabled. Test: DOM assertions. (3.2.4)
- [ ] Redaction is on by default; secrets are absent from HTML/JSON/search. Test: secret fixture. (1.3.1)
- [ ] Static bundle works without JavaScript; headings, tables, and code are semantic. Test: JS disabled + axe. (1.3.1)
- [ ] External links are marked and safe (`rel="noopener noreferrer"`). Test: link check. (2.4.4)

### Forms and recovery

- [ ] Labels and instructions are visible; no placeholder-only labels. Test: axe. (3.3.2)
- [ ] Errors are specific and suggest a fix; focus moves to the error summary. Test: keyboard + SR. (3.3.1, 3.3.3)
- [ ] Redundant entry is avoided; project/scope/target values are carried forward. Test: form flow. (3.3.7)
- [ ] Help is in a consistent location across pages (F1, `?` in headers). Test: consistent-help check. (3.2.6)
- [ ] Accessible authentication: no cognitive test; paste/password managers allowed for BLE key passphrases. Test: passphrase flow. (3.3.8)

---

## 8. Testing plan

### 8.1 Layers and tools

| Layer | Tool | What it proves |
|---|---|---|
| Lint/guards | ESLint + `eslint-plugin-jsx-a11y`; custom guard script | No `tabindex>0`, no `outline:none` without replacement, no clickable `div`, no hex in feature components, icon buttons labelled |
| Unit | Vitest | Pure mappings: mode filter, target scope, badge labels, token contrast, diff hunks, evidence redaction |
| Component | Vitest + Testing Library | Accessible names, keyboard behavior, focus return, combobox/grid/dialog semantics |
| Web E2E | Playwright against the Vite build with mocked IPC | Routes, keyboard flows, axe, zoom, reduced motion, visual snapshots |
| Real app | WebdriverIO + `@wdio/tauri-service` (embedded or `tauri-driver`) | IPC, PTY, real WebKitGTK focus/fonts, window behavior |
| Screen reader | Orca + Accerciser | What the accessibility tree actually says |
| Visual proof | `grim` on Hyprland | The real window at real sizes/themes |

Tauri's current guide recommends WebdriverIO with `@wdio/tauri-service` for desktop tests. Playwright's WebKit build is not the system WebKitGTK that Tauri embeds, so use Playwright for the web build and WebdriverIO for the real window. ([Tauri: WebDriver](https://v2.tauri.app/develop/tests/webdriver/), [Playwright: Accessibility testing](https://playwright.dev/docs/accessibility-testing))

### 8.2 Playwright + axe-core

- Add `@playwright/test` and `@axe-core/playwright`; run axe on every route and every **state** that matters: palette open, inspector open, confirm dialog, destructive banner, zero results, loading, error, full evidence, read-only review, terminal search.
- Use tags `wcag2a`, `wcag2aa`, `wcag21aa`, `wcag22aa`; fail on `serious` and `critical`; track `moderate` in a baseline issue. Axe catches only a share of issues; it cannot judge focus order or screen-reader quality.
- Scan the terminal wrapper and, when `screenReaderMode` is on, the xterm accessibility tree; axe cannot read the canvas.
- Do not scan a loading skeleton as if it were final content; wait for the state via an event or a visible marker, not a sleep.
- Example:

```ts
const results = await new AxeBuilder({ page })
  .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
  .analyze();
expect(results.violations).toEqual([]);
```

([Playwright: Accessibility testing](https://playwright.dev/docs/accessibility-testing), [axe-core](https://github.com/dequelabs/axe-core))

### 8.3 Keyboard-only pass

A scripted Playwright run with **no mouse calls**:

1. Tab from the window to the skip links; activate "Skip to main".
2. `Ctrl+1…5` through all destinations.
3. `Ctrl+Shift+P`, type a page, Enter; assert focus on `h1`.
4. Tab into a table; arrow to a row; Enter; inspect; Escape; assert focus returns.
5. `/` focuses the filter; type a query; assert count; clear; assert zero-state actions.
6. Open a confirm dialog; assert cancel first, no default, Escape returns.
7. Focus the terminal; run `echo ok`; assert output; `Ctrl+C`; `Ctrl+Shift+C/V`; search; close with running process.
8. Toggle the bottom panel and resize it with the keyboard.
9. Trigger a job completion; assert the toast is announced once and the job center link is reachable.
10. Repeat at 200% zoom.

Store a short screen recording or screenshots of the focus ring at each step. A manual "unplug the mouse" pass before each release catches what scripts miss.

### 8.4 Screen reader: Orca

Run on GNOME/Omarchy with Orca; use `Super+Alt+S` to toggle, `Orca Modifier+H` for Learn Mode, `F2`/`F3` for shortcut lists. ([Orca: controlling Orca](https://help.gnome.org/orca/commands_controlling_orca.html))

Script:

1. **Shell:** hear the window title, banner, primary nav, main heading; landmarks list includes Primary, Project sections, Main, Inspector (when open), Content info.
2. **Palette:** open, type `nmap`, hear "12 results", arrow to "Nmap", Enter; hear the page title; Escape; focus returns.
3. **Table:** hear caption, column headers, row/cell coordinates, sort state; sort; open inspector; hear dialog name; Escape.
4. **Safety:** switch modes; hear the dialog title/description and the persistent badge; no repeated banner announcements.
5. **Terminal:** enable screen-reader mode; run `echo hello`; hear the prompt/output; open accessible output; `Ctrl+Shift+O` links.
6. **Evidence:** hear labels, hash, verify status; force a hash mismatch and hear the alert.
7. **Review bundle:** navigate headings/tables/code; confirm no run controls.
8. **Toasts:** trigger success and error; confirm one polite announcement, no duplicate.

Record every issue with page, mode, expected speech, actual speech, and whether it is a code or copy bug. Use Accerciser to inspect roles/names when speech is ambiguous.

### 8.5 Zoom, reflow, text spacing

- **200% text:** set root font-size to 200% (or the app zoom control) and check every page for clipping, overlap, and lost actions. WCAG 1.4.4 requires 200% without loss of content/function.
- **Reflow:** test at 640×360 (200% of 1280×720) and 320×256 (WCAG 1.4.10). The page must not require horizontal scrolling except inside data tables/code. The rail collapses; the inspector becomes a sheet; the table scrolls in its own wrapper.
- **Text spacing:** inject `line-height: 1.5; letter-spacing: 0.12em; word-spacing: 0.16em; p { margin-bottom: 2em; }` and check for clipped labels/buttons.
- **Zoom persistence:** app zoom (Ctrl+= / Ctrl+- / Ctrl+0) persists; test at 125%, 150%, 200%.
- **No fixed-height text containers:** buttons/rows grow with text; icon buttons remain 24×24 minimum.

### 8.6 Reduced motion, contrast, forced colors

Playwright can emulate the media features directly:

```ts
test.use({ reducedMotion: "reduce", forcedColors: "active", contrast: "more" });
```

- Reduced motion: assert `animation-duration`/`transition-duration` are effectively zero; no transform on sheets; no smooth scroll; cursor blink off.
- Forced colors: assert borders remain visible, focus ring uses system colors, icons are not lost.
- Contrast: a small token script computes ratios for every pair; fail text <4.5, UI/focus <3. Screenshot both themes and a grayscale version.
- CVD: review severity/mode/status screens with a deuteranopia/protanopia simulation (manual tool or a temporary CSS filter); confirm icons/patterns/labels carry the meaning.

([Playwright: Emulation](https://playwright.dev/docs/emulation), [MDN: prefers-reduced-motion](https://developer.mozilla.org/en-US/docs/Web/CSS/@media/prefers-reduced-motion))

### 8.7 Real window screenshots on Hyprland

Use `grim` with the geometry from `hyprctl`:

```bash
read X Y W H < <(hyprctl activewindow -j | jq -r '[.at[0],.at[1],.size[0],.size[1]]|@tsv')
grim -g "$X,$Y ${W}x${H}" plan/proof/ui/dashboard-dark-1440x900.png
```

Capture at least:

- Dashboard, dark and light, 1920×1080 and 1366×768.
- Palette open, empty query and results.
- Table with inspector open, wide and 1280 overlay.
- Terminal with a real shell, search open, screen-reader mode indicator.
- Nmap running and cancelled, with the job center.
- Destructive banner and the switch-up dialog.
- Lab catalog and path with progress.
- Read-only review bundle.
- 200% zoom (or 640×360 effective) and high-contrast mode.

Hyprland's wiki documents `grim` + `slurp` / `grimblast`; `hyprctl clients -j` gives the window geometry. ([Hyprland: Screenshots and recording](https://wiki.hypr.land/useful-utilities/screenshots-and-recording))

### 8.8 Visual regression and proof

- Screenshot at 1920×1080, 1600×900, 1366×768, 1280×720, 1024×640; themes light/dark/high-contrast; densities compact/default.
- Mask dynamic timestamps, job IDs, and hashes; use stable fixtures.
- Store snapshots with state names (`nmap-running`, `safety-destructive`, `evidence-full`), not arbitrary numbers.
- A UI change is not done without a snapshot or accessibility snapshot on the real Tauri window, per the repo rule. The web build snapshot is necessary but not sufficient.

### 8.9 CI gates

| Gate | Blocking? | Notes |
|---|---|---|
| `scripts/test.sh` | Yes | Guards, ESLint, Vitest, Rust, content fixtures, link check |
| axe (serious/critical) | Yes | Every route/state; baseline moderates with issue links |
| Keyboard smoke | Yes | Palette, table, inspector, dialog, terminal basics |
| Visual regression | Yes | Reviewed diff; no unexplained pixel changes |
| 200% / 640×360 reflow | Yes | Screenshots + no clipped actions |
| Reduced motion / forced colors | Yes | Emulated; computed style assertions |
| Orca script | Release gate | Manual; required for terminal/dialog/table changes |
| Real window screenshot | Yes for UI PRs | `grim` proof attached |
| Contrast token script | Yes | Text/UI/focus pairs |
| Mutation testing | When tooling exists | Pure logic: mode filter, scope validator, badge mapping, diff hunks; survivors are untested branches |

### 8.10 Performance budgets that affect usability

- Palette opens in <100 ms with a warm index; search results in <150 ms local.
- Table scroll at 60 fps with 10,000 rows; no layout thrash on selection.
- Terminal handles 100,000 lines with capped memory; search stays responsive.
- Route change <200 ms; skeleton appears immediately, content fills without layout shift.
- No fixed sleeps in tests; wait on events, visible markers, or `expect.poll`. ([Repo rule: no fixed waits](../AGENTS.md))

---

## 9. Recommended first UI slice for M0/M1

The first slice should prove the shell, the safety frame, the terminal, Nmap, and the command palette. It should not attempt WiFi, BLE, the lab runtime, reports, or Metasploit.

### 9.1 Scope

**M0 — shell and frame**

1. **App shell:** native window, min 1024×640, default 1440×900, remembered size; top bar, five-destination rail, secondary sidebar, main, inspector shell, bottom panel, status bar; navigation drawer/sheet at narrow widths; skip links; route focus; error boundary; light/dark/system; density setting.
2. **Project switcher:** `Scratch` only; scope chip `Scratch · no saved scope`; "New project" disabled with a "Coming in M2" note or hidden.
3. **Safety badge and popover:** three modes; Read-only/Lab/Destructive labels; "normal app" explanation; switch-down cancels mocked jobs; switch-up dialog; persistent destructive banner; audit event.
4. **Command palette:** navigation, commands, recent; prefixes; scope chip; empty/loading/error; terminal-safe keys; no destructive execution.
5. **Dashboard:** doctor summary, internal/attack interface cards, recent activity, job center, one next-step card, quick actions (`Run Nmap on localhost`, `Open terminal`, `Open Doctor`).
6. **Drawer, inspector, confirm, toast, banner primitives:** navigation drawer/sheet, inspector, keyboard/focus behavior; axe.
7. **Settings:** theme, density, reduced motion override, terminal screen-reader mode, keyboard shortcut list.
8. **Terms gate:** one-time, versioned, full-window; no per-action consent.

**M1 — terminal and Nmap**

9. **Terminal:** xterm.js + PTY, tabs, resize, copy/paste, search, paste guard, close confirm, screen-reader mode, shell integration fallback; normal host shell; root shell only via the explicit helper path or an external terminal, with a persistent banner.
10. **Nmap:** profiles (safe default), target/scope, custom flags with an always-visible argv preview (Zenmap-style), root-only flags marked, run/cancel, live output, parsed hosts/ports table, history, XML/text export, inspector detail. ([Zenmap](https://nmap.org/book/zenmap.html))
11. **Job center:** states, elapsed, cancel, output link, completion toast, survives route changes.
12. **Run history/evidence-lite:** store the run, argv, exit code, stdout/stderr artifact, hash; evidence viewer read-only; export text/XML. Full evidence levels can wait for M2.

### 9.2 Acceptance tests

- **Shell:** axe zero serious/critical on all routes/states; keyboard-only pass; 1366×768 screenshot; 200% zoom; Orca landmarks/headings.
- **Safety:** badge visible on every route; popover copy includes "normal app" and excludes "safe for everything"; switch-down cancels the mocked job; switch-up dialog cancel-first; no per-run modal.
- **Palette:** opens from terminal with `Ctrl+Shift+P`; `Ctrl+K` in terminal does **not** open it; arrows/Enter/Escape; focus returns; destructive command does not run; axe.
- **Terminal:** `echo` round trip; resize; `Ctrl+C`; `Ctrl+Shift+C/V`; multiline paste guard; search; close-with-running-process; Orca screen-reader tree.
- **Nmap:** fake `nmap` profile, custom flags, live output, cancel mid-scan, XML parse, history; target outside scope blocked before IPC; root-only flag marked with a reason.
- **Drawer:** at 900 px the navigation drawer becomes a modal sheet, traps focus, Escape returns to the menu button; at 1366 px the rail collapses to icons without losing the current page.
- **Inspector:** Enter opens; URL updates; Escape returns; keyboard resize; 1280 overlay focus trap.
- **Dashboard:** renders from a fake backend; empty/loading/error; one next step; job center count.
- **Proof:** a real Hyprland screenshot of dashboard, terminal, Nmap running, and destructive banner; no console errors.

### 9.3 Explicitly out of scope for the first slice

- WiFi monitor/capture/deauth, BLE/WhisperPair, lab runtime/catalog, reports/exports beyond Nmap, Metasploit/MSF, CVE pack runner, projects beyond Scratch, i18n beyond the English source, mobile/VNC.
- Full evidence levels, review bundle, lab authoring, sharing/signatures.

### 9.4 Suggested file-level seams (no code changes here)

- `src/app/` — shell, router, theme, error boundary, focus manager.
- `src/components/` — `Card`, `Pill`, `RiskBadge`, `DataTable`, `Inspector`, `Sheet`, `Confirm`, `Toast`, `Banner`, `EmptyState`, `Terminal`, `CommandPalette`, `SplitPane`.
- `src/features/dashboard/`, `src/features/terminal/`, `src/features/nmap/`, `src/features/safety/`, `src/features/palette/`.
- `src/platform/` — typed IPC, event bridge, clipboard, window/zoom.
- `src/i18n/en.ts` — all labels/copy; no hard-coded strings in components.

This matches the architecture's `src/app`, `src/features/<module>`, `src/components`, `src/platform` layout and the no-`useEffect` rule (DOM integration only in `src/platform/effects.ts`).

---

## 10. Source notes

Patterns were adapted from public documentation. No proprietary UI text, screenshots, icons, or assets were copied. Product names are used for reference only.

### Desktop tools

- Wireshark: main window panes, keyboard navigation, type-anywhere display filter — <https://www.wireshark.org/docs/wsug_html_chunked/ChUseMainWindowSection.html>; coloring rules — <https://www.wireshark.org/docs/wsug_html_chunked/ChCustColorizationSection.html>
- Burp Suite: tool handoff and scope — <https://portswigger.net/burp/documentation/desktop/tools>; scope — <https://portswigger.net/burp/documentation/desktop/tools/target/scope>; command palette — <https://portswigger.net/burp/documentation/desktop/tools/command-palette>
- Zenmap: profiles, always-visible command, results tabs, comparison — <https://nmap.org/book/zenmap.html>
- Metasploit: `msfconsole` context prompt, `show options` table, `search` — <https://docs.metasploit.com/docs/using-metasploit/basics/using-metasploit.html>
- Docker Desktop: container list, columns, detail tabs (Logs, Inspect, Exec, Stats) — <https://docs.docker.com/desktop/use-desktop/container/>
- VS Code: activity bar/sidebar/panel/status bar, command palette, terminals, shell integration, accessibility — <https://code.visualstudio.com/docs/editing/getting-started/userinterface>, <https://code.visualstudio.com/docs/terminal/basics>, <https://code.visualstudio.com/docs/terminal/shell-integration>, <https://code.visualstudio.com/docs/configure/accessibility/accessibility>
- Obsidian: command palette as verbs, quick switcher as nouns — <https://obsidian.md/help/plugins/command-palette>, <https://obsidian.md/help/plugins/quick-switcher>
- Ghidra: CodeBrowser workspace and navigation history — <https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md>
- Kali Linux: tool index grouped by category — <https://www.kali.org/tools/>; Parrot documentation — <https://parrotsec.org/docs/>
- Nessus and OpenVAS severity labels — <https://docs.tenable.com/nessus/10_10/Content/RiskMetrics.htm>, <https://docs.greenbone.net/GSM-Manual/gos-25.0/en/managing-secinfo.html>
- BloodHound: graph plus entity/detail views (reference only) — <https://bloodhound.readthedocs.io/en/latest/>

### Learning platforms

- TryHackMe: paths with difficulty and enrollment — <https://tryhackme.com/>
- HTB Academy: paths with modules, sections, difficulty — <https://academy.hackthebox.com/catalogue/paths>
- PortSwigger Academy: lab objective, solution disclosure, all labs — <https://portswigger.net/web-security/all-labs>, <https://portswigger.net/web-security/sql-injection/lab-retrieve-hidden-data>
- pwn.college: ordered dojos, next step, belts, module/challenge counts — <https://pwn.college/>
- LetsDefend: role-based paths and "don't know where to start?" quiz — <https://letsdefend.io/>

### Design systems and standards

- Material 3: navigation drawer/rail — <https://m3.material.io/components/navigation-drawer/overview>; color roles — <https://m3.material.io/styles/color/roles>; target sizes and landmarks — <https://m3.material.io/foundations/designing/structure>
- GNOME HIG: keyboard — <https://developer.gnome.org/hig/guidelines/keyboard.html>; dialogs — <https://developer.gnome.org/hig/patterns/feedback/dialogs.html>; toasts — <https://developer.gnome.org/hig/patterns/feedback/toasts.html>; banners — <https://developer.gnome.org/hig/patterns/feedback/banners.html>; placeholders — <https://developer.gnome.org/hig/patterns/feedback/placeholders.html>; search — <https://developer.gnome.org/hig/patterns/nav/search.html>; typography — <https://developer.gnome.org/hig/guidelines/typography.html>; UI styling — <https://developer.gnome.org/hig/guidelines/ui-styling.html>
- KDE HIG: layout and navigation, five-destination rule — <https://develop.kde.org/hig/layout_and_nav>
- Apple HIG: design principles and alerts — <https://developer.apple.com/design/human-interface-guidelines/design-principles>, <https://developer.apple.com/design/human-interface-guidelines/alerts>
- WCAG 2.2: <https://www.w3.org/TR/WCAG22/>; specific understanding docs cited inline (contrast, non-text contrast, reflow, focus not obscured, dragging, target size, status messages).
- WAI-ARIA APG: combobox — <https://www.w3.org/WAI/ARIA/apg/patterns/combobox/>; dialog — <https://www.w3.org/WAI/ARIA/apg/patterns/dialog-modal/>; grid — <https://www.w3.org/WAI/ARIA/apg/patterns/grid/>; table — <https://www.w3.org/WAI/ARIA/apg/patterns/table/>
- Nielsen Norman Group: 10 heuristics — <https://www.nngroup.com/articles/ten-usability-heuristics/>; confirmation dialogs — <https://www.nngroup.com/articles/confirmation-dialog/>; progressive disclosure — <https://www.nngroup.com/articles/progressive-disclosure/>
- Carbon Design System: data table — <https://carbondesignsystem.com/components/data-table/usage/>; accessibility — <https://carbondesignsystem.com/components/data-table/accessibility/>; filtering — <https://carbondesignsystem.com/patterns/filtering/>

### Terminal UX

- xterm.js: terminal API — <https://xtermjs.org/docs/api/terminal/classes/terminal/>; options (`screenReaderMode`, `minimumContrastRatio`, `scrollback`, `linkHandler`, `ignoreBracketedPasteMode`) — <https://xtermjs.org/docs/api/terminal/interfaces/iterminaloptions/>
- VS Code terminal basics: tabs, split, copy/paste, find, multi-line paste warning — <https://code.visualstudio.com/docs/terminal/basics>
- VS Code shell integration: OSC 133/633, command decorations, navigation, accessibility — <https://code.visualstudio.com/docs/terminal/shell-integration>
- VS Code accessibility: screen reader mode, accessible view, F6 region navigation, minimum contrast — <https://code.visualstudio.com/docs/configure/accessibility/accessibility>

### Security semantics

- NIST chain of custody — <https://csrc.nist.gov/glossary/term/chain_of_custody>; NIST SP 800-86 — <https://doi.org/10.6028/NIST.SP.800-86>; NIST SP 800-115 — <https://doi.org/10.6028/NIST.SP.800-115>
- OWASP Logging Cheat Sheet: event fields and data to exclude/redact — <https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html>
- FIRST CVSS v3.1 specification — <https://www.first.org/cvss/v3.1/specification-document>; NVD qualitative ratings — <https://nvd.nist.gov/vuln-metrics/cvss>
- Podman `--internal` network: no default route, restricted external access — <https://docs.podman.io/en/latest/markdown/podman-network-create.1.html>
- Burp scope: avoid accidentally attacking out-of-scope endpoints — <https://portswigger.net/burp/documentation/desktop/tools/target/scope>

### Testing and proof

- Playwright accessibility testing — <https://playwright.dev/docs/accessibility-testing>; emulation (`reducedMotion`, `forcedColors`, `contrast`) — <https://playwright.dev/docs/emulation>
- axe-core — <https://github.com/dequelabs/axe-core>
- Tauri WebDriver — <https://v2.tauri.app/develop/tests/webdriver/>
- Orca screen reader — <https://help.gnome.org/users/orca/stable/>; controlling Orca — <https://help.gnome.org/orca/commands_controlling_orca.html>
- Hyprland screenshots and recording — <https://wiki.hypr.land/useful-utilities/screenshots-and-recording>
- MDN `prefers-reduced-motion` — <https://developer.mozilla.org/en-US/docs/Web/CSS/@media/prefers-reduced-motion>
