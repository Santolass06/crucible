# UI and interaction

## Information architecture

Five top-level destinations:

1. **Home** — dashboard, recent work, safety badge, quick actions.
2. **Projects** — project list, Scratch, create/open, search.
3. **Lab** — catalog, tracks, tiers, recommended paths, sessions.
4. **Toolbox** — Nmap, WiFi, BLE, CVE Pack, Metasploit, Arsenal, Wordlists,
   Hashcrack, SearchSploit, Hydra, Cameradar.
5. **Settings** — toolchain, Safety Mode, BLE privacy, evidence/audit levels,
   appearance, data, about.

Project context is persistent: a switcher in the top bar, the project name in the
breadcrumb/status, and an implicit **Scratch** project so a quick run needs no
setup. The command palette can switch projects.

## Command palette

`Ctrl+Shift+P` opens the palette everywhere. It does navigation, project switch,
global search, safe actions and recent presets. Destructive actions are filtered
by Safety Mode and carry a risk badge. No per-action consent modal.

Terminal-safe shortcuts are defined in `research/ui-ux-patterns.md`; avoid
stealing `Ctrl+C`, `Ctrl+K`, `Ctrl+W`, `Ctrl+R`, `Escape`, `Tab` and `F6` from
the terminal.

## Lab pages

Each lab has four tabs:

- **Overview** — concept, objectives, prerequisites, time, tier.
- **Guide** — hint ladder, steps, checkpoints.
- **Workbench** — terminal, code viewer, evidence, exploit output.
- **Review** — transcript, commands, solution, patch/detection notes, replay.

Lab home shows tracks, tiers, recommended paths and progress.

## Visual direction

**Graphite Ledger** dark + **Alumina** light + **Signal Room** telemetry/timeline
components. Steel blue is the interaction accent; copper is brand-only. Safety
semantics use shape + label + color:

- safe — green/teal, check icon;
- intrusive/lab — amber, flask icon;
- destructive — red, warning icon;
- unknown — grey, question icon;
- error — red, error icon.

Full tokens, type, spacing, radii and motion are in
`research/visual-design-inspiration.md`.

## Density

- Desktop 1920/1600: comfortable rows, split panes, inspector.
- 1366/960: compact rows, drawers instead of permanent inspector.
- 200% zoom and reflow must work; no horizontal scrolling for primary tasks.

## M0/M1 slice

Shell with five destinations, project switcher (Scratch), command palette,
dashboard, terminal, Nmap, Safety Mode badge and quick-run log. Lab UI waits for
the lab runner (M4B).

## Testing

Playwright + axe-core, keyboard-only pass, Orca screen reader, 200% zoom,
reduced motion, and real Hyprland `grim` screenshots. See
`research/ui-ux-patterns.md` for the WCAG 2.2 AA checklist.
