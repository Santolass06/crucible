# Grill session — Topic 9: UI/UX and visual system

Date: 2026-12-14
Participants: owner, agent

## Carried from previous topics

- Projects, search, evidence, review bundles and lab sessions exist.
- Safety Mode is a single global selector for normal-app CVE content; labs are
  separate.
- Lab catalog is concept-first with tracks and tiers.
- Metasploit is a standard external tool; the terminal is central.
- No per-action consent.

## Research inputs

- `research/ui-ux-patterns.md`
- `research/visual-design-inspiration.md`
- `research/learning-platforms-analysis.md`

## Settled

- Top-level navigation: five destinations — Home, Projects, Lab, Toolbox,
  Settings. Everything else lives in Toolbox and the command palette. Project is
  the context; no Android-like drawer.

- Command palette: navigation, project switch, global search, safe actions and
  recent presets; destructive actions are filtered by Safety Mode and show a
  risk badge, with no per-action modal.

- Project context: persistent switcher in the top bar; name in breadcrumb/status;
  implicit `Scratch` project by default; switch via palette or switcher. Quick
  runs never require project creation; items can be promoted later.

- Visual direction: Graphite Ledger dark + Alumina light + Signal Room telemetry;
  steel blue interaction accent, copper brand-only. Token tables in
  `research/visual-design-inspiration.md`.

- Learning layer: lab tabs Overview / Guide / Workbench / Review; Lab home
  shows tracks and recommended paths; no separate “Academy” section. Concept,
  practice and evidence stay together.

- M0/M1 slice: shell with five destinations, project switcher (Scratch),
  command palette, dashboard, terminal, Nmap, Safety Mode badge and quick-run
  log. Lab UI waits for the lab runner.

## Open

None. Topic 9 is closed.
- Q3: How is project context shown and switched?
- Q4: Which visual direction and token set do we adopt?
- Q5: How does the learning layer (concept pages, hint ladder, review) appear
  in the UI?
- Q6: What is the exact M0/M1 UI slice?
