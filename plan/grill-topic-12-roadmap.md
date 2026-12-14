# Grill session — Topic 12: roadmap, sprints and release

Date: 2026-12-14
Participants: owner, agent

## Carried from previous topics

- M0 shell, M1 terminal/Nmap, M3 WiFi, M4 MSF, M4B lab, M5 BLE, M5B lab library,
  M6 packaging.
- Quality gate: tests, Lean models, mutation, screenshots, hardware opt-in.
- Public repo: `Santolass06/crucible`.
- Plan is subject to change.

## Settled

- Execution order: M0 foundation → M1 shell/terminal/Nmap → M2 LAN/Nuclei/CVE
  pack → M3 WiFi → M4 MSF/Arsenal → M4B lab foundation + 3 pilots → M5
  BLE/GeoMac → M5B lab library → M6 packaging/release. Subject to change.

- First public release: `v0.1` developer preview after M1 — shell, terminal,
  Nmap, Safety badge, Scratch and command palette. No lab. `v0.2` after M3,
  `v1.0` after M5B. Marked preview, not production.

- Cadence: gate-driven, not calendar-driven. Each unit starts with a closed
  scope and finishes only when the proof gate passes: `scripts/test.sh`,
  `scripts/models.sh`, mutation on the diff, real screenshot, demo and internal
  release notes. Scope changes go to the backlog; 20% buffer is conceptual, not
  a deadline.

- Roadmap changes: priority/scope changes are recorded in `plan/roadmap.md`;
  architecture changes also get an ADR; deferred ideas go to the backlog; release
  scope changes need explicit confirmation.

- v1.0 is the concrete plan: M0–M6, including the 28 launch labs, CVE pack,
  WiFi, BLE/WhisperPair, Metasploit, projects/search, review/replay and
  packaging. Everything beyond that scope is post-1.0 extra. Previews may ship
  partial functionality.

- Support: best-effort, no SLA. Security fixes first, quarterly CVE/lab review,
  compatible schema migrations, documented breaking changes.

## Open

None. Topic 12 is closed.
- Q3: Sprint cadence and definition of done.
- Q4: How are roadmap changes approved and recorded?
- Q5: What is the v1.0 bar vs preview?
- Q6: What is the support/maintenance policy?
