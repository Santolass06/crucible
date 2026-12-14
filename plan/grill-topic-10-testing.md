# Grill session — Topic 10: testing, proof and CI

Date: 2026-12-14
Participants: owner, agent

## Carried from previous topics

- One `scripts/test.sh` gate.
- Fake tools for integration; no live scans in CI.
- Hardware tests are explicit and opt-in.
- UI proof uses Playwright/axe, Orca, zoom and real Hyprland screenshots.
- Lab content needs vulnerable/patched twins, reset and isolation tests.

## Settled

- Quality gate: one `scripts/test.sh` covering format/lint at zero warnings,
  unit and integration with fake tools, Playwright + axe, guards, content
  fixtures, link check and a real screenshot; hardware tests opt-in.
- Lean models for pure, critical invariants; each model has a differential test
  against the real implementation with the same random inputs.
- Mutation testing on the diff at sprint gate: Rust `cargo-mutants`, TypeScript
  mutation runner; survivors reviewed and either killed or explicitly accepted.

- First Lean models: Safety Mode visibility, evidence/audit information flow,
  and the WiFi isolation state machine. Each has a differential test against the
  implementation. CVE result/job contracts start as property tests.

- Mutation gate: diff-only, per changed module; `cargo-mutants` for Rust and a
  TypeScript mutation runner; zero unaccepted survivors; sprint gate + nightly
  full run.

- CI: lint, unit/integration with fake tools, Playwright + axe, guards, Lean,
  nightly mutation. Local: real Tauri window, screenshots. Hardware lab:
  monitor/injection, BLE, VMs, opt-in. Real scans never in CI.

- Release proof bundle: test log, mutation report, Lean results, light/dark
  screenshots, hardware notes, clean-install transcript, guards/license output
  and signed checksums.

## Open

None. Topic 10 is closed.
- Q3: What is the mutation gate (score, diff scope, exceptions)?
- Q4: What runs in CI vs local vs hardware lab?
- Q5: What is the release proof bundle?

## Out of scope

- Formal verification of crypto, I/O, parsers or UI; use tests and vetted
  libraries there.
