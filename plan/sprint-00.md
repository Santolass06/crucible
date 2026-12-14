# Sprint 00 — Foundation and plan

Dates: 2026-12-13
Owner: Crucible maintainer

## Goal

A private repository with a buildable Tauri scaffold, a researched and testable
plan, and a first CVE/feature research base.

## Work

- [x] Create private repo `Santolass06/crucible`
- [x] Scaffold Tauri 2 + React/TypeScript
- [x] Write `plan/` context, roadmap, architecture, features, rules, pitfalls
- [x] Launch research on CVEs, feature expansion, WhisperPair, network isolation
- [x] Review research reports and fold them into the plan
- [x] Add `scripts/test.sh` and guards
- [ ] Add the first Rust unit test
- [x] Write `TERMS.md` and the global Safety Mode design
- [x] Fold the CVE, feature, BLE, isolation, SEED, learning, UI/UX, visual and Urban reports into the plan
- [x] Record the external adapter model and `iw phy` capabilities
- [ ] Build the app once on Omarchy and capture a screenshot

## Proof

- `gh repo view` shows private visibility.
- `npm install && npm run build` succeeds.
- `scripts/test.sh` green.
- Screenshot of the scaffold window on the owner's desktop.

## Notes

The scaffold is intentionally minimal. M0 starts when the research is folded in
and the isolation/privilege contracts are reviewed.
