# Sprint 01 — M0 foundation

Status: done (hardening pass; mutation tooling follow-up)
Mode: gate-driven, no fixed deadline

## Goal

A usable foundation: five-destination shell, Scratch project context, command
palette, Terms gate, global Safety Mode, read-only tool/adapter doctor, argv-only
runner, helper skeleton, and a real test gate.

## Scope

- Frontend shell: Home, Projects, Lab, Toolbox, Settings; Scratch; palette.
- Safety Mode: Safe / Intrusive / Destructive, persisted; CVE/lab visibility
  helper; no per-action consent.
- Terms gate: accepted once, versioned.
- Backend settings in `~/.config/crucible/settings.json`, atomic write.
- Tool registry: detect binaries and versions; no install yet.
- Doctor: tools, helper, adapters, disk, stale namespace check.
- Adapter inventory: read-only `iw`/sysfs; external MT7612U class and internal.
- Runner: argv-only, streaming events, cancel; no shell.
- `crucible-helper` skeleton: JSON request, `self-check` only, no generic
  execution verb; tests.
- First Rust unit test and frontend tests.
- Lean model for Safety Mode visibility + differential test.
- `scripts/test.sh`, `scripts/models.sh`, `scripts/mutation.sh`, CI workflow.
- Build the real Tauri window and capture one screenshot.

## Out of scope

- Terminal and Nmap pages (M1).
- Lab runner (M4B).
- Real privileged helper installation/polkit (M3/M0 follow-up).
- WiFi operations beyond read-only inventory.

## File ownership

Frontend agent:
- `src/App.tsx`, `src/App.css`, `src/main.tsx`
- `src/platform/api.ts`, `src/platform/effects.ts`
- `src/features/safety/model.ts`
- `src/components/**`, `src/pages/**`
- `index.html`

Backend agent:
- `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json`
- `src-tauri/src/**`, `src-tauri/tests/**`
- `src-tauri/src/bin/crucible-helper.rs`

QA agent:
- `package.json`, `package-lock.json`
- `eslint.config.js`, `vitest.config.ts`, `src/test/setup.ts`
- `src/**/*.test.ts` (only test files)
- `.github/workflows/ci.yml`
- `scripts/test.sh`, `scripts/models.sh`, `scripts/mutation.sh`
- `proofs/**`

## Contracts

Tauri commands:

```ts
type SafetyMode = "safe" | "intrusive" | "destructive";
type Settings = {
  safety_mode: SafetyMode;
  terms_accepted_version: string | null;
  theme: "dark" | "light";
};
type ToolReport = { id: string; binary: string; installed: boolean; version: string | null; required: boolean };
type Adapter = { name: string; driver: string; bus: "usb" | "pci" | "other"; mac: string; modes: string[]; internal: boolean };
type DoctorReport = { tools: ToolReport[]; adapters: Adapter[]; helper: boolean; disk_free_gb: number; stale_netns: boolean; notes: string[] };
```

Commands: `app_info`, `get_settings`, `set_safety_mode`, `accept_terms`,
`doctor`, `run_job`, `cancel_job`.

Frontend Safety helper:

```ts
export type SafetyMode = "safe" | "intrusive" | "destructive";
export function canRun(variant: SafetyMode, current: SafetyMode): boolean;
export function visibleModes(current: SafetyMode): SafetyMode[];
```

## Gate

- `scripts/test.sh` green: guards, ESLint, Vitest, build, Rust fmt/clippy/test,
  Lean.
- `scripts/bench.sh` records the performance floor.
- `scripts/models.sh` green via Lean.
- `scripts/mutation.sh` attempted settings; 31 mutants were unviable because
  `cargo-mutants` cannot build the Tauri crate in its scratch directory. Follow-up:
  use `--in-place` or a non-Tauri mutation crate.
- Real Tauri window screenshots:
  - `docs/screenshots/m0-terms.png`
  - `docs/screenshots/m0-home.png`
- No PII, no comments in code, no fixed sleeps, no `useEffect` outside
  `src/platform/effects.ts`.

## Proof log

- Frontend: 5 Safety Mode tests.
- Rust: 37 unit + 2 helper integration tests.
- `scripts/test.sh`: all checks passed.
- `scripts/bench.sh`: Doctor 1030.9 ms -> 11.5-13.4 ms cold (77-89x) and
  1.3 ms warm (about 800x); tool detection 1001.8 ms -> 10.8-11.9 ms cold
  (88-93x) and 0.07 ms warm (about 14,000x); `airodump-ng` probe 1001.5 ms ->
  0.8 ms and version corrected from `"0m"` to `1.7`.
- `scripts/test-fast.sh`: 20.4 s -> 1.3-1.8 s; `scripts/test.sh` about 4.2 s.
  The 20 s was a background-SIGINT test artifact, not product time.
- Production Tauri window (embedded assets, strict CSP): window mapped in
  140-158 ms; first painted frame in 612-629 ms with the capture loop, 347-497
  ms with the lighter measurement. See `plan/limits.md`.
- Screenshot: Home shows Scratch, Safe badge, 6/14 tools, 2 adapters, Doctor.
- Security: helper generic `run` removed; opener plugin/capability removed;
  strict CSP; scrubbed child environment; bounded argv/output/concurrency;
  settings 0600 in a 0700 directory; `forbid(unsafe_code)`.
- Known gaps: helper is not installed yet; runner is not wired to a UI page;
  terminal/Nmap are M1; mutation tooling is blocked by the Tauri scratch build.
