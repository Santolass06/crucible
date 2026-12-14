# Sprint 01 — M0 foundation

Status: in progress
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
- `crucible-helper` skeleton: JSON request, allowlist, argv, no shell; tests.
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
`list_tools`, `doctor`, `list_adapters`, `run_job`, `cancel_job`.

Frontend Safety helper:

```ts
export type SafetyMode = "safe" | "intrusive" | "destructive";
export function canRun(variant: SafetyMode, current: SafetyMode): boolean;
export function visibleModes(current: SafetyMode): SafetyMode[];
```

## Gate

- `scripts/test.sh` green: guards, ESLint, Vitest, Rust fmt/clippy/test.
- `scripts/models.sh` green or explicitly skipped with a recorded reason.
- `cargo-mutants` report on the diff, survivors reviewed.
- Real Tauri window screenshot.
- No PII, no comments in code, no fixed sleeps, no `useEffect` outside
  `src/platform/effects.ts`.
