# Sprint 09 — M4 Metasploit normal and lab profiles

Status: done (gate-green; proof in `docs/proof/sprint-09-msf.md`; CI 49837516695 green in 3m22s on `e46b939`)
Mode: gate-driven; backend and proof first, UI last

## Goal

Ship Metasploit as a standard external tool: raw `msfconsole` in a PTY,
curated inert presets, live module browser, explicit user module installation,
`msfvenom` planning/execution/verification/history, sessions through fixed
argv, and a guided lab profile with a disposable loopback target, walkthrough,
transcript/code store, reset and replay. Safety Mode stays separate and does not
gate the lab, raw console, presets, msfvenom, sessions or user modules.

## Scope

- Tool registry: `msfvenom` is registered beside `msfconsole` (15 tools total).
- Terminal: `TerminalManager::open_program` starts a trusted program with
  scrubbed environment and argv only; every session keeps a bounded transcript;
  `terminal_open`/PTY shell behavior unchanged. Frontend buffers terminal events
  from app boot until the view consumes them once.
- Content `content/msf/presets.json` (`crucible.msf-presets/v1`) with four
  curated workflows and `content/msf/exercises.json` (`crucible.msf-lab/v1`)
  with two guided exercises, embedded in `msf.rs` and validated in Rust and
  guards.
- Normal profile commands: `msf_presets`; `msf_console_open` (raw PTY, profile
  validation, fixed empty argv); `msf_modules`/`msf_module_install`/
  `msf_module_list`/`msf_module_remove`; `msf_sessions`; `msfvenom_options`/
  `msfvenom_plan`/`msfvenom_run`/`msfvenom_verify`/`msfvenom_payloads`.
- Module browser and session list run `msfconsole -q -x "show exploits; exit"`
  / `"show auxiliary; exit"` / `"sessions -l; exit"` via bounded `capture_argv`
  with documented table parsers and fixtures.
- User module install accepts an explicit absolute source folder, `.rb` file or
  `.zip` (deflate) path; validates components, symlinks, traversal, counts and
  sizes; copies `.rb` files into private 0600 app data `msf/modules`; returns a
  warning that user modules are not filtered/controlled and never run on
  install; lists and removes installed records. Encrypted archives are refused.
- msfvenom: payload and format allowlists, LHOST/LPORT validation, bind payload
  without LHOST, exact argv shape validated in `run_job`, private output path
  under `payloads/`, `MsfPayloadRecord` running → verified/failed with SHA-256,
  size and 0600 permissions on verification.
- Lab profile commands: `msf_lab_exercises`, `msf_lab_start`,
  `msf_lab_sessions`, `msf_lab_save_transcript`, `msf_lab_reset`,
  `msf_lab_replay`; app-owned disposable loopback HTTP fixture (`127.0.0.1:0`)
  with private 0600 request state; loopback-only target guard refusing public
  IPs, other private ranges, IPv6, hostnames, host interface names and
  mismatched ports before a session is stored; reset clears target state only
  while keeping transcript and code snapshot; replay creates a new session and
  run id and marks the previous session replayed.
- Storage schema v7 adds `msf_modules`, `msf_payloads`, `msf_lab_sessions`
  with validation, caps and v6→v7 migration preserving existing rows.
- UI: Toolbox → Metasploit becomes available (lazy chunk) with normal/lab
  profile switch; normal profile has raw console PTY, preset cards with copy,
  live module browser/filter, msfvenom builder/preview/history, session list and
  user module install/remove; lab profile has guided exercise cards and
  walkthrough, managed target form, console with transcript save/close, reset,
  replay and session store. Lab page exposes “Open MSF lab profile”.
- Guards: `check_msf_content` validates schemas, fields, references and
  embedded files; `check_msf_wiring` forbids Safety Mode gating in `msf.rs` and
  requires the explicit warning/console opener/lab host, port and reset tokens;
  self-tests mutate both.

## Non-goals

- Live Metasploit execution on the reference host/CI: binaries are absent; proof
  uses parser/argv fixtures and fake `msfconsole`/`msfvenom` scripts.
- Full Podman lab runner and Tier 1 containers (M4B); the lab profile target is
  a bounded disposable loopback HTTP fixture.
- Filtering or sandboxing MSF modules after install; raw console remains as-is.
- MSF RPC/database/workspace persistence; sessions interact only through the
  raw console command shown by Crucible.

## Contracts

- Everything is argv-only; console PTY uses the trusted resolved binary with
  scrubbed environment; module/session calls use fixed `-q -x` strings; no
  shell or generic root runner.
- `msfvenom` jobs must match `validate_msfvenom_job_args` in `run_job` and write
  only into the private `payloads` directory.
- User module install never executes code; installed files are private 0600
  under the app data directory; archive extraction rejects traversal, symlinks,
  oversize entries and encrypted/unknown entries.
- Lab session creation validates the managed loopback host/port before storing
  a row; reset clears target state only; replay never deletes the earlier
  session, transcript or code snapshot.
- Safety Mode has no gate in `msf.rs`/`msf_lab.rs`; UI copy states the surfaces
  are separate.

## Proof

- Gate: `scripts/test.sh` green — **317 Rust + 183 frontend = 500 tests**, 5
  Rust ignored; Lean models pass locally; release build 104,923 ms with no
  warnings (10,134,120 bytes).
- Rust: content validation; parsers; fake console PTY; fixed argv module/session
  calls; folder/file/zip module install and rejections; msfvenom plan/argv/
  verify/fake process; lab guard/target HTTP/state/reset/replay/transcript;
  schema v6→v7 migration.
- Frontend: msf model/page tests, Lab separation test and terminal buffer test;
  real app proofs in `docs/proof/sprint-09-msf.md` with screenshots
  `docs/screenshots/m4-msf-normal.png`,
  `docs/screenshots/m4-msf-modules.png` and
  `docs/screenshots/m4-msf-lab.png`.
- CI: run 49837516695 green in 3m22s on code/proof commit `e46b939`.

## Residual

- Real `msfconsole`/`msfvenom` absent on reference host and CI; fake-binary and
  fixture proof only. Real Framework output columns may differ by version.
- Lab target is the disposable loopback HTTP fixture, not a vulnerable
  container; M4B lab runner remains.
- Raw console is not filtered; app-mediated lab guard only.
- Full diff mutation report remains blocked by Tauri rebuild cost; Lean skips in
  CI; 100x/zero-bug proof not rerun (latest post-Sprint-08 in `plan/limits.md`).
