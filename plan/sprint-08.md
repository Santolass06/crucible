# Sprint 08 — M4A Arsenal execution, Hydra, Cameradar and report bundle

Status: done (gate-green; CI 49486918522 green on d532793; proof in `docs/proof/sprint-08-m4a.md`)
Mode: gate-driven; backend and proof first, UI last

## Goal

Ship the non-Metasploit half of M4: curated Arsenal command templates with
strict `{VAR}` substitution, dry-run preview, explicit confirmation, Safety
Mode gating and persisted runs; a Hydra dialog with validated argv plans, fake
run proof and cancel; a Cameradar scan plan, plain-output parser and redacted
export; and a project-scoped Markdown/JSON evidence report with SHA-256
evidence manifest and secret redaction.

Metasploit (normal and lab profiles, msfvenom, sessions) moves to Sprint 09 so
the console/session lifecycle and lab target guard get their own proof.

## Scope

- Content `content/arsenal/*.json`: curated embedded templates with schema
  `crucible.arsenal/v1`, `id`, `name`, `description`, `mode`, `command`, `args`,
  `variables`, `requires`, `risk`, `timeoutMs`, optional `warning` and
  `references`. Supported variables: `{IP}`, `{PORT}`, `{MAC}`, `{GW}`,
  `{MASK}`, `{USER}`. Validation is structural in Rust and in `guards.py`.
- Arsenal execution: `arsenal_templates`, `arsenal_plan`, `arsenal_run`,
  `arsenal_runs`; plan resolution rejects unknown/missing variables, malformed
  values, leftover braces and shell-injection attempts; `arsenal_run` requires
  `confirmed: true`, re-reads the global Safety Mode, refuses above-mode
  templates before spawning, runs argv-only through the shared job runner and
  persists an `arsenal_runs` row (schema v6) with the job id and log.
- Hydra: `hydra_services`, `hydra_plan`, `hydra_parse_output`; service
  allowlist with default ports, host/IP target validation, username/password or
  wordlist ID (resolved from the private wordlist store), tasks 1-16, bounded
  timeout; `run_job` validates Hydra argv against the Crucible plan shape.
  Output parser reads `[port][service] host: ... login: ... password: ...`.
  Hydra is an external tool run from the Toolbox, not gated by Safety Mode.
- Cameradar: `cameradar_plan`, `cameradar_parse_output`, `cameradar_export`;
  target validation, argv validation, plain-output parser for RTSP URLs and
  `Username:`/`Password:` pairs (RTSP userinfo stripped), private 0600
  Markdown/JSON export with redaction on by default.
- Reports: `report_build` gathers a project's jobs (log SHA-256 and size), CVE
  runs, audits and findings, handshakes, wordlists metadata and Arsenal runs
  into a deterministic Markdown or JSON bundle under the private reports
  directory. Redaction on removes handshake SSIDs/BSSIDs/passphrases, hydra
  `-p` and other secret argv values, and scrubs those secret strings from the
  rendered output; local reports keep them. Files are created `create_new`
  0600 and never overwrite.
- Storage: schema v6 adds `arsenal_runs`; migration from v5 preserves WiFi
  handshake/wordlist/crack rows.
- UI: Arsenal page gains curated template cards filtered by Safety Mode with
  variable inputs, dry-run preview, confirmation and run history; new Toolbox
  modules for Hydra, Cameradar and Reports with project context and redaction
  controls.
- Guards: content and embedding check for Arsenal templates; self-test catches
  a destructive template without warning and a mismatched variable list.

## Non-goals

- Metasploit normal/lab profiles, msfvenom, sessions and user modules (Sprint
  09).
- Live Hydra/Cameradar execution on the reference host: both binaries are
  absent there, so proof uses argument validation, fake-binary runner tests and
  parser/export fixtures. Real runs work through the same job runner when the
  packages are installed.
- Persisting parsed Hydra/Cameradar output in SQLite; job logs are the
  evidence and the project report hashes them.

## Contracts

- Template content is embedded at build time and guarded against drift between
  `content/arsenal/` and `arsenal_templates.rs`.
- All execution is argv-only via the shared `runner::start_job`; no shell, no
  template concatenation into a shell string.
- `arsenal_run` fails closed without confirmation or above-mode; Hydra and
  Cameradar jobs validate their exact argv shape in `run_job`.
- Reports never upload data; redacted output is the default in the UI and has
  no handshake passphrase, SSID/BSSID, or secret argv values.

## Proof

- Gate: `scripts/test.sh` green (guards self-test, guards, ESLint
  `--max-warnings 0`, Vitest, Vite build, Rust fmt, clippy `-D warnings`, Rust
  tests, Lean models) — **302 Rust + 168 frontend = 470 tests**, 5 Rust
  ignored; release build `npx tauri build --no-bundle` warning-free in
  104,277 ms.
- Rust: template schema/malformed tests; `{IP}`/`{PORT}` template resolved
  against a local loopback TCP listener with real Nmap
  (`template_with_ip_and_port_runs_against_a_local_fixture`);
  plan mode/confirmation gates; Hydra plan/argv/parser/fake-run/cancel;
  Cameradar plan/parser/redacted export; report redaction/evidence
  manifest/private files; schema v5->v6 migration.
- Frontend: Arsenal template model and page tests; Hydra model/page tests;
  Cameradar model/page tests; Reports page tests.
- Guards: `check_arsenal` validates schema, placeholders, typed variable list,
  mode/warning, references and embedded `include_str!` files; self-test
  mutates a destructive template without warning and mismatched variables.
- Real app (`docs/proof/sprint-08-m4a.md`): headless Sway release run opened
  Arsenal, entered `127.0.0.1:18080`, previewed
  `nmap -sT -Pn -n -p 18080 127.0.0.1`, required the review checkbox, ran the
  template against the loopback HTTP fixture (job exit 0, `18080/tcp open`),
  persisted `arsenal_runs`, previewed redacted Hydra and Cameradar plans, and
  built a redacted report with 2 evidence items and matching SHA-256 hashes.
  Screenshots: `docs/screenshots/m4a-arsenal.png`,
  `docs/screenshots/m4a-hydra.png`, `docs/screenshots/m4a-cameradar.png`,
  `docs/screenshots/m4a-reports.png`; report:
  `docs/proof/m4a-project-report.md`.
- CI: run 49486918522 green in 3m54s on code/proof commit `d532793`.

## Residual

- `hydra` and `cameradar` are absent on the reference host and CI; fake-binary
  runner/cancel tests plus parser/export fixtures cover their paths.
- Metasploit normal/lab profiles, `msfvenom` and sessions move to Sprint 09.
- Full diff mutation report remains blocked by Tauri rebuild cost (Sprint 06
  blocker); Lean stays out of CI with explicit skip while local gate runs both
  models.
