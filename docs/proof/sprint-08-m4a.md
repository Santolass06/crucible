# Sprint 08 — M4A proof (Arsenal, Hydra, Cameradar, reports)

Date: 2026-12-15. Reference host: Omarchy/Arch Linux, x86_64. No exact host
identity, home path, MAC, SSID or credential value is recorded in this
repository.

## Gate and build

- `scripts/test.sh`: green — guards self-test, guards, ESLint `--max-warnings 0`,
  Vitest, Vite build, Rust fmt, clippy `-D warnings`, Rust tests and both Lean
  models (`models: ok via lean`).
- Tests: **302 Rust + 168 frontend = 470 total** (5 Rust manual/environment tests
  ignored). New in Sprint 08: 23 Rust tests (template validation, local fixture
  Nmap run, confirmation/mode gate, Hydra plan/argv/parser/fake-run/cancel,
  Cameradar plan/parser/redacted export, report redaction/manifest/private
  files, schema v5→v6 migration) and 22 frontend tests (models and pages for
  Arsenal templates, Hydra, Cameradar and Reports).
- Release build: `npx tauri build --no-bundle` finished in 104,277 ms with no
  warnings (`release` binary 9,741,160 bytes).
- CI: run 49486918522 is green in 3m54s on commit `d532793`.

## Rust proof highlights

- `template_with_ip_and_port_runs_against_a_local_fixture` started a loopback
  TCP listener on an ephemeral port, resolved the embedded `tcp-port-check`
  template with `{IP}=127.0.0.1` and `{PORT}=<port>`, validated the argv and ran
  real Nmap; Nmap exited 0 and reported `<port>/tcp open`. It skips only when
  Nmap is absent in CI.
- `malformed_templates_are_rejected` rejects 13 malformed template shapes
  (wrong schema, unknown command, unsupported/unclosed placeholders, variable
  mismatch, duplicate variable, requires without command, destructive without
  warning, empty/non-HTTP references, zero timeout, unknown field).
- `variable_values_are_validated_and_never_split_arguments` rejects bad IPs,
  ports, MACs, masks and users, and proves `USER=bob;id` stays one argv element.
- `prepare_run_requires_confirmation_and_the_matching_safety_mode` proves
  confirmation is required and intrusive/destructive templates are refused
  below their mode.
- `schema_v5_database_migrates_to_v6_without_losing_wifi_rows` seeds v5
  handshake and wordlist rows, drops `arsenal_runs` and sets version 5, reopens
  through `Store::open`, verifies both rows survive and inserts an Arsenal run.
- Hydra: `plan_validates_single_credentials_and_service_url`,
  `plan_rejects_bad_credentials_targets_services_and_tasks`,
  `validate_job_args_rejects_arbitrary_hydra_flags`,
  `fake_hydra_run_emits_parseable_findings`,
  `fake_hydra_cancel_stops_the_process`,
  `parser_reads_hydra_found_lines_and_ignores_noise`.
- Cameradar: `plan_validates_the_target_and_builds_exact_args`,
  `job_args_reject_arbitrary_cameradar_flags`,
  `parser_extracts_cameras_and_credentials_without_rtsp_userinfo`,
  `parser_ignores_malformed_credentials_and_hostile_input`,
  `export_writes_private_redacted_and_local_files_without_overwrite`.
- Reports: `redacted_markdown_and_json_contain_evidence_without_secrets`
  injects Hydra `-p Sup3rSecret!Pass`, handshake passphrase
  `crackedpassphrase`, SSID and BSSID and asserts none appear in redacted
  Markdown or JSON while the evidence manifest carries the job log SHA-256 and
  the audit finding; `local_report_keeps_local_evidence_and_validates_requests`
  keeps local evidence; `saved_reports_are_private_exclusive_and_distinct`
  checks 0600 reports; `private_files_are_exclusive_and_private` checks
  `create_new` refusal.

## Real app proof (headless Sway, release binary)

Environment: headless Sway 1500x1800, fresh `XDG_*` under
`/tmp/crucible-s8-state`, settings `safe` with terms accepted, local loopback
HTTP fixture on `127.0.0.1:18080`.

- **Arsenal**: opened Toolbox → Arsenal; Safe mode showed the two Safe
  templates (`tcp-port-check`, `service-fingerprint`) and no intrusive
  templates. Entered `{IP}=127.0.0.1` and `{PORT}=18080`; Preview showed
  `nmap -sT -Pn -n -p 18080 127.0.0.1`, "No command has run yet" and the
  Confirm-and-run button disabled until "I reviewed the resolved command and
  target" was ticked. Confirm and run started
  `job-1a2788e2f98-1172277-0`, persisted `arsenal-1a2788e2f98-0` in
  `arsenal_runs` (safe, nmap, exact argv, linked job) and the job exited 0. Nmap
  output stored 0600 reported `18080/tcp open unknown`.
  Screenshot: `docs/screenshots/m4a-arsenal.png`.
- **Hydra**: opened Toolbox → Hydra; entered username `admin` and a single
  password; Preview rendered the planned command with `-p [redacted]` and
  `ssh://127.0.0.1:22`. Hydra is absent on the reference host, so live
  execution is not claimed; fake-binary runner, cancel and parser tests cover
  the execution path. Screenshot: `docs/screenshots/m4a-hydra.png`.
- **Cameradar**: opened Toolbox → Cameradar; Preview rendered
  `cameradar --targets 127.0.0.1 --ui plain`. Cameradar is absent on the
  reference host; parser and redacted export fixtures cover output handling,
  and the UI notes this. Screenshot: `docs/screenshots/m4a-cameradar.png`.
- **Reports**: opened Toolbox → Reports with redaction on by default; Build
  report saved a private Markdown bundle under the state reports directory with
  2 evidence items: the Nmap job log (SHA-256
  `5dd28c492674d6a99661a2cc636c89a755126e737fd46ddea68ebaf0aff1ee65`, 966 bytes)
  and the Arsenal run (SHA-256
  `50c74a5209e8a55e415576ee33706946f3e6594130990080fbe5cbd09b5b3e2b`, 43
  bytes). The report is copied to `docs/proof/m4a-project-report.md`.
  Screenshot: `docs/screenshots/m4a-reports.png`.
- OCR inspection of all four screenshots found no username, home path or
  secret value; the Reports notice shows only the `/tmp/crucible-s8-state`
  proof data path.

## Residual

- `hydra` and `cameradar` binaries are absent on the reference host and in CI;
  their execution paths are covered by plan/argv validation, fake-binary
  runner/cancel tests and parser/export fixtures, not a live run.
- Metasploit normal/lab profiles, `msfvenom` and sessions remain Sprint 09; the
  Metasploit Toolbox card is still marked roadmap because the binary is absent.
- Full diff mutation report not completed: Tauri rebuild cost remains the
  Sprint 06 blocker; the partial mutation work is unchanged.
- Lean is not installed in CI (explicit skip there); local gate ran both Lean
  models and differentials.
