# Sprint 09 — M4 Metasploit proof (normal and lab profiles)

Date: 2026-12-16. Reference host: Omarchy/Arch Linux, x86_64. No exact host
identity, home path, MAC, SSID or credential value is recorded in this
repository.

## Gate and build

- `scripts/test.sh`: green — guards self-test, guards, ESLint
  `--max-warnings 0`, Vitest, Vite build, Rust fmt, clippy `-D warnings`, Rust
  tests and both Lean models (`models: ok via lean`).
- Tests: **317 Rust + 183 frontend = 500 total** (5 Rust manual/environment tests
  ignored). New in Sprint 09: 15 Rust tests (embedded presets/exercises, module
  and session parsers, fake console PTY, fixed-argv module/session calls, user
  module folder/file/zip install and rejection, msfvenom plan/argv/verify/fake
  process, lab guard/target/HTTP-state/reset/replay/transcript, schema v6→v7
  migration) and 15 frontend tests (msf model, Metasploit normal and lab page,
  Lab separation copy, terminal event buffer).
- Release build: `npx tauri build --no-bundle` finished in **104,923 ms** with
  no warnings (`release` binary 10,134,120 bytes; SHA-256
  `2deb8f1042a9cdd02cf55d41f7e4346629fdf71540a7561690a9bf87c6871be5`).
  The lazy Metasploit chunk keeps the main bundle at 496.55 kB (under the
  500 kB Vite warning threshold) and the xterm runtime is shared only by the
  lazy terminal and Metasploit chunks.
- CI: recorded in `plan/sprint-09.md` and `plan/CONTEXT.md` after the gate run.

## Real Metasploit binaries

`msfconsole` and `msfvenom` are absent on the reference host, so no live
Metasploit Framework run is claimed. The real-app proof below used two fixture
scripts in `/tmp/crucible-s9-fakebin` (mode 0755, owned by the invoking user,
prefixed to `PATH` only for the proof process) that implement the exact fixed
argv contracts:

- `msfconsole --version`, `-q -x "show exploits; exit"`,
  `-q -x "show auxiliary; exit"`, `-q -x "sessions -l; exit"`, and an
  interactive PTY banner/prompt loop.
- `msfvenom --version` and `-p ... -f ... -o <private path>` writing a 21-byte
  fixture artifact.

When the real packages are installed, the same code paths resolve and execute
`msfconsole`/`msfvenom` through the tool registry, PTY opener, fixed-argv
`capture_argv` and the shared job runner.

## Rust proof highlights

- Embedded content: `embedded_presets_and_exercises_are_valid` loads the four
  curated presets and two guided exercises, and rejects wrong schema, empty
  lists, duplicate ids, non-http references, unknown fields and malformed
  exercises.
- Console PTY: `msf_console_profile_validation_and_fake_binary_pty` rejects an
  unknown profile, starts a fake console through `TerminalManager::open_program`
  with a scrubbed environment, observes its output and transcript, sends input
  and closes it cleanly; the transcript disappears with the session.
- Module browser and sessions:
  `module_table_parser_handles_numbered_and_unnumbered_rows`,
  `sessions_parser_reads_aligned_table`,
  `modules_and_sessions_run_fixed_argv_and_parse_output` prove the fixed
  `-q -x` argv, html-free parsing, deduplication, malformed row rejection and
  aligned session columns.
- User modules:
  `module_install_requires_explicit_path_copies_privately_and_never_runs`
  installs a chosen folder, single `.rb` file and `.zip` archive (including a
  nested `exploits/` path), verifies 0600 private files and SHA-256 records,
  the explicit warning text, zero created jobs (nothing auto-runs), duplicate
  and symlink refusal, non-`.rb` refusal, and zip traversal refusal. A new
  direct `zip` 2.6.1 dependency (deflate only) supports archive install; no
  code runs from an archive.
- msfvenom:
  `msfvenom_plan_builds_exact_args_and_rejects_bad_requests` proves the exact
  allowlisted payload/format/LHOST/LPORT/output-shape argv, bind payload
  without LHOST, rejection of unknown payloads/formats, invalid LPORT/LHOST,
  arbitrary flags and output paths outside the private `payloads` directory.
  `msfvenom_verify_hashes_and_locks_the_generated_payload` and
  `fake_msfvenom_process_generates_payload_and_verification_hashes_it` prove a
  real fake process writes the file, the job exit is recorded, SHA-256 and size
  are persisted, permissions tighten to 0600 and a missing file becomes
  `failed`.
- Lab target guard and lifecycle:
  `lab_target_guard_refuses_public_ip_and_host_interfaces` rejects public,
  private-LAN, IPv6, host-interface and malformed hosts and mismatched ports;
  `lab_session_start_refuses_public_targets_before_storing_anything` proves no
  session row is created; `lab_target_serves_http_writes_state_and_reset_clears_state_only`
  proves the disposable loopback target answers HTTP with `Server:
  CrucibleLab/1.0`, writes private 0600 request state and clears only that state
  on reset; `lab_reset_keeps_transcript_and_code_and_replay_gets_new_run_id`
  proves reset keeps transcript and step snapshot, replay creates a new session
  and run id while marking the old record `replayed` with its transcript/code
  intact; `lab_transcript_is_bounded_and_rejects_nul` caps transcripts at
  256 KiB and rejects NUL.
- Schema: `schema_v6_database_migrates_to_v7_without_losing_rows` seeds v6
  Arsenal and WiFi handshake rows, drops the new MSF tables, reopens to v7 and
  round-trips module, payload (running → verified) and lab session rows while
  rejecting malformed transcripts, code snapshots and ports.

## Frontend proof

- `src/features/msf/model.test.ts` covers module filtering, inert preset text,
  lab target validation, LHOST/LPORT validation and shell-free msfvenom preview
  formatting.
- `src/pages/MetasploitPage.test.tsx` proves the normal page states Safety Mode
  separation, starts with no auto-run calls, opens the raw console only on
  click, loads/filters live modules, validates msfvenom inputs, renders the
  planned argv and verified payload history, lists sessions, requires an
  explicit module source and shows the no-filter/never-run warning; the lab page
  shows the walkthrough, refuses `8.8.8.8` and `wlo1` before calling the
  controller, starts the managed loopback target, shows the saved transcript
  and code step count, and wires reset/replay.
- `src/pages/LabPage.test.tsx` locks the “separate surface from Safety Mode”
  copy and the Lab → MSF lab profile entry point.
- `src/platform/terminal-buffer.test.ts` locks replay-once buffering so fast
  terminal output emitted before the xterm view subscribes is not lost.

## Guards

`scripts/guards.py` adds `check_msf_content` (schema, required fields, unique
ids, difficulty, commands, http(s) references, `include_str!` embedding drift
between `content/msf/*.json` and `src-tauri/src/msf.rs`) and `check_msf_wiring`
(no `SettingsStore`/`safety_mode` in `msf.rs`, explicit module warning text,
fixed-argv console opener, loopback host/port guards and reset timestamp in
`msf_lab.rs`). Both have self-test mutations.

## Real app proof (headless Sway, release binary)

Environment: headless Sway 1500x1800, fresh `XDG_*` under
`/tmp/crucible-s9-state`, settings `safe` with terms accepted, fixture
`msfconsole`/`msfvenom` in `/tmp/crucible-s9-fakebin` on `PATH` for the app
process only.

- **Normal profile**: Toolbox → Metasploit opened with 8/15 tools ready (the
  fixture msfconsole/msfvenom were detected via `--version`). The page stated
  “not gated by Safety Mode” and “separate surfaces”; Safe mode showed the
  normal profile unchanged. Raw msfconsole opened in the PTY, displayed the
  demo banner and `msf6 >` prompt and accepted typed `search smb`; closing the
  console ended the child. Live module browser loaded three fixture exploits
  with `path/rank/disclosure/description` columns. msfvenom previewed
  `msfvenom -p linux/x64/meterpreter/reverse_tcp "LHOST=127.0.0.1"
  "LPORT=4444" -f elf -o /tmp/crucible-s9-state/data/crucible/payloads/payload-...elf`;
  Generate ran the fake binary, job exited 0, and `msf_payloads` persisted
  `verified` with SHA-256
  `0b932baa3a6d060f46a18e520f1bf81236207a0e2f489cbb2baa0686617302bc`, 21 bytes,
  and a 0600 file whose actual `sha256sum` matched. Sessions listed one fixture
  meterpreter row via fixed `-q -x "sessions -l; exit"`. User module install
  from `/tmp/crucible-s9-source/exploits/custom/custom.rb` copied it to the
  private `msf/modules/exploits/custom/custom.rb` (0600, SHA-256 recorded),
  displayed the warning, and created no job.
  Screenshots: `docs/screenshots/m4-msf-normal.png` (raw PTY, prompt, presets,
  Safety Mode separation) and `docs/screenshots/m4-msf-modules.png` (live
  module table, msfvenom preview and verified payload history, sessions entry).
- **Lab profile**: Lab → Open MSF lab profile opened the guided exercise
  page with the lab-not-Safety-Mode copy. Start exercise created
  `msf-lab-...` with target `127.0.0.1:44571`, run id
  `msf-run-1a27f89d8b8-3`, active status, three-step code snapshot and empty
  transcript. A curl request to `http://127.0.0.1:44571/` returned HTTP 200,
  `Server: CrucibleLab/1.0`, body `Crucible disposable lab target` /
  `requests: 1`; the private state file was 0600 and recorded `GET /`. The lab
  console opened the fixture msfconsole PTY banner/prompt; Close lab console
  saved a 75-character transcript. Reset target removed the target state file
  while the session still kept its 75-character transcript and three-step code
  (status `reset`, `reset_at` set). Replay created a new session/run id with
  empty transcript and three-step code, marked the previous session `replayed`
  and kept its transcript/code. The UI selected the new active session.
  Screenshot: `docs/screenshots/m4-msf-lab.png` (guided walkthrough, active
  target, transcript and two-session store with 75-char replayed transcript).
- OCR inspection of the three screenshots found no username, home path or
  secret value; only `/tmp/crucible-s9-state` proof paths and fixture module
  names appear.

## Defects found and fixed during Sprint 09 proof

- Metasploit page lazy chunk lacked xterm/terminal CSS so the PTY rendered as a
  blank frame; `MetasploitPage.tsx` now imports the xterm and terminal
  stylesheets.
- Terminal output emitted before a React terminal view subscribed was lost
  (instant fake console prompt blank until input); added `terminal-buffer.ts`,
  app-level terminal listener startup and replay-once consume, locked by
  `terminal-buffer.test.ts`.
- A fast msfvenom job exited before `activePayloadRef` was set, leaving the
  payload `running`; `runPayload` now rechecks `listJobs` after setting the
  active ref, matching the existing fast-job pattern; re-verified in the real
  app proof.
- Replay left the earlier session selected and the Lab page still said there was
  no MSF lab profile/session store; replay now selects the new session and the
  Lab banner copy was corrected.

## Residual

- Real `msfconsole` and `msfvenom` are absent on the reference host and CI; the
  proof is fixture/fake-binary plus parser/argv tests, not a live Framework
  run. Real module output columns can vary by Framework version.
- The lab profile target is the app-owned disposable loopback HTTP fixture, not
  a vulnerable container; the full rootless Podman lab runner and Tier 1
  containers remain M4B. The raw msfconsole in either profile is exposed as-is
  and is not filtered by Crucible; the target guard applies to app-mediated lab
  session creation/selection.
- User module install supports folder, `.rb` file and `.zip` (deflate);
  encrypted channels and proprietary formats are not handled. Adding the direct
  `zip` crate changes the dependency tree; the 100x/zero-bug proof was not rerun
  for Sprint 09 (latest remains after Sprint 08 in `plan/limits.md`).
- Full diff mutation report is still blocked by Tauri rebuild cost; Lean is
  still skipped in CI and both models pass locally.
