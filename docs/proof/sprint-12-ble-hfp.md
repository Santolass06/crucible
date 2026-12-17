# Sprint 12 proof — scoped BlueZ pairing agent, HFP AG diagnostics/capture, privacy A/B/C

Date: 2026-12-16. Code: Sprint 12 working tree; release binary built on the
Arch/Omarchy reference host with BlueZ 5.88 (`hci0`), PipeWire 1.6.12,
WirePlumber 0.5.x and `pactl`/`pw-record`. Headless Sway ran at 1500x1800 with
software rendering and state under `/tmp/crucible-s12-state`. No lightning
cable or physical BLE audio card was available; real host diagnostics and the
fail-closed guard were exercised in the app, while audio capture, encryption,
upload and pairing agent callbacks were exercised with unit/mock tests.

## Gate and release

- `scripts/test.sh` green: guards self-test and clean guards, ESLint
  `--max-warnings 0`, Vitest, Vite build, rustfmt, clippy `-D warnings`, Rust
  tests and Lean models.
- Tests: **617 passing** = 391 Rust passed (12 ignored) + 226 frontend passed.
  `BlePage` lazy chunk 37.71 kB (gzip 8.95 kB), `SettingsPage` 9.52 kB (gzip
  2.47 kB), main chunk **474.96 kB** (gzip 136.83 kB), zero Vite warnings.
- Release build `npx tauri build --no-bundle`: warning-free, 141 s (2m21s),
  binary `src-tauri/target/release/crucible` 13,325,032 bytes SHA-256
  `0b6f7ad66377b80e4cefd18b0b07bc9a98afda3649c24b1b82424b8c1ad6c8ac`;
  helper 2,977,768 bytes SHA-256
  `b68dbd5b803a8452992a3e82aec39952357009f04c85f8430159d1ec60d10273`.
- CI run **49933984301** is green in **5m4s** on code/proof commit `450566f`.

## Automated proof

- **Privacy levels** (`settings.rs`, `ble/hfp.rs`, UI): defaults to `a`;
  parses/serializes `a|b|c`; unknown rejected; `SettingsPage` renders all
  three levels, selected summary, disabled-while-saving state and the
  never-persisted note. A/B/C tests prove account/session keys never appear
  in settings/storage/HFP code or files: A writes no key; B/C create only a
  private 0600 local recording key for `.cruhfp` recording encryption.
- **HFP diagnostics/source verification**: pactl JSON fixtures parse BlueZ
  cards, AG profiles, active profile, sources, codec/rate and server name;
  source verification accepts only `device.api=bluez5`,
  `media.class=Audio/Source`, `bluez_input.*`, exact target address and HFP
  profile/codec; host-only, other-device, wrong-profile sources and bad
  MACs are rejected. `diagnostics_from_json` shows masked target/card/source
  and `capture_supported`. `capture_with_env_passes_the_wire_runtime_directory_after_scrubbing`
  proves extra env entries survive the scrubbed command environment.
- **Capture and WAV**: duration 1–60 s validation; privacy/Safety
  Mode/lab-target scope matrix (A/B lab-only, C normal in Destructive, all
  modes below Destructive refused); fixed-argv `pw-record` mono s16
  diagnostics; WAV finalization rebuilds RIFF/fmt/data sizes, rejects bad
  headers/rate/channels and all-silent audio, computes SHA-256 and duration;
  temp/final files are private 0600 `create_new`; `run_capture_session`
  keeps encrypted `.cruhfp` at B, decrypts/validates it, discards to metadata
  only, rejects silent captures, deletes temp files, records metadata and
  validates schema; delete removes the kept file; privacy change and Safety
  Mode drop send `Some(false)` to cancel active capture; recording unkept
  files are removed on every failure path.
- **Encryption**: `.cruhfp` AES-256-CTR + HMAC-SHA256 round-trip, tampering
  and wrong-key rejection; RFC 4231 HMAC vector; local recording key file
  0600 and size/owner validated.
- **Upload**: requires privacy C, Destructive mode, explicit per-run
  confirmation and `https://` endpoint with no userinfo/query/fragment/control
  chars; A/B, HTTP, FTP, userinfo, query, empty host and missing
  confirmation rejected; fixed curl args contain `--proto =https`,
  `--tlsv1.2`, `--max-filesize` and `--upload-file`; upload failure updates
  status to `failed`, success to `uploaded` with host/time, and temp upload
  files are always removed.
- **Storage schema v10**: `schema_v9_database_migrates_to_v10_and_round_trips_hfp_recordings`
  migrates a v9 database, preserves rows, round-trips recordings, upload
  metadata and delete marker, rejects bad SHA/file traversal/project and
  refuses upload metadata for deleted/unkept rows; `ble_hfp_recordings` has
  no account/session/key columns; existing v8→v9 and earlier migrations pass.
- **Real BlueZ pairing agent**: `scoped_agent_rejects_non_confirmation_requests_and_is_not_default`
  asserts the constructed `Agent1` is not default, has `request_confirmation`
  and explicit denying handlers for pin/passkey/authorization/service;
  `scoped_agent_only_confirms_the_lab_target_with_a_six_digit_passkey` covers
  normalized target matching, wrong-device rejection, invalid 7-digit
  passkey rejection, non-confirmation rejection and confirmation state;
  `BluezGattTransport::pair` checks `is_paired()`, registers the scoped
  agent, waits for the numeric-comparison prompt, aborts on mismatches and
  aborts/unregisters on rejection, confirmation completion or disconnect.
- **Guards**: `check_hfp_wiring` self-test mutates HFP code (shell/account
  key), storage table (account key column), mod wiring, BlueZ agent and
  pairing validator fixtures and confirms each mutation is rejected;
  clean guards pass.

## Real app proof (headless Sway release binary)

State: fresh `/tmp/crucible-s12-state`, settings initial
`{"safety_mode":"safe","terms_accepted_version":"2026-12-14","theme":"dark","active_project_id":null,"ble_privacy_level":"a"}`,
`PRAGMA user_version = 10`. The app used the real PipeWire session via the
user runtime directory, while Wayland was a headless Sway output.

1. **Settings privacy A/B/C.** Settings showed the BLE privacy section with
   Privacy A selected, A/B/C segments, the A summary (lab-only HFP, local
   0600 WAV, no upload) and the explicit note that account and session keys
   are generated in memory, zeroized on drop and never persisted, logged,
   exported or uploaded at any privacy level. Clicking the C segment saved
   `"ble_privacy_level": "c"` in `settings.json` and updated the notice and
   summary to normal/lab HFP with encrypted local recordings and optional
   explicit HTTPS upload. Screenshot `docs/screenshots/m5-settings-ble-privacy.png`.
2. **Safety Mode change.** The top-bar Safety Mode control was opened and
   Destructive selected; UI showed the Destructive banner and
   `Safety: Destructive`, and `settings.json` recorded
   `"safety_mode": "destructive"`.
3. **BLE page and real HFP diagnostics.** Opening Toolbox → BLE loaded the
   page with active BlueZ (`hci0`, BlueZ 5.88). The HFP section showed
   `pactl available`, `pw-record available`, `Source not verified`, server
   `PulseAudio (on PipeWire 1.6.12)`, **0 BlueZ audio card(s)** and **6
   source node(s)**, with the message that no BlueZ audio card is present and
   capture cannot start without a verified source. In Safe mode the start
   button was disabled with “HFP AG capture requires Destructive Safety Mode”.
   Screenshot `docs/screenshots/m5-ble-hfp-diagnostics.png`.
4. **Fail-closed target verification.** A real BlueZ all-BLE scan was started
   to exercise the real adapter, then stopped; its ephemeral rows were
   deleted from the proof database. A synthetic `Demo Buds` row
   (`AA:BB:CC:DD:EE:FF`, model `0x1D41CD`) was seeded in the ephemeral state
   for a deterministic target proof, selected in the device table, and
   inspected in Destructive mode with privacy C. The HFP panel showed target
   `AA:BB:CC:**:**:**`, `card not found`, no verified source, and the explicit
   refusal “no verified bluez5 HFP source for AA:BB:CC:**:**:**; refusing to
   record the host microphone or another source”, plus the fail-closed UI
   note. No `ble/` capture directory was created and
   `ble_hfp_recordings` remained at 0; no capture process started.
   Screenshot `docs/screenshots/m5-ble-hfp-failclosed.png`.
5. **Screenshots privacy check.** OCR of the committed screenshots found no
   full MAC address, username, hostname or serial; the only device shown is
   the synthetic masked `AA:BB:CC:**:**:**` fixture. Exact real nearby device
   rows from the short scan stayed only in the ephemeral `/tmp` state and were
   removed.

## Defects found and fixed during the sprint

1. **PipeWire tools lost `XDG_RUNTIME_DIR` under scrubbed env.** The real app
   proof showed `pactl ... Connection refused` because `command::capture_argv`
   clears the environment and `pactl`/`pw-record` need the user runtime
   directory. Fixed by adding `capture_argv_with_env` (still scrubbed, only
   explicit entries added) and passing the validated user runtime directory
   to `pactl` and `pw-record`; locked by
   `capture_with_env_passes_the_wire_runtime_directory_after_scrubbing` and
   re-verified live with `PulseAudio (on PipeWire 1.6.12)` and 6 source nodes.
2. **Diagnostics preferred the Pulse socket path over the server name.**
   `parse_pactl_info_json` read `server_string` first, which on this host is
   `/run/user/.../pulse/native`, not `PulseAudio (on PipeWire 1.6.12)`. Fixed
   to prefer `server_name` then `server_string`/`server_version`, and the
   live proof shows the server name.
3. **Pairing address normalization rejected hyphenated/underscore forms.**
   `normalize_device_address` stripped separators then passed the 12-digit
   string to colon-only `mac_to_bytes`; caught by the pairing unit test.
   Fixed by parsing the 12 hex digits directly, and locked by
   `scoped_agent_only_confirms_the_lab_target_with_a_six_digit_passkey`.

## Residual and honest limits

- No physical Fast Pair accessory or HFP headset was available on the
  reference host. Real BlueZ pairing agent policy/cleanup is unit-tested and
  wired into `BluezGattTransport`, but the live bond/passkey/account-key
  chain remains simulator-proven; real HFP audio capture, SCO routing and an
  actual external HTTPS upload are fixture/mock-proven, while the real app
  proof covers real host diagnostics and fail-closed refusal.
- HFP encryption uses AES-256-CTR + HMAC-SHA256 from the existing `aes`/`sha2`
  dependencies and a separate private local recording key; no account or
  session key is persisted at any level, superseding the earlier Topic 7
  B/C wording about encrypted local account keys.
- The 100x/zero-bug proof was rerun after Sprint 12 and recorded at the end of
  `plan/limits.md`; no new Rust dependency or bundled third-party data was
  added (296 normal packages / 462 lock unchanged).

## Reproduce

```sh
scripts/test.sh
npm run build
npx tauri build --no-bundle
cargo test --manifest-path src-tauri/Cargo.toml --lib ble::hfp
cargo test --manifest-path src-tauri/Cargo.toml --lib ble::pairing ble::bluez ble::tests command::tests
cargo test --manifest-path src-tauri/Cargo.toml --lib storage::tests::schema_v9
python3 scripts/guards.py --self-test
```
