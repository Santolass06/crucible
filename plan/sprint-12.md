# Sprint 12 — M5A continuation: real BlueZ pairing agent, HFP AG diagnostics/capture and privacy A/B/C

Status: implemented, gate-green (proof in `docs/proof/sprint-12-ble-hfp.md`)
Mode: gate-driven; backend, guards and proof first, UI last

## Goal

Make the BLE lab continuation honest and useful without weakening the key
policy: a scoped real BlueZ `Agent1` for the owned-accessory lab chain, HFP
Audio Gateway diagnostics and bounded local capture with source verification,
and explicit privacy levels A/B/C in which account and session keys remain
never persisted, logged, exported or uploaded.

## Scope

- Settings and privacy policy:
  - `settings.rs`: persisted `ble_privacy_level` (`a|b|c`, default `a`) and
    `set_ble_privacy_level` command; a change cancels an active HFP capture.
    A/B allow lab-only HFP; B/C encrypt kept local recordings at rest; C adds
    explicit normal-device HFP in Destructive mode and optional explicit
    single HTTPS upload. Account and session keys stay never persisted at
    every level; B/C encrypt local recordings with a separate private 0600
    recording key, not account keys.
  - `SettingsPage`: BLE privacy selector, per-level summary and the
    never-persisted note. UI wiring in `App.tsx`, `api.ts`.
- HFP AG diagnostics and capture:
  - `ble/hfp.rs`: pure pactl JSON parsers for cards/profiles/sources/info;
    AG profile detection (`audio-gateway`, `headset-audio-gateway`,
    `handsfree-audio-gateway`, `hfp-ag`) and target source verification
    (`device.api=bluez5`, `media.class=Audio/Source`, `bluez_input.*`,
    matching normalized address, HFP profile/codec); refusal of host
    microphone and other devices; fixed-argv `pactl -f json` diagnostics with
    scrubbed env plus only resolved `XDG_RUNTIME_DIR`.
  - Capture gateway: Destructive Safety Mode, lab target at A/B or normal
    device at C, verified source, fixed-argv `pw-record` mono s16 at
    8/16 kHz, 1–60 s window, 4 MiB cap, private 0600 `create_new` temp and
    final files, WAV finalization, silence rejection, SHA-256 evidence,
    delete on stop unless explicitly kept, explicit delete action, encrypted
    `.cruhfp` storage at B/C (AES-256-CTR + HMAC-SHA256 with constant-time
    tag check), source/target/card masking in views, Safety Mode drop and
    privacy changes cancel capture.
  - Upload at C only: explicit per-run confirmation, user-provided HTTPS
    endpoint validated (scheme, userinfo, query/fragment, host), fixed-argv
    curl with `--proto =https`, TLS 1.2, timeout and file cap, decrypted
    upload temp removed on every path, status/host/time recorded on the
    recording row; A/B refuse before any file or curl call.
  - Schema v10: `ble_hfp_recordings` metadata (no account/session/key
    columns), round-trip validation, upload metadata, delete marker and
    retention; v9→v10 migration preserves rows.
  - `BlePage`: HFP diagnostics panel, privacy summary, duration/keep
    controls, persistent recording banner and CSS timer, fail-closed notes,
    recordings table with delete and explicit upload form at C.
- Real BlueZ pairing agent:
  - `ble/pairing.rs`: target/device address normalization, six-digit passkey
    validation and `PairingState`.
  - `ble/bluez.rs`: scoped `Agent1` that is never default, explicitly rejects
    pin/passkey/authorization/service requests, confirms only
    `RequestConfirmation` for the validated target and passkey, registers
    only during `pair()`, refuses already-paired devices before touching
    pairing, and aborts/unregisters on rejection or disconnect; wired into
    `BluezGattTransport::pair/confirm_pairing`.
- Guards: `check_hfp_wiring` with self-tests; updates to `check_ble_wiring`
  and content/notice expectations.

## Non-goals

- Physical owned Fast Pair accessory or headset testing (no hardware on the
  reference host); HFP capture remains fixture/unit proven plus real host
  fail-closed diagnostics.
- Uploading to a real external endpoint or adding a server/cloud store.
- M5B Tier 2/3 lab exploit library, `.crucible` packages, signed updates.
- Destructive home-audit content/default credentials (Q3).

## Contracts

- Account and session keys are never persisted, logged, exported or
  uploaded at any privacy level; no account-key storage exists in schema v10
  or HFP code. `accountKeyPersisted: false` / `noKeyMaterialRecorded: true`
  remain in BLE run evidence.
- Privacy A/B permit HFP capture only for the active BLE lab target; C
  permits explicit normal-device HFP in Destructive mode. All capture needs
  Destructive Safety Mode and a verified target source; host microphones and
  other devices are refused before any file or process is created.
- HFP upload happens only at C, only in Destructive mode, only with explicit
  per-run confirmation and a validated `https://` endpoint; A/B never upload.
- Recording files are private 0600, never overwritten, capped at 60 s and
  4 MiB, validated/finalized as mono s16 WAV and rejected when silent; stop
  deletes unless explicitly kept; delete action removes the file and keeps
  the audit row; encrypted `.cruhfp` is authenticated.
- Real pairing agent is scoped to the single named target, never default,
  denies every request except target numeric comparison, refuses already
  paired devices, and cleans up on abort/disconnect.
- Schema v10 migrates v9 preserving all BLE/GeoMac rows.

## Proof

- CI: run 49933984301 green in 5m4s on code/proof commit `450566f`; CI record
  run 49934898348 green in 4m35s on `ae562d9`; post-Sprint-12 proof run
  49939144707 green in 3m54s on proof commit `eebd242`.
- Gate: `scripts/test.sh` green (guards self-test and guards, ESLint, Vitest,
  Vite build, rustfmt, clippy `-D warnings`, Rust tests, Lean models);
  **391 Rust passed + 12 ignored + 226 frontend = 617 passing**; main bundle
  474.96 kB (<500 kB warning threshold).
- Release build: `npx tauri build --no-bundle` warning-free, 141 s, binary
  13,325,032 bytes SHA-256
  `0b6f7ad66377b80e4cefd18b0b07bc9a98afda3649c24b1b82424b8c1ad6c8ac`;
  helper 2,977,768 bytes SHA-256
  `b68dbd5b803a8452992a3e82aec39952357009f04c85f8430159d1ec60d10273`.
  See `docs/proof/sprint-12-ble-hfp.md`.
- Tests: `ble_privacy_level_parses_contract_values_and_never_persists_keys`,
  privacy/capture/upload/source/WAV/encryption/capture-session tests,
  `capture_with_env_passes_the_wire_runtime_directory_after_scrubbing`,
  pairing agent/state tests, `scoped_agent_rejects_non_confirmation_requests_and_is_not_default`,
  storage v9→v10 migration roundtrip, Safety Mode/privacy cancellation,
  `BlePage.test`, `SettingsPage.test`, `check_hfp_wiring` self-tests.
- Real app proof: Settings privacy C saved; Safety Mode Destructive through
  the top bar; HFP diagnostics showed `PulseAudio (on PipeWire 1.6.12)`,
  0 BlueZ audio cards, 6 source nodes, source not verified; synthetic device
  target refused with masked `AA:BB:CC:**:**:**` and no capture file/dir or
  recording row; screenshots `m5-settings-ble-privacy.png`,
  `m5-ble-hfp-diagnostics.png`, `m5-ble-hfp-failclosed.png`.

## Residual

- No physical HFP headset/BlueZ audio card was available; real audio capture,
  SCO routing and upload to an external endpoint are fixture/mock-proven.
- No physical owned vulnerable/patched Fast Pair accessory was tested; the
  real BlueZ pairing agent is policy/unit-proven and wired, while the live
  end-to-end bond/passkey/account-key chain remains simulator-proven.
- The 100x/zero-bug proof was rerun after Sprint 12 and recorded at the end of
  `plan/limits.md` (measured on `ae562d9`; v4→v10 migration first run 180 ms
  window / 1311 ms paint, warm v10 134–151 ms window / 1240–1280 ms paint;
  617 passing tests). No new Cargo dependency or bundled third-party data was
  added; the TCB now also includes PipeWire 1.6.12/WirePlumber/`pactl`/
  `pw-record`, the scoped BlueZ `Agent1` pairing path and the local 0600
  recording key handling at B/C.
