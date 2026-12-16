# Sprint 11 — M5A BLE/WhisperPair verification, simulator and GeoMac

Status: implemented, gate-green (proof in `docs/proof/sprint-11-ble-geomac.md`)
Mode: gate-driven; backend, guards and proof first, UI last
Scope note: this sprint completes the normal BLE/WhisperPair verification path,
the loopback Fast Pair simulator, the lab chain against the simulator and
GeoMac. HFP capture, BLE privacy levels A/B/C and the real BlueZ pairing agent
for an owned physical accessory remain the BLE lab continuation.

## Goal

Make BLE/WhisperPair verification useful and honest without touching consumer
devices by default: passive LE/Fast Pair evidence and one spec-compliant KBP
probe gated by Safety Mode, a single loopback Fast Pair Provider simulator that
reproduces vulnerable/patched/write-ACK-only/extended/bond-required behaviours,
a Destructive-only lab chain bound to one named target that never persists keys,
and a local offline GeoMac map with Apple WLoc lookup, JSON import and masked
KML/CSV export.

## Scope

- BLE content and crypto:
  - `content/ble/fastpair_models.json` (`crucible.fastpair-models/v1`): 25
    keyed models from the KU Leuven WhisperPair artifact (CC BY 4.0) with
    metadata and P-256 anti-spoofing public keys, images stripped; attribution
    and licence recorded in `THIRD-PARTY-NOTICES.md`.
  - `content/ble/model_ids.csv`: the 2,878-row CC BY 4.0 model ID catalog.
  - `ble/adv.rs`: AD structure parser (flags, names, UUID lists, service data,
    manufacturer data, TX power), Fast Pair service-data parser (3-byte high-bit
    Model ID, versioned TLVs for account filter/salt/battery/LE Audio model and
    capability map, malformed inputs returned as data never panic), Google Bloom
    filter vectors and membership check.
  - `ble/crypto.rs`: P-256 ECDH, SHA-256 KDF to AES-128 key, AES-128-ECB KBP
    request/response/passkey/account-key blocks, strict shape/address/type
    validation, zeroizing `SessionKey`/`AccountKey` wrappers, Google
    cryptographic test vectors.
  - `ble/models.rs`: embedded database validation (all keys on curve), lookup,
    search and catalog metadata.
- BLE protocol and simulator:
  - `ble/transport.rs`: object-safe `GattTransport` trait, TCP simulator
    transport with background reader routing notifications, and `LabScope` +
    `guarded_write` as the single write gateway (verification scope allows only
    the KBP characteristic; account key and passkey require the lab scope).
  - `ble/sim.rs`: loopback-only TCP Fast Pair Provider simulator with modes
    `vulnerable`, `patched`, `write_ack_only`, `no_model_id`, `account_only`,
    `extended_response`, `requires_bond`; provider-side ECDH/AES, salt replay
    rejection, numeric-comparison passkey exchange, account-key block validation
    without storage, and generated simulator-only keypair/model ID
    `0xF0FFFE`.
  - `ble/engine.rs`: passive run (read model ID and firmware, no writes), active
    KBP probe (80-byte flags-0x00 request with ephemeral public key, decrypt and
    validate basic/extended response, disconnect, pairing-mode warning blocks a
    Vulnerable verdict, missing model key fails closed before connect), lab chain
    (same link, bond prompt, passkey block and compare, confirm, one fresh
    account-key write, discard), stage evidence with masked addresses and no key
    material, cancellation and per-stage timeouts with no fixed sleeps.
  - `ble/bluez.rs`: `bluer`/BlueZ LE scan with payload dedupe in storage, real
    GATT transport (connect/services/read/write/subscribe) and adapter status;
    real-device pairing agent is not wired yet and fails with an explicit
    unsupported error.
  - `ble/observation.rs`: address/name/payload sanitisation, payload
    fingerprints and JSON encoding for storage.
  - `ble/mod.rs`: Tauri commands and state (`ble_status`, scan start/stop,
    devices/detail, purge, model lookup/search/catalog, filter check, GATT
    explore real and simulator, simulator start/stop, lab focus/release, cancel,
    real/simulator verification, run history/detail); Safety Mode gate
    (passive any mode, probe Intrusive+, lab chain Destructive + bound target);
    Safety Mode drop cancels operations and clears the lab target; schema v9
    `ble_devices`, `ble_advertisements`, `ble_runs`.
- GeoMac:
  - `geomac.rs`: project-scoped pins in schema v9 `geomac_pins` (validated
    coordinates, categories, optional masked BSSID view, notes/accuracy), atomic
    JSON import with duplicate skipping and flexible GeoMac-style field names,
    offline KML/CSV export (XML escape, CSV quoting and formula prefix guard,
    default masked BSSIDs, explicit opt-in, private 0600 `create_new` files
    under `reports/geomac/`, SHA-256, preview), and Apple WLoc request
    encode/response parse with a `WlocTransport` trait. Production transport
    runs fixed-argv `curl` over HTTPS with the request in a private 0600 file;
    a lookup miss creates no pin.
- UI:
  - Lazy `BlePage` chunk: adapter/scan status, Fast Pair/all-BLE scan with
    all-BLE privacy acknowledgement, masked device table and detail,
    advertisement history, read-only GATT tree, passive/probe/lab-chain cards
    gated by Safety Mode and model-key availability, simulator panel with
    active/probe/lab-chain/GATT actions, BLE lab target card, model database
    lookup/search, account-key filter check, verification history and masked
    evidence card.
  - Lazy `GeomacPage` chunk: bundled offline SVG world map (no tile requests),
    map/table pins, search/category/cracked-only filters, pin detail, manual add
    form, explicit Apple WLoc form with disclosure, JSON import, KML/CSV export
    with include-addresses opt-in and preview.
  - App/Toolbox/command-palette wiring for BLE and GeoMac; ToolboxPage,
    SettingsPage, CvePage and HomeAuditPage also lazy-loaded to keep the main
    bundle below the 500 kB warning threshold (469.95 kB).
- Guards: `check_ble_content`, `check_ble_wiring`, `check_geomac_wiring` with
  self-tests mutate model keys, protocol writes, missing Safety Mode gates,
  flooding, HTTPS/private export tokens and remote map tiles.
- Storage: schema v9 adds BLE devices/advertisements/runs (24 h advertisement
  retention, 50k advertisement cap, 1k run cap) and GeoMac pins (5k cap);
  v8→v9 migration preserves prior rows; device run views mask addresses.

## Non-goals

- HFP AG capture/diagnostics, BLE privacy levels A/B/C, local key store and
  upload policy: next BLE lab sprint; account keys remain never persisted.
- Real BlueZ pairing agent / physical owned-accessory lab chain: simulator
  lab chain is proven; real-device lab chain returns an explicit unsupported
  error today.
- Tier 2/3 lab exploit library, `.crucible` packages, VM tier.
- Destructive home-audit content/default credentials (Q3).
- Remote WLoc/model lookup beyond explicit single-BSSID curl lookup; no
  background geolocation and no WiGLE/cloud upload.
- Physical loopback/owned BLE verification on consumer hardware in the proof.

## Contracts

- BLE scans start only on an explicit action; Fast Pair is the default filter;
  all-BLE requires an explicit acknowledgement; advertisement retention is 24 h
  and addresses are masked in UI and exports.
- No write-ACK verdict: a write acknowledgement without a decryptable, validated
  response is Inconclusive; a valid response while advertising pairing mode is
  Inconclusive with a pairing-mode warning; a missing public key fails closed
  before connect.
- `guarded_write` is the only engine write path; verification scope forbids
  passkey and account-key writes and `Pair`; lab scope allows one KBP request,
  one passkey block and one account-key block, no flood API, one named lab
  target with a 10-minute expiry cleared on Safety Mode drop.
- Account keys and session keys are generated in memory, zeroized on drop and
  never stored, logged, uploaded or written to evidence; evidence records
  `accountKeyPersisted: false` and `noKeyMaterialRecorded: true`.
- GeoMac pins are stored locally project-scoped; BSSIDs in views/exports are
  masked by default; full addresses require an explicit opt-in; exports are
  private 0600 `create_new` files; imports validate every entry before insert;
  KML/CSV outputs escape labels/notes and CSV formula prefixes.
- Apple WLoc runs only on an explicit single-BSSID request through fixed-argv
  curl constrained to HTTPS (`--proto =https`) with the request in a private
  0600 file; a miss or error creates no pin.

## Proof

- Gate: `scripts/test.sh` green — **376 Rust + 219 frontend = 595 tests**
  (12 Rust ignored); guards self-test/guards, ESLint `--max-warnings 0`,
  Vitest, Vite build (main 469.95 kB, zero warnings), Rust fmt, clippy
  `-D warnings`, Rust tests and local Lean models passed. Release build
  `npx tauri build --no-bundle` warning-free in 151,111 ms (final binary
  13,011,304 bytes, SHA-256
  `067342f9b267f11e4cbdf77452730dd291a217d5c2b3de1e6048d15caf2eaef9`);
  see `docs/proof/sprint-11-ble-geomac.md`.
- CI: run 49914887641 green in 5m13s on code/proof commit `5497ac0`.
- Rust: Google crypto vectors (SHA-256, AES, ECDH, KDF), KBP request/response,
  extended responses, passkey/account-key blocks, invalid curve/address/type
  rejection, Bloom filter vectors, AD/Fast Pair parsing including high-bit
  Model IDs and malformed TLVs, embedded model DB validation/search, simulator
  modes (vulnerable/patched/write-ack-only/extended/requires-bond/no-model-id/
  account-only), verification-only vs lab scope write assertions, pairing-mode
  warning, fail-closed missing key, cancellation, lab focus single-target and
  expiry, Safety Mode gate matrix and drop cleanup, storage v8→v9 migration and
  BLE/GeoMac roundtrips/retention/validation, GeoMac WLoc request/response
  fixtures, import atomicity/dedup, KML/CSV escaping/redaction/formula guard,
  0600 exclusive export files, WiGLE-safe timestamp formatting.
- Frontend: BLE model and page tests (scan privacy ack, masked table, GATT
  explorer, Safety Mode simulation/probe/lab-chain gating, missing model key,
  simulator modes/actions, model lookup/search, filter validation, evidence
  masking/no-persist text); GeoMac model/page tests (offline SVG map pins,
  filters, selected detail, add/form validation, delete, WLoc warning and
  validation, import, KML/CSV export with opt-in addresses and preview).
- Guards: content/wiring self-tests and clean run.
- Live host proof: real BlueZ 5.88/hci0 adapter status and all-BLE scan found
  13 nearby devices and stored 16 deduplicated advertisement rows (no Fast Pair
  devices nearby), then purged; loopback simulator proven through the real Tauri
  app for passive evidence, active KBP probe (Vulnerable), lab chain (Completed,
  bonded/passkey/account-key evidence without keys), GATT tree; real `curl`
  Apple WLoc request for a synthetic BSSID returned no location and created no
  pin; GeoMac map pin, masked KML 0600 export in the real app.
- Screenshots: `docs/screenshots/m5-ble-safe-simulator.png`,
  `m5-ble-gatt.png`, `m5-ble-lab-target.png`, `m5-ble-evidence.png`,
  `m5-geomac-map.png`, `m5-geomac-wloc-export.png`.

## Residual

- HFP capture, BLE privacy levels A/B/C, local encrypted key policy and upload
  endpoint validation are not implemented; account keys are never persisted.
- Real BlueZ pairing agent for the owned-device lab chain is not implemented;
  real-device scan/passive/probe/GATT are wired, lab chain is simulator-proven.
- No physical consumer BLE accessory was used; real RF Fast Pair verification
  against vulnerable/patched hardware remains an owner hardware test.
- Apple WLoc is undocumented and live lookup returned no location for the
  synthetic proof BSSID; all positive/negative parsing is fixture-proven.
- The 100x/zero-bug proof was rerun after Sprint 11 and recorded at the end of
  `plan/limits.md`; the TCB now also includes `bluer`, `p256`, `aes`, `zeroize`,
  `async-trait`, `futures-util`, `rand_core`, system `curl` and the bundled
  model/geometry data.
