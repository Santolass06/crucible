# Sprint 11 (M5A) proof — BLE / WhisperPair verification, simulator and GeoMac

Date: 2026-12-16. Code: Sprint 11 working tree; release binary and screenshots
captured on the Arch/Omarchy reference host with BlueZ 5.88 (`hci0`) and curl
8.23.0. Headless Sway ran at 1500x1800 with software rendering and state under
`/tmp/crucible-s11-state`. No consumer BLE accessory was used; the loopback
simulator carried the active probe and lab chain proofs, and the real adapter
carried the BlueZ scan proof.

## Gate and release

- `scripts/test.sh` green after the final source changes: guards self-test and
  guards, ESLint `--max-warnings 0`, Vitest, Vite build, Rust fmt, clippy
  `-D warnings`, Rust tests and local Lean models all passed. The gate now runs
  **595 tests** (376 Rust + 219 frontend; 12 Rust tests ignored as manual
  benchmarks or environment-specific checks). Full pass/fail output:
  `376 Rust passed, 0 failed, 12 ignored`, `219 frontend passed`.
- Frontend build: main chunk **469.95 kB** gzip 135.40 kB, lazy chunks
  BlePage 27.8 kB, GeomacPage 66.5 kB (includes the offline world path),
  LabPage 23.4 kB, MetasploitPage 25.0 kB, HomeAuditPage 19.8 kB, CvePage
  15.4 kB; zero Vite warnings.
- Release build `npx tauri build --no-bundle`: final incremental build
  151,111 ms, zero warnings/errors, binary `src-tauri/target/release/crucible`
  13,011,304 bytes SHA-256
  `067342f9b267f11e4cbdf77452730dd291a217d5c2b3de1e6048d15caf2eaef9`;
  helper 2,977,768 bytes SHA-256
  `c2d7c0e7d1bdea2ae0920b1d32621d178e8270c5f3f17e95fbd5d5f5d311f618`.
  An earlier full release build took 230,005 ms and was also warning-free; the
  final binary was rebuilt after the evidence-table CSS fix and used for the
  final app screenshot. CI run 49914887641 is green in 5m13s on code/proof
  commit `5497ac0`.

## Automated protocol and safety proof

- **Google cryptographic vectors** (`ble/crypto.rs`): SHA-256 of
  `11 22 33 44 55 66`, AES-128-ECB published block/key, P-256 Bob/Alice ECDH
  shared secret `9dade4f8...e6ba` in both directions, KDF to AES key
  `b07f1f17...ae57`; P-256 invalid curve points rejected.
- **KBP and secrets** (`ble/crypto.rs`): 80-byte initial request round trip,
  provider address validation, basic response with 9-byte salt, extended
  response with one address/7-byte salt and two addresses/1-byte salt, invalid
  type/address/count rejection, passkey type 0x02/0x03 with 3-byte big-endian
  six-digit code and 12-byte salt, account-key `0x04`/`0xFF` validation,
  rejected wrong key/truncated/oversized blocks; `SessionKey`/`AccountKey` `Drop`
  zeroizes and Debug output is redacted.
- **Advertisement and Fast Pair payloads** (`ble/adv.rs`,
  `ble/observation.rs`): AD structures (flags, name, UUID16/UUID128 lists,
  service data, manufacturer data, TX power), truncated structures rejected;
  3-byte Model ID including high-bit `0xF00000`; versioned TLV account filter
  (show/hide), salt, battery levels/charging bits, unknown fields retained;
  LE Audio Model ID/capability map; truncated/wrong-length known fields return
  `Malformed` without panicking; Google Bloom filter vectors `02 0c 80 2a` and
  `84 4a 62 20 8b`, probabilistic membership check never stores the key;
  payload hash ignores RSSI/timestamp; sanitize trims control characters,
  caps names and raw data.
- **Model database** (`ble/models.rs`): 25 embedded keyed models and 2,878
  catalog rows; every key validated on curve; lookup of `0x1D41CD` (JBL Clip
  5) resolves name/vendor/CC-BY-4.0/key; `0xF00000` resolves catalog metadata
  with no key; unknown ID shows unknown; CSV parser handles quoted commas; JSON
  and CSV embeddings checked by `check_ble_content`.
- **Simulator modes** (`ble/engine.rs` tests over the loopback TCP simulator):
  `vulnerable` → Vulnerable with valid decrypted BR/EDR response and masked
  evidence; `extended_response` → Vulnerable with extended response and second
  masked address; `patched` → Patched with ATT error in evidence;
  `write_ack_only` → Inconclusive (explicit assertion that write-ACK is not a
  vulnerability); `account_only` → Inconclusive; `no_model_id` → Vulnerable
  when the model key comes from the advertisement; pairing-mode advertisement
  → Inconclusive with `pairingModeWarning`; missing model key → NotApplicable
  before any `connect` stage; cancellation of a silent probe returns Cancelled
  promptly; passive run returns Evidence with firmware `1.2.3-sim` and no KBP
  request.
- **Write gateway and scope** (`ble/transport.rs`, `ble/engine.rs`):
  `RecordingTransport` over the simulator records writes. Verification-only
  probe writes exactly one `FE2C1234` 80-byte block, zero Pair calls and zero
  confirmations; direct `guarded_write` calls to `FE2C1236` and `FE2C1235`
  with verify scope return `PermissionDenied` and leave the write log
  unchanged. Lab chain writes exactly `[FE2C1234, FE2C1235, FE2C1236]`
  (80, 16, 16 bytes), Pair once, confirms true once, and completes with
  bonded/passkey/account-key evidence and `accountKeyPersisted: false`,
  `noKeyMaterialRecorded: true`.
- **Storage** (`storage.rs`): schema v9 migration test preserves v8 lab rows,
  records BLE observations with payload/RSSI-bucket dedupe, prunes old
  advertisements, round-trips devices/advertisements/runs/pins, validates
  evidence JSON and coordinates/categories/accuracy, deletes pins, and purges
  BLE history; run and device views mask addresses.
- **GeoMac** (`geomac.rs`): WLoc request header/MAC normalization and fixed
  curl args (`--proto =https`, `--data-binary @file`, endpoint); response
  parsing matches the wanted BSSID, skips unknown/out-of-range coordinates and
  truncation, returns no pin on miss/error; fixture transport confirms one
  request per lookup and masked view; KML/CSV export escapes XML, quotes CSV
  fields, prefixes formula-leading text, masks BSSIDs by default and includes
  them only on opt-in; export/request files use `create_new` + `0600` and do
  not overwrite; import validates all rows before insert, skips duplicates and
  supports alternate field names; timestamp formatting matches UTC
  `YYYY-MM-DD HH:MM:SS`.
- **Safety gates** (`ble/mod.rs`): pure matrix proves passive any mode, probe
  Intrusive/Destructive, lab chain Destructive only; lab focus is single-target
  and expires; `drop_for_safety` cancels the active operation and clears the
  lab focus; filter check rejects bad hex and contains the probabilistic
  caveat.
- **Guards** (`scripts/guards.py`): `check_ble_content` validates embedded
  JSON/CSV/licences/notices and embedding paths; `check_ble_wiring` forbids
  floods and protocol-layer Safety Mode gating and requires the single write
  gateway, Safety Mode gate, lab focus, simulator modes and non-persistence;
  `check_geomac_wiring` requires HTTPS curl, private exclusive files, XML/CSV
  escaping, default address redaction, offline map disclosure and accessible
  label. Self-tests mutate each fixture and assert the guard fails.

## Real app proof (headless Sway release binary)

State: fresh `/tmp/crucible-s11-state`, terms accepted (2026-12-14), Safety
Mode Safe, then changed to Destructive through the top-bar Safety Mode control.
Database `PRAGMA user_version = 9`.

1. **Adapter and real BlueZ scan.** The BLE page showed `1 adapter(s) · hci0 ·
   BlueZ 5.88` and `BlueZ ready`. Fast Pair scan started with `Scanning` and
   `Scan active in fastpair mode`; no Fast Pair advertisements were nearby.
   Switching to All BLE required the privacy checkbox, then scanning for a few
   seconds and pressing Refresh stored **13 nearby devices and 16 deduplicated
   advertisement rows** in SQLite (`ble_devices=13`, `ble_advertisements=13`
   immediately after refresh, 16 reported by the stopped scan). Those real
   neighbour addresses existed only in the ephemeral `/tmp` proof state and
   were purged through **Purge BLE history** (`ble_devices=0`,
   `ble_advertisements=0`); they are not in the repo or screenshots.
2. **Model lookup and fail-closed.** Looking up `0xF00000` showed Bose
   QuietComfort 35 II (catalog metadata, no public key) with “Model public key
   unavailable; active probe fails closed.” The model database header showed
   `25 keyed · 2878 catalog`, version `2026.12`, license CC-BY-4.0 and KKU
   Leuven WhisperPair attribution.
3. **Safe mode simulator gating.** Starting the loopback simulator in
   `vulnerable` mode showed `Running · vulnerable`, masked device address
   `02:AA:BB:**:**:**`, simulator model `0xF0FFFE · test key`, loopback socket
   `127.0.0.1:38351`. In Safe mode **Simulator KBP probe** and **Simulator lab
   chain** were disabled with the visible notes “Simulator KBP probe is blocked
   in Safe mode” and “Simulator lab chain needs Destructive Safety Mode”.
   Clicking **Simulator passive** created run
   `ble-run-...-1 | passive | evidence | safe` with firmware evidence and no
   KBP request. Clicking **Explore simulator GATT** rendered both services
   (`0000fe2c-...` with model/KBP/passkey/account-key characteristics and
   `0000180a-...` with firmware `1.2.3-sim`), tree readable and read-only.
4. **Destructive active probe and lab chain.** After changing Safety Mode to
   Destructive through the UI, **Simulator KBP probe** became enabled; running
   it stored `ble-run-...-2 | probe | vulnerable | destructive`, evidence
   response kind basic, masked provider BR/EDR `02:00:00:**:**:**`, 10 stages,
   no bond/passkey/account-key fields. Clicking **Use simulator as lab target**
   bound `02:AA:BB:CC:DD:01` (10-minute expiry) and enabled **Simulator lab
   chain**. Running it stored `ble-run-...-3 | lab_chain | completed |
   destructive`; evidence JSON had:
   `bonded: true`, `passkeyConfirmed: true`, `accountKeyWrite: "accepted"`,
   `accountKeyPersisted: false`, `noKeyMaterialRecorded: true`,
   `providerBrEdrMasked: "02:00:00:**:**:**"`, `responseKind: "basic"`, and
   stages connect → services → model (0xF0FFFE) → firmware → subscribe →
   kbp_write (80 bytes) → kbp_notify → passkey_write → pair → account_key
   (“one account-key write accepted; key discarded in memory, never stored or
   logged”). No key material appeared in the evidence JSON or UI; the clean
   evidence screenshot shows all 10 stages and masked addresses after the table
   CSS fix.
5. **GeoMac.** Opening Toolbox → GeoMac showed the empty state, explicit WLoc
   warning (`gs-loc.apple.com`, TLS via curl, explicit action only), and
   default masked export badge. Adding a pin with the form (`Office AP`,
   `38.7223`, `-9.1393`, `AA:BB:CC:DD:EE:FF`, accuracy `35`, notes
   `synthetic fixture office`) stored
   `geomac-...-1 | Office AP | AA:BB:CC:DD:EE:FF | 38.7223 | -9.1393 | manual |
   manual | 35 | synthetic fixture office`; the pin appeared on the offline SVG
   world map and in the accessible table with `AA:BB:CC:**:**:**`. Clicking the
   map pin opened the detail panel with coordinates, masked BSSID, accuracy,
   creation time and notes. **Look up BSSID** for synthetic locally-administered
   `02:AA:BB:CC:DD:EE` executed the real `curl` HTTPS request and returned
   “Apple WLoc returned no location for this BSSID; no pin was created”,
   leaving the pin count at 1 (no pin on miss). **Export KML** wrote
   `/tmp/crucible-s11-state/data/crucible/reports/geomac/geomac-...kml` with
   mode `0600`, 540 bytes, containing `AA:BB:CC:**:**:**` and coordinates
   `-9.139300,38.722300,0`; the UI showed the path, size, SHA-256 prefix,
   “Masked” badge and XML preview. The include-full-BSSIDs checkbox was off by
   default. CSV export, opt-in full addresses, import and delete were covered
   by the automated page/model tests and Rust tests.
6. **Persistence across app restart.** The same state directory was reused after
   rebuilding the binary; runs remained visible and the final evidence
   screenshot (`m5-ble-evidence.png`) was captured from the final release
   binary with the fixed runs table.

## Defects found and fixed during the sprint

1. **Basic KBP response salt width:** the first crypto draft treated the basic
   response salt as 7 bytes (the extended one-address width) instead of 9 bytes
   (`[7..16]`). Corrected before the gate and locked by the basic/extended
   round-trip test.
2. **Hyphenated WLoc BSSID rejected:** `normalize_wloc_bssid` reused a
   colon-only MAC parser and failed on `aa-bb-cc-dd-ee-ff`; caught by the WLoc
   request test and fixed with separator-tolerant 12-hex-digit normalization
   shared with GeoMac pin validation.
3. **Import default source overwritten:** imported pins without an explicit
   `source` were tagged `import` instead of deriving `lookup`/`scan`/cracked
   from the category; caught by the import test and fixed by calling
   `normalize_source(None, category)`.
4. **Sanitised BLE name retained trailing space:** removing a control character
   left `Buds `; caught by the observation test and fixed by trimming after the
   control-character filter.
5. **Main bundle warning after adding lazy pages:** main chunk reached
   503.73 kB after adding BLE/GeoMac API wiring and triggered Vite's 500 kB
   chunk warning. Fixed by lazy-loading ToolboxPage, SettingsPage, CvePage and
   HomeAuditPage in addition to the new pages; main is now 469.95 kB with zero
   build warnings.
6. **Run table reason overlapped the Action column:** during the real-app
   proof, long run reasons in the BLE verification history table pushed the
   “View evidence” button off-screen because `.data-table td` nowrap had higher
   specificity than the reason-cell rule. Fixed with a fixed-layout
   `.ble-runs-table` and `.ble-runs-table td.ble-reason-cell { white-space:
   normal }`, rebuilt and re-verified in the final evidence screenshot.
7. **Proof screenshot exposed host adapter address:** the first simulator
   screenshot included the real `hci0` Bluetooth MAC from the adapter panel.
   The address region was redacted in `m5-ble-safe-simulator.png`; no exact
   host adapter address is in the repo or proof text.

## Residual and honest limits

- Real-device lab chain/pairing agent is not implemented; real BlueZ is wired
  for scan/passive/GATT/probe transport, but `pair` returns an explicit
  unsupported error, so the lab chain is proven against the loopback simulator.
- HFP capture/diagnostics and BLE privacy levels A/B/C are deferred to the next
  BLE lab sprint; account keys remain never persisted in every shipped path.
- No physical vulnerable/patched Fast Pair accessory was exercised; real RF
  verification against hardware remains an owner test.
- Apple WLoc is undocumented; the live proof exercised the real request path
  but returned no location for the synthetic BSSID, so positive location and
  KML/CSV/JSON-import paths are fixture-proven.
- The 100x/zero-bug proof was not rerun for Sprint 11; TCB additions are
  `bluer`, `p256`, `aes`, `zeroize`, `async-trait`, `futures-util`, `rand_core`,
  system `curl`, plus the bundled WhisperPair model data and Natural Earth
  geometry. No new 100x or zero-bug claim is made.

## Reproduce

```sh
scripts/test.sh
npm run build
npx tauri build --no-bundle
cargo test --manifest-path src-tauri/Cargo.toml --lib ble
cargo test --manifest-path src-tauri/Cargo.toml --lib geomac
cargo test --manifest-path src-tauri/Cargo.toml --lib storage::tests::schema_v8
python3 scripts/guards.py --self-test
```

Screenshots in `docs/screenshots/`: `m5-ble-safe-simulator.png` (Safe mode
simulator with probe/lab-chain blocked), `m5-ble-gatt.png` (simulator GATT
tree and model DB), `m5-ble-lab-target.png` (GATT tree and bound BLE lab
target), `m5-ble-evidence.png` (three runs and completed lab-chain evidence),
`m5-geomac-map.png` (offline map pin, table and selected detail),
`m5-geomac-wloc-export.png` (WLoc miss and export controls).
